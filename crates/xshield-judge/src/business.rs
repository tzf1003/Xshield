//! Session-local observations for the opt-in business model. Extraction hashes
//! untrusted values before entering the session lock. Only the owned model input
//! leaves the lock. Dispatch checks the same targets again by gateway request ID.
mod html;
mod kinds;
pub(crate) mod local;
mod origin;
mod place;
mod planted;
mod sealed;
pub(crate) use sealed::sealed_body;
mod request;
mod session;
mod tamper;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use crate::context::{ContextKey, Digest16, SessionContext};
use crate::engine::{Observation, RequestFacts};
use crate::values::{ExtractedRequest, VALUE_MAX_CHARS};
use xshield_core::context::SiteSpec;
use xshield_core::context::business::{BusinessInput, PageReport};
use xshield_core::kind::{kind_of, kind_words};

pub(crate) use html::{navigation::document_template, style_digest, workflow::incomplete_editor};
pub use origin::OriginEvidence;
pub use request::RequestEvidence;
pub(crate) use request::selector;
pub(crate) use session::Evidence;

/// Native choices are audit output only. Never expose them to the model.
#[derive(Default)]
pub(crate) struct FormAudit {
    pub choice: Option<xshield_core::context::trace::TraceFormChoice>,
    pub pair: Option<xshield_core::context::trace::TraceFormPair>,
}

/// Convenience wrapper. Use [`RequestEvidence::extract`] before locking for large requests.
#[must_use]
pub fn prepare(
    key: &ContextKey,
    site: &SiteSpec,
    session: Option<&mut SessionContext>,
    req: &RequestFacts<'_>,
    values: &ExtractedRequest,
    report: Option<&PageReport>,
) -> BusinessInput {
    RequestEvidence::extract(key, site, req, values, report).apply(session)
}

/// Whether a definite origin prohibition applies to one of the requested targets.
/// A browser disagreement alone always goes to the model.
#[must_use]
pub fn confirmed_denial(input: &BusinessInput) -> bool {
    (Action::parse(&input.action).is_some()
        || matches!(input.action.as_str(), "declared" | "option"))
        && input.targets.iter().any(|target| {
            target.source.is_some() && matches!(target.origin.as_str(), "deny" | "revoked")
        })
}

/// The caller also checks the live session binding, site version and any flow
/// reservation. This method does not hold a lock or consume a one-shot step.
#[must_use]
pub fn recheck(session: &SessionContext, request_id: &str, now_ms: u64) -> bool {
    session
        .business
        .as_ref()
        .is_some_and(|state| state.current(crate::context::request_number(request_id), now_ms))
}

/// Retire a request on refusal, cancellation or a failed exchange.
pub fn cancel(session: &mut SessionContext, request_id: &str) {
    if let Some(state) = &mut session.business {
        state.cancel(crate::context::request_number(request_id));
    }
}

/// Convenience wrapper. Use [`OriginEvidence::extract`] before locking for large responses.
pub fn observe_response(
    key: &ContextKey,
    site: &SiteSpec,
    session: &mut SessionContext,
    obs: &Observation<'_>,
) {
    OriginEvidence::extract(key, site, obs).publish(session);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    View,
    Edit,
    Delete,
    Approve,
    Export,
    Create,
    /// A site-defined operation. Only its session-independent keyed tag is
    /// retained, never a literal taken from a request.
    Declared(Digest16),
}

impl Action {
    const ALL: [Self; 6] = [
        Self::View,
        Self::Edit,
        Self::Delete,
        Self::Approve,
        Self::Export,
        Self::Create,
    ];

    fn declared(key: &ContextKey, name: &str) -> Self {
        Self::Declared(key.mac("business.operation", name.as_bytes()))
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "view" | "read" | "get" | "show" | "detail" | "details" | "open" | "inspect" => {
                Some(Self::View)
            }
            "edit" | "update" | "save" | "modify" | "write" | "patch" | "put" | "change"
            | "revise" => Some(Self::Edit),
            "delete" | "remove" | "destroy" => Some(Self::Delete),
            "approve" | "approval" | "authorize" | "sign off" | "sign-off" | "sign_off"
            | "signoff" => Some(Self::Approve),
            "export" | "download" => Some(Self::Export),
            "create" | "add" | "insert" | "new" => Some(Self::Create),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Edit => "edit",
            Self::Delete => "delete",
            Self::Approve => "approve",
            Self::Export => "export",
            Self::Create => "create",
            Self::Declared(_) => "declared",
        }
    }
}

// Keep camel-case and punctuation boundaries for RPC verbs. Substring matches
// such as "credit" -> "edit" would mislabel both the request and its proof.
fn operation(text: &str) -> Option<Action> {
    checked_operation(text).ok().flatten()
}

// A neutral document title is different from an ambiguous action caption.
fn checked_operation(text: &str) -> Result<Option<Action>, ()> {
    if text.len() > 128 {
        return Err(());
    }
    // Resolve a complete compound operation before splitting RPC words.
    if let Some(action) = Action::parse(&text.to_ascii_lowercase()) {
        return Ok(Some(action));
    }
    let mut word = String::new();
    let mut lower = false;
    let mut found = None;
    for c in text.chars().chain(std::iter::once(' ')) {
        if !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && lower) {
            if let Some(action) = Action::parse(&word) {
                if found.is_some_and(|prior| prior != action) {
                    return Err(());
                }
                found = Some(action);
            }
            word.clear();
        }
        if c.is_ascii_alphabetic() {
            word.push(c.to_ascii_lowercase());
        }
        lower = c.is_ascii_lowercase();
    }
    Ok(found)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Target {
    id: Digest16,
    kind: Option<Digest16>,
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= VALUE_MAX_CHARS
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '@' | '+'))
}

// Only coarse structural hints. Unqualified IDs can match a unique row, never
// disambiguate two different collections sharing a short ID.
fn kind(key: &ContextKey, hint: &str) -> Option<Digest16> {
    let words = kind_words(hint);
    let word = words.iter().rev().map(|s| kind_of(s)).find(|w| {
        Action::parse(w).is_none()
            && !matches!(
                *w,
                "rpc"
                    | "batch"
                    | "item"
                    | "record"
                    | "row"
                    | "result"
                    | "object"
                    | "response"
                    | "target"
                    | "request"
                    | "input"
                    | "param"
                    | "variable"
                    | "payload"
                    | "arg"
                    | "page"
                    | "mine"
                    | "key"
                    | "uid"
                    | "uuid"
                    | "guid"
                    | "ref"
                    | "code"
                    | "number"
                    | "node"
                    | "edge"
                    | "action"
                    | "command"
                    | "execute"
                    | "permission"
                    | "operation"
                    | "index"
                    | "all"
                    | "byid"
            )
    })?;
    Some(key.mac("business.kind", word.as_bytes()))
}

fn route_kind(key: &ContextKey, path: &str) -> Option<Digest16> {
    path.rsplit('/')
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'_'))
        })
        .find_map(|s| kind(key, s).filter(|_| !sets_state(s)))
}

/// `changeStatus` updates the collection before it, not a status.
fn sets_state(segment: &str) -> bool {
    let name = segment.to_ascii_lowercase().replace(['-', '_'], "");
    ["change", "update", "modify", "edit", "set"]
        .iter()
        .filter_map(|verb| name.strip_prefix(verb))
        .any(|noun| matches!(noun, "status" | "state"))
}

fn id_field(name: &str) -> bool {
    let name = name.trim_end_matches("[]");
    let lower = name.to_ascii_lowercase();
    let single = lower.strip_suffix('s').unwrap_or(&lower);
    !matches!(
        single,
        "link" | "valid" | "invalid" | "paid" | "statuscode" | "zipcode" | "errorcode" | "method"
    ) && (crate::values::is_id_like(single)
        || business_number(name)
        || single.ends_with("key")
        || matches!(
            single,
            "object" | "target" | "identifier" | "serial" | "number" | "record"
        ))
}

// Only a separate Number word can qualify a document reference. A page,
// contact or position in a list is not the identity of the business row.
fn business_number(name: &str) -> bool {
    if !(name.ends_with("Number") || name.ends_with("_number") || name.ends_with("-number")) {
        return false;
    }
    let words = kind_words(name);
    matches!(words.as_slice(), [.., entity, suffix] if suffix == "number"
        && !matches!(entity.as_str(), "page" | "phone" | "telephone" | "mobile" | "fax"
            | "contact" | "line" | "row" | "sequence" | "street" | "house" | "card" | "account"))
}

fn secret(site: &SiteSpec, name: &str) -> bool {
    crate::state::hidden_field(name, site.advanced().secret_fields()) || credential_name(site, name)
}

fn credential_name(site: &SiteSpec, name: &str) -> bool {
    use xshield_core::context::SessionCredential;
    let session = match site.session() {
        SessionCredential::Cookie(n) | SessionCredential::Header(n) => n,
    };
    name.split(['.', '[', ']'])
        .any(|field| field.eq_ignore_ascii_case(session))
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "cookie" | "sessionid" | "session_id" | "apikey" | "api_key"
        )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Permission {
    Allow,
    Deny,
    Revoked,
}

type Actions = BTreeMap<Action, Permission>;

/// Bound the number of site-defined verbs retained alongside the built-in ones.
const DECLARED_MAX: usize = 8;

/// Only a short structural identifier can cross the model boundary. An
/// arbitrary operation value alone never justifies sending an identifier.
pub(crate) fn operation_name(name: &str) -> bool {
    (2..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase())
}

fn record(actions: &mut Actions, action: Action, permission: Permission) {
    actions
        .entry(action)
        .and_modify(|prior| *prior = (*prior).max(permission))
        .or_insert(permission);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    Enabled,
    Disabled,
    Hidden,
    Unknown,
}

impl Control {
    fn name(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Hidden => "hidden",
            Self::Unknown => "unknown",
        }
    }
}
