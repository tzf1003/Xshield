//! Version 2 of the model input: access evidence and attack text, kept apart
//! (docs/02 section 2.1.4). It travels beside `state` in the same call, only to
//! a model on this machine that declares it. It is never copied to a record:
//! `attack` holds request text that a business site keeps out of its log.
mod text;

use std::collections::HashSet;

use serde_json::{Value, json};
use xshield_core::context::business::{BusinessInput, PageFrom, Shown, TargetEvidence};
use xshield_core::context::trace::TraceValue;
use xshield_core::path_template::function_template;

use super::{REDACTED, StateInput, StateValue, business_context, business_secret, value_pieces};
use crate::context::Digest16;
use crate::jev::JevPort;
use crate::trace::{carries_credential, scrubbed};

/// The model name that asks for this input.
pub(crate) const MODEL: &str = "xshield-universal-jev-v2";
/// Attack text of one call. A longer request takes several calls.
const ATTACK_BYTES_MAX: usize = 64 * 1024;
/// Calls of one request. Text past them is left out and reported as such.
const FRAMES_MAX: usize = 32;
const OPERATION_BYTES_MAX: usize = 64;

/// The configuration revision when the port is this model on a loopback address.
pub(crate) fn generation(port: &impl JevPort) -> Option<u64> {
    let generation = port.generation();
    if port.model() != MODEL || port.route() != "custom" {
        return None;
    }
    let uri = port.endpoint().parse::<http::Uri>().ok()?;
    (crate::business::local::endpoint(&uri) && port.generation() == generation)
        .then_some(generation)
}

/// One request value: its text, and what the ordinary state says about it.
pub(crate) struct Reference<'a> {
    pub(crate) link: Digest16,
    pub(crate) text: &'a str,
    pub(crate) key: Option<&'a str>,
    pub(crate) shown: &'a StateValue,
}

/// What the gateway knows about the request besides its objects.
pub(crate) struct Facts<'a> {
    /// Every path segment, the fixed words of the route included.
    pub(crate) path: Vec<&'a TraceValue>,
    pub(crate) role: &'a str,
    pub(crate) function: &'a str,
}

/// The serialized input of one call.
pub(crate) struct Frame(Vec<u8>);

impl Frame {
    pub(crate) fn build(
        input: &StateInput<'_>,
        business: &BusinessInput,
        references: &[Reference<'_>],
        facts: &Facts<'_>,
    ) -> Option<Vec<Self>> {
        let access = access(input, business, references, facts)?;
        let frame = |attack: Value| {
            let value = json!({"v": 2, "access": access, "attack": attack});
            Self(
                scrubbed(&value.to_string(), input.credential)
                    .into_owned()
                    .into_bytes(),
            )
        };
        let attack = attack(input, business.reading.sealed, references);
        Some(attack.into_iter().map(frame).collect())
    }

    /// Adds the input to a request body, which is one JSON object.
    pub(crate) fn attach(&self, body: &mut Vec<u8>) -> bool {
        if body.last() != Some(&b'}') {
            return false;
        }
        body.pop();
        body.extend_from_slice(b",\"input\":");
        body.extend_from_slice(&self.0);
        body.push(b'}');
        true
    }
}

fn access(
    input: &StateInput<'_>,
    business: &BusinessInput,
    references: &[Reference<'_>],
    facts: &Facts<'_>,
) -> Option<Value> {
    // The version 1 filter decides which names may leave the gateway.
    // What is unclear has a field of its own here: the action, `shown`, `evidence`.
    let read = BusinessInput {
        incomplete: business.reading.unread,
        ..business.clone()
    };
    let safe = business_context(input, &read).ok()?;
    let operation = operation(input, references);
    let action_from = if operation.is_some() {
        "graphql"
    } else if business.declared_operation.is_some() {
        "declared"
    } else if references
        .iter()
        .any(|r| r.key.is_some_and(crate::business::selector))
    {
        "selector"
    } else {
        "route"
    };
    let targets: Vec<Value> = business
        .targets
        .iter()
        .map(|item| target(item, references))
        .collect();
    let recent: Vec<Value> = input
        .recent
        .iter()
        .map(|item| json!({"method": item.method, "route": route(&item.path), "status": item.status}))
        .collect();
    // An identifier can be unique only inside its parent. A parent segment the
    // origin never returned tells the same number of another parent apart.
    // The clicked control of a request without objects. Absent is unobserved,
    // never disabled.
    let button = business
        .button
        .as_ref()
        .filter(|button| matches!(button.state.as_str(), "enabled" | "disabled" | "hidden"));
    let path: Vec<Value> = facts
        .path
        .iter()
        .map(|value| json!({"at": value.at, "kind": value.kind, "shown": value.seen}))
        .collect();
    Some(json!({
        "request": {
            "method": input.method,
            "route": input.path,
            "path": path,
            "operation": operation.map(|(name, _)| name),
            "operation_type": operation.and_then(|(_, kind)| kind),
            "action": safe["action"],
            "declared_operation": safe["declared_operation"],
            "action_from": action_from,
            "fields": safe["fields"],
            "entry": input.entry_matched,
            "complete": safe["incomplete"] == false,
            "sent_by": business.sent_by,
            "page": button.map_or("unobserved", |button| button.state.as_str()),
            "tamper": button.map_or_else(
                || json!("unobserved"),
                |button| button.tamper.map_or_else(|| json!("none"), |cause| json!(cause)),
            ),
            // Reserved: the page script does not observe these yet.
            "click": "unobserved",
            "body": "unobserved",
        },
        "session": {
            "role": facts.role,
            "evidence": if business.reading.gap { "gap" } else { "complete" },
            "tamper": business.session_tamper,
            // Reserved until the page script reports over several channels.
            "report": "unobserved",
        },
        "targets": targets,
        "function": facts.function,
        "recent": recent,
    }))
}

fn target(item: &TargetEvidence, references: &[Reference<'_>]) -> Value {
    let detail = &item.detail;
    let find = |link: &Digest16, at: &Option<String>| {
        references
            .iter()
            .find(|r| {
                // Two selectors can share a value: `orderId` and `userId`.
                r.link == *link && at.as_ref() == Some(&r.shown.at) && r.shown.value != REDACTED
            })
            .map(|r| r.shown)
    };
    let reference = find(&detail.link, &detail.at);
    // The value is a part of another one, as in `?s=/patient/delete/id/901`.
    let within = detail.at.as_ref().filter(|at| at.starts_with("query."));
    // The value alone may have been returned below another parent.
    let known = reference.filter(|_| detail.shown != Shown::Never);
    let shown_in: Vec<Value> = known.map_or_else(Vec::new, |value| {
        value
            .seen_as
            .iter()
            .rev()
            .filter_map(|s| source(s))
            .collect()
    });
    // A control whose state the script could not tell is no observation.
    let (page, page_from) = match item.page.as_str() {
        state @ ("enabled" | "disabled" | "hidden") => (state, detail.page_from),
        _ => ("unobserved", PageFrom::None),
    };
    // The value was shown, but only by public responses the position refuses.
    let refused = |value: &StateValue| value.attempt.is_some();
    let public_only = matches!(detail.shown, Shown::SameKind | Shown::OtherKind)
        && (known.is_some_and(refused)
            || (detail.alike.iter()).any(|(link, at)| find(link, at).is_some_and(refused)));
    json!({
        "at": reference.map(|value| &value.at).or(within),
        "kind": reference.and_then(|value| value.object.as_ref()),
        "part": detail.part,
        "shown": if public_only { json!("public_only") } else { json!(detail.shown) },
        "shown_in": shown_in,
        "grant": detail.grant,
        "fields_grant": detail.fields,
        "page": page,
        "page_from": page_from,
        // `none` needs the script to have reported on this very control.
        "tamper": match item.tamper {
            Some(cause) => json!(cause),
            None if page_from == PageFrom::Browser => json!("none"),
            None => json!("unobserved"),
        },
        // Reserved: the gateway cannot establish ownership yet.
        "owner": "undeclared",
    })
}

/// Reads back one `seen_as` line, `field @ METHOD path [kind] (tier t, reliability r)`,
/// with the path as a template: the line may name another object of the session.
fn source(line: &str) -> Option<Value> {
    let (line, scope) = match line.rsplit_once(" (tier ") {
        Some((rest, tier)) => (rest, tier.split(',').next().unwrap_or("undeclared")),
        None => (line, "undeclared"),
    };
    let (field, request) = line.rsplit_once(" @ ")?;
    let (request, kind) = match request.rsplit_once(" [") {
        Some((rest, kind)) => (rest, kind.strip_suffix(']')),
        None => (request, None),
    };
    let (method, path) = request.split_once(' ')?;
    Some(json!({
        "method": method, "route": route(path), "field": field, "kind": kind, "scope": scope,
    }))
}

fn route(path: &str) -> String {
    let path = path.split('?').next().unwrap_or_default();
    crate::business::document_template(path)
        .or_else(|| function_template(path))
        .unwrap_or_else(|| "/[redacted]".to_owned())
}

/// The GraphQL operation the request names, and its type when the document states it.
/// A batch names several, so none of them stands for the request.
fn operation<'a>(
    input: &StateInput<'_>,
    references: &[Reference<'a>],
) -> Option<(&'a str, Option<&'static str>)> {
    let name = references
        .iter()
        .find(|r| {
            matches!(
                r.shown.at.as_str(),
                "body.operationName" | "query.operationName"
            )
        })
        .map(|r| r.text)
        .filter(|name| {
            name.len() <= OPERATION_BYTES_MAX
                && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !business_secret(name, input.secret_words)
                && !carries_credential(name, input.credential)
        })?;
    let kind = references
        .iter()
        .find(|r| r.shown.at == "body.query" && is_template(r))
        .and_then(|r| text::operation_type(r.text, name));
    Some((name, kind))
}

/// A GraphQL document. The client's code writes it, and the user's input travels in the variables.
fn is_template(reference: &Reference<'_>) -> bool {
    let text = reference.text.trim_start();
    // Only protocol fields: a variable may have the same name.
    matches!(reference.shown.at.as_str(), "body.query" | "body[].query")
        && text.contains('{')
        && ["query", "mutation", "subscription", "fragment", "{"]
            .iter()
            .any(|start| text.starts_with(start))
}

/// Every call carries a part of the values. The answers count together: one
/// `ATTACK` refuses the request, and only all of them together allow it.
fn attack(input: &StateInput<'_>, sealed: bool, references: &[Reference<'_>]) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut complete = !input.truncated && !sealed;
    let mut left = ATTACK_BYTES_MAX;
    let mut frames = vec![Vec::new()];
    for reference in references {
        if !seen.insert((reference.shown.at.as_str(), reference.text)) {
            continue;
        }
        let hidden = reference.shown.value == REDACTED
            || business_secret(&reference.shown.at, input.secret_words)
            || reference
                .key
                .is_some_and(|key| business_secret(key, input.secret_words))
            // An unparsed body can hold a password under any spelling.
            || (reference.shown.at == "body" && input.truncated)
            || carries_credential(reference.text, input.credential);
        // A value can contain fields the extractor never named, for example
        // below its depth limit. Leave such a value out as a whole.
        let unread = !hidden && text::holds_secret(reference.text, input.secret_words);
        complete &= !unread;
        let whole = StateValue {
            value: if hidden || unread {
                REDACTED
            } else {
                reference.text
            }
            .to_owned(),
            ..reference.shown.clone()
        };
        for piece in value_pieces(input, &whole) {
            let item = json!({
                "at": piece.at,
                "text": piece.value,
                "part": piece.part.map(|(n, total)| format!("{n}/{total}")),
                "template": is_template(reference),
            });
            let size = item.to_string().len();
            if size > left {
                if frames.len() == FRAMES_MAX || size > ATTACK_BYTES_MAX {
                    complete = false;
                    continue;
                }
                frames.push(Vec::new());
                left = ATTACK_BYTES_MAX;
            }
            left -= size;
            if let Some(values) = frames.last_mut() {
                values.push(item);
            }
        }
    }
    frames
        .into_iter()
        .map(|values| {
            json!({"method": input.method, "route": input.path, "values": values, "complete": complete})
        })
        .collect()
}
