//! The decision trace: the evidence behind one decision, and the links that
//! let the console follow it to the requests that supplied the evidence
//! (docs/07 section 7.4.3).

mod pair;
mod radio;

use super::risk::TraceRisk;
use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, de};

pub use pair::TraceFormPair;
pub use radio::{TraceFormChoice, TraceFormDetail, TraceFormHint, TraceFormSubmission};

use super::business::{BusinessInput, SentBy, SessionTamper, TargetEvidence};
use super::log::Conclusion;
use super::objects::{Reliability, Tier};

/// Largest serialized trace; [`Trace::fit`] trims anything bigger.
pub const TRACE_BYTES_MAX: usize = 16 * 1024;
/// Longest value text kept before it is clipped.
pub const VALUE_CHARS_MAX: usize = 256;
/// Longest request path a session entry or recent request keeps, in bytes. The
/// same bound as a configured path (`MAX_PATH_BYTES`); longer paths are cut.
pub const TRACE_PATH_BYTES_MAX: usize = 256;
/// Longest name a value keeps in the trace, in bytes: its location, its key and
/// its position. Like a session path, a longer name is cut, so one very long key
/// cannot push every value of its request out of the row. The console aligns
/// with the same bound (`TRACE_NAME_BYTES_MAX` in `align.ts`).
pub const TRACE_NAME_BYTES_MAX: usize = 256;
/// Value text length after [`Trace::fit`] has run out of gentler cuts.
const FIT_VALUE_CHARS: usize = 64;
/// Most response positions whose value fingerprints one response records. The
/// first ones in the order the response shows them are kept.
pub const FINGERPRINT_SLOTS_MAX: usize = 16;
/// Fingerprints kept for one response position: the smallest, so the choice does
/// not depend on the order in which the response lists its values.
pub const FINGERPRINTS_PER_SLOT_MAX: usize = 8;
/// Most values taken from one response. A response with more shows the first ones only, so the fingerprints
/// of its positions are the smallest of a part of each list.
pub const RESPONSE_VALUES_MAX: usize = 2_000;

/// Bound the audit sample independently of the evidence supplied to the model.
pub const BUSINESS_TARGETS_MAX: usize = 16;
/// Space for the final status, counts, failure code, timing and verdict when
/// a queued analysis finishes after the main trace was fitted and stored.
const ANALYSIS_RESERVE: usize = 384;

/// What the configured checker reported for this request, independent of access.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyVerdict {
    /// All required checks covered this request.
    Benign,
    /// A check or the provider explicitly refused this request.
    Attack,
    /// No conclusive assessment.
    Unknown,
}

/// Coverage of the checked provider's receipts across synchronous batches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyScope {
    /// Every batch had a matching whole-request receipt.
    Request,
    /// Limited inspection or incomplete input.
    Partial,
    /// A receipt was missing, inconsistent or not bound to this call.
    Unverified,
}

/// Audit of the two separate questions, before site policy and origin processing.
/// This record is never an input to a later decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceAssessment {
    /// The provider's access choice, not an assertion about actual ownership.
    pub access: Conclusion,
    /// Independent safety result after binding and coverage checks.
    pub safety: SafetyVerdict,
    /// Scope asserted by the trusted service, limited by gateway coverage.
    pub scope: SafetyScope,
}

/// Request-scoped business judgement. The decision and HTTP outcome stay on
/// the enclosing record, including when a background analysis finishes later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TraceBusinessAi {
    /// Version of this audit document, independent of the page protocol.
    pub version: u8,
    /// `sync`, `async` (post-decision analysis) or `static` (public resource).
    pub mode: String,
    /// Canonical operation candidate.
    pub action: String,
    /// Set when the page script saw code outside the page send the request.
    #[serde(skip_serializing_if = "SentBy::unremarkable")]
    pub sent_by: SentBy,
    /// Set when this login changed something none of the targets account for.
    #[serde(skip_serializing_if = "SessionTamper::unremarkable")]
    pub session_tamper: SessionTamper,
    /// Scoped digests and evidence states from the original snapshot.
    pub targets: Vec<TargetEvidence>,
    /// Targets omitted from the audit sample, independent of model coverage.
    pub targets_omitted: usize,
    /// Correlation result of the page observation.
    pub hook: String,
    /// Local positional evidence from a native radio form, independent of access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_choice: Option<TraceFormChoice>,
    /// Local positions in a version comparison, independent of action and access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_pair: Option<TraceFormPair>,
    /// Business context or model input was incomplete. The independent
    /// checker's coverage is recorded separately in assessment.scope.
    pub partial: bool,
    /// `queued`, `started`, `completed`, `failed`, `dropped` or `skipped`.
    pub status: String,
    /// Actual calls started, including retries and batches. Enqueueing costs zero.
    pub attempts: u32,
    /// Number of planned batches, including those never dispatched.
    pub batches: u32,
    /// Distinct planned batches that made at least one actual call.
    #[serde(skip_serializing_if = "is_zero")]
    pub started_batches: u32,
    /// Distinct batches with a successfully parsed reply, including UNKNOWN.
    #[serde(skip_serializing_if = "is_zero")]
    pub finished_batches: u32,
    /// A usable answer, including an explicit UNKNOWN.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<Conclusion>,
    /// Present only for synchronous calls using the checked local protocol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment: Option<TraceAssessment>,
    /// Stable error code only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// Origin of the decision explanation: gateway, reported or inferred.
    pub reason_source: String,
    /// Provider explanation, limited to the protocol's fixed reason vocabulary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The answer included the optional business references extension.
    pub references_supported: bool,
    /// References were present and checked against the supplied evidence.
    pub references_complete: bool,
    /// Policy applied by the gateway at decision time.
    pub policy: String,
    /// Wait in the analysis queue, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_ms: Option<u32>,
    /// Time spent waiting for the model, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_ms: Option<u32>,
}

impl Default for TraceBusinessAi {
    fn default() -> Self {
        Self {
            version: 1,
            mode: "sync".into(),
            action: "unknown".into(),
            sent_by: SentBy::Unobserved,
            session_tamper: SessionTamper::Unobserved,
            targets: Vec::new(),
            targets_omitted: 0,
            hook: "missing".into(),
            form_choice: None,
            form_pair: None,
            partial: false,
            status: "skipped".into(),
            attempts: 0,
            batches: 0,
            started_batches: 0,
            finished_batches: 0,
            model: None,
            assessment: None,
            failure: None,
            reason_source: "gateway".into(),
            reason: None,
            references_supported: false,
            references_complete: false,
            policy: "none".into(),
            queue_ms: None,
            model_ms: None,
        }
    }
}

impl TraceBusinessAi {
    /// Freeze the minimum evidence for this request. Only a validated model
    /// input may supply objects. The raw page report stays out of the trace.
    #[must_use]
    pub fn from_input(input: &BusinessInput, mode: &str) -> Self {
        let mut audit = Self {
            mode: mode.into(),
            action: input.action.clone(),
            sent_by: input.sent_by.clone(),
            session_tamper: input.session_tamper.clone(),
            targets: input
                .targets
                .iter()
                .take(BUSINESS_TARGETS_MAX)
                .cloned()
                .collect(),
            targets_omitted: input.targets.len().saturating_sub(BUSINESS_TARGETS_MAX)
                + (input.targets.iter())
                    .map(|target| target.detail.alike.len())
                    .sum::<usize>(),
            hook: input.hook.clone(),
            partial: input.incomplete,
            ..Self::default()
        };
        audit.sanitize();
        audit
    }

    // CallScope records the counters and answer before the gateway chooses a
    // policy. A later gateway refusal cannot change the provider's two answers.
    fn sanitize_assessment(&mut self) {
        let Some(check) = &mut self.assessment else {
            return;
        };
        if self.version != 1
            || self.mode != "sync"
            || self.status != "completed"
            || self.model.is_none()
        {
            self.assessment = None;
            return;
        }

        let all_replied = self.queue_ms.is_none()
            && self.batches > 0
            && self.attempts >= self.batches
            && self.started_batches == self.batches
            && self.finished_batches == self.batches;
        if !all_replied && check.access == Conclusion::Allow {
            check.access = Conclusion::Unknown;
        }
        if !all_replied && check.scope == SafetyScope::Request {
            check.scope = SafetyScope::Partial;
        }

        // JEV_UNKNOWN records a parsed reply. One unanswered question does
        // not invalidate the independent answer to the other question.
        let usable = self.failure.is_none()
            || (self.failure.as_deref() == Some("JEV_UNKNOWN")
                && self.model == Some(Conclusion::Unknown));
        if check.safety == SafetyVerdict::Benign && (!usable || check.scope != SafetyScope::Request)
        {
            check.safety = SafetyVerdict::Unknown;
        }
        // A choice-only reply is supported except for option submissions.
        // Missing business evidence can invalidate the combined conclusion
        // without changing what the independent checker actually covered.
        if self.model == Some(Conclusion::Allow)
            && (self.partial
                || self.references_supported != self.references_complete
                || (self.action == "option" && !self.references_complete)
                || check.access != Conclusion::Allow
                || check.safety != SafetyVerdict::Benign)
        {
            self.model = Some(Conclusion::Unknown);
        }
    }

    // Only the original, unsampled target may corroborate a form source.
    // Its digest alone cannot identify a document or establish permission.
    fn form_target_source(&self) -> Option<&str> {
        let [target] = self.targets.as_slice() else {
            return None;
        };
        if self.version != 1
            || self.mode != "sync"
            || self.action != "unknown"
            || self.hook != "missing"
            || self.targets_omitted != 0
            || matches!(
                self.policy.as_str(),
                "expired_session" | "stale_evidence" | "release_changed" | "body_not_inspectable"
            )
            || !valid_target(target)
            || !matches!(target.origin.as_str(), "allow" | "unknown")
            || target.page != "missing"
            || target.conflict
        {
            return None;
        }
        target.source.as_deref().filter(|source| issued(source))
    }

    fn sanitize_forms(&mut self) {
        let keep = match (&self.form_choice, &self.form_pair) {
            (None, None) => return,
            (Some(choice), None) => {
                choice.valid()
                    && self
                        .form_target_source()
                        .is_some_and(|source| source < choice.source.as_str())
            }
            (None, Some(pair)) => {
                pair.valid() && self.form_target_source() == Some(pair.view_source.as_str())
            }
            (Some(_), Some(_)) => false,
        };
        if !keep {
            self.form_choice = None;
            self.form_pair = None;
        }
    }

    /// Enforce the same boundary on emitted traces and imported JSON lines.
    pub fn sanitize(&mut self) {
        // Check the original action and target set before normalization or sampling.
        self.sanitize_forms();
        self.sanitize_assessment();
        if !matches!(self.mode.as_str(), "sync" | "async" | "static") {
            self.mode = "sync".into();
        }
        if !matches!(
            self.status.as_str(),
            "queued" | "started" | "completed" | "failed" | "dropped" | "skipped"
        ) {
            self.status = "failed".into();
        }
        let count = self.targets.len();
        self.targets.truncate(BUSINESS_TARGETS_MAX);
        self.targets.retain(valid_target);
        self.targets_omitted = self
            .targets_omitted
            .saturating_add(count - self.targets.len());
        if !matches!(
            self.action.as_str(),
            "view"
                | "edit"
                | "delete"
                | "approve"
                | "export"
                | "create"
                | "list"
                | "entry"
                | "grant"
                | "declared"
                | "option"
                | "unknown"
        ) {
            self.action = "unknown".into();
        }
        if !matches!(
            self.hook.as_str(),
            "missing"
                | "valid"
                | "invalid"
                | "duplicate"
                | "late"
                | "mismatch"
                | "conflict"
                | "ambiguous"
                | "prefetch"
        ) {
            self.hook = "invalid".into();
        }
        if !matches!(
            self.reason_source.as_str(),
            "gateway" | "reported" | "inferred"
        ) {
            self.reason_source = "gateway".into();
        }
        if !matches!(
            self.policy.as_str(),
            "none"
                | "model"
                | "static"
                | "unknown_allow"
                | "unknown_deny"
                | "unavailable_allow"
                | "unavailable_deny"
                | "gateway_deny"
                | "expired_session"
                | "limited"
                | "stale_evidence"
                | "missing_evidence"
                | "partial_deny"
                | "release_changed"
                | "high_risk_deny"
                | "response_denied"
                | "body_not_inspectable"
        ) {
            self.policy = "none".into();
        }
        self.reason = self.reason.take().filter(|code| is_business_reason(code));
        if self.reason_source == "reported" && self.reason.is_none() {
            self.reason_source = "inferred".into();
        }
        self.references_complete &= self.references_supported;
        self.failure = self.failure.take().filter(|code| is_business_failure(code));
    }

    /// File events have a required snapshot and decisions have an optional
    /// one. Both may be serialized before the main trace has been fitted.
    pub(super) fn serialize_sanitized<'a, S: serde::Serializer>(
        audit: impl Into<Option<&'a Self>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let Some(audit) = audit.into() else {
            return serializer.serialize_none();
        };
        let mut safe = audit.clone();
        safe.sanitize();
        safe.serialize(serializer)
    }

    /// A progress event describes a dispatch, a usable answer, or a gap.
    #[must_use]
    pub fn is_analysis_update(&self) -> bool {
        self.version == 1
            && self.mode == "async"
            && match self.status.as_str() {
                "started" => self.attempts > 0,
                "completed" => self.attempts > 0 && self.model.is_some(),
                "failed" | "dropped" => true,
                _ => false,
            }
    }

    /// Apply a cumulative, post-decision snapshot. Returns true only for a
    /// state advance. Earlier progress, duplicate delivery and terminal replays
    /// leave the original evidence, decision policy and first result intact.
    pub fn merge_analysis(&mut self, update: &Self) -> bool {
        if self.version != 1
            || self.mode != "async"
            || !update.is_analysis_update()
            || !matches!(self.status.as_str(), "queued" | "started")
            || update.attempts < self.attempts
            || (update.status == "started"
                && update.attempts == self.attempts
                && update.started_batches <= self.started_batches
                && update.finished_batches <= self.finished_batches)
        {
            return false;
        }
        // Deferred analysis cannot report a synchronous form observation.
        self.form_choice = None;
        self.form_pair = None;
        self.status.clone_from(&update.status);
        self.attempts = update.attempts;
        self.batches = self.batches.max(update.batches);
        self.started_batches = self.started_batches.max(update.started_batches);
        self.finished_batches = self.finished_batches.max(update.finished_batches);
        self.partial |= update.partial;
        self.queue_ms = update.queue_ms.or(self.queue_ms);
        self.model_ms = update.model_ms.or(self.model_ms);
        if self.status == "completed" {
            self.model = update.model;
            self.reason = update
                .reason
                .as_ref()
                .filter(|code| is_business_reason(code))
                .cloned();
            self.references_supported = update.references_supported;
            self.references_complete = update.references_supported && update.references_complete;
        }
        self.failure = update
            .failure
            .as_ref()
            .filter(|code| is_business_failure(code))
            .cloned();
        true
    }
}

/// Reason codes shared with the optional Jev business response extension.
#[must_use]
pub fn is_business_reason(code: &str) -> bool {
    matches!(
        code,
        "entry"
            | "list"
            | "create"
            | "origin_allow"
            | "page_enabled"
            | "origin_deny"
            | "revoked"
            | "expired"
            | "absent"
            | "prefetch"
            | "missing_action"
            | "conflict"
            | "incomplete"
            | "unknown_action"
            | "privilege"
            | "mixed_allow"
    )
}

fn valid_target(target: &TargetEvidence) -> bool {
    let digest = target.object.strip_prefix("obj_").unwrap_or(&target.object);
    matches!(digest.len(), 16 | 32 | 64)
        && is_lower_hex(digest)
        && target.source.as_deref().is_none_or(valid_request_id)
        && matches!(
            target.origin.as_str(),
            "allow" | "deny" | "unknown" | "absent" | "prefetch" | "expired" | "revoked"
        )
        && matches!(
            target.page.as_str(),
            "enabled" | "disabled" | "hidden" | "unknown" | "missing"
        )
}

fn valid_request_id(source: &str) -> bool {
    source
        .strip_prefix("req_")
        .is_some_and(|id| id.len() == 32 && is_lower_hex(id))
}

// The judge uses zero for a missing request, even when its text would fit.
fn issued(source: &str) -> bool {
    valid_request_id(source) && source != "req_00000000000000000000000000000000"
}

fn read_start<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|value| issued(value)))
}

// Derived struct readers also accept positional arrays. Require a map while
// preserving duplicate keys for the derived reader to reject.
fn form_fields<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a form evidence object")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Object(std::marker::PhantomData))
}

fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_business_failure(code: &str) -> bool {
    matches!(
        code,
        "JEV_CALL_LIMIT"
            | "JEV_HTTP_ERROR"
            | "JEV_NOT_CONFIGURED"
            | "JEV_EXTERNAL_REFUSED"
            | "JEV_RATE_LIMITED"
            | "JEV_RESPONSE_INVALID"
            | "JEV_RESPONSE_TOO_LARGE"
            | "JEV_STATE_TOO_LARGE"
            | "JEV_TIMEOUT"
            | "JEV_TRANSPORT"
            | "JEV_UNKNOWN"
            | "JEV_NOT_SENT"
            | "JEV_QUEUE_FULL"
            | "JEV_QUEUE_TIMEOUT"
            | "JEV_QUEUE_CLOSED"
            | "JEV_CHANGED"
    )
}

/// Server evidence for the configured visitor operation. Browser diagnostics
/// are appended by the edge after the decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceAction {
    /// Confirmed method and path.
    pub key: String,
    /// Whether the relation is being previewed or enforced.
    pub mode: super::ActionMode,
    /// The step reached in the evidence check.
    pub reason: String,
    /// Gateway request ID of the original document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_source: Option<String>,
    /// Gateway request IDs of verified resources in configuration order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_sources: Vec<String>,
    /// Optional correlation status, never the event or the raw report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// Server-side correlation, independent of the optional browser report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<TraceFlow>,
}

/// A one-step continuation, without any business values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceFlow {
    /// Creation or follow-up.
    pub stage: String,
    /// Effective mode of this relation.
    pub mode: super::ActionMode,
    /// Evidence outcome.
    pub reason: String,
    /// Request that created the object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Request that supplied the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// Destination field names only.
    pub fields: Vec<String>,
}

/// Authorization evidence contains only configured names and reason codes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceAuthorization {
    /// Configured logical method and route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Configured permission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Result of the local checks.
    pub reason: String,
    /// Missing model evidence closes this operation.
    pub high_risk: bool,
    /// Result of checking the whole origin response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
    /// Configured workflow name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// Configured position that supplied object rights.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// The recipe a request matched, and what came of opening it; or, where no recipe says so, what
/// was opened with a key the gateway swapped into the site's pages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceTakeover {
    /// The recipe's name; empty when no recipe was for the request.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recipe: String,
    /// `opened`, `none` (nothing was encrypted), the code of why it did not open, or
    /// `not_judged` (a bypassed path or a paused takeover, where only keys are handled); empty
    /// when no recipe was for the request.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request: String,
    /// A key the page wrapped for the gateway was wrapped again for the origin.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewrapped: bool,
    /// The positions opened with no recipe saying so, names only, such as `json:password`: at
    /// most eight, each at most 64 bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unlisted: Vec<String>,
}

impl TraceTakeover {
    /// The first positions of `places`, each cut to the bytes a row holds.
    #[must_use]
    pub fn unlisted_names(places: &[String]) -> Vec<String> {
        places
            .iter()
            .take(UNLISTED_MAX)
            .map(|place| {
                let mut end = place.len().min(UNLISTED_NAME_MAX);
                while !place.is_char_boundary(end) {
                    end -= 1;
                }
                place[..end].to_owned()
            })
            .collect()
    }
}

/// The positions [`TraceTakeover::unlisted`] holds.
const UNLISTED_MAX: usize = 8;
/// The bytes of one name in [`TraceTakeover::unlisted`].
const UNLISTED_NAME_MAX: usize = 64;

/// The trace of one decision.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // the flags are the trace's own vocabulary (as on `TraceValue`)
pub struct Trace {
    /// 1 for rows the gateway writes; 0 for rows imported from the earlier
    /// format, which carry no trace.
    pub v: u8,
    /// Log-safe label of the independent anonymous browser context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visitor: Option<String>,
    /// Request whose response declared this visitor's static resource.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_source: Option<String>,
    /// Available for anonymous requests matching a configured operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<TraceAction>,
    /// Local policy evidence, independent of the model verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<TraceAuthorization>,
    /// Present for sites using request-scoped business analysis.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "TraceBusinessAi::serialize_sanitized"
    )]
    pub business_ai: Option<TraceBusinessAi>,
    /// Which recipe the request matched on a site that opens its application's own encryption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub takeover: Option<TraceTakeover>,
    /// What this refused request added to the attacker scores (docs/01 section 1.9).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<TraceRisk>,
    /// The entry pattern that covers the path, verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The bypass pattern that covers the path, verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass: Option<String>,
    /// The refusal the gateway answered itself: `unauthenticated`,
    /// `forbidden`, `rate_limited`, `judging_unavailable` (503 before admission),
    /// `unknown_site` or `body_not_inspectable`
    /// (a body over the limit on a site with `on_body_over_limit: reject`, and
    /// rows written by older gateways that refused large bodies).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The request was not fully read into values: the body was not
    /// structured, exceeded the parse limit, or had more values than the limit.
    #[serde(skip_serializing_if = "is_false")]
    pub values_truncated: bool,
    /// The request body was longer than the gateway reads (`REQUEST_BODY_MAX`), so only its prefix was judged;
    /// the rest was forwarded unjudged (docs/01 section 1.4). Absent when false.
    #[serde(skip_serializing_if = "is_false")]
    pub body_over_limit: bool,
    /// The bytes of request body the gateway saw: the whole body when it was judged whole, and for a body over
    /// the limit the bytes it forwarded (the prefix alone when the request was refused before the rest was read).
    /// Absent when 0.
    #[serde(skip_serializing_if = "is_zero")]
    pub body_bytes: u64,
    /// Jev judged only part of the body: it needed more batches than the budget allows, and the rest
    /// was forwarded unjudged (docs/02 section 2.4). Such a body is not counted in the learned body
    /// sizes. Absent when false.
    #[serde(skip_serializing_if = "is_false")]
    pub partly_judged: bool,
    /// Every value the request was split into, in extraction order, inert
    /// ones included.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<TraceValue>,
    /// The session context the decision was made against.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<TraceSession>,
    /// The request carried a session credential that no session holds: the origin has not answered it
    /// (docs/01 section 1.2), so the request was judged as one without a credential. Absent when false.
    #[serde(skip_serializing_if = "is_false")]
    pub unrecognized_credential: bool,
    /// For a cached allow: the request whose Jev allow the cache reuses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_source: Option<String>,
    /// What the site's function table says about the request (docs/07 section 7.9.18). Absent unless
    /// the table decides it: an attempt, a function the table does not know, or an administrator's use
    /// of an administrator-only function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<TraceFunction>,
    /// Durations in milliseconds.
    pub timing: Timing,
    /// What the origin's response taught the session; absent when the
    /// request was never judged or the response never reached the judge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ObservationSummary>,
    /// The upstream failure class when the origin could not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_error: Option<String>,
    /// Detail was removed to keep the trace within [`TRACE_BYTES_MAX`].
    #[serde(skip_serializing_if = "is_false")]
    pub trimmed: bool,
}

impl Trace {
    /// An empty trace as the gateway writes it (version 1).
    #[must_use]
    pub fn new() -> Self {
        Self {
            v: 1,
            ..Self::default()
        }
    }

    /// Trims the trace until it fits [`TRACE_BYTES_MAX`]. The inert values go
    /// first, then every value keeps one source, then values are cut to 64
    /// characters (docs/07 section 7.4.4). Next the response's learning detail
    /// (its structure and fingerprints) goes, but only when that alone is enough,
    /// because the values are the evidence. Then the values themselves go. Last,
    /// if the trace is still too big, the rest of the detail goes: the field
    /// counts, the content type, and the session's recent requests and entries.
    /// What remains is small. Sets `trimmed` when anything was removed, and
    /// `values_truncated` when values were cleared.
    pub fn fit(&mut self) {
        if let Some(audit) = &mut self.business_ai {
            audit.sanitize();
        }
        if self.encoded_len() <= TRACE_BYTES_MAX {
            return;
        }
        self.trimmed = true;
        self.values.retain(|value| !value.inert);
        if self.encoded_len() > TRACE_BYTES_MAX {
            for value in &mut self.values {
                value.sources.truncate(1);
            }
        }
        if self.encoded_len() > TRACE_BYTES_MAX {
            for value in &mut self.values {
                if value.value.chars().count() > FIT_VALUE_CHARS {
                    value.value = value.value.chars().take(FIT_VALUE_CHARS).collect();
                }
            }
        }
        if self.encoded_len() > TRACE_BYTES_MAX {
            let mut slim = self.clone();
            slim.strip_learning();
            if slim.encoded_len() <= TRACE_BYTES_MAX {
                *self = slim;
            }
        }
        if self.encoded_len() > TRACE_BYTES_MAX && !self.values.is_empty() {
            self.values.clear();
            self.values_truncated = true;
        }
        if self.encoded_len() > TRACE_BYTES_MAX {
            self.strip_learning();
        }
        if self.encoded_len() > TRACE_BYTES_MAX {
            self.strip_detail();
        }
    }

    /// Removes the response's structure and its fingerprints.
    fn strip_learning(&mut self) {
        if let Some(response) = self.response.as_mut() {
            response.shape = None;
            response.fingerprints.clear();
        }
    }

    /// Removes the response's field counts and content type, and the session's
    /// recent requests and entries.
    fn strip_detail(&mut self) {
        if let Some(response) = self.response.as_mut() {
            response.fields.clear();
            response.content_type = None;
        }
        if let Some(session) = self.session.as_mut() {
            session.recent = None;
            session.entries_passed = None;
        }
    }

    fn encoded_len(&self) -> usize {
        let reserve = if self.business_ai.as_ref().is_some_and(|audit| {
            audit.mode == "async" && matches!(audit.status.as_str(), "queued" | "started")
        }) {
            ANALYSIS_RESERVE
        } else {
            0
        };
        serde_json::to_vec(self).map_or(usize::MAX, |bytes| bytes.len().saturating_add(reserve))
    }
}

/// One request value as the trace shows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)] // the flags are the trace's own vocabulary
pub struct TraceValue {
    /// Location, for example `path[2]` or `query.doctor`; cut to
    /// [`TRACE_NAME_BYTES_MAX`] bytes (see `at_len`).
    pub at: String,
    /// The original length in bytes of `at`, when it was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_len: Option<usize>,
    /// Key it travels under, when it has one. Cut to [`TRACE_NAME_BYTES_MAX`] bytes.
    pub key: Option<String>,
    /// The value, `<redacted>` for a secret, clipped to 256 characters.
    pub value: String,
    /// The original length in characters, when the value was redacted or clipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len: Option<usize>,
    /// The text was clipped to [`VALUE_CHARS_MAX`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub clipped: bool,
    /// `reference`, `route`, `privilege` or `input`.
    pub kind: String,
    /// Route-like words that never select an object.
    pub inert: bool,
    /// The session had seen this value.
    pub seen: bool,
    /// The gateway matched it with a response that showed this exact value as
    /// the same kind of object.
    pub verified: bool,
    /// Where the session saw it, most useful first, at most three.
    pub sources: Vec<TraceSource>,
    /// The position the value sits at: method, route template and location,
    /// for example `GET /doctor/{id} path[1]`. Absent in rows written before
    /// positions were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    /// The kind of object the object map gives this position, for example
    /// `doctor`. Absent when no map entry applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Where `object` came from. Only `map` (a confirmed map entry) is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_from: Option<ObjectFrom>,
    /// Whether the request position takes a value that only a public response
    /// showed, and how sure the map is. Absent when the map gives no such entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_access: Option<PublicAccess>,
    /// `over_privilege` when the gateway found the value to be an attempt: every
    /// response that showed it was public, and the position takes none of those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<Attempt>,
    /// The request path has no template the map can name (no canonical spelling, or one over
    /// 256 bytes), and no declared position governs the value. A site that judges public access
    /// never fast-allows such a request, and the value is no attempt (docs/07 section 7.4.7).
    /// Absent otherwise.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unplaced: bool,
}

/// What a request position says of public sources, with how sure the map is: whether
/// normal traffic sends values from public positions there, and the reliability of that
/// judgement (docs/07 section 7.9.16). Written into the trace and the judge's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAccess {
    /// `false` marks a position that takes no value from a public response.
    pub accepts: bool,
    /// How sure the map is of `accepts`. Only `high` tightens a decision.
    pub reliability: Reliability,
}

/// What the gateway found a request value to be (docs/01 section 1.4, step 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attempt {
    /// The value was shown to the session only by public responses, and the
    /// position it is used at takes no value from a public response: an attempt
    /// to act on an object the session has no right to.
    OverPrivilege,
}

impl Attempt {
    /// The word the judge's state and the trace use for the attempt.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OverPrivilege => "over_privilege",
        }
    }
}

/// A response that showed a value to the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSource {
    /// The field the value appeared under.
    pub field: String,
    /// The request that returned it, for example `GET /api/patients`.
    pub request: String,
    /// The gateway request id; null for values learned before a restart.
    pub request_id: Option<String>,
    /// When the response was observed, Unix milliseconds.
    pub at_millis: Option<u64>,
    /// The response position the value came from: method, route template and
    /// the field path, for example `GET /api/appointments [].doc_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    /// The kind of object the object map gives that response position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Where `object` came from; see [`TraceValue::object_from`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_from: Option<ObjectFrom>,
    /// The tier the map gives that response position, when it gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// How sure the map is of `tier`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reliability: Option<Reliability>,
}

/// Where a recorded object kind came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectFrom {
    /// A confirmed entry of the site's object map.
    Map,
}

/// One field of a response's structure: where it sits and what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeField {
    /// The field path: `[].doc_id`, `attachments[].doc_id`, or `$` for a bare
    /// scalar. Array items are `[]`.
    pub path: String,
    /// `string`, `number`, `boolean` or `null`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// Most fields a response structure records; the first in path order are kept.
pub const SHAPE_FIELDS_MAX: usize = 64;

/// The session context a decision was made against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSession {
    /// Seconds since the session was first seen.
    pub age_seconds: u64,
    /// Values the session has seen.
    pub known_values: usize,
    /// Entry paths the session passed, with the request that first passed each.
    /// Present on Jev records only, matching what `state` carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_passed: Option<Vec<TraceEntry>>,
    /// The latest requests of the session, oldest first. Present on Jev
    /// records only; the trim level says how many of them `state` carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent: Option<Vec<TraceRecent>>,
    /// Who the session was when the decision was made, as the site's identity positions
    /// said (docs/07 section 7.4.3). Absent when the site declares none, or the session has
    /// shown none, so records of such sites are written as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<TraceIdentity>,
    /// The login response whose values this session took when its credential set it up
    /// (docs/01 section 1.7, JSON-credential sites). Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_request_id: Option<String>,
    /// Entry POST that actually created the current business session. Local
    /// audit only. Does not assert that the entry was an authentication step.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_start"
    )]
    pub context_start_ref: Option<String>,
    /// Why the credential that set this session up took no login response's values
    /// (docs/01 section 1.7). Absent when it took them, or when a response set the session up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_unbound: Option<LoginUnbound>,
    /// The request arrived under a credential the origin reissued to this session, and this is
    /// the first request to do so (docs/01 section 1.2). Absent otherwise, and for the credential
    /// that set the session up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continued: Option<Continued>,
}

/// How a request reached a session it did not found with its credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Continued {
    /// The credential was issued by a response to a request of the session.
    Issued,
}

/// Why a response that issued a credential did not continue the session (docs/01 section 1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fresh {
    /// The response declared another user than the session's: the session starts over.
    Identity,
    /// The reissued credential names another subject than the one it replaces.
    Subject,
    /// The request that got the credential carried a password: a new login.
    Login,
    /// The request was a logout.
    Logout,
    /// The origin issued the same credential to two sessions, so it belongs to neither.
    Shared,
}

/// What the site's function table says about one request (docs/07 section 7.9.18). Written only when
/// the table decides the request: it names an administrator-only function, or it does not know the
/// request's function on a site that asks about unknown ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceFunction {
    /// The function the request is looked up as: the upper-case transport method, one space, and the
    /// route template of the path with the session credential redacted.
    pub key: String,
    /// The function of the table the request reaches, when that function is administrator-only. It can
    /// differ from `key`: an `{id}` covers the request, a method override or an escaped slash names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The tier of that function. Only `admin` is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// `over_privilege` when a session that is not an administrator's reached that function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<Attempt>,
    /// `false` when the table does not list the function and the site asks about unknown functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<bool>,
}

/// Why a credential that set a session up took no login response's values (docs/01 section 1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginUnbound {
    /// Two held logins carry the credential, so neither is taken.
    #[serde(rename = "login_ambiguous")]
    Ambiguous,
    /// The held login that carries the credential has expired.
    #[serde(rename = "login_expired")]
    Expired,
    /// No held login carries the credential.
    #[serde(rename = "login_unmatched")]
    Unmatched,
}

/// The identity a session showed. The user and the organization are labels of keyed
/// hashes, never the ids; the role is its label (see `role_label` in the object map).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceIdentity {
    /// Label of the keyed hash of the user id: 16 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Label of the keyed hash of the organization id: 16 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    /// The role the session holds, for example `admin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// An entry the session passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEntry {
    /// The entry path.
    pub path: String,
    /// When the session first passed it, Unix milliseconds.
    pub at_millis: Option<u64>,
    /// The request that passed it.
    pub request_id: Option<String>,
}

/// A request the session made recently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRecent {
    /// HTTP method.
    pub method: String,
    /// Path without query.
    pub path: String,
    /// Origin status.
    pub status: u16,
    /// The request id.
    pub request_id: Option<String>,
    /// When the response was observed, Unix milliseconds.
    pub at_millis: Option<u64>,
}

/// Durations of one request. Each field carries its unit in its name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    /// From the request headers arriving to the response being written.
    pub total_ms: Option<u32>,
    /// Time spent judging, Jev included.
    pub judge_ms: u32,
    /// Admission, scheduling and waiting for earlier responses before judging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_us: Option<u64>,
    /// Time reading and inspecting a restricted response, after final headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection_us: Option<u64>,
    /// Body bytes retained by the restricted response inspector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffered_bytes: Option<usize>,
    /// From the upstream request starting to its response headers arriving.
    pub origin_ms: Option<u32>,
}

/// What the origin's response taught the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSummary {
    /// The response's `Content-Type`.
    pub content_type: Option<String>,
    /// Response body bytes.
    pub bytes: u64,
    /// `json`, `html`, or `skipped`.
    pub observed: Observed,
    /// Why the body was not observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<Skip>,
    /// Values found in the response.
    pub values: usize,
    /// Of those, values the session had not seen before.
    pub new_values: usize,
    /// The most frequent field names, up to twelve. No values are kept.
    pub fields: Vec<FieldCount>,
    /// The label of the session the response issued, when it issued one.
    pub issued_session: Option<String>,
    /// The response let the session pass an entry it had not passed before.
    pub entry_passed: bool,
    /// The request would have been refused but was forwarded (observe mode).
    pub after_would_block: bool,
    /// The response's structure, reported only when this route's structure is
    /// new or differs from the last one reported. Field paths and types, never
    /// values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<Vec<ShapeField>>,
    /// Keyed fingerprints of the values the response showed, per response
    /// position (`GET /api/appointments [].doc_id`): at most
    /// [`FINGERPRINTS_PER_SLOT_MAX`] per position, the smallest ones, and at most
    /// [`FINGERPRINT_SLOTS_MAX`] positions. Each is 16 hex digits of a hash keyed
    /// per site, so the same value fingerprints alike in every session of one
    /// site and apart in another. The values themselves are not kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fingerprints: BTreeMap<String, Vec<String>>,
    /// A suspected attribute-level over-exposure ([`Exposure`], W6): the response showed a
    /// user-class object the session does not own, next to sensitive attributes. Observe only:
    /// the response is forwarded as it is. Absent when the response showed none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<Exposure>,
    /// A JSON login response held until a credential takes its values (docs/01 section 1.7):
    /// how many values it holds. Absent when the response was not held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_values: Option<usize>,
    /// Why a credential this response issued, or the session it answered, did not carry on as one
    /// session (docs/01 section 1.2). Absent when nothing was cut.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh: Option<Fresh>,
}

impl ObservationSummary {
    /// A summary with nothing learned yet.
    #[must_use]
    pub fn new(content_type: Option<String>, bytes: u64, observed: Observed) -> Self {
        Self {
            content_type,
            bytes,
            observed,
            skip: None,
            values: 0,
            new_values: 0,
            fields: Vec::new(),
            issued_session: None,
            entry_passed: false,
            after_would_block: false,
            shape: None,
            fingerprints: BTreeMap::new(),
            exposure: None,
            pending_values: None,
            fresh: None,
        }
    }
}

/// Most user-class positions one [`Exposure`] lists.
pub const EXPOSURE_USERS_MAX: usize = 4;
/// Most sensitive attributes one [`Exposure`] lists.
pub const EXPOSURE_ATTRIBUTES_MAX: usize = 8;

/// A suspected attribute-level over-exposure (W6, docs/07 section 7.9.17): the response showed a
/// user-class object that is not the session's own, and sensitive attributes such as phone
/// numbers, emails or ID numbers. Only positions and kinds are kept, never values. This is an
/// alert: the request is judged and forwarded as before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposure {
    /// Positions of the user-class objects the session does not own, sorted, at most
    /// [`EXPOSURE_USERS_MAX`].
    pub users: Vec<String>,
    /// The sensitive attributes the response showed, sorted, at most
    /// [`EXPOSURE_ATTRIBUTES_MAX`].
    pub attributes: Vec<ExposedAttribute>,
    /// Whether either list was cut at its limit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

/// One sensitive attribute a response showed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExposedAttribute {
    /// The position, `GET /api/comments comments[].author.phone`.
    pub slot: String,
    /// What the attribute is.
    pub kind: ExposureKind,
    /// How the gateway recognised it.
    pub by: ExposureBasis,
}

/// The kinds of sensitive attribute the alert recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureKind {
    /// A mobile phone number.
    Phone,
    /// An email address.
    Email,
    /// A resident ID number.
    IdCard,
}

/// How a sensitive attribute was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureBasis {
    /// By the field's name.
    Name,
    /// By the shape of the value.
    Format,
}

/// How the response body was treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observed {
    /// Read as JSON.
    Json,
    /// Read as HTML.
    Html,
    /// Not read.
    Skipped,
}

/// Why a response body was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Skip {
    /// The status is not 2xx.
    Status,
    /// The content type is neither JSON nor HTML.
    ContentType,
    /// The response is compressed, so it cannot be read.
    Compressed,
    /// The body is larger than the observation limit.
    TooLarge,
    /// The request was a HEAD, which has no body.
    Head,
    /// The path is a bypass path, which is never observed.
    Bypass,
    /// The request was refused before it reached the origin.
    NotForwarded,
    /// Observe mode forwarded a request the gateway would refuse. Its response teaches nothing
    /// (docs/07 section 7.4.6).
    WouldBlock,
    /// The response is encrypted by the application and the recipe did not open it
    /// (docs/03 section 3.2.4).
    Sealed,
}

/// How often a field name occurred in a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCount {
    /// The field name.
    pub field: String,
    /// Occurrences in the response.
    pub count: usize,
}

// serde hands `skip_serializing_if` a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn request(n: u8) -> String {
        format!("req_{n:032x}")
    }

    #[test]
    fn a_session_creation_reference_is_optional_and_must_identify_an_issued_request() {
        let old = serde_json::json!({"age_seconds": 1, "known_values": 0});
        let mut record: TraceSession = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(record.context_start_ref, None);
        for invalid in [
            request(0),
            "unrelated".to_owned(),
            request(31).to_uppercase(),
        ] {
            let mut wire = old.clone();
            wire["context_start_ref"] = serde_json::json!(invalid);
            let parsed: TraceSession = serde_json::from_value(wire).unwrap();
            assert_eq!(parsed.context_start_ref, None);
            assert_eq!(serde_json::to_value(&parsed).unwrap(), old);
        }
        record.context_start_ref = Some(request(31));
        let wire = serde_json::to_value(&record).unwrap();
        assert_eq!(wire["context_start_ref"], request(31));
        assert_eq!(
            serde_json::from_value::<TraceSession>(wire).unwrap(),
            record
        );
    }

    pub(super) fn native_submission(index: u8) -> TraceBusinessAi {
        let input = BusinessInput {
            targets: vec![TargetEvidence {
                object: "obj_0123456789abcdef".into(),
                source: Some(request(index)),
                origin: "unknown".into(),
                page: "missing".into(),
                conflict: false,
                ..TargetEvidence::default()
            }],
            incomplete: true,
            ..BusinessInput::default()
        };
        TraceBusinessAi::from_input(&input, "sync")
    }

    pub(super) fn emitted(audit: &TraceBusinessAi) -> serde_json::Value {
        let mut trace = Trace::new();
        trace.business_ai = Some(audit.clone());
        serde_json::to_value(&trace).unwrap()["business_ai"].take()
    }

    // Exercise the same pre-normalization checks for radio and comparison forms.
    pub(super) fn check_form_context(mut submission: TraceBusinessAi, wrong_sources: [u8; 2]) {
        use serde_json::{Value, json};

        let baseline = emitted(&submission);
        for (path, value) in [
            ("/version", json!(2)),
            ("/mode", json!("static")),
            ("/mode", json!("async")),
            ("/mode", json!("invalid")),
            ("/action", json!("edit")),
            ("/action", json!("unrecognized")),
            ("/hook", json!("valid")),
            ("/hook", json!("conflict")),
            ("/targets", json!([])),
            ("/targets_omitted", json!(1)),
            ("/targets/0/source", Value::Null),
            ("/targets/0/source", json!(request(wrong_sources[0]))),
            ("/targets/0/source", json!(request(wrong_sources[1]))),
            ("/targets/0/object", json!("synthetic_object")),
            ("/targets/0/conflict", json!(true)),
            ("/targets/0/page", json!("disabled")),
            ("/targets/0/page", json!("hidden")),
            ("/targets/0/page", json!("enabled")),
            ("/targets/0/origin", json!("deny")),
            ("/targets/0/origin", json!("expired")),
            ("/targets/0/origin", json!("prefetch")),
            ("/targets/0/origin", json!("revoked")),
            ("/targets/0/origin", json!("absent")),
            ("/policy", json!("stale_evidence")),
            ("/policy", json!("expired_session")),
            ("/policy", json!("release_changed")),
            ("/policy", json!("body_not_inspectable")),
        ] {
            let mut raw = baseline.clone();
            *raw.pointer_mut(path).unwrap() = value;
            let mut audit: TraceBusinessAi = serde_json::from_value(raw).unwrap();
            let mut expected = audit.clone();
            expected.form_choice = None;
            expected.form_pair = None;
            expected.sanitize();
            assert_eq!(emitted(&audit), emitted(&expected), "{path}");
            audit.sanitize();
            assert_eq!(audit, expected, "{path}");
        }

        submission.targets.push(submission.targets[0].clone());
        let multiple = emitted(&submission);
        assert!(multiple.get("form_choice").is_none());
        assert!(multiple.get("form_pair").is_none());
        submission.targets[1] = TargetEvidence::default();
        submission
            .targets
            .resize(BUSINESS_TARGETS_MAX + 1, TargetEvidence::default());
        let mut trace = Trace::new();
        trace.business_ai = Some(submission);
        trace.fit();
        let fitted = trace.business_ai.unwrap();
        assert_eq!(fitted.targets.len(), 1);
        assert_eq!(fitted.targets_omitted, BUSINESS_TARGETS_MAX);
        assert!(fitted.form_choice.is_none() && fitted.form_pair.is_none());
    }

    fn pending_analysis() -> TraceBusinessAi {
        TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            policy: "gateway_deny".into(),
            ..TraceBusinessAi::default()
        }
    }

    fn assessed() -> TraceBusinessAi {
        TraceBusinessAi {
            status: "completed".into(),
            attempts: 3,
            batches: 2,
            started_batches: 2,
            finished_batches: 2,
            model: Some(Conclusion::Allow),
            assessment: Some(TraceAssessment {
                access: Conclusion::Allow,
                safety: SafetyVerdict::Benign,
                scope: SafetyScope::Request,
            }),
            ..TraceBusinessAi::default()
        }
    }

    #[test]
    fn assessment_survives_record_before_policy_and_trace_fit_after_policy() {
        let mut audit = assessed();
        let original = audit.clone();
        audit.sanitize();
        assert_eq!(audit, original);
        audit.policy = "missing_evidence".into();
        let mut trace = Trace::new();
        trace.business_ai = Some(audit.clone());
        trace.fit();
        let encoded = serde_json::to_value(&trace).unwrap();
        assert_eq!(encoded["business_ai"], serde_json::to_value(audit).unwrap());
        assert_eq!(encoded["business_ai"]["assessment"]["safety"], "benign");
    }

    #[test]
    fn assessment_requires_complete_synchronous_coverage_before_retaining_positive_answers() {
        use serde_json::json;
        let baseline = serde_json::to_value(assessed()).unwrap();
        for (key, value, expected_access) in [
            ("batches", json!(0), Conclusion::Unknown),
            ("attempts", json!(1), Conclusion::Unknown),
            ("started_batches", json!(1), Conclusion::Unknown),
            ("finished_batches", json!(1), Conclusion::Unknown),
            ("queue_ms", json!(0), Conclusion::Unknown),
            ("failure", json!("JEV_TIMEOUT"), Conclusion::Allow),
            ("failure", json!("invalid"), Conclusion::Allow),
        ] {
            let mut raw = baseline.clone();
            raw[key] = value;
            let mut audit = TraceBusinessAi::deserialize(raw).unwrap();
            audit.sanitize();
            let check = audit.assessment.unwrap();
            assert_eq!(check.access, expected_access, "{key}");
            assert_eq!(check.safety, SafetyVerdict::Unknown, "{key}");
            assert_ne!(audit.model, Some(Conclusion::Allow), "{key}");
            let first = audit.clone();
            audit.sanitize();
            assert_eq!(audit, first);
        }
        for (key, value) in [
            ("mode", json!("async")),
            ("mode", json!("static")),
            ("mode", json!("invalid")),
            ("status", json!("failed")),
            ("model", json!(null)),
        ] {
            let mut raw = baseline.clone();
            raw[key] = value;
            let mut audit = TraceBusinessAi::deserialize(raw).unwrap();
            audit.sanitize();
            assert!(audit.assessment.is_none());
        }
    }

    #[test]
    fn assessment_keeps_complete_safety_when_business_context_is_missing() {
        for (action, partial, supported, complete) in [
            ("edit", true, false, false),
            ("edit", false, true, false),
            ("edit", false, false, true),
            ("option", false, false, false),
        ] {
            let mut audit = assessed();
            audit.action = action.into();
            audit.partial = partial;
            audit.references_supported = supported;
            audit.references_complete = complete;
            let receipt = audit.assessment;
            audit.sanitize();
            assert_eq!(audit.model, Some(Conclusion::Unknown));
            assert_eq!(audit.assessment, receipt);
            audit.failure = Some("JEV_UNKNOWN".into());
            let mut trace = Trace::new();
            trace.business_ai = Some(audit.clone());
            trace.fit();
            assert_eq!(trace.business_ai, Some(audit));
        }

        // A matched target denial can override the access choice alone.
        let mut denied = assessed();
        denied.references_supported = true;
        denied.model = Some(Conclusion::Deny);
        denied.sanitize();
        assert_eq!(denied.assessment, assessed().assessment);
        assert_eq!(denied.model, Some(Conclusion::Deny));
    }

    #[test]
    fn assessment_preserves_the_other_answer_when_one_question_is_unknown() {
        for scope in [
            SafetyScope::Partial,
            SafetyScope::Unverified,
            SafetyScope::Request,
        ] {
            let mut audit = assessed();
            audit.model = Some(Conclusion::Unknown);
            audit.failure = Some("JEV_UNKNOWN".into());
            audit.assessment.as_mut().unwrap().scope = scope;
            audit.sanitize();
            assert_eq!(audit.model, Some(Conclusion::Unknown));
            assert_eq!(audit.assessment.unwrap().access, Conclusion::Allow);
            assert_eq!(
                audit.assessment.unwrap().safety,
                if scope == SafetyScope::Request {
                    SafetyVerdict::Benign
                } else {
                    SafetyVerdict::Unknown
                }
            );
        }
        let mut audit = assessed();
        audit.model = Some(Conclusion::Unknown);
        audit.failure = Some("JEV_UNKNOWN".into());
        audit.assessment.as_mut().unwrap().access = Conclusion::Unknown;
        audit.references_supported = true;
        audit.sanitize();
        assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
        assert_eq!(audit.model, Some(Conclusion::Unknown));
        audit.failure = Some("JEV_TIMEOUT".into());
        audit.sanitize();
        assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Unknown);
    }

    #[test]
    fn assessment_keeps_decisive_refusals_and_separates_access_from_safety() {
        let mut audit = assessed();
        audit.model = Some(Conclusion::Deny);
        audit.assessment.as_mut().unwrap().access = Conclusion::Deny;
        audit.sanitize();
        assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
        audit.finished_batches = 1;
        audit.sanitize();
        assert_eq!(
            audit.assessment.unwrap(),
            TraceAssessment {
                access: Conclusion::Deny,
                safety: SafetyVerdict::Unknown,
                scope: SafetyScope::Partial,
            }
        );
        let mut early = assessed();
        early.model = Some(Conclusion::Deny);
        early.assessment.as_mut().unwrap().safety = SafetyVerdict::Attack;
        early.partial = true;
        early.finished_batches = 1;
        early.sanitize();
        assert_eq!(early.model, Some(Conclusion::Deny));
        assert_eq!(early.assessment.unwrap().safety, SafetyVerdict::Attack);
        assert_eq!(early.assessment.unwrap().access, Conclusion::Unknown);
    }

    #[test]
    fn business_ai_audit_samples_only_digest_targets_and_tracks_input_gaps_independently() {
        let target = TargetEvidence {
            object: "obj_0123456789abcdef".into(),
            source: Some(format!("req_{:032x}", 1)),
            origin: "allow".into(),
            page: "disabled".into(),
            conflict: true,
            ..TargetEvidence::default()
        };
        let mut input = BusinessInput {
            action: "edit".into(),
            fields: vec!["synthetic_field".into()],
            targets: vec![target; BUSINESS_TARGETS_MAX + 2],
            hook: "conflict".into(),
            ..BusinessInput::default()
        };
        input.targets[0].object = "synthetic_object".into();
        input.targets[1].source = Some("synthetic_source".into());
        input.targets[2].page = "synthetic_page".into();
        let mut audit = TraceBusinessAi::from_input(&input, "sync");
        assert_eq!(audit.targets.len(), BUSINESS_TARGETS_MAX - 3);
        assert_eq!(audit.targets_omitted, 5);
        assert!(audit.targets[0].conflict);
        assert!(!audit.partial);
        audit.reason = Some("synthetic_reason".into());
        audit.reason_source = "reported".into();
        audit.references_complete = true;
        audit.failure = Some("synthetic_failure".into());
        audit.policy = "synthetic_policy".into();
        let mut trace = Trace::new();
        assert!(
            !serde_json::to_string(&trace)
                .unwrap()
                .contains("business_ai")
        );
        trace.business_ai = Some(audit);
        assert!(!serde_json::to_string(&trace).unwrap().contains("synthetic"));
        trace.fit();
        let json = serde_json::to_string(&trace).unwrap();
        assert!(!json.contains("synthetic"));
        assert_eq!(serde_json::from_str::<Trace>(&json).unwrap(), trace);
        let audit = trace.business_ai.unwrap();
        assert!(!audit.references_complete);
        assert_eq!(audit.reason_source, "inferred");
        assert_eq!(audit.targets_omitted, 5);
    }

    #[test]
    fn business_ai_legacy_calls_do_not_imply_distinct_or_finished_batches() {
        let old = serde_json::json!({
            "v": 1,
            "business_ai": {
                "mode": "sync", "status": "completed", "attempts": 3, "batches": 2,
                "model": "unknown"
            }
        });
        let trace: Trace = serde_json::from_value(old).unwrap();
        let audit = trace.business_ai.as_ref().unwrap();
        assert_eq!((audit.attempts, audit.batches), (3, 2));
        assert_eq!((audit.started_batches, audit.finished_batches), (0, 0));
        let doc = serde_json::to_value(trace).unwrap();
        let audit = &doc["business_ai"];
        assert!(audit.get("started_batches").is_none());
        assert!(audit.get("finished_batches").is_none());
        assert_eq!(audit["model"], "unknown");
    }

    #[test]
    fn business_ai_batch_progress_can_advance_without_another_attempt() {
        let mut audit = TraceBusinessAi {
            batches: 4,
            ..pending_analysis()
        };
        let mut update = TraceBusinessAi {
            status: "started".into(),
            attempts: 3,
            started_batches: 2,
            ..audit.clone()
        };
        assert!(audit.merge_analysis(&update));
        update.finished_batches = 1;
        assert!(audit.merge_analysis(&update));
        assert!(!audit.merge_analysis(&update));
        let event = crate::context::log::BusinessAiEvent {
            at_millis: 0,
            request_id: format!("req_{:032x}", 2),
            business_ai: update,
        };
        let doc = serde_json::to_value(&event).unwrap();
        assert_eq!(doc["business_ai"]["started_batches"], 2);
        assert_eq!(doc["business_ai"]["finished_batches"], 1);
        assert!(doc["business_ai"].get("retries").is_none());
        assert!(doc["business_ai"].get("unsent").is_none());
        let mut terminal = pending_analysis();
        terminal.status = "failed".into();
        terminal.attempts = 4;
        terminal.partial = true;
        terminal.failure = Some("JEV_TIMEOUT".into());
        assert!(audit.merge_analysis(&terminal));
        assert!(!audit.merge_analysis(&event.business_ai));
        assert_eq!((audit.attempts, audit.batches), (4, 4));
        assert_eq!((audit.started_batches, audit.finished_batches), (2, 1));
        assert_eq!(audit.policy, "gateway_deny");
        assert!(audit.partial);
    }

    #[test]
    fn business_ai_completion_is_idempotent_and_keeps_the_original_policy() {
        let pending = pending_analysis();
        let started = TraceBusinessAi {
            status: "started".into(),
            attempts: 1,
            started_batches: 1,
            queue_ms: Some(4),
            ..pending.clone()
        };
        let mut completed = TraceBusinessAi {
            status: "completed".into(),
            attempts: 3,
            batches: 2,
            started_batches: 2,
            finished_batches: 2,
            policy: "model".into(),
            model: Some(Conclusion::Allow),
            model_ms: Some(7),
            reason: Some("origin_allow".into()),
            references_supported: true,
            references_complete: true,
            ..started.clone()
        };
        let mut one = pending.clone();
        assert!(one.merge_analysis(&started));
        assert!(one.merge_analysis(&completed));
        let mut two = pending;
        assert!(two.merge_analysis(&completed));
        assert!(!two.merge_analysis(&started));
        assert!(!two.merge_analysis(&completed));
        completed.model = Some(Conclusion::Deny);
        assert!(!two.merge_analysis(&completed));
        assert_eq!(one, two);
        assert_eq!((one.started_batches, one.finished_batches), (2, 2));
        assert_eq!(one.policy, "gateway_deny");
        assert_eq!(one.reason_source, "gateway");
        assert_eq!(one.model, Some(Conclusion::Allow));
        assert_eq!(one.reason.as_deref(), Some("origin_allow"));
        assert!(one.references_supported && one.references_complete);
        assert_eq!((one.queue_ms, one.model_ms), (Some(4), Some(7)));
        assert!(!TraceBusinessAi::default().merge_analysis(&completed));
    }

    #[test]
    fn business_ai_async_file_and_database_updates_discard_unrecognized_text() {
        let mut audit = pending_analysis();
        let mut update = TraceBusinessAi {
            status: "completed".into(),
            model: Some(Conclusion::Unknown),
            reason: Some("synthetic_note".into()),
            failure: Some("synthetic_text".into()),
            references_complete: true,
            ..audit.clone()
        };
        assert!(!audit.merge_analysis(&update));
        update.attempts = 1;
        assert!(audit.merge_analysis(&update));
        assert_eq!(audit.reason, None);
        assert_eq!(audit.failure, None);
        assert!(!audit.references_complete);
        let event = crate::context::log::BusinessAiEvent {
            at_millis: 0,
            request_id: format!("req_{:032x}", 1),
            business_ai: update,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(!json.contains("synthetic"));
        let line: crate::context::log::BusinessAiEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(line.business_ai, audit);
        assert!(serde_json::from_str::<crate::context::DecisionRecord>(&json).is_err());
    }

    fn value(at: &str, text: &str, inert: bool, sources: usize) -> TraceValue {
        TraceValue {
            at: at.to_owned(),
            at_len: None,
            key: None,
            value: text.to_owned(),
            len: None,
            clipped: false,
            kind: "route".to_owned(),
            inert,
            seen: true,
            verified: false,
            sources: (0..sources)
                .map(|i| TraceSource {
                    field: format!("field{i}"),
                    request: "GET /api/x".to_owned(),
                    request_id: Some("req_0".to_owned()),
                    at_millis: Some(1),
                    slot: None,
                    object: None,
                    object_from: None,
                    tier: None,
                    reliability: None,
                })
                .collect(),
            slot: None,
            object: None,
            object_from: None,
            public_access: None,
            attempt: None,
            unplaced: false,
        }
    }

    fn encoded(trace: &Trace) -> usize {
        serde_json::to_vec(trace).unwrap().len()
    }

    #[test]
    fn fitting_a_partial_submission_keeps_the_position_and_independent_assessment() {
        let audit = TraceBusinessAi {
            targets: vec![TargetEvidence {
                object: "0123456789abcdef".into(),
                source: Some(request(1)),
                origin: "unknown".into(),
                page: "missing".into(),
                conflict: false,
                ..TargetEvidence::default()
            }],
            form_choice: Some(TraceFormChoice {
                source: request(2),
                options: 3,
                selected: 1,
                submission: None,
            }),
            partial: true,
            model: Some(Conclusion::Unknown),
            failure: Some("JEV_UNKNOWN".into()),
            policy: "unknown_deny".into(),
            ..assessed()
        };
        let comparison = TraceBusinessAi {
            form_choice: None,
            form_pair: Some(TraceFormPair {
                view_source: request(1),
                detail_source: request(2),
                source: request(3),
                options: 4,
                selected: [1, 3],
                current: 0,
            }),
            ..audit.clone()
        };
        for submission in [audit, comparison] {
            let mut trace = Trace::new();
            trace.business_ai = Some(submission.clone());
            trace
                .values
                .push(value("path[0]", &"x".repeat(TRACE_BYTES_MAX), true, 0));
            trace.fit();
            assert!(trace.trimmed && trace.values.is_empty());
            assert!(encoded(&trace) <= TRACE_BYTES_MAX);
            let loaded: Trace =
                serde_json::from_slice(&serde_json::to_vec(&trace).unwrap()).unwrap();
            assert_eq!(loaded.business_ai, Some(submission));
        }
    }

    #[test]
    fn a_fitted_pending_trace_leaves_room_for_the_final_analysis() {
        let mut trace = Trace::new();
        trace.business_ai = Some(pending_analysis());
        trace.values.push(value("query.item", "", true, 0));
        let space = TRACE_BYTES_MAX - encoded(&trace);
        trace.values[0].value = "a".repeat(space);
        assert_eq!(encoded(&trace), TRACE_BYTES_MAX);
        trace.fit();
        assert!(trace.trimmed);
        let update = TraceBusinessAi {
            status: "completed".into(),
            attempts: u32::MAX,
            batches: u32::MAX,
            started_batches: u32::MAX,
            finished_batches: u32::MAX,
            model: Some(Conclusion::Unknown),
            reason: Some("missing_action".into()),
            references_supported: true,
            references_complete: true,
            queue_ms: Some(u32::MAX),
            model_ms: Some(u32::MAX),
            ..pending_analysis()
        };
        assert!(trace.business_ai.as_mut().unwrap().merge_analysis(&update));
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
    }

    #[test]
    fn a_small_trace_is_left_alone() {
        let mut trace = Trace::new();
        trace.values.push(value("path[0]", "api", true, 1));
        let before = trace.clone();
        trace.fit();
        assert_eq!(trace, before);
    }

    #[test]
    fn inert_values_go_first_and_keep_every_source() {
        let mut trace = Trace::new();
        trace.values = (0..40)
            .map(|i| value(&format!("path[{i}]"), &"r".repeat(300), true, 0))
            .collect();
        trace
            .values
            .extend((0..10).map(|i| value(&format!("query.k{i}"), &"v".repeat(200), false, 3)));
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.trimmed);
        assert_eq!(trace.values.len(), 10);
        assert!(trace.values.iter().all(|value| !value.inert));
        assert!(trace.values.iter().all(|value| value.sources.len() == 3));
    }

    #[test]
    fn sources_go_before_the_text_is_cut() {
        let mut trace = Trace::new();
        trace.values = (0..40)
            .map(|i| value(&format!("query.k{i}"), &"v".repeat(200), false, 3))
            .collect();
        assert!(
            encoded(&trace) > TRACE_BYTES_MAX,
            "the fixture must need trimming"
        );
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.trimmed);
        assert_eq!(trace.values.len(), 40);
        assert!(trace.values.iter().all(|value| value.sources.len() == 1));
        assert!(trace.values.iter().all(|value| value.value.len() == 200));
        assert!(!trace.values_truncated);
    }

    #[test]
    fn values_go_last_and_say_so() {
        let mut trace = Trace::new();
        trace.values = (0..200)
            .map(|i| value(&format!("query.k{i}"), &"v".repeat(256), false, 3))
            .collect();
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.values_truncated);
        assert!(trace.values.is_empty());
        assert!(trace.trimmed);
    }

    fn fingerprinted(slots: usize, key_chars: usize) -> ObservationSummary {
        let mut response = ObservationSummary::new(None, 0, Observed::Json);
        for slot in 0..slots {
            let key = format!("GET /{} items[].id{slot}", "r".repeat(key_chars));
            let digests = (0..FINGERPRINTS_PER_SLOT_MAX)
                .map(|digest| format!("{:016x}", slot * 8 + digest))
                .collect();
            response.fingerprints.insert(key, digests);
        }
        response
    }

    #[test]
    fn learning_detail_goes_before_the_values_when_that_is_enough() {
        let mut trace = Trace::new();
        trace.values = (0..80)
            .map(|i| value(&format!("query.k{i}"), &"v".repeat(256), false, 0))
            .collect();
        trace.response = Some(fingerprinted(FINGERPRINT_SLOTS_MAX, 400));
        assert!(
            encoded(&trace) > TRACE_BYTES_MAX,
            "the fixture must need trimming"
        );
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.trimmed);
        assert_eq!(
            trace.values.len(),
            80,
            "the values are the evidence and stay"
        );
        assert!(!trace.values_truncated);
        let response = trace.response.expect("the response summary stays");
        assert!(response.fingerprints.is_empty());
    }

    #[test]
    fn the_values_go_before_the_session_lists_when_learning_is_not_enough() {
        let mut trace = Trace::new();
        trace.values = (0..200)
            .map(|i| value(&format!("query.k{i}"), &"v".repeat(256), false, 0))
            .collect();
        trace.session = Some(TraceSession {
            age_seconds: 1,
            known_values: 1,
            identity: None,
            login_request_id: None,
            context_start_ref: None,
            login_unbound: None,
            continued: None,
            entries_passed: None,
            recent: Some(vec![TraceRecent {
                method: "GET".to_owned(),
                path: "/api/x".to_owned(),
                status: 200,
                request_id: None,
                at_millis: None,
            }]),
        });
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.values.is_empty());
        assert!(trace.values_truncated);
        let session = trace.session.expect("the session stays");
        assert!(session.recent.is_some(), "the recent requests stay");
    }

    #[test]
    fn detail_at_its_limits_still_fits_within_the_limit() {
        let path = "p".repeat(TRACE_PATH_BYTES_MAX);
        let mut trace = Trace::new();
        trace.session = Some(TraceSession {
            age_seconds: 1,
            known_values: 1,
            identity: None,
            login_request_id: None,
            context_start_ref: None,
            login_unbound: None,
            continued: None,
            entries_passed: Some(
                (0..16)
                    .map(|index| TraceEntry {
                        path: path.clone(),
                        at_millis: Some(1),
                        request_id: Some(format!("req_{index:032x}")),
                    })
                    .collect(),
            ),
            recent: Some(
                (0..10)
                    .map(|index| TraceRecent {
                        method: "GET".to_owned(),
                        path: path.clone(),
                        status: 200,
                        request_id: Some(format!("req_{index:032x}")),
                        at_millis: Some(1),
                    })
                    .collect(),
            ),
        });
        let mut response = fingerprinted(FINGERPRINT_SLOTS_MAX, 400);
        response.content_type = Some("c".repeat(8 * 1024));
        response.fields = (0..12)
            .map(|index| FieldCount {
                field: format!("{index:0>32}"),
                count: 1,
            })
            .collect();
        response.shape = Some(
            (0..SHAPE_FIELDS_MAX)
                .map(|index| ShapeField {
                    path: format!("{index:0>128}"),
                    kind: "string".to_owned(),
                })
                .collect(),
        );
        trace.response = Some(response);
        assert!(
            encoded(&trace) > TRACE_BYTES_MAX,
            "the fixture must need trimming"
        );
        trace.fit();
        assert!(encoded(&trace) <= TRACE_BYTES_MAX);
        assert!(trace.trimmed);
        assert!(!trace.values_truncated, "there were no values to clear");
        let response = trace.response.expect("the response summary stays");
        assert!(response.shape.is_none() && response.fingerprints.is_empty());
        assert!(response.fields.is_empty() && response.content_type.is_none());
        let session = trace.session.expect("the session stays");
        assert!(session.recent.is_none() && session.entries_passed.is_none());
    }

    #[test]
    fn the_worst_case_fits_and_what_is_left_is_small() {
        // Every field at the largest the gateway writes: the longest patterns the
        // configuration allows, a key too long to keep, and detail at its limits.
        let mut trace = Trace::new();
        trace.entry = Some(format!("/{}", "e".repeat(255)));
        trace.bypass = Some(format!("/{}", "b".repeat(255)));
        trace.cache_source = Some(format!("req_{:032x}", u128::MAX));
        trace.refused = Some("unknown_site".to_owned());
        trace.upstream_error = Some("timeout".to_owned());
        let mut long_key = value("body.key", &"v".repeat(256), false, 3);
        long_key.key = Some("k".repeat(40 * 1024));
        trace.values = std::iter::once(long_key)
            .chain((0..40).map(|i| value(&format!("query.k{i}"), &"v".repeat(256), false, 3)))
            .collect();
        trace.session = Some(TraceSession {
            age_seconds: u64::MAX,
            known_values: usize::MAX,
            identity: Some(TraceIdentity {
                user: Some("u".repeat(16)),
                org: Some("o".repeat(16)),
                role: Some("r".repeat(32)),
            }),
            login_request_id: Some(format!("req_{:032x}", u128::MAX)),
            context_start_ref: Some(format!("req_{:032x}", u128::MAX)),
            login_unbound: Some(LoginUnbound::Ambiguous),
            continued: Some(Continued::Issued),
            entries_passed: Some(
                (0..16)
                    .map(|index| TraceEntry {
                        path: "p".repeat(TRACE_PATH_BYTES_MAX),
                        at_millis: Some(u64::MAX),
                        request_id: Some(format!("req_{index:032x}")),
                    })
                    .collect(),
            ),
            recent: Some(
                (0..10)
                    .map(|index| TraceRecent {
                        method: "GET".to_owned(),
                        path: "p".repeat(TRACE_PATH_BYTES_MAX),
                        status: u16::MAX,
                        request_id: Some(format!("req_{index:032x}")),
                        at_millis: Some(u64::MAX),
                    })
                    .collect(),
            ),
        });
        let mut response = fingerprinted(FINGERPRINT_SLOTS_MAX, 2048);
        response.content_type = Some("c".repeat(8 * 1024));
        response.skip = Some(Skip::TooLarge);
        response.issued_session = Some(format!("{:016x}", u64::MAX));
        response.fields = (0..12)
            .map(|index| FieldCount {
                field: format!("{index:0>1024}"),
                count: 1,
            })
            .collect();
        response.shape = Some(
            (0..SHAPE_FIELDS_MAX)
                .map(|index| ShapeField {
                    path: format!("{index:0>1024}"),
                    kind: "string".to_owned(),
                })
                .collect(),
        );
        trace.response = Some(response);
        assert!(
            encoded(&trace) > TRACE_BYTES_MAX,
            "the fixture must need trimming"
        );
        trace.fit();
        assert!(
            encoded(&trace) <= TRACE_BYTES_MAX,
            "the written trace is {} bytes",
            encoded(&trace)
        );
        assert!(trace.trimmed && trace.values_truncated && trace.values.is_empty());
        assert!(
            trace.entry.is_some() && trace.bypass.is_some(),
            "the patterns stay"
        );
        let response = trace.response.as_ref().expect("the response summary stays");
        assert!(response.shape.is_none() && response.fingerprints.is_empty());
        assert!(response.fields.is_empty() && response.content_type.is_none());
        let session = trace.session.as_ref().expect("the session stays");
        assert!(session.recent.is_none() && session.entries_passed.is_none());
        assert!(
            encoded(&trace) <= 2 * 1024,
            "what is left is {} bytes",
            encoded(&trace)
        );
    }

    #[test]
    fn fingerprints_stay_out_of_summaries_that_have_none() {
        let plain = ObservationSummary::new(None, 0, Observed::Json);
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("fingerprints"));
        let old: ObservationSummary = serde_json::from_str(&json).unwrap();
        assert!(old.fingerprints.is_empty());

        let mut with = plain;
        with.fingerprints.insert(
            "GET /api/patients items[].id".to_owned(),
            vec!["0123456789abcdef".to_owned()],
        );
        let json = serde_json::to_string(&with).unwrap();
        assert!(
            json.contains(
                r#""fingerprints":{"GET /api/patients items[].id":["0123456789abcdef"]}"#
            )
        );
        let back: ObservationSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(back, with);
    }

    #[test]
    fn a_legacy_row_without_trace_reads_as_version_zero() {
        let row = r#"{"at_millis":1,"site":"s","request_id":"r","session":"abcd","method":"GET",
            "path":"/","status":200,"decision_path":"fast_allow","outcome":"allowed","jev":null}"#;
        let record: crate::context::DecisionRecord = serde_json::from_str(row).unwrap();
        assert_eq!(record.trace.v, 0);
        assert_eq!(record.site.as_deref(), Some("s"));
        assert!(record.context.is_none());
    }

    #[test]
    fn positions_stay_out_of_rows_that_do_not_have_them() {
        let mut row = value("path[1]", "5", false, 0);
        let plain = serde_json::to_string(&row).unwrap();
        assert!(!plain.contains("slot") && !plain.contains("object"));
        row.slot = Some("GET /doctor/{id} path[1]".to_owned());
        row.object = Some("doctor".to_owned());
        row.object_from = Some(ObjectFrom::Map);
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains(r#""object_from":"map""#));
        let back: TraceValue = serde_json::from_str(&json).unwrap();
        assert_eq!(back, row);
        let old: TraceValue = serde_json::from_str(&plain).unwrap();
        assert_eq!(old.slot, None);
    }

    #[test]
    fn an_attempt_and_a_public_access_are_written_only_when_present() {
        let mut row = value("path[2]", "7005", false, 1);
        let plain = serde_json::to_string(&row).unwrap();
        assert!(!plain.contains("attempt") && !plain.contains("public_access"));
        row.public_access = Some(PublicAccess {
            accepts: false,
            reliability: Reliability::High,
        });
        row.attempt = Some(Attempt::OverPrivilege);
        let json = serde_json::to_string(&row).unwrap();
        assert!(
            json.contains(r#""public_access":{"accepts":false,"reliability":"high"}"#),
            "{json}"
        );
        assert!(json.contains(r#""attempt":"over_privilege""#), "{json}");
        let back: TraceValue = serde_json::from_str(&json).unwrap();
        assert_eq!(back, row);
        assert_eq!(Attempt::OverPrivilege.as_str(), "over_privilege");
    }

    #[test]
    fn an_unrecognized_credential_is_written_only_when_true_and_reads_back_equal() {
        let plain = serde_json::to_string(&Trace::new()).unwrap();
        assert!(!plain.contains("unrecognized_credential"), "{plain}");

        let mut row = Trace::new();
        row.unrecognized_credential = true;
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains(r#""unrecognized_credential":true"#), "{json}");
        let back: Trace = serde_json::from_str(&json).unwrap();
        assert_eq!(back, row);
        // A record written before the field existed reads as no unrecognized credential.
        let before: Trace = serde_json::from_str(&plain).unwrap();
        assert!(!before.unrecognized_credential);
    }

    #[test]
    fn a_trace_function_is_written_only_when_present_and_reads_back_equal() {
        let plain = serde_json::to_string(&Trace::new()).unwrap();
        assert!(!plain.contains("function"), "{plain}");
        let read: Trace = serde_json::from_str(&plain).unwrap();
        assert_eq!(read.function, None);

        let mut row = Trace::new();
        row.function = Some(TraceFunction {
            key: "POST /api/admin/export".to_owned(),
            entry: Some("POST /api/admin/export".to_owned()),
            tier: Some("admin".to_owned()),
            attempt: Some(Attempt::OverPrivilege),
            known: None,
        });
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains(r#""attempt":"over_privilege""#), "{json}");
        assert!(!json.contains("known"), "{json}");
        let back: Trace = serde_json::from_str(&json).unwrap();
        assert_eq!(back, row);

        let unknown = TraceFunction {
            key: "GET /metrics".to_owned(),
            entry: None,
            tier: None,
            attempt: None,
            known: Some(false),
        };
        assert_eq!(
            serde_json::to_string(&unknown).unwrap(),
            r#"{"key":"GET /metrics","known":false}"#
        );
    }

    #[test]
    fn a_shape_field_serializes_its_type_under_type() {
        let field = ShapeField {
            path: "[].doc_id".to_owned(),
            kind: "number".to_owned(),
        };
        assert_eq!(
            serde_json::to_string(&field).unwrap(),
            r#"{"path":"[].doc_id","type":"number"}"#
        );
    }

    #[test]
    fn an_unbound_login_is_written_under_its_reason_and_only_when_present() {
        let mut session = TraceSession {
            age_seconds: 1,
            known_values: 0,
            identity: None,
            login_request_id: None,
            context_start_ref: None,
            login_unbound: None,
            continued: None,
            entries_passed: None,
            recent: None,
        };
        let json = serde_json::to_string(&session).unwrap();
        assert!(!json.contains("login_"), "{json}");
        session.login_unbound = Some(LoginUnbound::Expired);
        let json = serde_json::to_string(&session).unwrap();
        assert!(
            json.contains(r#""login_unbound":"login_expired""#),
            "{json}"
        );
        let back: TraceSession = serde_json::from_str(&json).unwrap();
        assert_eq!(back, session);
    }
}
