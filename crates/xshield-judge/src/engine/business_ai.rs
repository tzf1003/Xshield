//! Per-request model decisions. A post-decision job owns only the prepared
//! wire input. It has no session handle, forwarded request, or learning hook.

use super::{
    Batched, BusinessInput, Conclusion, DecisionPath, DecisionRecord, Digest16, Duration,
    EXTERNAL_REFUSED, Instant, JevPort, JevRecord, Judge, OnJevUnavailable, Ordering, Outcome,
    Prompt, RequestFacts, SiteSpec, StateInput, Trace, TraceBusinessAi, Tuning, Turn, Verdict,
    apply_policy, build_states_with_business, business, elapsed_millis, millis_u32, redacted_path,
};
use std::sync::atomic::{AtomicU32, AtomicU64};
use xshield_core::context::business::{Part, Shown};
use xshield_core::context::log::BusinessAiEvent;
use xshield_core::context::trace::{SafetyScope, SafetyVerdict, TraceAssessment};

impl Turn<'_> {
    pub(super) fn requires_checked_edit(&self) -> bool {
        let Some(input) = self.business else {
            return false;
        };
        // An editor refresh can invalidate the binding before the form is
        // submitted. Retain the check on incomplete submissions without
        // inferring the choice or serializing an unverified selection.
        input.selected_state.is_some()
            || (input.incomplete && business::incomplete_editor(self.request))
    }
}

#[derive(Default)]
pub(super) struct ReplyInfo {
    pub(super) assessment: Option<xshield_core::context::trace::TraceAssessment>,
    pub(super) references_supported: bool,
    pub(super) references_complete: bool,
    pub(super) reason: Option<String>,
}

/// Per-request counters survive the cancellation of outstanding batches on a
/// decisive denial. Constructing a batch or parking a job is not an attempt.
pub(super) struct CallScope<'a> {
    pub(super) inspection: Option<xshield_core::context::trace::SafetyVerdict>,
    pub(super) template: &'a JevRecord,
    pub(super) local: Option<&'a business::local::Frame>,
    pub(super) typed: Option<&'a [crate::state::typed::Frame]>,
    pub(super) timeout: Duration,
    pub(super) request_id: Option<&'a str>,
    /// The request id of a call that must reach the configuration that was checked, also
    /// where `request_id` is not sent.
    pub(super) pinned: Option<&'a str>,
    pub(super) sent: AtomicU64,
    attempts: AtomicU32,
    started_batches: AtomicU32,
    pub(super) generation: u64,
    on_start: Option<&'a (dyn Fn() + Sync)>,
}

impl<'a> CallScope<'a> {
    pub(super) fn new(
        template: &'a JevRecord,
        timeout: Duration,
        request_id: Option<&'a str>,
        generation: u64,
    ) -> Self {
        Self {
            inspection: None,
            template,
            timeout,
            request_id,
            pinned: None,
            generation,
            sent: AtomicU64::new(0),
            attempts: AtomicU32::new(0),
            started_batches: AtomicU32::new(0),
            on_start: None,
            local: None,
            typed: None,
        }
    }

    pub(super) fn attempt(&self, first: bool) {
        if first {
            self.started_batches.fetch_add(1, Ordering::Relaxed);
        }
        if self.attempts.fetch_add(1, Ordering::Relaxed) == 0
            && let Some(start) = self.on_start
        {
            start();
        }
    }

    pub(super) fn record(
        &self,
        audit: &mut TraceBusinessAi,
        row: &JevRecord,
        info: ReplyInfo,
        total: usize,
        supported: bool,
        complete: bool,
    ) {
        audit.batches = u32::try_from(total).unwrap_or(u32::MAX);
        audit.attempts = self.attempts.load(Ordering::Relaxed);
        audit.started_batches = self.started_batches.load(Ordering::Relaxed);
        audit.partial |= row.left_out.is_some() || audit.started_batches < audit.batches;
        audit.model = row.conclusion;
        audit.model_ms = Some(row.millis);
        audit.failure.clone_from(&row.failure);
        audit.status = if row.conclusion.is_some() {
            "completed"
        } else {
            "failed"
        }
        .into();
        audit.references_supported = supported;
        audit.references_complete = complete;
        audit.reason = info.reason;
        if audit.mode == "sync" {
            audit.reason_source = if audit.reason.is_some() {
                "reported"
            } else {
                "inferred"
            }
            .into();
        }
        audit.sanitize();
    }
}

/// Bounded, one-shot model input for a request already rejected by the gateway.
#[derive(Clone, PartialEq)]
pub struct DeferredAnalysis {
    local: Option<business::local::Frame>,
    event: BusinessAiEvent,
    template: JevRecord,
    batches: Batched,
    timeout: Duration,
    created: Instant,
    generation: u64,
}

impl std::fmt::Debug for DeferredAnalysis {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredAnalysis")
            .field("request_id", &self.event.request_id)
            .field("batches", &self.batches.states.len())
            .finish_non_exhaustive()
    }
}

impl<J: JevPort> Judge<J> {
    pub(super) fn prompt_for(&self, turn: &Turn<'_>) -> &Prompt {
        if turn.business.is_some() {
            self.business_prompt()
        } else {
            self.prompt()
        }
    }

    pub(super) fn defer_analysis(
        &self,
        turn: &Turn<'_>,
        input: &BusinessInput,
        record: &mut DecisionRecord,
        verdict: Verdict,
    ) -> Option<DeferredAnalysis> {
        let mut audit = TraceBusinessAi::from_input(input, "async");
        audit.policy = match verdict {
            Verdict::Unsafe(DecisionPath::NoSession) => "expired_session",
            _ => "gateway_deny",
        }
        .into();
        let generation = self.jev.generation();
        let template = self.model_row(turn);
        let request = turn.request;
        let freeze = || {
            if template.model.is_empty() {
                return Err("JEV_NOT_CONFIGURED");
            }
            if self.refuses_external(turn.spec) {
                return Err(EXTERNAL_REFUSED);
            }
            let key = self.budget_key(request, turn.session_id.is_some());
            let snapshot = self.admit(turn, turn.session_id, &[key], None)?;
            // Do not copy a denied payload into a background job. Candidate
            // targets, fields, action, route and evidence all come from this turn.
            let path = display_path(Some(turn.spec), turn.resolved.logical_path(), turn.secret);
            // A matching route does not certify a rule the gateway refused.
            let batches = Self::model_batches(turn, &snapshot, Vec::new(), &path, None)
                .map_err(|_| "JEV_STATE_TOO_LARGE")?;
            Ok(batches)
        };
        let result = freeze();
        Self::prepare_job(
            record,
            audit,
            template,
            turn.tuning.jev_timeout,
            generation,
            result,
        )
        .map(|mut job| {
            job.local = turn.local.map(|frame| {
                if input.action == "option" {
                    frame.for_analysis()
                } else {
                    frame.clone()
                }
            });
            job
        })
    }

    /// A 413 must be returned without reading the body. The asynchronous
    /// analysis receives a deliberately incomplete envelope and no user text.
    pub fn defer_unread(
        &self,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        record: &mut DecisionRecord,
    ) -> Option<DeferredAnalysis> {
        site.business_ai()?;
        let generation = self.jev.generation();
        let tuning = Tuning::new(site, self.jev.default_timeout());
        let template = JevRecord {
            prompt: self.business_prompt().id().to_owned(),
            model: self.jev.model(),
            route: self.jev.route(),
            timeout_ms: millis_u32(tuning.jev_timeout),
            ..JevRecord::default()
        };
        let business = BusinessInput {
            incomplete: true,
            ..BusinessInput::default()
        };
        let mut audit = TraceBusinessAi::from_input(&business, "async");
        audit.policy = "body_not_inspectable".into();
        let key = self.budget_key(request, false);
        let allowed = || {
            self.limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allow_all(&[(key, tuning.address_calls)], request.now_ms)
        };
        let result = if template.model.is_empty() {
            Err("JEV_NOT_CONFIGURED")
        } else if self.refuses_external(site) {
            Err(EXTERNAL_REFUSED)
        } else if !allowed() {
            Err("JEV_CALL_LIMIT")
        } else {
            let input = StateInput {
                entry_matched: false,
                session_age_seconds: 0,
                entries_passed: &[],
                recent: Vec::new(),
                method: request.method,
                path: "/[unread]",
                values: Vec::new(),
                truncated: true,
                credential: None,
                secret_words: tuning.secret_words,
                function: None,
                authorization: None,
            };
            build_states_with_business(&input, Some(&business)).map_err(|_| "JEV_STATE_TOO_LARGE")
        };
        Self::prepare_job(
            record,
            audit,
            template,
            tuning.jev_timeout,
            generation,
            result,
        )
    }

    fn prepare_job(
        record: &mut DecisionRecord,
        mut audit: TraceBusinessAi,
        template: JevRecord,
        timeout: Duration,
        generation: u64,
        result: Result<Batched, &'static str>,
    ) -> Option<DeferredAnalysis> {
        let batches = match result {
            Ok(batches) => batches,
            Err(code) => {
                audit.status = "dropped".into();
                audit.failure = Some(code.into());
                audit.partial = true;
                record.trace.business_ai = Some(audit);
                return None;
            }
        };
        audit.partial |= batches.left_out != 0;
        audit.batches = u32::try_from(batches.states.len()).unwrap_or(u32::MAX);
        audit.status = "queued".into();
        record.trace.business_ai = Some(audit.clone());
        Some(DeferredAnalysis {
            local: None,
            event: BusinessAiEvent {
                at_millis: record.at_millis,
                request_id: record.request_id.clone(),
                business_ai: audit,
            },
            template,
            batches,
            timeout,
            generation,
            created: Instant::now(),
        })
    }

    /// Consume a frozen request. The only possible output is an audit event.
    pub async fn analyze_rejection(
        &self,
        job: DeferredAnalysis,
        started: impl Fn(BusinessAiEvent) + Sync,
    ) -> BusinessAiEvent {
        let DeferredAnalysis {
            mut event,
            template,
            batches,
            timeout,
            generation,
            created,
            local,
        } = job;
        let wait = elapsed_millis(created);
        event.business_ai.queue_ms = Some(wait);
        if created.elapsed() >= timeout.saturating_mul(2).max(Duration::from_secs(2)) {
            event.business_ai.status = "dropped".into();
            event.business_ai.failure = Some("JEV_QUEUE_TIMEOUT".into());
            event.business_ai.partial = true;
            return event;
        }
        if self.jev.generation() != generation
            || self.jev.model() != template.model
            || self.jev.route() != template.route
        {
            event.business_ai.status = "dropped".into();
            event.business_ai.failure = Some("JEV_CHANGED".into());
            event.business_ai.partial = true;
            return event;
        }
        let mut first = event.clone();
        first.business_ai.status = "started".into();
        first.business_ai.attempts = 1;
        first.business_ai.started_batches = 1;
        let notify = || started(first.clone());
        let mut scope = CallScope::new(&template, timeout, Some(&event.request_id), generation);
        scope.on_start = Some(&notify);
        scope.local = local.as_ref();
        let _ = self
            .call_batches(&scope, batches, Some(&mut event.business_ai))
            .await;
        if event.business_ai.attempts == 0 {
            event.business_ai.status = "dropped".into();
            event.business_ai.partial = true;
            if self.jev.generation() != generation {
                event.business_ai.failure = Some("JEV_CHANGED".into());
            }
        }
        event
    }

    pub(super) fn review_business(
        &self,
        turn: &Turn<'_>,
        trace: &mut Trace,
        verdict: Verdict,
        row: Option<&JevRecord>,
    ) -> Verdict {
        // Only the current checked call can authorize a native state edit.
        // A transport success, fallback allow or a partial-body exception
        // cannot replace the per-batch receipt checks in call_batches.
        let selected = turn.requires_checked_edit();
        let Some(audit) = trace.business_ai.as_mut().filter(|a| a.mode == "sync") else {
            if selected && matches!(verdict, Verdict::Safe(_) | Verdict::WouldRefuse) {
                return Verdict::Unsafe(DecisionPath::AuthorizationDenied);
            }
            return verdict;
        };
        if audit.attempts == 0 {
            audit.status = "dropped".into();
            audit.partial = true;
            audit.failure = row
                .and_then(|r| r.failure.clone())
                .or_else(|| Some("JEV_NOT_SENT".into()));
        }
        if matches!(verdict, Verdict::CallLimited) {
            audit.policy = "limited".into();
            return verdict;
        }
        if matches!(verdict, Verdict::Unsafe(_)) {
            audit.policy = if matches!(verdict, Verdict::Unsafe(DecisionPath::JevDeny)) {
                "model"
            } else {
                audit.reason_source = "gateway".into();
                "gateway_deny"
            }
            .into();
            return verdict;
        }
        if let Some(id) = turn.session_id
            && !self.recheck_business(
                turn.spec,
                Some(id),
                turn.request.credential,
                turn.request.request_id,
                turn.current_ms(),
            )
        {
            audit.policy = "stale_evidence".into();
            audit.reason_source = "gateway".into();
            return Verdict::Unsafe(DecisionPath::AuthorizationDenied);
        }
        if selected
            && matches!(verdict, Verdict::Safe(_) | Verdict::WouldRefuse)
            && !(matches!(verdict, Verdict::Safe(DecisionPath::JevAllow))
                && turn.session_id.is_some()
                && row.is_some_and(|r| r.model == super::assessment::MODEL)
                && audit.references_complete
                && audit.assessment
                    == Some(TraceAssessment {
                        access: Conclusion::Allow,
                        safety: SafetyVerdict::Benign,
                        scope: SafetyScope::Request,
                    }))
        {
            audit.policy = "missing_evidence".into();
            audit.reason_source = "gateway".into();
            return Verdict::Unsafe(DecisionPath::AuthorizationDenied);
        }
        // An exception for an undecided model cannot allow more than the model
        // itself could.
        let excepted = !selected
            && matches!(verdict, Verdict::Unjudged(_))
            && audit.model == Some(Conclusion::Unknown)
            && turn
                .spec
                .business_ai()
                .is_some_and(|config| config.on_unknown == OnJevUnavailable::Allow);
        if excepted || matches!(verdict, Verdict::Safe(_)) {
            let unsupported = turn
                .business
                .is_some_and(|input| unsupported(input, turn.local.is_some()));
            // Neither the gateway nor the model knows what this request does.
            let unread = excepted && turn.business.is_some_and(|input| input.incomplete);
            if unsupported || unread || audit.partial {
                audit.reason_source = "gateway".into();
                audit.policy = if unsupported {
                    "missing_evidence"
                } else {
                    "partial_deny"
                }
                .into();
                return Verdict::Unsafe(DecisionPath::AuthorizationDenied);
            }
            if !excepted {
                audit.policy = "model".into();
            }
        }
        verdict
    }

    /// Validate the same credential owner and operation again after queuing,
    /// model latency or connection setup. Public entries have no bound owner.
    #[must_use]
    pub fn recheck_business(
        &self,
        site: &SiteSpec,
        bound: Option<Digest16>,
        credential: Option<&str>,
        request_id: &str,
        now: u64,
    ) -> bool {
        let Some(id) = bound.filter(|_| site.business_ai().is_some()) else {
            return true;
        };
        let Some(value) = credential else {
            return false;
        };
        self.with_business_owner(site, id, value, now, |session| {
            business::recheck(session, request_id, now)
        })
    }

    /// Check the owner and the one-use annotation independently of the model
    /// and of any permission lease already cancelled in observation mode.
    pub fn recheck_form_pair(
        &self,
        site: &SiteSpec,
        bound: Option<Digest16>,
        credential: Option<&str>,
        request_id: &str,
        now: u64,
    ) -> bool {
        let (Some(id), Some(value)) = (bound, credential) else {
            return false;
        };
        let request = crate::context::request_number(request_id);
        self.with_business_owner(site, id, value, now, |session| {
            session
                .business
                .as_ref()
                .is_some_and(|state| state.pair_current(site.policy_digest(), request, now))
        })
    }

    fn with_business_owner(
        &self,
        site: &SiteSpec,
        id: Digest16,
        credential: &str,
        now: u64,
        check: impl FnOnce(&crate::context::SessionContext) -> bool,
    ) -> bool {
        let key = self.session_key(site.policy_scope(), credential);
        let entry = self.site(site.name());
        let mut guard = entry.lock();
        guard.store.owner_of(&key, now) == Some(id)
            && guard
                .store
                .existing(id, now)
                .is_some_and(|session| check(session))
    }

    pub(super) fn record_signoff(
        &self,
        site: &SiteSpec,
        bound: Option<Digest16>,
        obs: &super::Observation<'_>,
        receipt: Option<&business::OriginEvidence>,
    ) -> bool {
        let (Some(id), Some(credential), Some(receipt)) = (bound, obs.credential, receipt) else {
            return false;
        };
        self.with_business_owner(site, id, credential, obs.now_ms, |session| {
            session
                .business
                .as_ref()
                .is_some_and(|state| state.approved_record(receipt))
        })
    }

    /// A redirect has no representation to read. It still tells this login
    /// where the origin sent it.
    pub(super) fn learn_redirect(
        &self,
        site: &SiteSpec,
        bound: Option<Digest16>,
        obs: &super::Observation<'_>,
        evidence: Option<&business::OriginEvidence>,
    ) {
        if let Some(evidence) = evidence.filter(|evidence| evidence.is_redirect())
            && let Some(id) = bound
            && let Some(session) = self.site(site.name()).lock().store.existing(id, obs.now_ms)
        {
            evidence.publish(session);
        }
    }

    /// Discard the reservation if the exchange failed before observation.
    pub fn cancel_business(
        &self,
        site: &SiteSpec,
        bound: Option<Digest16>,
        request_id: &str,
        now: u64,
    ) {
        if let Some(id) = bound.filter(|_| site.business_ai().is_some())
            && let Some(session) = self.site(site.name()).lock().store.existing(id, now)
        {
            business::cancel(session, request_id);
        }
    }
}

/// An allow cannot supply proof for an object which has no matching
/// operation in this session, even with a choice-only model.
fn unsupported(input: &BusinessInput, local: bool) -> bool {
    input.targets.iter().any(|target| {
        if target.detail.part == Part::Mentioned {
            // The operation does not change this object, so it needs no
            // permission. It must have been shown.
            return target.detail.shown != Shown::SameKind;
        }
        target.source.is_none()
            || matches!(
                target.origin.as_str(),
                "absent" | "expired" | "revoked" | "deny"
            )
            || (target.origin == "prefetch"
                && !(input.action == "option" && local && target.page == "enabled"))
            || (target.origin == "unknown" && target.page != "enabled" && input.action != "view")
    })
}

pub(super) fn policy(
    site: &SiteSpec,
    verdict: Verdict,
    trace: &mut Trace,
    local: bool,
) -> (DecisionPath, Outcome, bool, u16) {
    if let (Some(config), Some(audit), Verdict::Unjudged(path)) =
        (site.business_ai(), trace.business_ai.as_mut(), verdict)
    {
        let unknown = audit.model == Some(Conclusion::Unknown);
        let allow = !local
            && if unknown {
                config.on_unknown
            } else {
                site.on_jev_unavailable()
            } == OnJevUnavailable::Allow;
        audit.policy = match (unknown, allow) {
            (true, true) => "unknown_allow",
            (true, false) => "unknown_deny",
            (false, true) => "unavailable_allow",
            (false, false) => "unavailable_deny",
        }
        .into();
        audit.reason_source = "gateway".into();
        if allow {
            return (path, Outcome::Unjudged, true, 0);
        }
        return apply_policy(site, Verdict::Unsafe(path));
    }
    // The checked wire cannot answer a legacy call without a business input.
    // The local route's unavailable policy must also hold in that case.
    if local && let Verdict::Unjudged(path) = verdict {
        return apply_policy(site, Verdict::Unsafe(path));
    }
    apply_policy(site, verdict)
}

/// Only a route template crosses the model and audit boundaries for an
/// opted-in site. Keep the original request untouched for forwarding.
pub(super) fn display_path<'a>(
    site: Option<&SiteSpec>,
    path: &'a str,
    secret: Option<&str>,
) -> std::borrow::Cow<'a, str> {
    let path = redacted_path(path, secret);
    if site.and_then(SiteSpec::business_ai).is_none() {
        return path;
    }
    business::document_template(&path)
        .or_else(|| xshield_core::path_template::function_template(&path))
        .map_or(
            std::borrow::Cow::Borrowed("/[redacted]"),
            std::borrow::Cow::Owned,
        )
}

/// Retain structure and a closed set of privilege indicators. In particular,
/// no pasted form text, submitted user ID or cookie value becomes a label.
/// The ordinal distinguishes repeated fields within a batch without enabling
/// tracking across sessions. Object references are supplied by `BusinessInput`.
pub(super) fn minimize(planned: &mut super::PlannedValues, turn: &Turn<'_>) {
    let private = turn.tuning.secret_words;
    let document = business::document_template(turn.resolved.logical_path()).is_some();
    let mut inputs = planned.values.iter_mut();
    for (ordinal, value) in planned.shown.iter_mut().enumerate() {
        mask_value(value, ordinal, turn.local.is_some());
        // An extra site-private body key may name an opaque form control.
        // Apply the same projection with or without any matching audit.
        let hide_key = !private.is_empty()
            && value.value == crate::state::REDACTED
            && value.at.starts_with("body.")
            && value.key.as_ref().is_some_and(|key| {
                let key = key.to_ascii_lowercase();
                private.iter().any(|word| key.contains(word.as_str()))
            });
        if hide_key {
            value.at = format!("body.[private-{ordinal}]");
            value.at_len = None;
            value.key = None;
            value.sources.clear();
        }
        // The slot is computed before masking and can repeat the full path.
        if hide_key || document {
            value.slot = None;
        }
        if !value.inert
            && let Some(input) = inputs.next()
        {
            input.whole_kind = Some(super::value_kind(
                &input.at,
                input.key.as_deref(),
                &input.value,
            ));
            input.value.clone_from(&value.value);
            if hide_key {
                input.at.clone_from(&value.at);
                input.key = None;
                input.seen_as.clear();
            }
        }
    }
}

fn mask_value(value: &mut super::TraceValue, ordinal: usize, local: bool) {
    if value.value == crate::state::REDACTED {
        return;
    }
    // The local protocol carries typed membership flags, not privilege
    // assignments. It accepts only ordinal aliases, even for booleans.
    if !local
        && value.kind == "privilege"
        && matches!(
            value.value.as_str(),
            "admin" | "administrator" | "superuser" | "root" | "true" | "false" | "0" | "1"
        )
    {
        return;
    }
    value.value = format!("field_{ordinal}");
    value.len = None;
    value.clipped = false;
}
