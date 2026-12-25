//! A versioned stylesheet is still a business request. The last public entry
//! may make it eligible for a synchronous check, never for a static bypass.
use super::{
    ContextKey, DecisionPath, Digest16, JevPort, JevRecord, Judge, Observation, Plan, RequestFacts,
    SafetyVerdict, SessionContext, SiteState, Trace, Turn, VISITOR_SECONDS, Verdict, Visitor,
    assessment, business, request_number, request_text,
};
use xshield_core::context::Conclusion;
use xshield_core::context::trace::{SafetyScope, TraceAssessment};

const WINDOW_MS: u64 = 30_000;

#[derive(Debug)]
pub(crate) struct Page {
    authority: Digest16,
    document: Digest16,
    source: u128,
    issued: u64,
    links: Vec<Digest16>,
}

impl Page {
    pub(super) fn new(
        key: &ContextKey,
        obs: &Observation<'_>,
        visitor: Visitor,
        links: Vec<Digest16>,
    ) -> Option<Box<Self>> {
        let source = request_number(obs.request_id);
        if links.is_empty()
            || source == 0
            || obs.status != 200
            || obs.method != "GET"
            || obs.credential.is_some()
            || obs.issued_credential.is_some()
            || obs.skip_learning
            || obs.would_block
            || obs.unread.is_some()
        {
            return None;
        }
        Some(Box::new(Self {
            authority: visitor.authority?,
            document: key.mac("visitor.style.page", obs.path.as_bytes()),
            source,
            issued: obs.now_ms,
            links,
        }))
    }

    fn available(&self, visitor: Visitor, now: u64) -> bool {
        visitor.fetch == super::PageFetch::Stylesheet
            && visitor.live()
            && visitor.authority == Some(self.authority)
            && visitor.style_source == Some(self.source)
            && now
                .checked_sub(self.issued)
                .is_some_and(|age| age < WINDOW_MS)
    }

    pub(super) fn source(&self) -> u128 {
        self.source
    }
}

/// Only the edge can establish the downstream authority. Compute the opaque
/// positions before taking the site lock, against this actual request.
pub(super) struct Reference {
    document: Digest16,
    file: Digest16,
}

impl Reference {
    pub(super) fn read(
        key: &ContextKey,
        request: &RequestFacts<'_>,
        visitor: Option<Visitor>,
    ) -> Option<Self> {
        let v = visitor?;
        if v.fetch != super::PageFetch::Stylesheet
            || v.style_source.is_none()
            || v.source.is_some()
            || !v.live()
            || v.authority.is_none()
            || request.method != "GET"
            || request.credential.is_some()
            || !request.body.is_empty()
            || request.body_over_limit
            || !request.method_overrides.is_empty()
        {
            return None;
        }
        let mut refs = request
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("referer"));
        let raw = &refs.next()?.1;
        let rest = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))?;
        let start = rest.find('/')?;
        if refs.next().is_some() || start == 0 || rest[start..].contains(['?', '#']) {
            return None;
        }
        Some(Self {
            document: key.mac("visitor.style.page", &rest.as_bytes()[start..]),
            file: business::style_digest(key, request.path, request.query?)?,
        })
    }

    pub(super) fn issued(&self, state: &mut SiteState, visitor: Visitor, now: u64) -> bool {
        current(state, visitor, now)
            .and_then(|s| s.styles.as_ref())
            .is_some_and(|p| p.document == self.document && p.links.contains(&self.file))
    }
}

pub(super) fn is_read(input: &super::BusinessInput) -> bool {
    !input.incomplete
        && input.targets.is_empty()
        && input.declared_operation.is_none()
        && input.selected_state.is_none()
        && matches!(input.action.as_str(), "list" | "edit" | "view")
}

fn current(state: &mut SiteState, visitor: Visitor, now: u64) -> Option<&mut SessionContext> {
    state.store.existing(visitor.id, now).filter(|session| {
        session.age_seconds(now) < VISITOR_SECONDS
            && !session.flows.shadow
            && session
                .styles
                .as_ref()
                .is_some_and(|page| page.available(visitor, now))
    })
}

// This marker only requires extra checks. The grant itself lives in the
// visitor store and must still name the exact same version of the document.
pub(super) fn checked(trace: &Trace) -> bool {
    trace.asset_source.is_some() && trace.business_ai.as_ref().is_some_and(|a| a.mode == "sync")
}

pub(super) fn recheck(
    state: &mut SiteState,
    visitor: Option<Visitor>,
    trace: &Trace,
    now: u64,
) -> bool {
    let Some(visitor) = visitor else { return false };
    current(state, visitor, now)
        .and_then(|s| s.styles.as_ref())
        .is_some_and(|page| {
            request_number(trace.asset_source.as_deref().unwrap_or_default()) == page.source
        })
}

pub(super) fn confirmed(trace: &Trace, reply: Option<&JevRecord>) -> bool {
    reply.is_some_and(|r| r.model == assessment::MODEL && r.left_out.is_none())
        && trace.business_ai.as_ref().is_some_and(|a| {
            !a.partial
                && a.assessment
                    == Some(TraceAssessment {
                        access: Conclusion::Allow,
                        safety: SafetyVerdict::Benign,
                        scope: SafetyScope::Request,
                    })
        })
}

impl<J: JevPort> Judge<J> {
    pub(super) fn plan_stylesheet(
        &self,
        turn: &Turn<'_>,
        trace: &mut Trace,
        sent: &mut Vec<Digest16>,
        typed: &mut Vec<Digest16>,
        echo: &mut Vec<Digest16>,
    ) -> Option<Plan> {
        let visitor = turn.visitor.filter(|_| turn.style)?;
        let req = turn.request;
        if turn.business.is_none_or(|input| {
            input.incomplete || input.action != "list" || input.hook != "missing"
        }) || !turn.unconstrained_file()
            || trace.authorization.is_some()
            || turn.resolved.entry_path() != Some(req.path)
            || turn.resolved.api().is_some()
            || turn.spec.visitor_actions().is_some_and(|a| {
                a.successor(req.method, req.path).is_some()
                    || a.rules
                        .iter()
                        .any(|r| r.key.split_once(' ') == Some((req.method, req.path)))
            })
        {
            return None;
        }
        let mut guard = turn.site.lock();
        let session = current(&mut guard, visitor, turn.current_ms())?;
        let page = session.styles.as_ref()?;
        trace.asset_source = request_text(page.source);
        Some(
            match Self::finish_plan(turn, session, trace, sent, typed, echo) {
                Ok(values) => Plan::Ask {
                    session_id: None,
                    limit_keys: vec![self.budget_key(req, false)],
                    values,
                },
                Err(verdict) => Plan::Done(verdict),
            },
        )
    }
}

pub(super) fn require_complete(
    turn: &Turn<'_>,
    trace: &mut Trace,
    verdict: Verdict,
    row: Option<&JevRecord>,
) -> Verdict {
    if checked(trace)
        && matches!(verdict, Verdict::Safe(_) | Verdict::WouldRefuse)
        && !(matches!(verdict, Verdict::Safe(DecisionPath::JevAllow))
            && confirmed(trace, row)
            && recheck(
                &mut turn.site.lock(),
                turn.visitor,
                trace,
                turn.current_ms(),
            ))
    {
        let policy = if confirmed(trace, row) {
            "stale_evidence"
        } else {
            "missing_evidence"
        };
        if let Some(audit) = &mut trace.business_ai {
            audit.policy = policy.into();
            audit.reason_source = "gateway".into();
        }
        return Verdict::Unsafe(DecisionPath::AuthorizationDenied);
    }
    verdict
}
