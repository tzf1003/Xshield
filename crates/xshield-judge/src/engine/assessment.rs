//! Request-bound companion to the two model choices on a checked local route.
//! An operator supplies the independent checker. Nothing received from the
//! browser, a prior turn, or a log is an input to this verifier.
use super::{BatchAnswer, CallScope, JevPort};
use crate::state::{BusinessReply, top};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use xshield_core::context::Conclusion;
use xshield_core::context::trace::{SafetyScope, SafetyVerdict, TraceAssessment};

pub(super) const MODEL: &str = "xshield-evidence-v1";

pub(super) fn available(port: &impl JevPort, scope: &CallScope<'_>) -> bool {
    scope.request_id.is_some_and(crate::jev::valid_request_id)
        && scope.template.route == "custom"
        && port.model() == MODEL
        && port.route() == scope.template.route
        && port.endpoint().parse::<http::Uri>().is_ok_and(|uri| {
            uri.scheme_str() == Some("http")
                && uri.host() == Some("127.0.0.1")
                && uri.port_u16().is_some_and(|p| p != 0)
                && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
                && uri.path() == "/v1/systemone"
                && uri.query().is_none()
        })
        && port.generation() == scope.generation
}

#[derive(Deserialize)]
struct Envelope<'a> {
    model: &'a str,
    #[serde(borrow)]
    security: Receipt<'a>,
}

// Deserialize directly, not via Value: repeated keys must fail validation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<'a> {
    version: u8,
    request_id: &'a str,
    input_sha256: &'a str,
    scope: &'a str,
    choice: &'a str,
}

/// Receipt binding for the exact, already-redacted model POST bytes.
/// This digest provides correlation, not authentication or raw HTTP coverage.
#[must_use]
pub fn evidence_digest(payload: &[u8]) -> String {
    format!("{:x}", Sha256::digest(payload))
}

pub(super) fn check(
    parsed: &mut BusinessReply,
    response: &[u8],
    request_id: &str,
    payload: &[u8],
    inspection: Option<SafetyVerdict>,
) -> TraceAssessment {
    let access = match top(&parsed.answers.access) {
        Some("ALLOW") => Conclusion::Allow,
        Some("DENY") => Conclusion::Deny,
        _ => Conclusion::Unknown,
    };
    let attack = top(&parsed.answers.attack);
    let digest = evidence_digest(payload);
    let receipt = serde_json::from_slice::<Envelope<'_>>(response)
        .ok()
        .filter(|e| e.model == MODEL)
        .map(|e| e.security)
        .filter(|s| s.version == 1 && s.request_id == request_id && s.input_sha256 == digest);
    let mut scope = receipt
        .as_ref()
        .filter(|s| Some(s.choice) == attack)
        .map_or(SafetyScope::Unverified, |s| match s.scope {
            "request" => SafetyScope::Request,
            "partial" => SafetyScope::Partial,
            _ => SafetyScope::Unverified,
        });
    // An additional live check is an intersection, never a substitute for
    // a complete receipt. An unsupported local request stays unverified.
    if inspection == Some(SafetyVerdict::Unknown) && scope == SafetyScope::Request {
        scope = SafetyScope::Partial;
    }
    let safety = if attack == Some("ATTACK")
        || receipt.is_some_and(|s| s.choice == "ATTACK")
        || inspection == Some(SafetyVerdict::Attack)
    {
        SafetyVerdict::Attack
    } else if scope == SafetyScope::Request && attack == Some("BENIGN") {
        SafetyVerdict::Benign
    } else {
        SafetyVerdict::Unknown
    };
    let decision = match (parsed.conclusion, safety) {
        (Conclusion::Deny, _) | (_, SafetyVerdict::Attack) => Conclusion::Deny,
        (_, SafetyVerdict::Unknown) => Conclusion::Unknown,
        (v, SafetyVerdict::Benign) => v,
    };
    if decision != parsed.conclusion {
        // An explanation of access cannot explain a missing or negative check.
        parsed.conclusion = decision;
        parsed.reason = None;
        parsed.reason_supported = false;
    }
    TraceAssessment {
        access,
        safety,
        scope,
    }
}

/// Only conclusive coverage of *every* dispatched batch may yield a positive
/// result. An early denial still records the negative axis that ended the call.
pub(super) fn aggregate(answers: &[BatchAnswer], omitted: bool) -> Option<TraceAssessment> {
    let mut checks = answers.iter().map(|a| {
        a.info.assessment.unwrap_or(TraceAssessment {
            access: Conclusion::Unknown,
            safety: SafetyVerdict::Unknown,
            scope: SafetyScope::Unverified,
        })
    });
    let mut result = checks.next()?;
    for check in checks {
        result.access = match (result.access, check.access) {
            (Conclusion::Deny, _) | (_, Conclusion::Deny) => Conclusion::Deny,
            (Conclusion::Allow, Conclusion::Allow) => Conclusion::Allow,
            _ => Conclusion::Unknown,
        };
        result.safety = match (result.safety, check.safety) {
            (SafetyVerdict::Attack, _) | (_, SafetyVerdict::Attack) => SafetyVerdict::Attack,
            (SafetyVerdict::Benign, SafetyVerdict::Benign) => SafetyVerdict::Benign,
            _ => SafetyVerdict::Unknown,
        };
        result.scope = match (result.scope, check.scope) {
            (SafetyScope::Unverified, _) | (_, SafetyScope::Unverified) => SafetyScope::Unverified,
            (SafetyScope::Request, SafetyScope::Request) => SafetyScope::Request,
            _ => SafetyScope::Partial,
        };
    }
    if omitted {
        if result.access == Conclusion::Allow {
            result.access = Conclusion::Unknown;
        }
        if result.safety == SafetyVerdict::Benign {
            result.safety = SafetyVerdict::Unknown;
        }
        if result.scope == SafetyScope::Request {
            result.scope = SafetyScope::Partial;
        }
    }
    Some(result)
}
