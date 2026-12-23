//! The local checked mode must keep unknowns out of formal session learning.
use super::*;
use sha2::{Digest, Sha256};
use xshield_core::context::trace::{SafetyScope, SafetyVerdict, TraceAssessment};

const URL: &str = "http://127.0.0.1:7610/v1/systemone";

struct Checked {
    fake: FakeJev,
    case: &'static str,
    endpoint: &'static str,
    generation: AtomicUsize,
}

impl Checked {
    fn new(case: &'static str) -> Self {
        Self {
            fake: FakeJev::new(),
            case,
            endpoint: URL,
            generation: AtomicUsize::new(1),
        }
    }
}

#[async_trait]
impl JevPort for Checked {
    fn model(&self) -> String {
        assessment::MODEL.into()
    }

    fn route(&self) -> String {
        if self.case == "changed_on_merge" && self.fake.calls() > 0 {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        if self.case == "gateway" {
            "gateway"
        } else {
            "custom"
        }
        .into()
    }

    fn endpoint(&self) -> String {
        self.endpoint.into()
    }

    fn endpoint_host(&self) -> String {
        "127.0.0.1".into()
    }

    fn default_timeout(&self) -> Duration {
        crate::jev::TIMEOUT
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst) as u64
    }

    async fn ask(&self, _: Vec<u8>, _: Duration) -> Result<Vec<u8>, JevFailure> {
        panic!("the checked route requires a business call with a gateway id")
    }

    async fn ask_for(
        &self,
        body: Vec<u8>,
        timeout: Duration,
        id: &str,
    ) -> Result<Vec<u8>, JevFailure> {
        let digest = format!("{:x}", Sha256::digest(&body));
        let bytes = self.fake.ask(body, timeout).await?;
        let mut reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        reply["model"] = json!(self.model());
        let mut check = json!({
            "version":1, "request_id":id, "input_sha256":digest,
            "scope":"request", "choice":"BENIGN"
        });
        match self.case {
            "missing" => return Ok(reply.to_string().into_bytes()),
            "partial" => check["scope"] = json!("partial"),
            "partial_batch" if self.fake.calls() > 1 => check["scope"] = json!("partial"),
            "scope" => check["scope"] = json!("form"),
            "unknown" => check["choice"] = json!("UNKNOWN"),
            "negative" => check["choice"] = json!("ATTACK"),
            "old" => check["request_id"] = json!(RID),
            "other" => check["input_sha256"] = json!("0".repeat(64)),
            "newer" => check["version"] = json!(2),
            "extra" => check["memo"] = json!("unused"),
            "different_model" => reply["model"] = json!("other"),
            "tie" => {
                reply["answers"]["attack"]["probabilities"] =
                    json!({"BENIGN":0.5,"ATTACK":0.0,"UNKNOWN":0.5});
            }
            "switched" => {
                self.generation.fetch_add(1, Ordering::SeqCst);
            }
            "late" => tokio::time::sleep(timeout + Duration::from_millis(2)).await,
            "duplicate" => {
                return Ok(format!(
                    r#"{{"model":"{}","answers":{},"security":{},"security":{}}}"#,
                    self.model(),
                    reply["answers"],
                    check,
                    check
                )
                .into_bytes());
            }
            _ => {}
        }
        reply["security"] = check;
        Ok(reply.to_string().into_bytes())
    }
}

fn fixture(port: Checked) -> Judge<Checked> {
    Judge::new(ContextKey::new(vec![1; 32]), port)
}

fn desk(mode: &str) -> SiteSpec {
    SiteSpec::from_value(&json!({
        "name":"desk","hosts":["desk.test"],"origin":"http://o:1",
        "session":{"cookie":"SID"},"entries":["GET /login"],"mode":mode,
        "business_ai":{"on_unknown":"allow"},"on_jev_unavailable":"allow"
    }))
    .unwrap()
}

#[tokio::test]
async fn synchronous_positive_needs_two_bound_choices_even_if_site_opts_into_allow() {
    for case in [
        "ok",
        "missing",
        "partial",
        "scope",
        "unknown",
        "old",
        "other",
        "newer",
        "extra",
        "duplicate",
        "different_model",
        "tie",
    ] {
        let judge = fixture(Checked::new(case));
        let first = judge
            .judge(&desk("enforce"), &get("/login", None, None, 10))
            .await;
        let audit = first.record.trace.business_ai.unwrap();
        let check = audit.assessment.unwrap();
        assert_eq!(first.forward, case == "ok", "{case}: {audit:?}");
        assert_eq!(check.access, Conclusion::Allow);
        assert_eq!(audit.attempts, 1);
        assert_eq!(check.safety == SafetyVerdict::Benign, first.forward);
        assert_eq!(audit.model == Some(Conclusion::Allow), first.forward);
        if !first.forward {
            assert_eq!(audit.policy, "unknown_deny", "{case}");
            assert_eq!(audit.model, Some(Conclusion::Unknown));
        }
        assert_eq!(
            check.scope,
            match case {
                "ok" => SafetyScope::Request,
                "partial" => SafetyScope::Partial,
                _ => SafetyScope::Unverified,
            }
        );
        assert!(first.record.jev.unwrap().response.is_none());
    }
}

#[tokio::test]
async fn registered_form_credentials_stay_local_across_call_and_audit() {
    let spec = SiteSpec::from_value(&json!({
        "name":"desk","hosts":["desk.test"],"origin":"http://o:1",
        "session":{"cookie":"SID"},"entries":["POST /user/login"],"mode":"enforce",
        "business_ai":{"on_unknown":"deny"}
    }))
    .unwrap();
    let judge = fixture(Checked::new("ok"));
    let marker = "synthetic-form-value";
    let build = "form-abcdefghijklmnopqrstuvwxyz0123456789abcdefg";
    let form = format!(
        "name=reader&pass={marker}&form_build_id={build}&form_id=user_login_form&op=Log+in"
    );
    let request = RequestFacts {
        method: "POST",
        content_type: Some("application/x-www-form-urlencoded"),
        body: form.as_bytes(),
        ..get("/user/login", None, None, 10)
    };
    let result = judge.judge(&spec, &request).await;
    assert!(result.forward);
    assert!(crate::state::pass_field("body.PASS"));
    assert!(!crate::state::is_secret_name("body.passenger", &[]));
    let audit = serde_json::to_string(&result.record).unwrap();
    let calls = judge.jev.fake.sent.lock().unwrap();
    assert_eq!(calls.len(), 1);
    for text in [&calls[0], &audit] {
        assert!(!text.contains(marker));
        assert!(!text.contains(build));
    }
    let input: serde_json::Value = serde_json::from_str(&calls[0]).unwrap();
    assert_eq!(input["state"]["request"]["business_ai"]["action"], "entry");
}

#[tokio::test]
async fn refusal_survives_a_missing_or_conflicting_check() {
    for (case, access, attack, safety) in [
        ("missing", "DENY", "BENIGN", SafetyVerdict::Unknown),
        ("partial", "DENY", "UNKNOWN", SafetyVerdict::Unknown),
        ("negative", "ALLOW", "BENIGN", SafetyVerdict::Attack),
        ("missing", "UNKNOWN", "ATTACK", SafetyVerdict::Attack),
    ] {
        let port = Checked::new(case);
        port.fake.answer(access, attack);
        let result = fixture(port)
            .judge(&desk("enforce"), &get("/login", None, None, 10))
            .await;
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(result.record.decision_path, DecisionPath::JevDeny);
        assert_eq!(audit.model, Some(Conclusion::Deny));
        assert_eq!(audit.assessment.unwrap().safety, safety);
        assert!(!result.forward);
    }
}

#[tokio::test]
async fn a_limited_check_cannot_publish_a_login_even_in_observe_mode() {
    for case in ["ok", "missing", "partial", "switched", "changed_on_merge"] {
        let judge = fixture(Checked::new(case));
        let spec = desk("observe");
        let request = get("/login", None, None, 10);
        let first = judge.judge(&spec, &request).await;
        assert!(first.forward);
        assert_eq!(first.record.outcome == Outcome::Allowed, case == "ok");
        if case == "changed_on_merge" {
            let audit = first.record.trace.business_ai.as_ref().unwrap();
            assert_eq!(audit.failure.as_deref(), Some("JEV_CHANGED"));
            assert!(audit.assessment.is_none());
            assert!(first.record.jev.as_ref().unwrap().conclusion.is_none());
        }
        let learned = judge.observe_bound(
            &spec,
            &Observation {
                request_id: request.request_id,
                path: request.path,
                client: request.client,
                credential: None,
                issued_credential: Some("desk-session"),
                body: b"",
                status: 302,
                would_block: first.record.outcome == Outcome::WouldBlock,
                skip_learning: first.skip_learning,
                ..list_response("", 11)
            },
            None,
            false,
            first.bound,
        );
        assert_eq!(learned.entry_passed, case == "ok", "{case}");
        let second = judge
            .judge(
                &spec,
                &RequestFacts {
                    request_id: "req_00000000000000000000000000000003",
                    ..get("/orders", None, Some("desk-session"), 20)
                },
            )
            .await;
        assert_eq!(
            second.record.context == Some(ContextKind::Session),
            case == "ok",
            "{case}"
        );
        assert_eq!(
            second.record.decision_path == DecisionPath::NoSession,
            case != "ok"
        );
    }
}

#[tokio::test]
async fn invalid_checked_routes_never_receive_a_call() {
    for (case, url) in [
        ("gateway", URL),
        ("ok", "http://service.test:7610/v1/systemone"),
        ("ok", "http://127.0.0.1:7610/judge"),
        ("ok", "http://127.0.0.1:7610/v1/systemone?arg=1"),
        ("ok", "http://127.0.0.1:0/v1/systemone"),
    ] {
        let mut port = Checked::new(case);
        port.endpoint = url;
        let judge = fixture(port);
        let result = judge
            .judge(&desk("enforce"), &get("/login", None, None, 10))
            .await;
        assert!(!result.forward);
        assert_eq!(judge.jev.fake.calls(), 0);
        let audit = result.record.trace.business_ai.unwrap();
        assert!(audit.assessment.is_none());
        assert_eq!(audit.policy, "unavailable_deny");
    }
}

#[tokio::test]
async fn late_or_superseded_results_and_transport_failures_are_unavailable() {
    for case in ["switched", "late", "transport"] {
        let port = Checked::new(case);
        if case == "transport" {
            port.fake.fail(JevFailure::Transport);
        }
        let judge = fixture(port);
        let template = JevRecord {
            model: assessment::MODEL.into(),
            route: "custom".into(),
            ..JevRecord::default()
        };
        let scope = CallScope::new(&template, Duration::from_millis(5), Some(RID), 1);
        let reply = judge.transmit_batch(b"{}", &scope).await;
        assert!(matches!(
            (case, reply),
            ("switched", Err(JevFailure::NotConfigured))
                | ("late", Err(JevFailure::Timeout))
                | ("transport", Err(JevFailure::Transport))
        ));
    }
}

#[tokio::test]
async fn every_batch_needs_a_matching_receipt_and_async_jobs_never_publish_one() {
    let spec = desk("enforce");
    let seed = fixture(Checked::new("ok"))
        .judge(&spec, &get("/login", None, None, 10))
        .await;
    let state = seed.record.jev.unwrap().state.unwrap();
    for (case, mode) in [
        ("partial_batch", "sync"),
        ("omitted", "sync"),
        ("ok", "sync"),
        ("ok", "async"),
    ] {
        let judge = fixture(Checked::new(case));
        let template = JevRecord {
            model: assessment::MODEL.into(),
            route: "custom".into(),
            ..JevRecord::default()
        };
        let scope = CallScope::new(&template, crate::jev::TIMEOUT, Some(RID), 1);
        let batched = Batched {
            states: vec![(state.clone(), 0), (format!(" {state}"), 0)],
            left_out: u32::from(case == "omitted"),
        };
        let mut audit = TraceBusinessAi {
            mode: mode.into(),
            action: "entry".into(),
            ..TraceBusinessAi::default()
        };
        let (verdict, row) = judge.call_batches(&scope, batched, Some(&mut audit)).await;
        assert_eq!(audit.finished_batches, 2);
        assert_eq!(audit.model, row.conclusion);
        assert_eq!(matches!(verdict, Verdict::Safe(_)), case == "ok");
        assert_eq!(audit.partial, case == "omitted");
        assert_eq!(
            row.conclusion,
            Some(if case == "ok" {
                Conclusion::Allow
            } else {
                Conclusion::Unknown
            })
        );
        if mode == "async" {
            assert!(audit.assessment.is_none());
        } else {
            let wanted = if case == "ok" {
                (SafetyVerdict::Benign, SafetyScope::Request)
            } else {
                (SafetyVerdict::Unknown, SafetyScope::Partial)
            };
            assert_eq!(
                audit.assessment,
                Some(TraceAssessment {
                    access: if case == "omitted" {
                        Conclusion::Unknown
                    } else {
                        Conclusion::Allow
                    },
                    safety: wanted.0,
                    scope: wanted.1
                })
            );
        }
    }
}
