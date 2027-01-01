use super::*;
use xshield_core::context::business::PageItem;

const SHELL: &str = "req_00000000000000000000000000000020";
const A: &str = "req_00000000000000000000000000000031";
const B: &str = "req_00000000000000000000000000000032";
const C: &str = "req_00000000000000000000000000000033";
const D: &str = "req_00000000000000000000000000000034";

fn policy(unknown: &str, unavailable: &str) -> SiteSpec {
    SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","GET /","GET /orders"], "bypass":["/app.css"], "mode":"enforce",
        "business_ai":{"on_unknown":unknown}, "on_jev_unavailable":unavailable
    }))
    .unwrap()
}

fn read<'a>(id: &'a str, path: &'a str, time: u64) -> RequestFacts<'a> {
    RequestFacts {
        request_id: id,
        ..get(path, None, Some("desk-session"), time)
    }
}

fn save<'a>(id: &'a str, body: &'a [u8]) -> RequestFacts<'a> {
    RequestFacts {
        method: "POST",
        body,
        content_type: Some("application/json"),
        ..read(id, "/save", 150)
    }
}

const EDIT: &[u8] = br#"{"id":1001,"action":"edit","title":"new"}"#;
const OTHER: &[u8] = br#"{"id":1002,"action":"edit","title":"new"}"#;

// Exercise the real state builder, receipt verifier and policy. The port
// sees only the same serialized bytes as a business provider.
struct FormReader {
    fake: FakeJev,
    case: &'static str,
    generation: AtomicUsize,
}

#[async_trait]
impl JevPort for FormReader {
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst) as u64
    }

    fn model(&self) -> String {
        if self.case.starts_with("ordinary") {
            self.fake.model()
        } else {
            assessment::MODEL.into()
        }
    }

    fn route(&self) -> String {
        "custom".into()
    }

    fn endpoint(&self) -> String {
        "http://127.0.0.1:7610/v1/systemone".into()
    }

    fn endpoint_host(&self) -> String {
        "127.0.0.1".into()
    }

    fn default_timeout(&self) -> Duration {
        self.fake.default_timeout()
    }

    async fn ask(&self, body: Vec<u8>, timeout: Duration) -> Result<Vec<u8>, JevFailure> {
        self.fake.ask(body, timeout).await
    }

    async fn ask_for(
        &self,
        body: Vec<u8>,
        timeout: Duration,
        id: &str,
    ) -> Result<Vec<u8>, JevFailure> {
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let input = &sent["state"]["request"]["business_ai"];
        let digest = evidence_digest(&body);
        let reply = self.ask(body, timeout).await?;
        let mut data: serde_json::Value = serde_json::from_slice(&reply).unwrap();
        data["model"] = json!(self.model());
        data["security"] = json!({"version":1, "request_id":id, "input_sha256":digest,
            "scope":"request", "choice":"BENIGN"});
        if self.case == "partial_style" {
            data["security"]["scope"] = json!("partial");
        }
        if input.get("selected_state").is_some() {
            let target = &input["targets"][0];
            let result = json!({"version":1,"action":"edit","fields":input["fields"],
                "selected_state": input["selected_state"], "incomplete":false,"reason":"origin_allow",
                "targets":[{"object":target["object"],"source":target["source"],
                    "choice":"ALLOW","reason":"origin_allow"}]});
            if self.case != "choices" && self.case != "ordinary_choices" {
                data["answers"]["business_ai"] = result;
            }
            match self.case {
                "missing" => data["security"] = json!(null),
                "partial" => data["security"]["scope"] = json!("partial"),
                "wrong_batch" => data["security"]["input_sha256"] = json!("0".repeat(64)),
                "different" => data["answers"]["business_ai"]["selected_state"] = json!("draft"),
                "ordinary_error" | "bad_protocol" => return Ok(b"{}".to_vec()),
                "negative" => data["security"]["choice"] = json!("ATTACK"),
                "denied" => data["answers"]["business_ai"]["targets"][0]["choice"] = json!("DENY"),
                _ => {}
            }
        }
        Ok(serde_json::to_vec(&data).unwrap())
    }
}

mod dir_pair;
mod pairs;
mod radio;
mod styles;
mod typed;

const EDITOR: &str = "/orders/1001/edit";

fn submit_editor(body: &[u8]) -> RequestFacts<'_> {
    RequestFacts {
        path: EDITOR,
        content_type: Some("application/x-www-form-urlencoded"),
        ..save(C, body)
    }
}

fn form_body(state: &str) -> String {
    format!(
        "csrf_token=example-form-only&title%5B0%5D%5Bvalue%5D=privateEditText&\
         moderation_state%5B0%5D%5Bstate%5D={state}&revision_log%5B0%5D%5Bvalue%5D=&op=Save"
    )
}

async fn open_editor(case: &'static str, site: &SiteSpec) -> Judge<FormReader> {
    let judge = Judge::new(
        ContextKey::new(vec![1; 32]),
        FormReader {
            fake: FakeJev::new(),
            case,
            generation: AtomicUsize::new(1),
        },
    );
    judge.observe(
        site,
        &Observation {
            path: "/login",
            body: b"{}",
            ..list_response("desk-session", 0)
        },
    );
    read_editor(&judge, site, A, B, 100).await;
    judge
}

async fn read_editor(
    judge: &Judge<FormReader>,
    site: &SiteSpec,
    list_id: &str,
    editor_id: &str,
    start: u64,
) {
    let html = br#"<form method="post" action="/orders/1001/edit">
        <input type="hidden" name="csrf_token" value="example-form-only">
        <input name="title[0][value]">
        <select name="moderation_state[0][state]"><option value="draft">Draft</option>
        <option value="review">In review</option><option value="published">Published</option></select>
        <textarea name="revision_log[0][value]"></textarea>
        <input type="submit" name="op" value="Save"></form>"#;
    for (id, path, at, media, body) in [
        (
            list_id,
            "/orders",
            start,
            "text/html",
            br#"<a href="/orders/1001/edit">Edit</a>"#.as_slice(),
        ),
        (editor_id, EDITOR, start + 20, "text/html", html.as_slice()),
    ] {
        let decision = judge.judge(site, &read(id, path, at)).await;
        assert_eq!(decision.record.outcome, Outcome::Allowed);
        judge.observe_bound(
            site,
            &Observation {
                request_id: id,
                path,
                content_type: Some(media),
                body,
                sent: &decision.sent,
                typed: &decision.typed,
                echo: &decision.echo,
                ..list_response("desk-session", at + 1)
            },
            None,
            false,
            decision.bound,
        );
    }
}

#[tokio::test]
async fn native_edits_bind_each_destination_without_publishing_form_values() {
    let site = policy("deny", "deny");
    for state in ["draft", "review", "published"] {
        let judge = open_editor("ok", &site).await;
        let body = form_body(state);
        let result = judge.judge(&site, &submit_editor(body.as_bytes())).await;
        let sent = judge.jev.fake.sent();
        let post: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
        let input = &post["state"]["request"]["business_ai"];
        assert_eq!(input["selected_state"], state);
        assert_eq!(input["action"], "edit");
        assert!(input.get("declared_operation").is_none());
        assert_eq!(input["hook"], "missing");
        assert_eq!(
            input["fields"],
            json!([
                "title[0][value]",
                "moderation_state[0][state]",
                "revision_log[0][value]"
            ])
        );
        assert_eq!(input["targets"].as_array().unwrap().len(), 1);
        assert_eq!(input["targets"][0]["source"], B);
        assert_eq!(input["targets"][0]["page"], "missing");
        assert_eq!(input["targets"][0]["origin"], "allow");
        assert!(result.forward);
        assert_eq!(result.record.outcome, Outcome::Allowed);
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert!(audit.references_supported && audit.references_complete);
        assert_eq!(audit.reason.as_deref(), Some("origin_allow"));
        assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
        let record = serde_json::to_string(&result.record).unwrap();
        for marker in [
            "example-form-only",
            "privateEditText",
            "desk-session",
            "Save",
        ] {
            assert!(!record.contains(marker) && !sent.iter().any(|body| body.contains(marker)));
        }
    }
}

#[tokio::test]
async fn a_site_revision_requires_a_new_login_and_fresh_editor_evidence() {
    let site = policy("allow", "allow").with_policy_version(1);
    let judge = open_editor("ok", &site).await;
    let next = site.with_policy_version(2);
    let body = form_body("review");
    let save = submit_editor(body.as_bytes());
    let expired = judge.judge(&next, &save).await;
    assert!(!expired.forward);
    assert_eq!(expired.record.decision_path, DecisionPath::NoSession);
    assert_eq!(
        expired.record.trace.business_ai.unwrap().policy,
        "expired_session"
    );

    // Re-establishing the same login under the new release cannot restore
    // the old list's grant or the form it issued.
    judge.observe(
        &next,
        &Observation {
            request_id: D,
            path: "/login",
            body: b"{}",
            ..list_response("desk-session", 160)
        },
    );
    let old_form = RequestFacts {
        request_id: "req_00000000000000000000000000000035",
        now_ms: 170,
        ..save
    };
    let result = judge.judge(&next, &old_form).await;
    assert_eq!(result.record.context, Some(ContextKind::Session));
    assert!(!result.forward);
    let audit = result.record.trace.business_ai.unwrap();
    assert_eq!(audit.policy, "unknown_deny");
    assert_eq!(audit.model, Some(Conclusion::Unknown));
    assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
    assert!(audit.partial && !audit.references_complete);
    assert!(!audit.targets.is_empty());
    assert!(audit.targets.iter().all(|target| target.source.is_none()));
    let state: serde_json::Value =
        serde_json::from_str(&result.record.jev.unwrap().state.unwrap()).unwrap();
    let input = &state["request"]["business_ai"];
    assert_eq!(input["incomplete"], true);
    assert!(input.get("selected_state").is_none());

    assert_fresh_editor_save(&judge, &next, body.as_bytes()).await;
}

#[tokio::test]
async fn changing_model_generation_while_saving_discards_the_checked_reply() {
    let site = policy("allow", "allow");
    let judge = open_editor("ok", &site).await;
    let body = form_body("published");
    let save = submit_editor(body.as_bytes());
    // FakeJev yields after recording the POST and before returning its reply.
    let (result, ()) = tokio::join!(biased; judge.judge(&site, &save), async {
        assert_eq!(judge.jev.fake.in_flight.load(Ordering::SeqCst), 1);
        let sent = judge.jev.fake.sent();
        let post: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
        let input = &post["state"]["request"]["business_ai"];
        assert_eq!(input["selected_state"], "published");
        assert_eq!(input["targets"][0]["source"], B);
        judge.jev.generation.fetch_add(1, Ordering::SeqCst);
    });
    assert!(!result.forward);
    assert_eq!(result.record.outcome, Outcome::Blocked);
    assert_eq!(result.record.decision_path, DecisionPath::JevUnavailable);
    let audit = result.record.trace.business_ai.unwrap();
    assert_eq!(audit.policy, "unavailable_deny");
    assert_eq!(audit.failure.as_deref(), Some("JEV_NOT_CONFIGURED"));
    assert_eq!((audit.started_batches, audit.finished_batches), (1, 0));
    assert!(audit.model.is_none() && audit.assessment.is_none());
    assert!(!audit.references_complete);

    assert_fresh_editor_save(&judge, &site, body.as_bytes()).await;
}

async fn assert_fresh_editor_save(judge: &Judge<FormReader>, site: &SiteSpec, body: &[u8]) {
    let list = "req_00000000000000000000000000000036";
    let editor = "req_00000000000000000000000000000037";
    read_editor(judge, site, list, editor, 200).await;
    let save = RequestFacts {
        request_id: "req_00000000000000000000000000000038",
        now_ms: 250,
        ..submit_editor(body)
    };
    let result = judge.judge(site, &save).await;
    assert!(result.forward);
    assert_eq!(result.record.outcome, Outcome::Allowed);
    let audit = result.record.trace.business_ai.unwrap();
    assert!(audit.references_complete);
    assert_eq!(audit.targets.len(), 1);
    assert_eq!(audit.targets[0].source.as_deref(), Some(editor));
    assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
}

#[tokio::test]
async fn refreshing_the_editor_during_a_checked_call_invalidates_the_binding() {
    let site = policy("allow", "allow");
    let judge = open_editor("ok", &site).await;
    let body = form_body("published");
    let save = submit_editor(body.as_bytes());
    let refresh = read(D, EDITOR, 151);
    // FakeJev yields after receiving each POST. The refresh replaces the
    // lease before the first reply is merged, with both answers still valid.
    let (result, _) = tokio::join!(biased; judge.judge(&site, &save), judge.judge(&site, &refresh));
    let audit = result.record.trace.business_ai.unwrap();
    assert!(audit.references_complete);
    assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
    assert_eq!(audit.policy, "stale_evidence");
    assert!(!result.forward);
}

#[tokio::test]
async fn a_pending_editor_refresh_keeps_an_old_save_incomplete() {
    let site = policy("allow", "allow");
    for case in ["ok", "ordinary"] {
        let judge = open_editor(case, &site).await;
        let refresh = read(C, EDITOR, 145);
        assert!(judge.judge(&site, &refresh).await.forward);
        let body = form_body("draft");
        let req = RequestFacts {
            request_id: D,
            ..submit_editor(body.as_bytes())
        };
        let result = judge.judge(&site, &req).await;
        let replay = judge.jev.fake.sent();
        let sent: serde_json::Value = serde_json::from_str(replay.last().unwrap()).unwrap();
        let input = &sent["state"]["request"]["business_ai"];
        assert_eq!(input["incomplete"], true);
        assert!(input.get("selected_state").is_none());
        let audit = result.record.trace.business_ai.unwrap();
        assert!(!result.forward, "{case} {}", audit.policy);
    }
}

#[tokio::test]
async fn long_article_edits_keep_their_normal_path_and_check_a_trailing_state() {
    let site = policy("deny", "deny");
    let article = format!("body={}", "x".repeat(64 * 1024 - 5));
    for (suffix, expected) in [("", true), ("x", true), ("x&state=published", false)] {
        let judge = Judge::new(ContextKey::new(vec![1; 32]), FakeJev::new());
        source(&judge, &site, br#"[{"order_id":1001,"canEdit":true}]"#).await;
        let body = format!("{article}{suffix}");
        let result = judge.judge(&site, &submit_editor(body.as_bytes())).await;
        assert_eq!(result.forward, expected, "{suffix}");
        let sent = judge.jev.sent();
        let post: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
        let input = &post["state"]["request"]["business_ai"];
        assert_eq!(input["incomplete"], !expected);
        assert!(input.get("selected_state").is_none());
    }
}

#[tokio::test]
async fn selected_state_needs_a_checked_edit_even_when_both_site_exceptions_allow() {
    let site = policy("allow", "allow");
    let body = form_body("review");
    let req = submit_editor(body.as_bytes());
    for case in [
        "missing",
        "partial",
        "wrong_batch",
        "different",
        "choices",
        "denied",
        "access_unknown",
        "negative",
        "bad_protocol",
        "ordinary",
        "ordinary_choices",
        "ordinary_error",
        "ordinary_timeout",
        "unverified",
    ] {
        let judge = open_editor(case, &site).await;
        match case {
            "access_unknown" => judge.jev.fake.answer("UNKNOWN", "BENIGN"),
            "ordinary_timeout" => judge.jev.fake.fail(JevFailure::Timeout),
            _ => {}
        }
        let check = (case == "unverified").then_some(SafetyVerdict::Unknown);
        let result = judge
            .judge_with_inspection(&site, &req, None, None, "missing", check)
            .await;
        let sent = judge.jev.fake.sent();
        let post: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
        let input = &post["state"]["request"]["business_ai"];
        assert_eq!(input["selected_state"], "review", "{case}");
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert!(!result.forward, "{case}: {audit:?}");
        assert_eq!(result.record.outcome, Outcome::Blocked, "{case}");
        match case {
            "denied" | "negative" => assert_eq!(result.record.decision_path, DecisionPath::JevDeny),
            "different" | "choices" | "access_unknown" => {
                assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Benign);
                assert_eq!(audit.model, Some(Conclusion::Unknown));
                assert!(!audit.references_complete);
            }
            "missing" | "partial" | "wrong_batch" | "unverified" => {
                assert_eq!(audit.assessment.unwrap().safety, SafetyVerdict::Unknown);
                assert_eq!(audit.model, Some(Conclusion::Unknown));
            }
            _ => assert!(audit.assessment.is_none(), "{case}"),
        }
    }
}

async fn source(judge: &Judge<FakeJev>, site: &SiteSpec, data: &[u8]) {
    confirm(judge, site, "desk-session");
    let req = read(A, "/orders", 100);
    let decision = judge.judge(site, &req).await;
    assert!(decision.forward, "{:?}", decision.record.trace.business_ai);
    judge.observe_bound(
        site,
        &Observation {
            request_id: A,
            path: req.path,
            body: data,
            ..list_response("desk-session", 101)
        },
        None,
        false,
        decision.bound,
    );
}

#[tokio::test]
async fn sign_off_needs_both_a_prior_approval_and_a_matching_origin_receipt() {
    let approved = br#"{"order_id":1001,"status":"approved"}"#.as_slice();
    for (path, receipt, keep) in [
        ("/desk/sign-off", approved, true),
        (
            "/desk/sign-off",
            br#"{"order_id":1002,"status":"approved"}"#,
            false,
        ),
        (
            "/desk/sign-off",
            br#"{"order_id":1001,"status":"queued"}"#,
            false,
        ),
        (
            "/desk/sign-off",
            br#"{"order_id":1001,"status":"signed","signedOut":true}"#,
            false,
        ),
        ("/desk/sign-off", b"{}", false),
        ("/desk/sign-out", approved, false),
    ] {
        let model = FakeJev::new();
        let judge = judge(&model);
        let site = policy("deny", "deny");
        source(
            &judge,
            &site,
            br#"[{"order_id":1001,"canApprove":true,"canEdit":true}]"#,
        )
        .await;
        let request = RequestFacts {
            path,
            ..save(B, br#"{"order_id":1001,"action":"approve"}"#)
        };
        let decision = judge.judge(&site, &request).await;
        // `approve` beside `/sign-out` does not say which of them happens.
        if path == "/desk/sign-out" {
            assert!(!decision.forward, "{path}");
            continue;
        }
        assert!(decision.forward, "{}", path);
        judge.observe_bound(
            &site,
            &Observation {
                request_id: B,
                method: "POST",
                path,
                body: receipt,
                ..list_response("desk-session", 151)
            },
            None,
            false,
            decision.bound,
        );
        let next = judge.judge(&site, &save(C, EDIT)).await;
        assert_eq!(
            next.forward,
            keep,
            "{path} {:?}",
            std::str::from_utf8(receipt)
        );
        if !keep {
            assert_eq!(next.refuse_status, 401);
        }
    }
}

#[tokio::test]
async fn every_copy_calls_jev_and_late_allow_cannot_reopen_a_prohibition() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    source(
        &judge,
        &site,
        br#"[{"id":1001,"canEdit":true},{"id":1002,"canEdit":false}]"#,
    )
    .await;
    for id in [B, C] {
        let result = judge.judge(&site, &save(id, EDIT)).await;
        assert!(result.forward, "{:?}", result.record.trace.business_ai);
        assert_eq!(result.record.decision_path, DecisionPath::JevAllow);
        assert_eq!(
            result.record.jev.as_ref().unwrap().prompt,
            judge.business_prompt().id()
        );
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert_eq!(audit.attempts, 1);
        assert_eq!(
            (audit.batches, audit.started_batches, audit.finished_batches),
            (1, 1, 1)
        );
        assert_eq!(audit.targets[0].source.as_deref(), Some(A));
        assert!(!audit.references_supported && audit.reason.is_none());
    }
    let refused = judge.judge(&site, &save(D, OTHER)).await;
    assert!(!refused.forward);
    assert_eq!(refused.refuse_status, 403);
    assert_eq!(model.calls(), 3);
    let result = judge
        .analyze_rejection(*refused.analysis.unwrap(), |progress| {
            assert_eq!(progress.business_ai.status, "started");
            assert_eq!(progress.business_ai.attempts, 1);
        })
        .await;
    assert_eq!(result.request_id, D);
    assert_eq!(result.business_ai.model, Some(Conclusion::Allow));
    assert_eq!(model.calls(), 4);
    let again = judge
        .judge(&site, &save("req_00000000000000000000000000000035", OTHER))
        .await;
    assert!(!again.forward && again.analysis.is_some());
    assert_eq!(model.calls(), 4);
    assert!(model.sent().iter().all(|s| !s.contains("desk-session")));
}

#[tokio::test]
async fn model_allow_is_scoped_to_the_presented_action_on_the_same_row() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    confirm(&judge, &site, "desk-session");
    let html = judge.judge(&site, &read(SHELL, "/", 90)).await;
    assert!(html.forward);
    judge.observe_bound(
        &site,
        &Observation {
            path: "/",
            request_id: SHELL,
            content_type: Some("text/html"),
            body: b"<html><body><main></main></body></html>",
            ..list_response("desk-session", 91)
        },
        None,
        false,
        html.bound,
    );
    let mut page = PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        page: SHELL.into(),
        seq: 1,
        prefetch: false,
        items: vec![],
    };
    let list = judge
        .judge_with_page(&site, &read(A, "/orders", 100), None, Some(&page), "valid")
        .await;
    assert!(list.forward);
    judge.observe_bound(
        &site,
        &Observation {
            path: "/orders",
            request_id: A,
            body: br#"[{"id":1001},{"id":1002}]"#,
            ..list_response("desk-session", 101)
        },
        None,
        false,
        list.bound,
    );
    page = PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        seq: 2,
        page: SHELL.to_string(),
        prefetch: false,
        items: vec![PageItem {
            tamper: None,
            clicked: false,
            source: A.into(),
            object: "1001".into(),
            action: "edit".into(),
            state: "enabled".into(),
            selection: None,
        }],
    };
    let a = judge
        .judge_with_page(&site, &save(B, EDIT), None, Some(&page), "valid")
        .await;
    let b = judge.judge(&site, &save(C, OTHER)).await;
    assert!(a.forward, "{:?}", a.record.trace.business_ai);
    assert!(!b.forward);
    assert_eq!(
        b.record.trace.business_ai.unwrap().policy,
        "missing_evidence"
    );
    assert_eq!(model.calls(), 4);
}

#[tokio::test]
async fn session_retired_while_waiting_for_jev_invalidates_a_positive_reply() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "allow");
    source(&judge, &site, br#"[{"id":1001,"canEdit":true}]"#).await;
    let edit = save(B, EDIT);
    let (decision, ()) = tokio::join!(judge.judge(&site, &edit), async {
        while model.calls() < 2 {
            tokio::task::yield_now().await;
        }
        judge.revoke_credential(&site, edit.credential, 151);
    });
    assert!(!decision.forward);
    let audit = decision.record.trace.business_ai.unwrap();
    assert_eq!(audit.model, Some(Conclusion::Allow));
    assert_eq!(audit.policy, "stale_evidence");
    let expired = judge.judge(&site, &save(C, EDIT)).await;
    assert_eq!(expired.refuse_status, 401);
    assert!(expired.analysis.is_some());
}

#[tokio::test]
async fn unknown_and_transport_failure_are_different_site_exceptions() {
    for (unknown, unavailable, expect_unknown) in
        [("allow", "deny", true), ("deny", "allow", false)]
    {
        let model = FakeJev::new();
        let judge = judge(&model);
        let site = policy(unknown, unavailable);
        model.answer("UNKNOWN", "BENIGN");
        let req = get("/login", None, None, 10);
        let result = judge.judge(&site, &req).await;
        assert_eq!(result.forward, expect_unknown);
        assert_eq!(
            result.record.trace.business_ai.unwrap().model,
            Some(Conclusion::Unknown)
        );
        model.fail(JevFailure::Timeout);
        let fault = judge.judge(&site, &req).await;
        assert_eq!(fault.forward, !expect_unknown);
        let audit = fault.record.trace.business_ai.unwrap();
        assert!(audit.model.is_none());
        assert_eq!(audit.attempts, 2);
        assert_eq!(
            (audit.batches, audit.started_batches, audit.finished_batches),
            (1, 1, 0)
        );
        assert_eq!(audit.status, "failed");
        model.answer("DENY", "BENIGN");
        assert!(!judge.judge(&site, &req).await.forward);
    }
}

#[tokio::test]
async fn an_explicit_public_resource_does_not_exempt_a_query_or_login() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    let css = judge.judge(&site, &get("/app.css", None, None, 10)).await;
    assert!(css.forward);
    assert_eq!(css.record.trace.business_ai.unwrap().mode, "static");
    assert_eq!(model.calls(), 0);
    let data = judge
        .judge(&site, &get("/app.css", Some("id=42"), None, 11))
        .await;
    assert_eq!(data.refuse_status, 401);
    assert!(data.analysis.is_some());
    let login = judge.judge(&site, &get("/login", None, None, 12)).await;
    assert!(login.forward);
    assert_eq!(model.calls(), 1);
}

#[tokio::test]
async fn business_decisions_retain_bindings_without_submitted_text_or_ids() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    source(&judge, &site, br#"[{"id":82591037,"canEdit":true}]"#).await;
    let request = RequestFacts {
        path: "/orders/82591037",
        method: "PATCH",
        query: Some("note=privateQueryLabel"),
        ..save(
            B,
            br#"{"title":"privateContentLabel","secret":"secretContentLabel"}"#,
        )
    };
    let result = judge.judge(&site, &request).await;
    assert!(result.forward);
    let row = serde_json::to_string(&result.record).unwrap();
    assert_eq!(result.record.path, "/orders/{id}");
    let audit = result.record.trace.business_ai.unwrap();
    assert_eq!(audit.targets[0].source.as_deref(), Some(A));
    assert_eq!(audit.action, "edit");
    let wire = model.sent().join(" ");
    assert!(wire.contains("title"));
    for marker in [
        "82591037",
        "privateContentLabel",
        "secretContentLabel",
        "privateQueryLabel",
        "desk-session",
    ] {
        assert!(!row.contains(marker), "audit disclosed {marker}");
        assert!(!wire.contains(marker), "model disclosed {marker}");
    }
}

#[tokio::test]
async fn unread_body_inference_receives_only_a_partial_envelope() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    let request = RequestFacts {
        body_over_limit: true,
        ..save(A, br#"{"title":"unreadContentLabel"}"#)
    };
    let mut row = refused_row(Some(&site), &request, DecisionPath::BodyNotInspectable, 413);
    let job = judge.defer_unread(&site, &request, &mut row).unwrap();
    assert_eq!(model.calls(), 0);
    let update = judge.analyze_rejection(job, |_| {}).await;
    assert!(update.business_ai.partial);
    assert_eq!(update.business_ai.policy, "body_not_inspectable");
    assert_eq!(update.business_ai.attempts, 1);
    assert_eq!(row.status, Some(413));
    let wire = model.sent().join(" ");
    assert!(!wire.contains("unreadContentLabel") && !wire.contains("desk-session"));
    assert!(wire.contains("unread"));
}

#[tokio::test]
async fn async_refusals_and_inline_checks_share_the_allowance_after_rotation() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","GET /orders"], "mode":"enforce", "business_ai":{},
        "advanced":{"session_calls_per_minute":2}
    }))
    .unwrap();
    source(&judge, &site, br#"[{"id":1002,"canEdit":false}]"#).await;
    judge.observe(&site, &reissue("desk-session", NEW, "/api/ping", 200));
    let request = RequestFacts {
        credential: Some(NEW),
        now_ms: 3_000,
        ..save(B, OTHER)
    };
    let refused = judge.judge(&site, &request).await;
    assert_eq!(refused.refuse_status, 403);
    let update = judge
        .analyze_rejection(*refused.analysis.unwrap(), |_| {})
        .await;
    assert_eq!(update.business_ai.started_batches, 1);
    let over = judge.judge(&site, &read(C, "/orders", 4_000)).await;
    assert_eq!(over.refuse_status, 429);
    assert_eq!(model.calls(), 2);
}

#[tokio::test]
async fn unfamiliar_operations_need_the_exact_structural_offer_for_every_row() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("deny", "deny");
    source(
        &judge,
        &site,
        br#"[{"id":1001,"canArchive":true},{"id":1002,"canArchive":false}]"#,
    )
    .await;
    let valid = judge
        .judge(&site, &save(B, br#"{"id":1001,"action":"archive"}"#))
        .await;
    assert!(valid.forward, "{:?}", valid.record.trace.business_ai);
    assert_eq!(valid.record.decision_path, DecisionPath::JevAllow);
    let raw = valid.record.jev.unwrap().state.unwrap();
    let state: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let op = &state["request"]["business_ai"];
    assert_eq!(op["action"], "declared");
    assert_eq!(op["declared_operation"], "archive");
    assert_eq!(op["targets"][0]["source"], A);
    let mixed = judge
        .judge(
            &site,
            &save(C, br#"{"ids":[1001,1002],"action":"archive"}"#),
        )
        .await;
    assert!(!mixed.forward && mixed.analysis.is_some());
    assert_eq!(model.calls(), 2);
    let unmatched = judge
        .judge(&site, &save(D, br#"{"id":1001,"action":"privatekeyword"}"#))
        .await;
    assert!(!unmatched.forward);
    assert_eq!(
        unmatched.record.trace.business_ai.unwrap().model,
        Some(Conclusion::Unknown)
    );
    assert!(
        !model
            .sent()
            .iter()
            .any(|body| body.contains("privatekeyword"))
    );
}

#[tokio::test]
async fn a_resolved_rpc_selector_still_checks_the_advertised_operation() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","GET /orders"], "mode":"enforce", "business_ai":{},
        "routes":[{"path":"/save","name_from":[["body.action"]]}]
    }))
    .unwrap();
    source(&judge, &site, br#"[{"id":1001,"canArchive":true}]"#).await;
    let mut req = save(B, br#"{"id":1001,"action":"archive"}"#);
    let route = site.resolve(&xshield_core::context::RequestView {
        path: req.path,
        query: None,
        headers: &[],
        body: xshield_core::context::Body::Read {
            content_type: req.content_type,
            bytes: req.body,
        },
    });
    assert_eq!(route.kind(), "archive");
    req.route = Some(&route);
    let result = judge.judge(&site, &req).await;
    assert!(result.forward, "{:?}", result.record.trace.business_ai);
    assert_eq!(result.record.trace.business_ai.unwrap().action, "declared");
}

#[tokio::test]
async fn a_redirect_proves_its_page_and_an_exception_proves_nothing() {
    for (unknown, answer, location, path, allowed) in [
        ("deny", "ALLOW", Some("/orders/77"), "/orders/77", true),
        ("deny", "ALLOW", Some("/orders/77"), "/orders/78", false),
        ("deny", "ALLOW", None, "/orders/77", false),
        // The model abstains, and the site lets such requests pass.
        ("allow", "UNKNOWN", Some("/orders/77"), "/orders/77", true),
        ("allow", "UNKNOWN", Some("/orders/77"), "/orders/78", false),
        ("deny", "UNKNOWN", Some("/orders/77"), "/orders/77", false),
    ] {
        let site = policy(unknown, "deny");
        let judge = open_editor("ordinary", &site).await;
        let mut create = save(C, br#"{"title":"new"}"#);
        create.path = "/orders/new";
        let made = judge.judge(&site, &create).await;
        assert!(made.forward, "{:?}", made.record.trace.business_ai);
        judge.observe_bound(
            &site,
            &Observation {
                request_id: C,
                method: "POST",
                path: "/orders/new",
                status: 303,
                location,
                body: b"",
                sent: &made.sent,
                typed: &made.typed,
                echo: &made.echo,
                // Laravel sets its cookie again on every answer.
                issued_credential: (unknown == "deny").then_some("desk-session"),
                ..list_response("desk-session", 151)
            },
            None,
            false,
            made.bound,
        );
        judge.jev.fake.answer(answer, "BENIGN");
        let next = judge.judge(&site, &read(D, path, 160)).await;
        assert_eq!(next.forward, allowed, "{unknown} {answer} {path}");
    }
}

#[tokio::test]
async fn a_form_may_name_its_method_where_no_rule_depends_on_it() {
    let page = br#"<html><tr data-id="1001"><a href="/orders/1001/edit">Edit</a></tr></html>"#;
    for (path, body, allowed) in [
        ("/orders/1001", "_method=PATCH&title=x", true),
        // Nothing gave the right to delete.
        ("/orders/1001", "_method=DELETE&title=x", false),
        ("/orders/1002", "_method=PATCH&title=x", false),
        ("/orders/1001", "_method=PATCH&_method=DELETE", false),
        ("/orders/1001", "_method=GET&title=x", false),
        ("/orders/1001?_method=PATCH", "title=x", false),
    ] {
        let site = policy("deny", "deny");
        let judge = open_editor("ordinary", &site).await;
        let shown = judge.judge(&site, &read(C, "/orders", 150)).await;
        judge.observe_bound(
            &site,
            &Observation {
                request_id: C,
                path: "/orders",
                body: page,
                content_type: Some("text/html"),
                sent: &shown.sent,
                typed: &shown.typed,
                echo: &shown.echo,
                ..list_response("desk-session", 151)
            },
            None,
            false,
            shown.bound,
        );
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(p, q)| (p, Some(q)));
        let request = RequestFacts {
            method: "POST",
            query,
            body: body.as_bytes(),
            content_type: Some("application/x-www-form-urlencoded"),
            ..read(D, path, 160)
        };
        let next = judge.judge(&site, &request).await;
        assert_eq!(
            next.forward, allowed,
            "{path} {body} {:?}",
            next.record.trace
        );
    }
}

#[tokio::test]
async fn an_exception_does_not_cover_a_request_that_was_not_read() {
    let site = policy("allow", "deny");
    let judge = open_editor("ordinary", &site).await;
    judge.jev.fake.answer("UNKNOWN", "BENIGN");
    for (body, allowed) in [
        (&br#"{"title":"new"}"#[..], true),
        // Encrypted by the application.
        (
            br#"{"encryptData":"q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQ"}"#,
            false,
        ),
    ] {
        let result = judge.judge(&site, &save(C, body)).await;
        assert_eq!(result.forward, allowed, "{:?}", result.record.trace);
    }
}

#[tokio::test]
async fn a_file_needs_a_page_that_names_it_independently() {
    for (page, earlier, allowed) in [
        (r#"<img src="/photos/77.png">"#, None, true),
        (
            r#"<img srcset="/photos/7.png 1x, /photos/77.png 2x">"#,
            None,
            true,
        ),
        (r#"<base href="/photos/"><img src="77.png">"#, None, true),
        (
            r#"<base href="https://cdn.test/photos/"><img src="77.png">"#,
            None,
            false,
        ),
        // A link opens a page. It does not load a file.
        (r#"<a href="/photos/77.png">x</a>"#, None, false),
        // This login wrote the address itself.
        (
            r#"<img src="/photos/77.png">"#,
            Some(r#"{"id":1001,"title":"/photos/77.png"}"#),
            false,
        ),
    ] {
        let page = format!(r#"{page}<script src="/ui/edit.js?v=2026"></script>"#);
        let site = policy("deny", "deny");
        let model = FakeJev::new();
        let judge = judge(&model);
        source(&judge, &site, br#"[{"id":1001,"canEdit":true}]"#).await;
        if let Some(body) = earlier {
            judge.judge(&site, &save(B, body.as_bytes())).await;
        }
        let read_page = read(C, "/orders", 120);
        let decision = judge.judge(&site, &read_page).await;
        assert!(decision.forward);
        judge.observe_bound(
            &site,
            &Observation {
                request_id: C,
                path: "/orders",
                content_type: Some("text/html"),
                body: page.as_bytes(),
                sent: &decision.sent,
                typed: &decision.typed,
                echo: &decision.echo,
                ..list_response("desk-session", 121)
            },
            None,
            false,
            decision.bound,
        );
        let calls = model.calls();
        let photo = judge.judge(&site, &read(D, "/photos/77.png", 130)).await;
        assert_eq!(photo.file.is_some(), allowed, "{page} {earlier:?}");
        if allowed {
            assert!(photo.forward);
            assert_eq!(model.calls(), calls);
        }
        // An operation word in a file name changes nothing, the version does.
        for (version, named) in [("v=2026", true), ("v=2027", false)] {
            let mut script = read(D, "/ui/edit.js", 131);
            script.query = Some(version);
            let script = judge.judge(&site, &script).await;
            assert_eq!(script.file.is_some(), named && !page.contains("https:"));
        }
        let mut write = read(D, "/photos/77.png", 131);
        write.method = "DELETE";
        assert!(judge.judge(&site, &write).await.file.is_none());
    }
}
