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
        v: 1,
        seq: 2,
        page: SHELL.to_string(),
        prefetch: false,
        items: vec![PageItem {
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
