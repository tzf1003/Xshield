use super::*;

fn policy() -> SiteSpec {
    SiteSpec::from_value(&json!({
        "name":"orders", "hosts":["orders.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login"], "mode":"enforce", "on_jev_unavailable":"allow",
        "authorization":{"rules":[
            {"key":"GET /orders/{id}","action":"read","object":"path[1]","sources":["GET /mine items[].id"]},
            {"key":"POST /orders","action":"update","object":"body.items[].id","sources":["GET /mine items[].id"],"write_fields":["items[].id","items[].title"]},
            {"key":"POST /start","action":"create","flow":{"name":"sign","from":[],"to":"open","capture":"id","ttl_seconds":2}},
            {"key":"POST /sign/{id}","action":"approve","flow":{"name":"sign","from":["open"],"to":"","bind":"path[1]","ttl_seconds":2}},
            {"key":"GET /health","action":"read"}
        ]}
    })).unwrap()
}

fn req<'a>(id: &'a str, path: &'a str, now: u64) -> RequestFacts<'a> {
    RequestFacts {
        request_id: id,
        ..get(path, None, Some("blue"), now)
    }
}

fn respond(
    judge: &Judge<FakeJev>,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
    body: &[u8],
    status: u16,
) {
    judge.observe(
        site,
        &Observation {
            request_id: req.request_id,
            path: req.path,
            method: req.method,
            status,
            body,
            ..list_response("blue", req.now_ms + 1)
        },
    );
}

const A: &str = "req_00000000000000000000000000000011";
const B: &str = "req_00000000000000000000000000000012";
const C: &str = "req_00000000000000000000000000000013";
const D: &str = "req_00000000000000000000000000000014";
const MINE: &[u8] = br#"{"items":[{"id":7101},{"id":7102}]}"#;

async fn seeded() -> (FakeJev, Judge<FakeJev>, SiteSpec) {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = policy();
    confirm(&judge, &site, "blue");
    let mine = req(A, "/mine", 10);
    assert!(judge.judge(&site, &mine).await.forward);
    respond(&judge, &site, &mine, MINE, 200);
    (fake, judge, site)
}

#[tokio::test]
async fn protected_operations_rejudge_headers_cached_by_ordinary_requests() {
    let (fake, judge, site) = seeded().await;
    let calls = fake.calls();
    let headers = pairs(&[
        ("cookie", "SID=blue; theme=\"dark\""),
        ("user-agent", "a'1"),
    ]);
    let request = |id, path, now| RequestFacts {
        headers: &headers,
        ..req(id, path, now)
    };
    let first = judge.judge(&site, &request(B, "/home", 20)).await;
    assert_eq!(first.record.decision_path, DecisionPath::JevAllow);
    let cached = judge.judge(&site, &request(C, "/news", 30)).await;
    assert_eq!(cached.record.decision_path, DecisionPath::FastAllow);
    assert_eq!(fake.calls(), calls + 1);
    let protected = judge.judge(&site, &request(D, "/orders/7101", 40)).await;
    assert_eq!(protected.record.decision_path, DecisionPath::JevAllow);
    assert_eq!(fake.calls(), calls + 2);
}

#[tokio::test]
async fn unchanged_live_snapshot_refresh_preserves_concurrent_dispatch() {
    let (_, judge, site) = seeded().await;
    let open = req(B, "/orders/7101", 20);
    let outcome = judge.judge(&site, &open).await;
    assert!(outcome.forward);
    let refresh = req(C, "/mine", 30);
    assert!(judge.judge(&site, &refresh).await.forward);
    respond(&judge, &site, &refresh, MINE, 200);
    assert!(judge.recheck_authorization(&site, &outcome.record, Some("blue"), 32));
    let late = judge.judge(&site, &req(D, open.path, 300_029)).await;
    assert!(late.forward);
    let after_expiry = req("req_00000000000000000000000000000015", "/mine", 300_034);
    assert!(judge.judge(&site, &after_expiry).await.forward);
    respond(&judge, &site, &after_expiry, MINE, 200);
    assert!(!judge.recheck_authorization(&site, &late.record, Some("blue"), 300_036));
}

#[tokio::test]
async fn replacement_withdraws_in_flight_permissions_even_when_history_still_knows_the_id() {
    let (_, judge, site) = seeded().await;
    let open = req(B, "/orders/7101", 20);
    let outcome = judge.judge(&site, &open).await;
    assert!(outcome.forward);
    assert_eq!(outcome.record.decision_path, DecisionPath::FastAllow);
    let recheck = |now| judge.recheck_authorization(&site, &outcome.record, Some("blue"), now);
    assert!(recheck(21));
    assert!(!judge.recheck_authorization(&site, &outcome.record, Some("gold"), 21));
    let refresh = req(C, "/mine", 30);
    assert!(judge.judge(&site, &refresh).await.forward);
    respond(&judge, &site, &refresh, br#"{"items":[]}"#, 200);
    assert!(!recheck(32));
    assert!(!judge.judge(&site, &req(D, open.path, 33)).await.forward);
}

#[tokio::test]
async fn latest_request_wins_for_out_of_order_snapshots() {
    let (_, judge, site) = seeded().await;
    let old = req(B, "/mine", 21);
    let latest = req(C, "/mine", 22);
    assert!(judge.judge(&site, &old).await.forward);
    assert!(judge.judge(&site, &latest).await.forward);
    respond(&judge, &site, &latest, br#"{"items":[]}"#, 200);
    respond(&judge, &site, &old, MINE, 200);
    assert!(
        !judge
            .judge(&site, &req(D, "/orders/7101", 30))
            .await
            .forward
    );
}

#[tokio::test]
async fn permissions_expire_and_a_policy_change_requires_a_new_session() {
    let (_, judge, site) = seeded().await;
    let mut changed = serde_json::to_value(&site).unwrap();
    changed["entries"] = json!(["GET /login", "GET /welcome"]);
    let changed = SiteSpec::from_value(&changed).unwrap();
    assert_eq!(
        judge
            .judge(&changed, &req(B, "/orders/7101", 20))
            .await
            .refuse_status,
        401
    );
    assert_eq!(
        judge
            .judge(&site, &req(C, "/orders/7101", 300_011))
            .await
            .refuse_status,
        403
    );
    respond(&judge, &site, &req(D, "/logout", 300_015), b"{}", 200);
    assert_eq!(
        judge
            .judge(&site, &req(A, "/orders/7101", 300_018))
            .await
            .refuse_status,
        401
    );
}

#[tokio::test]
async fn every_item_must_be_authorized_and_unknown_models_close_high_risk_operations() {
    let (fake, judge, site) = seeded().await;
    let post = |id, body| RequestFacts {
        method: "POST",
        content_type: Some("application/json"),
        body,
        ..req(id, "/orders", 20)
    };
    let incomplete = post(A, br#"{"items":[{"id":7101},{"title":"draft"}]}"#);
    assert_eq!(judge.judge(&site, &incomplete).await.refuse_status, 403);
    let batch = post(B, br#"{"items":[{"id":7101},{"id":7103}]}"#);
    let calls = fake.calls();
    let blocked = judge.judge(&site, &batch).await;
    assert_eq!(blocked.refuse_status, 403);
    assert_eq!(fake.calls(), calls);
    let ok = post(C, br#"{"items":[{"id":7101},{"id":7102}]}"#);
    assert!(judge.judge(&site, &ok).await.forward);
    fake.answer("UNKNOWN", "BENIGN");
    let update = post(D, br#"{"items":[{"id":7101,"title":"new entry"}]}"#);
    let denied = judge.judge(&site, &update).await;
    assert_eq!(denied.refuse_status, 403);
    assert_eq!(
        denied.record.trace.authorization.unwrap().reason,
        "model_unavailable"
    );
    let low = RequestFacts {
        query: Some("q=998244"),
        ..req(A, "/health", 25)
    };
    assert_eq!(
        judge.judge(&site, &low).await.record.outcome,
        Outcome::Unjudged
    );
}

#[tokio::test]
async fn flow_reserved_once_expires_and_closes_on_failed_transition() {
    let (_, judge, site) = seeded().await;
    let post = |id, path, now| RequestFacts {
        method: "POST",
        ..req(id, path, now)
    };
    let start = post(B, "/start", 12);
    assert!(judge.judge(&site, &start).await.forward);
    respond(&judge, &site, &start, br#"{"id":7400}"#, 201);
    let sign = post(C, "/sign/7400", 14);
    let first = judge.judge(&site, &sign).await;
    assert!(first.forward);
    let concurrent = post(D, "/sign/7400", 15);
    assert_eq!(judge.judge(&site, &concurrent).await.refuse_status, 403);
    respond(&judge, &site, &sign, b"{}", 500);
    assert!(!judge.recheck_authorization(&site, &first.record, Some("blue"), 16));
    assert_eq!(judge.judge(&site, &concurrent).await.refuse_status, 403);
    let again = post(A, "/start", 17);
    assert!(judge.judge(&site, &again).await.forward);
    respond(&judge, &site, &again, br#"{"id":7400}"#, 201);
    assert_eq!(
        judge
            .judge(&site, &post(C, "/sign/7400", 2018))
            .await
            .refuse_status,
        403
    );
}

fn with_identity() -> SiteSpec {
    let mut config = serde_json::to_value(policy()).unwrap();
    config["objects"] = json!({
        "classes":[{"id":"user","name":"user"},{"id":"role","name":"role"},{"id":"org","name":"org"}],
        "slots":[
            {"key":"GET /login id","class":"user","source":"admin","identity":"user"},
            {"key":"GET /login role","class":"role","source":"admin","identity":"role"},
            {"key":"GET /login org","class":"org","source":"admin","identity":"org"}
        ]
    });
    config["authorization"]["rules"].as_array_mut().unwrap().extend([
        json!({"key":"GET /admin","action":"export","role":"admin"}),
        json!({"key":"GET /org/{id}","action":"read","tenant":"path[1]"}),
        json!({"key":"GET /direct/{id}","action":"read","object":"path[1]","sources":["GET /login items[].id"]})
    ]);
    SiteSpec::from_value(&config).unwrap()
}

#[tokio::test]
async fn late_identity_cannot_restore_a_role_or_replace_a_newer_subject() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = with_identity();
    let admin = br#"{"id":101,"org":901,"role":"admin","items":[{"id":7001}]}"#;
    let user = br#"{"id":102,"org":902,"role":"editor","items":[{"id":7002}]}"#;
    respond(&judge, &site, &req(A, "/login", 1), admin, 200);
    assert!(judge.judge(&site, &req(D, "/direct/7001", 3)).await.forward);
    let earlier = req(B, "/login", 5);
    let latest = req(C, "/login", 6);
    let active = judge.judge(&site, &earlier).await;
    assert!(active.forward && active.bound.is_some());
    assert!(judge.judge(&site, &latest).await.forward);
    respond(&judge, &site, &latest, user, 200);
    let stale = Observation {
        request_id: B,
        path: "/login",
        body: admin,
        ..list_response("blue", 9)
    };
    judge.observe_bound(&site, &stale, None, false, active.bound);
    assert!(!judge.judge(&site, &req(A, "/admin", 10)).await.forward);
    assert!(!judge.judge(&site, &req(B, "/org/901", 11)).await.forward);
    assert!(judge.judge(&site, &req(C, "/org/902", 12)).await.forward);
    assert!(
        !judge
            .judge(&site, &req(D, "/direct/7001", 13))
            .await
            .forward
    );
    assert!(
        judge
            .judge(&site, &req(A, "/direct/7002", 14))
            .await
            .forward
    );
    judge.revoke_credential(&site, Some("blue"), 15);
    judge.observe_bound(
        &site,
        &Observation {
            now_ms: 16,
            ..stale
        },
        None,
        false,
        active.bound,
    );
    assert_eq!(
        judge
            .judge(&site, &req(B, "/admin", 17))
            .await
            .refuse_status,
        401
    );
}

#[tokio::test]
async fn late_role_promotion_cannot_overwrite_a_newer_identity_refresh() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = with_identity();
    let user = br#"{"id":101,"org":901,"role":"editor"}"#;
    respond(&judge, &site, &req(A, "/login", 1), user, 200);
    let earlier = req(B, "/login", 5);
    let latest = req(C, "/login", 6);
    assert!(judge.judge(&site, &earlier).await.forward);
    assert!(judge.judge(&site, &latest).await.forward);
    respond(&judge, &site, &latest, user, 200);
    respond(
        &judge,
        &site,
        &req(B, "/login", 8),
        br#"{"id":101,"org":901,"role":"admin"}"#,
        200,
    );
    assert!(!judge.judge(&site, &req(D, "/admin", 10)).await.forward);
}

#[tokio::test]
async fn ordinary_search_still_learns_ids_but_echoes_never_grant_permission() {
    let (fake, judge, site) = seeded().await;
    for (id, path, expected) in [(B, "/search", 1), (C, "/mine", 0)] {
        let search = judge
            .judge(
                &site,
                &RequestFacts {
                    query: Some("q=20261113001"),
                    ..req(id, path, 20)
                },
            )
            .await;
        assert!(search.forward);
        let observed = judge.observe(
            &site,
            &Observation {
                request_id: id,
                ..answered(
                    &search,
                    path,
                    br#"{"items":[{"id":"20261113001"}]}"#,
                    "blue",
                )
            },
        );
        assert_eq!(observed.new_values, expected);
    }
    let calls = fake.calls();
    assert!(
        !judge
            .judge(&site, &req(D, "/orders/20261113001", 3000))
            .await
            .forward
    );
    assert_eq!(fake.calls(), calls);
}

#[tokio::test]
async fn same_response_can_replace_role_and_grant_a_fresh_explicit_snapshot() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = with_identity();
    respond(
        &judge,
        &site,
        &req(A, "/login", 1),
        br#"{"id":101,"role":"admin","items":[{"id":7001}]}"#,
        200,
    );
    let open = judge.judge(&site, &req(B, "/direct/7001", 3)).await;
    assert!(open.forward);
    let refresh = req(C, "/login", 4);
    assert!(judge.judge(&site, &refresh).await.forward);
    respond(
        &judge,
        &site,
        &refresh,
        br#"{"id":101,"role":"editor","items":[{"id":7002}]}"#,
        200,
    );
    assert!(!judge.recheck_authorization(&site, &open.record, Some("blue"), 6));
    assert!(!judge.judge(&site, &req(A, "/admin", 7)).await.forward);
    assert!(!judge.judge(&site, &req(C, "/direct/7001", 8)).await.forward);
    assert!(judge.judge(&site, &req(D, "/direct/7002", 9)).await.forward);
}

#[tokio::test]
async fn model_receives_versioned_check_kinds_only_after_local_authorization() {
    let (fake, judge, site) = seeded().await;
    let update = RequestFacts {
        method: "POST",
        content_type: Some("application/json"),
        body: br#"{"items":[{"id":7101,"title":"customer review"}]}"#,
        ..req(B, "/orders", 20)
    };
    let decision = judge.judge(&site, &update).await;
    assert!(decision.forward);
    let body: serde_json::Value = serde_json::from_str(fake.sent().last().unwrap()).unwrap();
    assert_eq!(
        body["state"]["request"]["authorization"],
        json!({
            "v":1,"reason":"matched","action":"update","high_risk":true,
            "verified":["session","object_source","write_fields"],"response_check_pending":false
        })
    );
    assert!(!body.to_string().contains("blue"));
    let calls = fake.calls();
    let mut invalid = update;
    invalid.body = br#"{"items":[{"id":7999,"title":"customer review"}]}"#;
    invalid.request_id = C;
    assert!(!judge.judge(&site, &invalid).await.forward);
    assert_eq!(calls, fake.calls());
}
