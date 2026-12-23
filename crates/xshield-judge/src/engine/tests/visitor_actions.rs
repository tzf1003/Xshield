use super::*;

const HOST: &str = "emr.test:8080";
const HTML: &[u8] = br#"<script src="/static/app.js"></script>"#;
const APP: &[u8] = b"import('./chat.js')";
const CHAT: &[u8] = b"export default 1";
const POST: &[u8] = br#"{"messages":[{"role":"user","content":"hi"}]}"#;
const APP_ID: &str = "req_00000000000000000000000000000011";
const CHAT_ID: &str = "req_00000000000000000000000000000012";

mod continuation;

fn spec(mode: &str, extra: &str) -> SiteSpec {
    let digest = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let actions = json!({"mode":mode,"rules":[{"key":"POST /rest/chat",
        "from":{"entry":"/api/home","html_sha256":digest(HTML),"scripts":[
            {"path":"/static/app.js","sha256":digest(APP)},
            {"path":"/static/chat.js","sha256":digest(CHAT)}]},
        "json":{"messages":[{"role":["user","assistant"],"content":"string"}]}}]});
    site(&format!(r#", "visitor_actions":{actions}{extra}"#))
}

fn post() -> RequestFacts<'static> {
    RequestFacts {
        method: "POST",
        content_type: Some("application/json"),
        body: POST,
        ..get("/rest/chat", None, None, 1000)
    }
}

fn page(judge: &Judge<FakeJev>, site: &SiteSpec, id: &str) -> (Visitor, String) {
    let (v, cookie) = judge.issue_visitor(site.name(), 1, id);
    let visitor = v.with_origin(HOST, true);
    judge.observe_with_visitor(
        site,
        &Observation {
            credential: None,
            path: "/api/home",
            request_id: id,
            content_type: Some("text/html"),
            body: HTML,
            ..list_response("", 10)
        },
        Some(visitor),
        true,
    );
    (visitor, cookie)
}

fn script(
    judge: &Judge<FakeJev>,
    site: &SiteSpec,
    cookie: &str,
    path: &str,
    body: &[u8],
    id: &str,
) {
    let visit = judge
        .visitor(site.name(), 1, cookie, &get(path, None, None, 20))
        .unwrap()
        .with_origin(HOST, true);
    judge.observe_with_visitor(
        site,
        &Observation {
            credential: None,
            path,
            request_id: id,
            content_type: Some("text/javascript"),
            body,
            unread: Some(Skip::Bypass),
            ..list_response("", 20)
        },
        Some(visit),
        true,
    );
}

fn load(judge: &Judge<FakeJev>, site: &SiteSpec, id: &str) -> (Visitor, String) {
    let pair = page(judge, site, id);
    script(judge, site, &pair.1, "/static/app.js", APP, APP_ID);
    script(judge, site, &pair.1, "/static/chat.js", CHAT, CHAT_ID);
    pair
}

#[tokio::test]
async fn preview_only_explains_and_active_always_asks_using_address_budget() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let preview = spec("preview", r#", "mode":"enforce""#);
    let (v, _) = load(&judge, &preview, RID);
    let result = judge.judge_with_visitor(&preview, &post(), Some(v)).await;
    assert_eq!(result.refuse_status, 401);
    let action = result.record.trace.action.unwrap();
    assert_eq!(action.reason, "action_matched");
    assert_eq!(action.page_source.as_deref(), Some(RID));
    assert_eq!(action.script_sources, [APP_ID, CHAT_ID]);
    assert_eq!(fake.calls(), 0);
    let active = spec(
        "active",
        r#", "mode":"enforce", "advanced":{"address_calls_per_minute":2}"#,
    );
    let (first, _) = load(&judge, &active, APP_ID);
    for _ in 0..2 {
        let result = judge
            .judge_with_visitor(&active, &post(), Some(first))
            .await;
        assert!(result.forward && result.skip_learning);
        assert_eq!(result.record.decision_path, DecisionPath::JevAllow);
        assert!(result.record.session.is_empty());
        assert!(result.record.trace.entry.is_none());
        let state = result.record.jev.unwrap().state.unwrap();
        assert!(
            state.contains("privilege") && state.contains("/api/home"),
            "{state}"
        );
        assert!(!state.contains(&first.label()));
    }
    let (other, _) = load(&judge, &active, CHAT_ID);
    assert_eq!(
        judge
            .judge_with_visitor(&active, &post(), Some(other))
            .await
            .refuse_status,
        429
    );
    assert_eq!(fake.calls(), 2);
}

#[tokio::test]
async fn release_requires_one_complete_live_chain() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = spec("active", r#", "mode":"enforce""#);
    let (visitor, cookie) = page(&judge, &site, RID);
    script(&judge, &site, &cookie, "/static/chat.js", CHAT, CHAT_ID);
    script(&judge, &site, &cookie, "/static/app.js", APP, APP_ID);
    let partial = judge
        .judge_with_visitor(&site, &post(), Some(visitor))
        .await;
    assert_eq!(
        partial.record.trace.action.unwrap().reason,
        "script_missing"
    );
    script(&judge, &site, &cookie, "/static/chat.js", CHAT, CHAT_ID);
    for (v, request, reason) in [
        (
            visitor.with_origin("other.test", true),
            post(),
            "page_missing",
        ),
        (
            visitor,
            RequestFacts {
                credential: Some("unknown"),
                ..post()
            },
            "unrecognized_credential",
        ),
        (
            visitor,
            RequestFacts {
                now_ms: 1_800_010,
                ..post()
            },
            "page_expired",
        ),
    ] {
        let result = judge.judge_with_visitor(&site, &request, Some(v)).await;
        assert_eq!(result.refuse_status, 401);
        assert_eq!(result.record.trace.action.unwrap().reason, reason);
    }
    script(&judge, &site, &cookie, "/static/app.js", b"updated", APP_ID);
    let result = judge
        .judge_with_visitor(&site, &post(), Some(visitor))
        .await;
    assert_eq!(
        result.record.trace.action.unwrap().reason,
        "release_changed"
    );
    assert_eq!(fake.calls(), 0);
}

#[tokio::test]
async fn closed_objects_and_complete_judgement_are_required() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = spec(
        "active",
        r#", "mode":"enforce", "on_jev_unavailable":"allow""#,
    );
    let (v, _) = load(&judge, &site, RID);
    let large = json!({"messages":[{"role":"user","content":"?".repeat(200_000)}]}).to_string();
    for body in [
        r#"{"messages":[]}"#,
        r#"{"messages":[["user","hi"]]}"#,
        r#"{"messages":[{"role":"user","role":"assistant","content":"hi"}]}"#,
        r#"{"messages":[{"role":"user","content":"hi","id":2}]}"#,
        r#"{"messages":[{"role":"system","content":"hi"}]}"#,
        large.as_str(),
    ] {
        let request = RequestFacts {
            body: body.as_bytes(),
            ..post()
        };
        let result = judge.judge_with_visitor(&site, &request, Some(v)).await;
        assert_eq!(result.refuse_status, 403);
        assert_eq!(result.record.decision_path, DecisionPath::VisitorRejected);
    }
    assert_eq!(fake.calls(), 0);
    fake.answer("DENY", "BENIGN");
    assert_eq!(
        judge
            .judge_with_visitor(&site, &post(), Some(v))
            .await
            .refuse_status,
        403
    );
    fake.answer("UNKNOWN", "BENIGN");
    let result = judge.judge_with_visitor(&site, &post(), Some(v)).await;
    assert_eq!(result.record.outcome, Outcome::Unjudged);
    assert!(result.skip_learning);
    assert!(result.forward);
    // A site may forward an unavailable decision, but the selected page
    // must still belong to this visitor when the origin connection is ready.
    let mut pending = result.record;
    assert!(judge.recheck_forwarding(&site, Some(v), &mut pending, 1100));
    judge.forget_visitor(site.name(), v);
    assert!(!judge.recheck_forwarding(&site, Some(v), &mut pending, 1200));
    assert_eq!(pending.outcome, Outcome::Blocked);
    assert_eq!(pending.trace.action.unwrap().reason, "visitor_missing");
}

#[tokio::test]
async fn logout_while_waiting_for_jev_revokes_the_request() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = spec("active", r#", "mode":"enforce""#);
    let (v, _) = load(&judge, &site, RID);
    let request = post();
    let (result, ()) = tokio::join!(biased; judge.judge_with_visitor(&site,&request,Some(v)),async {
        assert_eq!(fake.calls(),1);
        judge.forget_visitor(site.name(),v);
    });
    assert_eq!(result.refuse_status, 401);
    assert_eq!(
        result.record.trace.action.unwrap().reason,
        "visitor_missing"
    );
}

#[test]
fn a_late_page_cannot_restore_a_retired_visitor() {
    let judge = judge(&FakeJev::new());
    let site = spec("active", r#", "mode":"enforce""#);
    let (_, cookie) = load(&judge, &site, RID);
    let request = get("/api/home", None, None, 30);
    let visitor = judge
        .visitor(site.name(), 1, &cookie, &request)
        .unwrap()
        .with_origin(HOST, true);
    judge.forget_visitor(site.name(), visitor);
    let response = Observation {
        credential: None,
        path: request.path,
        request_id: request.request_id,
        content_type: Some("text/html"),
        body: HTML,
        ..list_response("", 40)
    };
    judge.observe_with_visitor(&site, &response, Some(visitor), true);
    assert!(judge.visitor(site.name(), 1, &cookie, &post()).is_none());
}

#[tokio::test]
async fn forwarding_rechecks_the_selected_page_after_jev_and_origin_connection() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = spec("active", r#", "mode":"enforce""#);
    let (visitor, cookie) = load(&judge, &site, RID);
    let allowed = judge
        .judge_with_visitor(&site, &post(), Some(visitor))
        .await;
    assert!(allowed.forward);
    let mut record = allowed.record;
    assert!(judge.recheck_forwarding(&site, Some(visitor), &mut record, 1100));
    let mut expired = record.clone();
    assert!(!judge.recheck_forwarding(&site, Some(visitor), &mut expired, 1_800_010));
    assert_eq!(expired.trace.action.unwrap().reason, "page_expired");
    script(&judge, &site, &cookie, "/static/app.js", b"updated", APP_ID);
    let mut changed = record.clone();
    assert!(!judge.recheck_forwarding(&site, Some(visitor), &mut changed, 1200));
    assert_eq!(changed.trace.action.unwrap().reason, "release_changed");
    judge.forget_visitor(site.name(), visitor);
    let mut observed = record.clone();
    assert!(!judge.recheck_forwarding(&site, Some(visitor), &mut record, 1300));
    assert_eq!(record.outcome, Outcome::Blocked);
    assert_eq!(record.trace.action.unwrap().reason, "visitor_missing");
    let observe = spec("active", r#", "mode":"observe""#);
    assert!(judge.recheck_forwarding(&observe, Some(visitor), &mut observed, 1300));
    assert_eq!(observed.outcome, Outcome::WouldBlock);
    assert_eq!(fake.calls(), 1);
}
