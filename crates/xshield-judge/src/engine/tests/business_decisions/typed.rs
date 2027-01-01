use super::*;
use crate::state::typed::MODEL;
use xshield_core::context::business::{PageButton, Tamper};

/// The test model behind the name and the address that ask for the typed input.
struct TypedPort {
    fake: FakeJev,
    model: &'static str,
    endpoint: &'static str,
}

#[async_trait]
impl JevPort for TypedPort {
    fn model(&self) -> String {
        self.model.into()
    }

    fn route(&self) -> String {
        "custom".into()
    }

    fn endpoint(&self) -> String {
        self.endpoint.into()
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
}

const LOCAL: &str = "http://127.0.0.1:18888/judge";

fn typed_judge(model: &'static str, endpoint: &'static str) -> Judge<TypedPort> {
    Judge::new(
        ContextKey::new(vec![1; 32]),
        TypedPort {
            fake: FakeJev::new(),
            model,
            endpoint,
        },
    )
}

/// Opens the page and its list, which returns `body` as the origin's answer.
async fn open(judge: &Judge<TypedPort>, site: &SiteSpec, body: &[u8]) {
    let html = judge.judge(site, &read(SHELL, "/", 90)).await;
    judge.observe_bound(
        site,
        &Observation {
            path: "/",
            request_id: SHELL,
            content_type: Some("text/html"),
            body: b"<html></html>",
            ..list_response("desk-session", 91)
        },
        None,
        false,
        html.bound,
    );
    let mut page = report(1, &[]);
    page.items.clear();
    let list = judge
        .judge_with_page(site, &read(A, "/orders", 100), None, Some(&page), "valid")
        .await;
    judge.observe_bound(
        site,
        &Observation {
            path: "/orders",
            request_id: A,
            body,
            ..list_response("desk-session", 101)
        },
        None,
        false,
        list.bound,
    );
}

fn report(seq: u32, items: &[(&str, &str, &str)]) -> PageReport {
    PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        page: SHELL.into(),
        seq,
        prefetch: false,
        items: items
            .iter()
            .map(|(object, action, state)| PageItem {
                tamper: None,
                clicked: false,
                source: A.into(),
                object: (*object).into(),
                action: (*action).into(),
                state: (*state).into(),
                selection: None,
            })
            .collect(),
    }
}

/// The body of the last call.
fn last(judge: &Judge<TypedPort>) -> serde_json::Value {
    serde_json::from_str(judge.jev().fake.sent.lock().unwrap().last().unwrap()).unwrap()
}

#[tokio::test]
async fn an_enabled_control_is_reported_as_browser_evidence_beside_an_undeclared_grant() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001},{"id":1002}]"#).await;
    let body = br#"{"id":1001,"action":"delete","reason":"<b>old</b>","password":"hunter2-value"}"#;
    let page = report(2, &[("1001", "delete", "enabled")]);
    let decision = judge
        .judge_with_page(&site, &save(B, body), None, Some(&page), "valid")
        .await;
    // The owner's rule: the control counts when the origin declares nothing.
    assert!(decision.forward);
    let sent = last(&judge);
    let input = &sent["input"];
    assert_eq!(input["v"], 2);
    let access = &input["access"];
    assert_eq!(access["request"]["action"], "delete");
    assert_eq!(access["session"]["evidence"], "complete");
    let target = &access["targets"][0];
    assert_eq!(target["at"], "body.id");
    assert_eq!(target["shown"], "same_kind");
    assert_eq!(target["grant"], "undeclared");
    assert_eq!(target["page"], "enabled");
    assert_eq!(target["page_from"], "browser");
    // The script reported on this control and saw nothing made from outside.
    assert_eq!(target["tamper"], "none");
    assert_eq!(access["session"]["tamper"], "none");
    assert_eq!(access["session"]["report"], "unobserved");
    assert_eq!(target["shown_in"][0]["route"], "/orders");
    assert!(!access.to_string().contains("1001"));
    // Request text reaches the attack input only, never the record, and a
    // password reaches neither.
    assert!(input["attack"].to_string().contains("<b>old</b>"));
    assert!(!sent["state"].to_string().contains("<b>old</b>"));
    assert!(!sent.to_string().contains("hunter2-value"));
    let record = serde_json::to_string(&decision.record).unwrap();
    assert!(!record.contains("<b>old</b>"));
}

#[tokio::test]
async fn a_control_forced_open_stays_marked_after_a_clean_report() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001},{"id":1002}]"#).await;
    let body = br#"{"id":1001,"action":"delete"}"#;
    let mut forced = report(2, &[("1001", "delete", "enabled")]);
    forced.items[0].tamper = Some(Tamper::DomEdit);
    let clean = report(3, &[("1001", "delete", "enabled")]);
    for (request, page) in [(B, forced), (C, clean)] {
        judge
            .judge_with_page(&site, &save(request, body), None, Some(&page), "valid")
            .await;
        let access = last(&judge)["input"]["access"].clone();
        assert_eq!(access["targets"][0]["tamper"], "dom_edit");
        assert_eq!(access["session"]["tamper"], "none");
    }
    // Another object of the same login only learns that something was changed.
    let other = br#"{"id":1002,"action":"delete"}"#;
    let page = report(4, &[("1002", "delete", "enabled")]);
    let decision = judge
        .judge_with_page(&site, &save(D, other), None, Some(&page), "valid")
        .await;
    let record = serde_json::to_string(&decision.record).unwrap();
    assert!(record.contains(r#""session_tamper":"other""#), "{record}");
    let access = last(&judge)["input"]["access"].clone();
    assert_eq!(access["targets"][0]["tamper"], "none");
    assert_eq!(access["session"]["tamper"], "other");
}

#[tokio::test]
async fn a_reloaded_page_starts_without_the_mark_of_the_old_one() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001}]"#).await;
    let body = br#"{"id":1001,"action":"delete"}"#;
    let mut forced = report(2, &[("1001", "delete", "enabled")]);
    forced.items[0].tamper = Some(Tamper::DomEdit);
    judge
        .judge_with_page(&site, &save(B, body), None, Some(&forced), "valid")
        .await;
    let mut reloaded = report(3, &[("1001", "delete", "enabled")]);
    reloaded.page = C.into();
    judge
        .judge_with_page(&site, &save(C, body), None, Some(&reloaded), "valid")
        .await;
    let access = last(&judge)["input"]["access"].clone();
    assert_ne!(access["targets"][0]["tamper"], "dom_edit");
    assert_eq!(access["session"]["tamper"], "other");
    // A request that names no page is held to the whole login.
    judge
        .judge_with_page(&site, &save(D, body), None, None, "missing")
        .await;
    let access = last(&judge)["input"]["access"].clone();
    assert_eq!(access["targets"][0]["tamper"], "dom_edit");
}

#[tokio::test]
async fn a_request_sent_from_outside_the_page_is_marked_apart_from_its_control() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001}]"#).await;
    let mut read = report(2, &[]);
    read.scripted = true;
    judge
        .judge_with_page(
            &site,
            &save(B, br#"{"id":1001,"action":"view"}"#),
            None,
            Some(&read),
            "valid",
        )
        .await;
    let access = last(&judge)["input"]["access"].clone();
    assert_eq!(access["request"]["sent_by"], "script");
    assert_eq!(access["request"]["click"], "unobserved");
    assert_eq!(access["request"]["body"], "unobserved");
    assert_eq!(access["session"]["tamper"], "none");
    // The control itself was not forced; who sent the write is its own field.
    let mut write = report(3, &[("1001", "delete", "enabled")]);
    write.scripted = true;
    let body = br#"{"id":1001,"action":"delete"}"#;
    let decision = judge
        .judge_with_page(&site, &save(C, body), None, Some(&write), "valid")
        .await;
    let access = last(&judge)["input"]["access"].clone();
    assert_eq!(access["request"]["sent_by"], "script");
    assert_eq!(access["targets"][0]["tamper"], "none");
    assert_eq!(access["session"]["tamper"], "none");
    // The record keeps it for the log, and the version 1 wire leaves it out.
    assert!(last(&judge)["state"]["request"]["business_ai"]["sent_by"].is_null());
    let record = serde_json::to_string(&decision.record).unwrap();
    assert!(record.contains(r#""sent_by":"script""#), "{record}");
    // The page's own request, and one with no report.
    let page = report(4, &[("1001", "delete", "enabled")]);
    judge
        .judge_with_page(&site, &save(D, body), None, Some(&page), "valid")
        .await;
    assert_eq!(
        last(&judge)["input"]["access"]["request"]["sent_by"],
        "page"
    );
    judge
        .judge_with_page(&site, &save(D, body), None, None, "missing")
        .await;
    let sent = last(&judge)["input"]["access"]["request"]["sent_by"].clone();
    assert_eq!(sent, "unobserved");
}

#[tokio::test]
async fn a_request_without_objects_carries_the_control_clicked_for_it() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001}]"#).await;
    let clicked = |seq, action: &str| PageReport {
        button: Some(PageButton {
            action: action.into(),
            state: "enabled".into(),
            tamper: None,
            untouched: false,
        }),
        ..report(seq, &[])
    };
    let export: &[u8] = br#"{"action":"export"}"#;
    // The page was passed on without a judgement, so nothing was learned of it.
    let mut page = clicked(2, "export");
    page.page = "req_00000000000000000000000000000021".into();
    for (request, body, report, expected) in [
        (B, export, page.clone(), "enabled"),
        // The same report again is no new click.
        (C, export, page, "unobserved"),
        // A click on another kind of control says nothing about this request.
        (D, export, clicked(3, "delete"), "unobserved"),
        // A request that operates an object keeps the object's own evidence.
        (
            B,
            br#"{"id":1001,"action":"delete"}"#,
            clicked(4, "delete"),
            "unobserved",
        ),
    ] {
        judge
            .judge_with_page(&site, &save(request, body), None, Some(&report), "valid")
            .await;
        let access = last(&judge)["input"]["access"].clone();
        assert_eq!(access["request"]["page"], expected, "{access}");
    }
}

#[tokio::test]
async fn an_object_never_shown_differs_from_one_that_could_not_be_checked() {
    for (list, evidence) in [
        (br#"[{"id":1001}]"#.as_slice(), "complete"),
        (br#"[{"id":1001},"#.as_slice(), "gap"),
    ] {
        let site = policy("deny", "deny");
        let judge = typed_judge(MODEL, LOCAL);
        open(&judge, &site, list).await;
        // A forged report cannot supply an object the origin never returned.
        let page = report(2, &[("1002", "edit", "enabled")]);
        let decision = judge
            .judge_with_page(&site, &save(B, OTHER), None, Some(&page), "valid")
            .await;
        assert!(!decision.forward);
        let input = last(&judge)["input"].clone();
        assert_eq!(input["access"]["session"]["evidence"], evidence);
        let target = &input["access"]["targets"][0];
        assert_eq!(target["shown"], "never");
        assert_eq!(target["page"], "unobserved");
        assert_eq!(target["page_from"], "none");
    }
}

#[tokio::test]
async fn a_graphql_operation_names_the_action_and_its_document_is_marked() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001}]"#).await;
    let body = br#"{"operationName":"UpdateOrder","query":"mutation UpdateOrder($id: ID!) { updateOrder(id: $id) { id } }","variables":{"id":1001,"title":"Q3 plan"}}"#;
    let request = RequestFacts {
        path: "/graphql",
        ..save(B, body)
    };
    judge.judge(&site, &request).await;
    let input = last(&judge)["input"].clone();
    let request = &input["access"]["request"];
    assert_eq!(request["operation"], "UpdateOrder");
    assert_eq!(request["operation_type"], "mutation");
    assert_eq!(request["action_from"], "graphql");
    let values = input["attack"]["values"].as_array().unwrap();
    let templates: Vec<_> = values
        .iter()
        .filter(|value| value["template"] == true)
        .map(|value| value["at"].as_str().unwrap())
        .collect();
    assert_eq!(templates, ["body.query"]);
}

#[tokio::test]
async fn a_variable_called_like_a_graphql_field_names_no_operation() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001}]"#).await;
    let body = br#"{"query":"mutation Real($id: ID!) { updateOrder(id: $id) { id } }","variables":{"id":1001,"operationName":"Fake","query":"query Fake { a }"}}"#;
    let request = RequestFacts {
        path: "/graphql",
        ..save(B, body)
    };
    judge.judge(&site, &request).await;
    let input = last(&judge)["input"].clone();
    let request = &input["access"]["request"];
    assert_eq!(request["operation"], serde_json::Value::Null);
    assert_eq!(request["operation_type"], serde_json::Value::Null);
    assert_ne!(request["action_from"], "graphql");
    let values = input["attack"]["values"].as_array().unwrap();
    let marked = values.iter().filter(|value| value["template"] == true);
    let marked: Vec<_> = marked.map(|value| value["at"].as_str().unwrap()).collect();
    assert_eq!(marked, ["body.query"]);
}

#[tokio::test]
async fn only_the_named_model_on_this_machine_receives_the_typed_input() {
    for (model, endpoint) in [
        ("generic", LOCAL),
        (MODEL, "http://jev.internal:18888/judge"),
    ] {
        let site = policy("deny", "deny");
        let judge = typed_judge(model, endpoint);
        open(&judge, &site, br#"[{"id":1001}]"#).await;
        judge.judge(&site, &save(B, EDIT)).await;
        assert!(last(&judge).get("input").is_none());
    }
}

#[tokio::test]
async fn long_text_takes_several_calls() {
    let site = policy("deny", "deny");
    for (repeat, calls, complete) in [(8_000, 2, true), (400_000, 32, false)] {
        let judge = typed_judge(MODEL, LOCAL);
        open(&judge, &site, br#"[{"id":1001}]"#).await;
        let before = judge.jev().fake.sent.lock().unwrap().len();
        let text = "long text ".repeat(repeat);
        let body = format!(r#"{{"id":1001,"action":"edit","title":"{text}"}}"#);
        judge.judge(&site, &save(B, body.as_bytes())).await;
        let sent = judge.jev().fake.sent.lock().unwrap()[before..].to_vec();
        assert_eq!(sent.len(), calls);
        let mut parts = Vec::new();
        for body in &sent {
            let input = serde_json::from_str::<serde_json::Value>(body).unwrap()["input"].take();
            assert_eq!(input["attack"]["complete"], complete);
            assert_eq!(input["access"]["targets"][0]["shown"], "same_kind");
            for value in input["attack"]["values"].as_array().unwrap() {
                let part = value["part"].as_str().unwrap_or_default();
                parts.extend(part.split_once('/').map(|(n, _)| n.parse::<u32>().unwrap()));
            }
        }
        parts.sort_unstable();
        assert!(
            !complete
                || parts
                    .iter()
                    .copied()
                    .eq(1..=u32::try_from(parts.len()).unwrap())
        );
    }
}

#[tokio::test]
async fn a_known_number_under_an_unseen_parent_keeps_the_parent_visible() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001,"repo":"billing"}]"#).await;
    for (id, path, shown) in [
        (B, "/lin/billing/issues/1001", true),
        (C, "/lin/ops-notes/issues/1001", false),
    ] {
        judge.judge(&site, &read(id, path, 150)).await;
        let request = last(&judge)["input"]["access"]["request"].clone();
        assert_eq!(request["path"][1]["shown"], shown);
        assert_eq!(request["path"][3]["shown"], true);
        assert!(!request["path"].to_string().contains("billing"));
    }
}

#[tokio::test]
async fn a_password_inside_an_unread_value_is_left_out_and_reported() {
    let deep = format!(
        r#"{}{{"password":"hunter2-value"}}{}"#,
        r#"{"a":"#.repeat(24),
        "}".repeat(24)
    );
    for field in [
        format!(r#""data":{deep}"#),
        r#""data":"{\"password\":\"hunter2-value\"}""#.to_owned(),
        r#""query":"mutation { login(password: \"hunter2-value\") { id } }""#.to_owned(),
    ] {
        let site = policy("deny", "deny");
        let judge = typed_judge(MODEL, LOCAL);
        open(&judge, &site, br#"[{"id":1001}]"#).await;
        let body = format!(r#"{{"id":1001,"action":"edit","title":"Q3 plan",{field}}}"#);
        judge.judge(&site, &save(B, body.as_bytes())).await;
        let sent = last(&judge);
        assert!(!sent.to_string().contains("hunter2-value"), "{field}");
        let attack = &sent["input"]["attack"];
        assert_eq!(attack["complete"], false, "{field}");
        assert!(attack.to_string().contains("Q3 plan"));
    }
}

#[tokio::test]
async fn two_selectors_with_one_value_keep_their_own_location_and_sources() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"orderId":1001}]"#).await;
    let body = br#"{"orderId":1001,"userId":1001,"action":"edit","title":"Q3 plan"}"#;
    judge.judge(&site, &save(B, body)).await;
    let targets = last(&judge)["input"]["access"]["targets"].clone();
    assert_eq!(targets[0]["at"], "body.orderId");
    assert_eq!(targets[0]["shown"], "same_kind");
    assert_eq!(targets[0]["shown_in"][0]["field"], "orderId");
    assert_eq!(targets[1]["at"], "body.userId");
    assert_eq!(targets[1]["shown"], "other_kind");
}

#[tokio::test]
async fn a_typed_row_keeps_the_location_it_was_read_from() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"type":"book","id":1001}]"#).await;
    let body = br#"{"type":"book","id":1001,"action":"edit","title":"Q3 plan"}"#;
    judge.judge(&site, &save(B, body)).await;
    let target = last(&judge)["input"]["access"]["targets"][0].clone();
    assert_eq!(target["at"], "body.id");
    assert_eq!(target["shown"], "same_kind");
    assert_eq!(target["shown_in"][0]["field"], "id");
}

#[tokio::test]
async fn a_permissive_model_cannot_open_the_same_number_of_an_unseen_parent() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    let home = judge.judge(&site, &read(SHELL, "/", 90)).await;
    judge.observe_bound(
        &site,
        &Observation {
            path: "/",
            request_id: SHELL,
            content_type: Some("text/html"),
            body: br#"<html><a href="/lin/billing/issues/7">First</a></html>"#,
            ..list_response("desk-session", 91)
        },
        None,
        false,
        home.bound,
    );
    for (id, path, allowed) in [
        (B, "/lin/billing/issues/7", true),
        (C, "/lin/ops-notes/issues/7", false),
    ] {
        let decision = judge.judge(&site, &read(id, path, 150)).await;
        assert_eq!(decision.forward, allowed, "{path}");
        let target = last(&judge)["input"]["access"]["targets"][0].clone();
        assert_eq!(target["shown"], if allowed { "same_kind" } else { "never" });
        assert_eq!(target["shown_in"].as_array().unwrap().is_empty(), !allowed);
    }
}

#[tokio::test]
async fn an_edit_tells_the_edited_object_from_the_ones_it_only_names() {
    let site = policy("deny", "deny");
    let judge = typed_judge(MODEL, LOCAL);
    open(&judge, &site, br#"[{"id":1001,"customerId":31}]"#).await;
    let edit = RequestFacts {
        path: "/orders/update",
        ..save(B, br#"{"id":1001,"customerId":31,"title":"Q3 plan"}"#)
    };
    judge.judge(&site, &edit).await;
    let targets = last(&judge)["input"]["access"]["targets"].clone();
    for target in targets.as_array().unwrap() {
        let edited = target["at"] == "body.id";
        let part = if edited { "operated" } else { "mentioned" };
        assert_eq!(target["part"], part, "{target}");
    }
    assert_eq!(targets.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_public_sighting_is_named_where_the_position_refuses_it() {
    for (accepts, shown) in [(true, "same_kind"), (false, "public_only")] {
        let mut config = serde_json::to_value(policy("deny", "deny")).unwrap();
        config["objects"] = json!({
            "classes": [{"id": "order", "name": "订单"}],
            "slots": [
                {"key": "GET /orders [].id", "class": "order", "source": "admin",
                 "tier": "public", "reliability": "high"},
                {"key": "POST /save body.id", "class": "order", "source": "admin",
                 "accepts_public": accepts, "reliability": "high"}
            ]
        });
        let site = SiteSpec::from_value(&config).unwrap();
        let judge = typed_judge(MODEL, LOCAL);
        open(&judge, &site, br#"[{"id":1001}]"#).await;
        judge.judge(&site, &save(B, EDIT)).await;
        let target = last(&judge)["input"]["access"]["targets"][0].clone();
        assert_eq!(target["shown"], shown, "{target}");
    }
}

#[tokio::test]
async fn only_what_reached_the_origin_makes_a_number_doubtful() {
    let site = policy("deny", "deny");
    let refused: &[u8] = br#"{"id":1001,"action":"edit","patientId":1002}"#;
    let saved: &[u8] = br#"{"id":1001,"action":"edit","patient":"1002"}"#;
    for (body, credential, forward, shown) in [
        (refused, None, false, "same_kind"),
        (refused, Some("desk-session"), false, "same_kind"),
        // The origin only repeats what this one wrote.
        (saved, Some("desk-session"), true, "never"),
    ] {
        let judge = typed_judge(MODEL, LOCAL);
        open(&judge, &site, br#"[{"id":1001,"canEdit":true}]"#).await;
        let facts = RequestFacts {
            credential,
            ..save(B, body)
        };
        assert_eq!(judge.judge(&site, &facts).await.forward, forward);
        let list = judge.judge(&site, &read(C, "/orders", 160)).await;
        judge.observe_bound(
            &site,
            &Observation {
                path: "/orders",
                request_id: C,
                body: br#"[{"id":1001,"patientId":1002}]"#,
                ..list_response("desk-session", 161)
            },
            None,
            false,
            list.bound,
        );
        judge.judge(&site, &read(D, "/patients/1002", 170)).await;
        let target = last(&judge)["input"]["access"]["targets"][0].clone();
        assert_eq!(target["shown"], shown, "{credential:?} {forward}");
    }
}
