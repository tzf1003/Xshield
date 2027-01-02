//! What a click of one row's button may explain: that row, and the change that
//! the button is for. A word that is not known, a condition, or a message
//! number does not widen it.
use super::*;
use serde_json::{Value, json};
use xshield_core::context::business::PageButton;

/// Patients 7001 and 7002, each with its own `zyh`, were shown to this login.
fn lab() -> Lab {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(
        1,
        "/patients",
        r#"[{"id":7001,"zyh":"ZY0901"},{"id":7002,"zyh":"ZY0902"}]"#,
    );
    lab
}

/// A click of a button in the row of patient 7001.
fn row(action: &str) -> PageReport {
    let mut page = report(1, 1, 1, "7001", "enabled");
    page.items[0].action = action.into();
    page.items[0].clicked = true;
    page
}

/// A click of a button that stands beside the list, in no row.
fn toolbar(action: &str) -> PageReport {
    PageReport {
        items: Vec::new(),
        button: Some(PageButton {
            action: action.into(),
            state: "enabled".into(),
            ..PageButton::default()
        }),
        ..report(1, 1, 1, "7001", "enabled")
    }
}

/// The request was read in full, and the click stands behind it.
fn explained(input: &BusinessInput) -> bool {
    let on_the_records = !input.targets.is_empty()
        && (input.targets.iter()).all(|t| t.page == "enabled" && t.origin != "deny");
    !input.incomplete && (input.clicked || on_the_records)
}

fn clicked(method: &str, path: &str, body: &str, page: &PageReport) -> BusinessInput {
    lab().request(2, method, path, body, Some(page))
}

#[test]
fn a_change_named_beside_an_unknown_word_still_needs_its_own_button() {
    let body = r#"{"id":7001,"op":"zzz"}"#;
    for (method, path, body) in [
        ("POST", "/patients/7001/delete", body),
        ("DELETE", "/patients/7001", body),
        (
            "POST",
            "/api/patients",
            r#"{"id":7001,"action":"delete","cmd":"zzz"}"#,
        ),
        (
            "POST",
            "/graphql",
            r#"{"query":"mutation { deletePatient(id: 7001) { ok } zzz(id: 7001) { ok } }"}"#,
        ),
    ] {
        for (button, allowed) in [("delete", true), ("unknown", true), ("edit", false)] {
            let input = clicked(method, path, body, &row(button));
            assert_eq!(input.action, "unknown", "{path}: {input:?}");
            assert_eq!(
                explained(&input),
                allowed,
                "{method} {path} {button}: {input:?}"
            );
        }
        let alone = lab().request(2, method, path, body, None);
        assert!(!explained(&alone), "{method} {path}: {alone:?}");
    }
}

#[test]
fn a_form_override_beside_an_unknown_word_needs_the_overriding_button() {
    for (button, allowed) in [("delete", true), ("edit", false)] {
        let input = lab().send(
            2,
            "POST",
            "/patients/7001",
            "_method=delete&op=zzz",
            "application/x-www-form-urlencoded",
            Some(&row(button)),
        );
        assert_eq!(explained(&input), allowed, "{button}: {input:?}");
    }
}

#[test]
fn a_coded_action_does_not_stop_the_button_that_the_address_names() {
    for (button, allowed) in [("delete", true), ("edit", false)] {
        let input = clicked(
            "POST",
            "/patients/delete",
            r#"{"id":7001,"op":"3"}"#,
            &row(button),
        );
        assert_eq!(explained(&input), allowed, "{button}: {input:?}");
    }
}

#[test]
fn two_different_changes_are_not_read_and_no_button_stands_for_them() {
    for button in ["delete", "edit", "unknown"] {
        let input = clicked(
            "POST",
            "/patients/7001/delete",
            r#"{"id":7001,"op":"edit"}"#,
            &row(button),
        );
        assert!(
            input.reading.unread && !explained(&input),
            "{button}: {input:?}"
        );
    }
    // A fragment at the top of a mutation is not looked into.
    let input = clicked(
        "POST",
        "/graphql",
        r#"{"query":"mutation { ...f } fragment f on M { deletePatient(id: 7001) { ok } }"}"#,
        &row("delete"),
    );
    assert!(input.reading.unread && !explained(&input), "{input:?}");
}

#[test]
fn what_the_origin_forbids_stays_forbidden_beside_an_unknown_word() {
    let mut lab = lab();
    lab.fetch(3, "/patients", r#"[{"id":7001,"canDelete":false}]"#);
    let mut page = row("unknown");
    page.items[0].source = rid(3);
    let body = r#"{"id":7001,"op":"zzz"}"#;
    let input = lab.request(4, "POST", "/patients/7001/delete", body, Some(&page));
    assert_eq!(input.targets[0].origin, "deny", "{input:?}");
    assert!(!explained(&input), "{input:?}");
}

#[test]
fn a_button_in_a_row_answers_for_that_row_only() {
    let cases: &[(&str, &str, &str, bool)] = &[
        ("POST", "/patients/shoufei", r#"{"id":7001}"#, true),
        ("POST", "/patients/shoufei", r#"{"zyh":"ZY0901"}"#, true),
        ("POST", "/patients/shoufei", r#"{"zyh":"ZY0902"}"#, false),
        ("POST", "/patients/shoufei", r#"{"id":7002}"#, false),
        // A value that picks an operation may be another record's number.
        ("POST", "/patients/shoufei", r#"{"op":"901"}"#, false),
        // No number and no known change: a click count.
        ("POST", "/track/click", "{}", true),
        // No number, and the action is known: the whole table.
        ("POST", "/patients/deleteAll", "{}", false),
        ("POST", "/patients/delete", r#"{"username":"li"}"#, false),
        ("DELETE", "/api/patients", "", false),
        // A condition that selects records is not about the row.
        ("POST", "/track/click", r#"{"where":{"age":1}}"#, false),
    ];
    for (method, path, body, allowed) in cases {
        let input = clicked(method, path, body, &row("unknown"));
        assert_eq!(
            explained(&input),
            *allowed,
            "{method} {path} {body}: {input:?}"
        );
    }
}

#[test]
fn a_document_in_query_is_no_condition_unless_its_arguments_are() {
    for (document, allowed) in [
        (r#"mutation { resetPassword(name: "li") { ok } }"#, true),
        (
            r#"mutation { resetPassword(where: {name: "li"}) { ok } }"#,
            false,
        ),
    ] {
        let body = json!({"query": document}).to_string();
        let input = clicked("POST", "/graphql", &body, &row("unknown"));
        assert_eq!(explained(&input), allowed, "{document}: {input:?}");
    }
}

#[test]
fn a_button_beside_the_list_still_covers_an_operation_without_a_number() {
    let input = clicked("POST", "/patients/deleteAll", "{}", &toolbar("delete"));
    assert!(explained(&input), "{input:?}");
}

#[test]
fn a_change_selected_by_a_loose_condition_is_not_read_in_full() {
    let update = "/api/patients/update";
    let loose = [
        json!({"filter": {"id": {"$gt": 0}}}),
        json!({"filter": {"$or": [{"id": 7001}, {"name": "li"}]}}),
        json!({"filter": {"$not": {"id": {"$eq": 7001}}}}),
        json!({"where": "id>0"}),
        json!({"where": "id=7001 or 1=1"}),
        json!({"column": "id", "op": "gt", "value": 0}),
        json!({"query": "mutation { updatePatient(where: {_not: {id: {_eq: 7001}}}) { ok } }"}),
        json!({
            "query": "mutation ($w: Int!) { updatePatient(where: {id: {_gt: $w}}) { ok } }",
            "variables": {"w": 0}
        }),
    ];
    for body in &loose {
        let path = match body.get("query") {
            Some(_) => "/graphql",
            None => update,
        };
        let input = clicked("POST", path, &body.to_string(), &toolbar("edit"));
        assert!(
            input.reading.unread && !explained(&input),
            "{body}: {input:?}"
        );
    }
    for body in [
        json!({"filter": {"id": {"$eq": 7001}}}),
        json!({"filter": {"id": {"$in": [7001, 7002]}}}),
        json!({"id": 7001, "filter": {"age": {"$gt": 1}}}),
    ] {
        let input = clicked("POST", update, &body.to_string(), &toolbar("edit"));
        assert!(!input.incomplete, "{body}: {input:?}");
    }
    // Reading is as it was.
    let body: &Value = &loose[0];
    let read = lab().request(2, "POST", "/api/patients/query", &body.to_string(), None);
    assert!(!read.incomplete, "{read:?}");
}

#[test]
fn a_call_that_may_be_a_message_is_not_read_until_the_origin_has_spoken() {
    // The action is not known, the request exports, or the read turns doubtful
    // while it is judged.
    let call = |method: &str| {
        json!({"jsonrpc": "2.0", "method": method, "params": {}, "id": 901}).to_string()
    };
    for (path, body) in [
        ("/api/zhuanchu", call("x")),
        ("/api/export", call("run")),
        ("/api/query/one", call("get")),
    ] {
        let input = clicked("POST", path, &body, &toolbar("unknown"));
        assert!(
            input.reading.unread && !explained(&input),
            "{path}: {input:?}"
        );
    }
}

#[test]
fn a_plain_answer_under_the_same_first_word_keeps_ids_before_any_envelope() {
    let mut lab = lab();
    lab.answers = "POST";
    lab.request(2, "POST", "/api/patients/update", r#"{"id":7001}"#, None);
    lab.response(2, "/api/patients/update", r#"{"ok":true}"#);
    let body = json!({"jsonrpc": "2.0", "method": "get", "params": {"id": 7001}, "id": 901});
    let input = lab.request(3, "POST", "/api/detail", &body.to_string(), None);
    assert!(
        input.targets.iter().any(|t| t.origin == "absent"),
        "{input:?}"
    );
}

/// Whether a number that this login was never shown is among the targets.
fn asks_for_an_unseen_record(input: &BusinessInput) -> bool {
    input.targets.iter().any(|t| t.origin == "absent")
}

fn form(body: &str, page: Option<&PageReport>) -> BusinessInput {
    lab().send(
        2,
        "POST",
        "/api/patients/update",
        body,
        "application/x-www-form-urlencoded",
        page,
    )
}

#[test]
fn each_row_of_a_search_form_compares_its_own_number() {
    let forms = "a[0][field]=id&a[0][value]=7001&a[1][field]=id&a[1][value]=901";
    let input = form(forms, None);
    assert!(asks_for_an_unseen_record(&input), "{input:?}");
    // The same with keys that hold dots, also if the first row leaves its
    // number out.
    for first in ["eq", "ne"] {
        let body = json!({
            "a0.field": "id", "a0.op": first, "a0.value": 7001,
            "a1.field": "id", "a1.value": 901
        });
        let input = clicked(
            "POST",
            "/api/patients/update",
            &body.to_string(),
            &row("edit"),
        );
        assert!(asks_for_an_unseen_record(&input), "{first}: {input:?}");
    }
}

#[test]
fn one_row_of_a_search_does_not_widen_another() {
    let update = "/api/patients/update";
    let beside = |field: &str, op: &str, value: Value| {
        json!({
            "a0.field": "id", "a0.op": "eq", "a0.value": 7001,
            "a1.field": field, "a1.op": op, "a1.value": value
        })
        .to_string()
    };
    let input = clicked(
        "POST",
        update,
        &beside("xm", "ne", json!("x")),
        &row("edit"),
    );
    assert!(explained(&input), "{input:?}");
    let input = clicked("POST", update, &beside("id", "gt", json!(0)), &row("edit"));
    assert!(input.reading.unread, "{input:?}");
    // A filter on a name beside the number.
    let body = json!({"id": 7001, "filter": {"field": "xm", "op": "contains", "value": "li"}});
    let input = clicked("POST", update, &body.to_string(), &row("edit"));
    assert!(explained(&input), "{input:?}");
}

#[test]
fn a_row_that_names_more_fields_than_any_application_is_not_read() {
    let keys = [
        "field",
        "column",
        "col",
        "name",
        "property",
        "attribute",
        "fieldName",
        "columnName",
        "searchField",
    ];
    let names = [
        "id",
        "patientId",
        "doctorId",
        "wardId",
        "orderId",
        "bedId",
        "deptId",
        "userId",
        "roleId",
    ];
    for (count, unread) in [(8, false), (9, true)] {
        let mut body = serde_json::Map::new();
        for (key, name) in keys.iter().zip(names).take(count) {
            body.insert(format!("x.{key}"), name.into());
        }
        body.insert("x.value".into(), 7001.into());
        let input = post("/api/patients/query", &Value::Object(body));
        assert_eq!(input.incomplete, unread, "{count}: {input:?}");
    }
}

fn post(path: &str, body: &Value) -> BusinessInput {
    lab().request(2, "POST", path, &body.to_string(), None)
}

#[test]
fn thousands_of_flat_rows_are_read_in_one_pass() {
    let rows: Vec<_> = (0..20_000)
        .map(|i| format!("a{i}.field=id&a{i}.value={}", 10_000 + i))
        .collect();
    let json: serde_json::Map<String, Value> = (0..20_000)
        .flat_map(|i| {
            [
                (format!("a{i}.field"), Value::from("id")),
                (format!("a{i}.value"), Value::from(10_000 + i)),
            ]
        })
        .collect();
    // Both are read row by row, and stop where the request is too much to read.
    let start = std::time::Instant::now();
    assert!(form(&rows.join("&"), None).incomplete);
    assert!(post("/api/patients/query", &Value::Object(json)).incomplete);
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

#[test]
fn a_selection_that_looks_like_a_short_query_is_a_condition() {
    let body = json!({"query": "{status:\"x\"}"}).to_string();
    let input = clicked("POST", "/api/patients/zzz", &body, &row("unknown"));
    assert!(!explained(&input), "{input:?}");
}

#[test]
fn a_record_code_with_its_kind_in_it_is_one_record() {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(
        1,
        "/patients",
        r#"[{"patientId":"patient-7"},{"patientId":"patient-8"}]"#,
    );
    for query in ["patientId=patient-7", "id=patient-7", "uid=patient-7"] {
        let path = format!("/api/patient/detail?{query}");
        let input = lab.request(2, "GET", &path, "", None);
        assert_eq!(input.targets.len(), 1, "{query}: {input:?}");
        assert_ne!(input.targets[0].origin, "absent", "{query}: {input:?}");
        let other = path.replace("patient-7", "patient-99");
        let input = lab.request(2, "GET", &other, "", None);
        assert_eq!(input.targets.len(), 1, "{query}: {input:?}");
        assert_eq!(input.targets[0].origin, "absent", "{query}: {input:?}");
    }
}
