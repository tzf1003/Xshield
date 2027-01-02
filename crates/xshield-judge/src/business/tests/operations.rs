//! One request can hold several operations, and what it does is said by its
//! address, its method or its document, not by a field beside them.
use super::*;
use serde_json::{Value, json};

/// Patients 7001 to 7003, each with its own `zyh`, were shown to this login.
fn lab() -> Lab {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(
        1,
        "/patients",
        r#"[{"id":7001,"zyh":"ZY0901"},{"id":7002,"zyh":"ZY0902"},
            {"id":7003,"zyh":"ZY0903"}]"#,
    );
    lab
}

/// Read in full, and every number in it was shown.
fn passes(input: &BusinessInput) -> bool {
    !input.incomplete && input.targets.iter().all(|t| t.origin != "absent")
}

fn post(path: &str, body: &Value) -> BusinessInput {
    lab().request(2, "POST", path, &body.to_string(), None)
}

/// A click of a button of this row that names no action.
fn pressed() -> PageReport {
    let mut page = report(1, 1, 1, "7001", "enabled");
    page.items[0].action = "unknown".into();
    page.items[0].clicked = true;
    page
}

#[test]
fn each_operation_of_a_document_is_checked_with_its_own_numbers() {
    let two = |first: &str, second: &str| {
        json!({"query": format!(
            "query {{ a: patient({first}) {{ id }} b: patient({second}) {{ id }} }}"
        )})
    };
    let row = |id: u32, zyh: &str| format!(r#"id: {id}, zyh: "{zyh}""#);
    for (first, second, allowed) in [
        (row(7001, "ZY0901"), row(7002, "ZY0902"), true),
        (row(7001, "ZY0901"), row(7002, "ZY0999"), false),
        // The id of one operation does not answer for the number of another.
        ("id: 7001".into(), r#"zyh: "ZY0999""#.into(), false),
        ("id: 7001".into(), r#"zyh: "ZY0902""#.into(), true),
    ] {
        let input = post("/graphql", &two(&first, &second));
        assert_eq!(passes(&input), allowed, "{first} / {second}: {input:?}");
    }
}

#[test]
fn operations_are_kept_apart_through_variables_and_batches() {
    let query = "mutation ($x: ID!, $y: ID!, $n: String!) { \
        a: dischargePatient(id: $x, zyh: $n) { ok } b: dischargePatient(id: $y) { ok } }";
    for (number, allowed) in [("ZY0901", true), ("ZY0999", false)] {
        let body = json!({"query": query, "variables": {"x": "7001", "y": "7002", "n": number}});
        let input = post("/graphql", &body);
        assert_eq!(passes(&input), allowed, "{number}: {input:?}");
    }
    // Two operations use one variable.
    let shared = "mutation ($n: String!) { a: dischargePatient(id: 7001, zyh: $n) { ok } \
        b: dischargePatient(id: 7002, zyh: $n) { ok } }";
    for (number, allowed) in [("ZY0902", true), ("ZY0999", false)] {
        let input = post(
            "/graphql",
            &json!({"query": shared, "variables": {"n": number}}),
        );
        assert_eq!(passes(&input), allowed, "{number}: {input:?}");
    }
    // The record that one operation names does not stand for the number that
    // another one takes.
    let apart = "mutation ($x: ID!, $n: String!) { a: updatePatient(id: $x) { ok } \
        b: dischargePatient(zyh: $n) { ok } }";
    let body = json!({"query": apart, "variables": {"x": "7001", "n": "ZY0902"}});
    let input = post("/graphql", &body);
    assert_eq!(input.targets.len(), 2, "{input:?}");
    let body = json!({"query": apart, "variables": {"x": "7001", "n": "ZY0999"}});
    assert!(!passes(&post("/graphql", &body)));
    // A batch of requests.
    let one = |id: &str, zyh: &str| {
        let query = "mutation ($x: ID!, $n: String!) { dischargePatient(id: $x, zyh: $n) { ok } }";
        json!({"query": query, "variables": {"x": id, "n": zyh}})
    };
    for (second, allowed) in [("ZY0902", true), ("ZY0999", false)] {
        let input = post(
            "/graphql",
            &json!([one("7001", "ZY0901"), one("7002", second)]),
        );
        assert_eq!(passes(&input), allowed, "{second}: {input:?}");
    }
}

#[test]
fn a_record_kind_named_by_the_method_field_checks_the_numbers_beside_it() {
    for path in ["/rpc", "/service"] {
        let call = |method: &str, zyh: &str| {
            let call = json!({"method": method, "params": {"id": 7001, "zyh": zyh}});
            match path {
                "/rpc" => {
                    let mut call = call;
                    call["jsonrpc"] = "2.0".into();
                    call["id"] = 1.into();
                    call
                }
                _ => call,
            }
        };
        for (zyh, allowed) in [("ZY0901", true), ("ZY0999", false)] {
            let input = post(path, &call("patient.get", zyh));
            assert_eq!(passes(&input), allowed, "{path} {zyh}: {input:?}");
        }
        // The other row's number is judged as that row.
        let input = post(path, &call("patient.delete", "ZY0902"));
        assert_eq!(input.targets.len(), 2, "{path}: {input:?}");
        let input = post(path, &call("patient.delete", "ZY0901"));
        assert_eq!(input.targets.len(), 1, "{path}: {input:?}");
        let batch = json!([call("patient.get", "ZY0901"), call("patient.get", "ZY0999")]);
        assert!(!passes(&post(path, &batch)), "{path}");
    }
}

#[test]
fn a_named_action_beside_an_unfamiliar_address_needs_a_click() {
    for (name, value) in [
        ("op", "edit"),
        ("action", "view"),
        ("operationName", "updatePatient"),
    ] {
        let body = json!({"id": 7001, name: value}).to_string();
        let path = "/patients/discharge";
        let unasked = lab().request(2, "POST", path, &body, None);
        assert_eq!(unasked.action, "unknown", "{name}: {unasked:?}");
        assert!(!unasked.clicked);
        let asked = lab().request(2, "POST", path, &body, Some(&pressed()));
        assert!(
            asked.clicked && asked.action == "unknown",
            "{name}: {asked:?}"
        );
    }
    // A program takes its action from such a field, and a known verb keeps its own.
    for path in ["/patient/servlet", "/orders/update"] {
        let body = json!({"id": 7001, "op": "edit"});
        assert_eq!(post(path, &body).action, "edit", "{path}");
    }
}

#[test]
fn a_form_method_override_is_as_strict_as_the_method() {
    let form = |path: &str, body: &str| {
        lab().send(
            2,
            "POST",
            path,
            body,
            "application/x-www-form-urlencoded",
            None,
        )
    };
    assert_eq!(
        form("/patients/7001", "_method=patch&name=x").action,
        "edit"
    );
    assert_eq!(
        form("/patients/7001/discharge", "_method=patch").action,
        "unknown"
    );
    assert_ne!(
        form("/patients/7001/discharge", "_method=get").action,
        "view"
    );
}

#[test]
fn nothing_said_around_a_mutation_turns_it_into_an_edit() {
    let action = |document: &str, extra: &[(&str, &str)]| {
        let mut body = json!({"query": document});
        for (name, value) in extra {
            body[*name] = (*value).into();
        }
        post("/graphql", &body).action
    };
    let discharge = "mutation { updatePatient(id: 7001) { ok } }";
    assert_eq!(action(discharge, &[]), "edit");
    for (document, extra) in [
        (
            "mutation updatePatient { updatePatient: dischargePatient(id: 7001) { ok } }",
            &[][..],
        ),
        (
            "mutation { dischargePatient(id: 7001) { ok } }",
            &[("operationName", "updatePatient"), ("op", "edit")],
        ),
        (
            "mutation { ...updatePatient } fragment updatePatient on Mutation \
             { dischargePatient(id: 7001) { ok } }",
            &[],
        ),
        (
            "mutation { updatePatient(id: 7001) { ok } dischargePatient(id: 7001) { ok } }",
            &[],
        ),
        (
            "mutation { # updatePatient\n dischargePatient(id: 7001) { ok } }",
            &[],
        ),
    ] {
        assert_ne!(action(document, extra), "edit", "{document}");
    }
    assert_eq!(
        action(
            "mutation { updatePatient(id: 7001, xm: \"x\") { ok } }",
            &[]
        ),
        "edit"
    );
}

#[test]
fn a_document_beside_a_plain_address_does_not_relax_it() {
    let path = "/patients/discharge";
    let plain = post(path, &json!({"id": 7001})).action;
    let read = post(path, &json!({"id": 7001, "query": "{ patients { id } }"}));
    assert_eq!(read.action, plain);
    let write = post(
        "/patients/7001/rename",
        &json!({"query": "mutation { updatePatient(id: 7001) { ok } }"}),
    );
    assert_eq!(write.action, "unknown", "{write:?}");
}

#[test]
fn a_mutation_at_a_registered_entry_opens_a_login_only_before_there_is_one() {
    let site = SiteSpec::from_json(
        r#"{"name":"demo","hosts":["local.test"],"origin":"http://local.test",
            "session":{"cookie":"SID"},"entries":["POST /graphql"],"business_ai":{}}"#,
    )
    .unwrap();
    let query = "mutation { login(name: \"li\", password: \"p\") { token } }";
    let body = json!({"query": query}).to_string();
    let mut anonymous = lab();
    anonymous.site = site.clone();
    anonymous.signed_in = false;
    assert_eq!(
        anonymous.request(2, "POST", "/graphql", &body, None).action,
        "entry"
    );
    let mut signed = lab();
    signed.site = site;
    let delete = json!({"query": "mutation { deletePatient(id: 7001) { ok } }"}).to_string();
    assert_eq!(
        signed.request(2, "POST", "/graphql", &delete, None).action,
        "delete"
    );
}

#[test]
fn a_document_is_read_up_to_its_limits_and_not_beyond() {
    let uses = |count: usize| {
        let args: Vec<_> = (0..count).map(|i| format!("a{i}: {i}")).collect();
        let args = args.join(", ");
        json!({"query": format!("{{ patients({args}) {{ id }} }}")})
    };
    assert!(!post("/graphql", &uses(1_024)).incomplete);
    assert!(post("/graphql", &uses(1_025)).incomplete);
    // The same number many times over counts once.
    let again = json!({"where": {"id": {"in": vec![7001; 2_000]}}});
    let input = post("/patients/search", &again);
    assert!(!input.incomplete, "{input:?}");

    // Numbers implied by conditions, and how deep they are looked for.
    let ids = |count: usize| {
        let ids: Vec<_> = (0..count).map(|i| 10_000 + i).collect();
        json!({"where": {"id": {"in": ids}}})
    };
    assert!(!post("/orders/search", &ids(200)).incomplete);
    assert!(post("/orders/search", &ids(301)).incomplete);
    let deep = |levels: usize| (1..levels).fold(json!(1), |inner, _| json!([inner]));
    assert!(!post("/orders/search", &deep(16)).incomplete);
    assert!(post("/orders/search", &deep(40)).incomplete);

    // A document whose `$` or escapes are not understood was not read.
    for query in [
        "{ patient(id: $ id) { id } }",
        "{ patient(id: \"\\u{39}\") { id } }",
    ] {
        assert!(
            post("/graphql", &json!({"query": query})).incomplete,
            "{query}"
        );
    }
}

#[test]
fn a_condition_that_is_turned_around_twice_selects_its_number() {
    let twice = [
        json!({"filter": {"$not": {"id": {"$ne": 0}}}}),
        json!({"filter": {"$nor": [{"id": {"$nin": [0]}}]}}),
        json!({"filter": {"id": {"$not": {"$ne": 0}}}}),
        json!({"filter": {"$not": {"id__ne": 0}}}),
        json!({"where": ["!", ["id", "!=", 0]]}),
        json!({"filter": {"not": true, "rules": [
            {"field": "id", "operator": "not_equal", "value": 0}]}}),
        json!({"filter": {"op": "not", "filters": [
            {"column": "id", "op": "nin", "value": [0]}]}}),
        // A word that negates nothing takes no negation away.
        json!({"filter": {"$not": {"id": {"$ne": 0}}}, "sort": "not"}),
    ];
    let fill = |body: &Value, id: u32| {
        let text = body.to_string().replace("[0]", &format!("[{id}]"));
        let text = text.replace(":0", &format!(":{id}"));
        text.replace(",0]", &format!(",{id}]"))
    };
    for body in &twice {
        for (id, allowed) in [(7001, true), (901, false)] {
            let body = fill(body, id);
            let input = lab().request(2, "POST", "/api/patients/query", &body, None);
            assert_eq!(passes(&input), allowed, "{body}: {input:?}");
        }
    }
    for (id, allowed) in [(7001, true), (901, false)] {
        let path = format!("/api/patients/query?filter[$not][id][$ne]={id}");
        let input = lab().request(2, "GET", &path, "", None);
        assert_eq!(passes(&input), allowed, "{path}: {input:?}");
    }
    // Once around, a condition leaves its number out.
    for body in [
        json!({"filter": {"id": {"$ne": 901}}}),
        json!({"filter": {"id": {"$nin": [901]}}}),
        json!({"filter": [["id", "not in", [901]]]}),
        json!({"column": "id", "op": "ne", "value": 901}),
    ] {
        let input = post("/api/patients/query", &body);
        assert!(passes(&input), "{body}: {input:?}");
    }
}

/// A complete JSON-RPC call whose message has the number `id`.
fn call(params: &Value, id: u32) -> String {
    json!({"jsonrpc": "2.0", "method": "call", "params": params, "id": id}).to_string()
}

/// A call that changes something, at `/rpc`.
fn change(lab: &mut Lab, request: u128, id: u32) -> BusinessInput {
    change_at(lab, request, "/rpc", id)
}

fn change_at(lab: &mut Lab, request: u128, path: &str, id: u32) -> BusinessInput {
    let body = json!({"jsonrpc": "2.0", "method": "record.delete", "params": {}, "id": id});
    lab.request(request, "POST", path, &body.to_string(), None)
}

/// Whether a number that this login was never shown is asked about.
fn asks(input: &BusinessInput) -> bool {
    input.targets.iter().any(|t| t.origin == "absent")
}

#[test]
fn a_plain_request_in_an_envelope_has_its_id_checked() {
    let shown = call(&json!({"id": 7001}), 901);
    for path in [
        "/api/patients/detail",
        "/api/patients/update",
        "/api/patients/delete",
        "/api/patients/zzz",
    ] {
        let input = lab().request(2, "POST", path, &shown, None);
        assert!(asks(&input), "{path}: {input:?}");
    }
}

#[test]
fn an_origin_that_answers_in_envelopes_numbers_its_messages() {
    let mut lab = lab();
    let none = json!({});
    // Nothing is known yet: a read goes on, a change counts as not read.
    let first = lab.request(2, "POST", "/rpc", &call(&none, 901), None);
    assert!(!asks(&first), "{first:?}");
    let refused = change(&mut lab, 3, 902);
    assert!(refused.incomplete, "{refused:?}");
    // None of these answers that call in an envelope.
    for answer in [
        r#"{"ok":true}"#,
        r#"{"jsonrpc":"2.0","id":5,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":901,"method":"call","params":{},"error":{}}"#,
    ] {
        lab.request(4, "POST", "/other/load", &call(&none, 901), None);
        lab.response(4, "/other/load", answer);
        let refused = change(&mut lab, 5, 902);
        assert!(refused.incomplete, "{answer}: {refused:?}");
    }
    // Nor does an envelope that answers what was no call.
    lab.request(6, "POST", "/other/load", r#"{"id":7001}"#, None);
    let answer = r#"{"jsonrpc":"2.0","id":7001,"result":{}}"#;
    lab.response(6, "/other/load", answer);
    let refused = change(&mut lab, 7, 902);
    assert!(refused.incomplete, "{refused:?}");
    let answer = r#"{"jsonrpc":"2.0","id":901,"result":{}}"#;
    lab.response(2, "/rpc", answer);
    let allowed = change(&mut lab, 8, 902);
    assert!(passes(&allowed), "{allowed:?}");
    // Anything beside the four names makes the id the number of a record.
    let mut more: Value = serde_json::from_str(&call(&none, 901)).unwrap();
    more["note"] = "x".into();
    let input = lab.request(9, "POST", "/rpc", &more.to_string(), None);
    assert!(asks(&input), "{input:?}");
}

/// The origin answers this read, with a `result` for its number or with `answer`.
fn answered(lab: &mut Lab, request: u128, path: &str, answer: Option<&str>) {
    if let Some(answer) = answer {
        lab.request(request, "GET", path, "", None);
        lab.response(request, path, answer);
    } else {
        lab.request(request, "POST", path, &call(&json!({}), 1), None);
        lab.response(request, path, r#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
    }
}

#[test]
fn the_nearest_address_that_answered_decides_about_envelopes() {
    let mut lab = lab();
    answered(&mut lab, 2, "/api/rpc", None);
    // A word for records of this site says more than one neighbour.
    let wrapped = change_at(&mut lab, 3, "/api/patients/delete", 901);
    assert!(asks(&wrapped), "{wrapped:?}");
    answered(
        &mut lab,
        4,
        "/api/patients",
        Some(r#"{"rows":[{"id":7001}]}"#),
    );
    let wrapped = change_at(&mut lab, 5, "/api/patients/delete", 901);
    assert!(asks(&wrapped), "{wrapped:?}");
    let unsure = change_at(&mut lab, 6, "/api/doDelete", 901);
    assert!(unsure.incomplete, "{unsure:?}");
    let message = change_at(&mut lab, 7, "/api/rpc", 901);
    assert!(passes(&message), "{message:?}");
}

#[test]
fn calls_with_an_address_for_every_method_number_their_messages() {
    let mut lab = lab();
    answered(&mut lab, 2, "/web/translations", Some(r#"{"lang":"zh"}"#));
    answered(&mut lab, 3, "/web/call/users/read", None);
    let button = change_at(&mut lab, 4, "/web/call/button", 901);
    assert!(passes(&button), "{button:?}");
    let named = change_at(&mut lab, 5, "/web/call/patients/delete", 901);
    assert!(asks(&named), "{named:?}");
    answered(&mut lab, 6, "/web/call/orders/read", None);
    let named = change_at(&mut lab, 7, "/web/call/patients/delete", 901);
    assert!(passes(&named), "{named:?}");
    let other = change_at(&mut lab, 8, "/web/session/delete", 901);
    assert!(other.incomplete, "{other:?}");
}

#[test]
fn many_plain_addresses_do_not_end_what_is_known_about_calls() {
    let mut lab = lab();
    answered(&mut lab, 2, "/web/call/users/read", None);
    for n in 0..1100u32 {
        let name: String = (0..4)
            .map(|at| char::from(b'a' + (n >> (3 * at) & 7) as u8))
            .collect();
        answered(
            &mut lab,
            3,
            &format!("/files/{name}"),
            Some(r#"{"ok":true}"#),
        );
    }
    let button = change_at(&mut lab, 4, "/web/call/button", 901);
    assert!(passes(&button), "{button:?}");
    // An answer next to a call is still noticed.
    answered(&mut lab, 5, "/api/rpc", None);
    answered(&mut lab, 6, "/api/names", Some(r#"{"ok":true}"#));
    let unsure = change_at(&mut lab, 7, "/api/doDelete", 901);
    assert!(unsure.incomplete, "{unsure:?}");
}

#[test]
fn an_address_that_takes_plain_documents_keeps_its_ids() {
    let mut lab = lab();
    let (none, shown) = (json!({}), json!({"id": 7001}));
    lab.request(2, "POST", "/web/action/load", &call(&none, 1), None);
    let answer = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
    lab.response(2, "/web/action/load", answer);
    lab.answers = "POST";
    lab.request(
        4,
        "POST",
        "/api/patients/update",
        r#"{"id":7001,"xm":"a"}"#,
        None,
    );
    lab.response(4, "/api/patients/update", r#"{"ok":true}"#);
    for path in ["/api/patients/delete", "/api/patients/detail"] {
        let wrapped = lab.request(5, "POST", path, &call(&shown, 901), None);
        assert!(asks(&wrapped), "{path}: {wrapped:?}");
    }
    let other = lab.request(6, "POST", "/web/dataset/run", &call(&none, 901), None);
    assert!(!asks(&other), "{other:?}");
}
