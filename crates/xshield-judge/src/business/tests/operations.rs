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
