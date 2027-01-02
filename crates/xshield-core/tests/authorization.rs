//! Public authorization contract used by the judge and the response filter.

use serde_json::{Value, json};
use xshield_core::context::authorization::{Authorization, FlowStep, Rule, matches_key};

fn policy(rules: &Value) -> Authorization {
    serde_json::from_value(json!({"rules": rules})).unwrap()
}

#[test]
fn lookup_and_source_matching_share_method_and_segment_boundaries() {
    let auth = policy(&json!([
        {"key":"GET /", "action":"read"},
        {"key":"GET /orders/{id}/lines", "action":"read"},
        {"key":"POST /orders/{id}/lines", "action":"create"},
        {"key":"GET /orders/7/lines/", "action":"read"}
    ]));
    assert!(auth.validate());
    assert_eq!(auth.find("GET", "/"), Some(&auth.rules[0]));
    assert_eq!(auth.find("POST", "/orders/7/lines"), Some(&auth.rules[2]));
    assert_eq!(auth.find("GET", "/orders/7/lines/"), Some(&auth.rules[3]));
    for id in ["7", "ord-7", "abc", "x_v1.2~"] {
        let path = format!("/orders/{id}/lines");
        assert_eq!(auth.find("GET", &path), Some(&auth.rules[1]));
        assert!(matches_key(&auth.rules[1].key, "GET", &path));
    }
    for (method, path) in [
        ("HEAD", "/"),
        ("get", "/orders/7/lines"),
        ("GET", "/Orders/7/lines"),
        ("GET", "/orders//lines"),
        ("GET", "/orders/7/8/lines"),
        ("GET", "/orders/%2F/lines"),
        ("GET", "/orders/../lines"),
        ("GET", "/orders/{id}/lines"),
        ("GET", "/orders/7/lines?x=1"),
    ] {
        assert!(auth.find(method, path).is_none(), "{method} {path}");
        assert!(!matches_key(&auth.rules[1].key, method, path));
    }
    assert!(!matches_key("GET /mine data[].id", "GET", "/mine"));
    assert!(!matches_key("GET /mine", "POST", "/mine"));
    for (key, method, path) in [
        ("GET /{id}/{id}", "GET", "/a/b"),
        ("get /mine", "get", "/mine"),
        ("ANY /mine", "ANY", "/mine"),
    ] {
        let invalid = policy(&json!([{"key":key, "action":"read"}]));
        assert!(!invalid.validate());
        assert!(invalid.find(method, path).is_none());
        assert!(!matches_key(key, method, path));
    }
}

#[test]
fn ambiguous_rules_cannot_be_resolved_by_order_or_privilege() {
    for other in [
        "GET /orders/{id}/lines",
        "GET /orders/7/lines",
        "GET /orders/7/{id}",
    ] {
        let mut auth = policy(&json!([
            {"key":"GET /orders/{id}/lines", "action":"read"},
            {"key":other, "action":"read", "role":"admin"}
        ]));
        for _ in 0..2 {
            assert!(!auth.validate(), "{other}");
            assert!(auth.find("GET", "/orders/7/lines").is_none());
            auth.rules.reverse();
        }
    }
}

#[test]
fn constrained_reads_and_all_other_actions_are_high_risk() {
    let plain = json!({"key":"GET /orders", "action":"read"});
    let mut rule: Rule = serde_json::from_value(plain.clone()).unwrap();
    assert_eq!(serde_json::to_value(&rule).unwrap(), plain);
    assert!(!rule.high_risk());
    assert!(rule.write_allowed(b""));
    assert!(rule.response_allowed(b"not JSON"));
    for field in [
        json!({"role":"admin"}),
        json!({"tenant":"query.org"}),
        json!({"object":"body.ids[]", "sources":["GET /mine data[].id"]}),
        json!({"write_fields":["name"]}),
        json!({"deny_response_fields":["[].contact"]}),
    ] {
        let mut input = plain.clone();
        input
            .as_object_mut()
            .unwrap()
            .extend(field.as_object().unwrap().clone());
        let auth = policy(&json!([input]));
        assert!(auth.validate());
        assert!(auth.rules[0].high_risk());
    }
    for action in ["create", "update", "delete", "export", "approve", "grant"] {
        action.clone_into(&mut rule.action);
        assert!(rule.high_risk());
        assert!(
            Authorization {
                rules: vec![rule.clone()]
            }
            .validate()
        );
    }
}

#[test]
fn object_evidence_requires_a_request_position_and_explicit_response_positions() {
    let mut rules = json!([{
        "key":"PATCH /api/orders/{id}", "action":"update", "role":"team:editor",
        "tenant":"body.tenantId", "object":"path[2]",
        "sources":["GET /mine data[].id", "GET /teams/{id}/orders [].id"]
    }]);
    for at in [
        "path[2]",
        "query.orderId",
        "body.items[].id",
        "body.ids[]",
        "body[].order.id",
    ] {
        rules[0]["object"] = json!(at);
        let auth = policy(&rules);
        assert!(auth.validate(), "{at}");
        assert_eq!(serde_json::to_value(&auth).unwrap()["rules"], rules);
    }
    for (name, invalid) in [
        ("key", json!("GET /orders/*")),
        ("key", json!("GET /orders/{name}")),
        ("key", json!("GET /{id}/orders/{id}")),
        ("key", json!("POST  /orders")),
        ("key", json!("GET /orders/../all")),
        ("key", json!("get /orders")),
        ("action", json!("publish")),
        ("role", json!(" Admin ")),
        ("tenant", json!("body.org[]")),
        ("object", json!("path[3]")),
        ("object", json!("path[02]")),
        ("object", json!("body.[].id")),
        ("object", json!("body.items[0].id")),
        ("object", json!("response.id")),
        ("sources", json!([])),
        ("sources", json!(["*"])),
        ("sources", json!(["GET /mine"])),
        ("sources", json!(["GET /mine data..id"])),
        ("sources", json!(["GET /mine *"])),
        (
            "sources",
            json!(["GET /mine data[].id", "GET /mine data[].id"]),
        ),
        ("write_fields", json!(["items.[].id"])),
        ("write_fields", json!(["id", "id"])),
        ("deny_response_fields", json!(["items[*].key"])),
    ] {
        let mut input = rules.clone();
        input[0][name] = invalid;
        assert!(!policy(&input).validate(), "{}", input[0][name]);
    }
    rules[0].as_object_mut().unwrap().remove("object");
    assert!(!policy(&rules).validate());
}

#[test]
fn configuration_requires_named_fields_with_unique_keys() {
    for raw in [
        r#"{"rules":[["GET /orders","read"]]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","flow":["order",[],"open","body.id","id",30]}]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","role":null}]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","flow":null}]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","object_id":"body.id"}]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","role":"editor","role":"admin"}]}"#,
        r#"{"rules":[{"key":"GET /orders","action":"read","flow":{"name":"a","name":"b","to":"done","ttl_seconds":1}}]}"#,
    ] {
        assert!(serde_json::from_str::<Authorization>(raw).is_err(), "{raw}");
    }
    assert!(!policy(&json!([])).validate());
}

fn workflow() -> Value {
    json!([
        {"key":"POST /orders", "action":"create",
         "flow":{"name":"order", "to":"draft", "capture":"data.id", "ttl_seconds":300}},
        {"key":"POST /orders/{id}/check", "action":"read",
         "flow":{"name":"order", "from":["draft"], "to":"checked", "bind":"path[1]", "ttl_seconds":60}},
        {"key":"POST /orders/{id}/close", "action":"approve",
         "flow":{"name":"order", "from":["draft","checked"], "bind":"path[1]", "ttl_seconds":1}}
    ])
}

#[test]
fn flow_defaults_are_explicit_on_the_wire_and_steps_can_be_out_of_order() {
    let mut auth = policy(&workflow());
    let end: &FlowStep = auth.rules[2].flow.as_ref().unwrap();
    assert!(end.to.is_empty());
    assert!(auth.rules[1].high_risk());
    assert!(auth.validate());
    let wire = serde_json::to_value(&auth).unwrap();
    assert_eq!(wire["rules"][0]["flow"]["from"], json!([]));
    assert_eq!(wire["rules"][2]["flow"]["to"], "");
    assert_eq!(serde_json::from_value::<Authorization>(wire).unwrap(), auth);
    auth.rules.reverse();
    assert!(auth.validate());
}

#[test]
fn a_binding_must_be_available_on_every_path_to_the_step_that_checks_it() {
    let mut rules = workflow();
    rules[0]["flow"].as_object_mut().unwrap().remove("capture");
    assert!(!policy(&rules).validate());
    rules[0]["flow"]["bind"] = json!("body.orderId");
    rules[1]["flow"].as_object_mut().unwrap().remove("bind");
    assert!(policy(&rules).validate());
    rules.as_array_mut().unwrap().push(json!({
        "key":"POST /import", "action":"create",
        "flow":{"name":"order", "to":"checked", "ttl_seconds":20}
    }));
    assert!(!policy(&rules).validate());
    rules[3]["flow"]["capture"] = json!("receipt.id");
    assert!(policy(&rules).validate());
}

#[test]
fn flows_reject_dangling_states_cycles_and_ambiguous_bindings() {
    for (step, field, value) in [
        (0, "name", json!("other")),
        (0, "to", json!("")),
        (0, "capture", json!("data[].id")),
        (1, "bind", json!("body.ids[]")),
        (1, "from", json!(["missing", "draft"])),
        (1, "from", json!(["draft", "draft"])),
        (1, "from", json!(["draft", "checked"])),
        (2, "to", json!("draft")),
        (2, "from", json!(["draft"])),
        (2, "capture", json!("id")),
        (1, "ttl_seconds", json!(0)),
        (0, "ttl_seconds", json!(3601)),
    ] {
        let mut input = workflow();
        input[step]["flow"][field] = value;
        assert!(!policy(&input).validate(), "step {step} {field}");
    }
    let mut input = workflow();
    input.as_array_mut().unwrap().extend([
        json!({"key":"POST /a", "action":"approve", "flow":{"name":"order","from":["b"],"to":"a","ttl_seconds":5}}),
        json!({"key":"POST /b", "action":"approve", "flow":{"name":"order","from":["a"],"to":"b","ttl_seconds":5}}),
    ]);
    assert!(!policy(&input).validate());
}

#[test]
fn restrictions_cover_every_array_item_and_preserve_full_paths() {
    let rule: Rule = serde_json::from_value(json!({
        "key":"PATCH /orders", "action":"update",
        "write_fields":["items[].id", "items[].details.name", "tags[]", "[].id"],
        "deny_response_fields":["items[].details.private", "[].private", "groups[][].private"]
    }))
    .unwrap();
    assert!(rule.write_allowed(
        br#"{"items":[{"id":1,"details":{"name":"one"}},{"id":2}],"tags":["a","b"]}"#
    ));
    assert!(rule.write_allowed(br#"[{"id":-1},{"id":1.5}]"#));
    assert!(rule.response_allowed(br#"{"items":[{"private":true,"details":{"name":"one"}}]}"#));
    assert!(rule.response_allowed(br#"{"items":[]}"#));
    for bad in [
        r#"{"items":[{"id":1},{"id":2,"role":"owner"}]}"#,
        r#"{"items":{"id":1}}"#,
        r#"{"tags":[{"value":1}]}"#,
        r#"{"items":[{"details":{"name":"n"},"unchecked":{}}]}"#,
        r#"{"items":[{"id":1}],"hidden":[]}"#,
        r#"{"admin":null}"#,
        r#"{"tags":false}"#,
    ] {
        assert!(!rule.write_allowed(bad.as_bytes()), "{bad}");
    }
    for bad in [
        r#"{"items":[{"id":1},{"details":{"private":null}}]}"#,
        r#"[{"name":"a"},{"private":false}]"#,
        r#"{"groups":[[{"private":"value"}]]}"#,
        r#"[{"pri\u0076ate":{"text":"value"}}]"#,
    ] {
        assert!(!rule.response_allowed(bad.as_bytes()), "{bad}");
    }
}

#[test]
fn snapshots_and_field_checks_reject_the_same_ambiguous_or_partial_documents() {
    let rule: Rule = serde_json::from_value(json!({
        "key":"POST /orders", "action":"create", "write_fields":["data[].id"], "deny_response_fields":["private"]
    })).unwrap();
    let good = " {\"data\":[{\"id\":1},{\"id\":2}]} \n".as_bytes();
    assert!(Rule::valid_document(good) && rule.write_allowed(good) && rule.response_allowed(good));
    let reject = |body: &[u8]| {
        assert!(!Rule::valid_document(body));
        assert!(!rule.write_allowed(body));
        assert!(!rule.response_allowed(body));
    };
    for bad in [
        "",
        " ",
        r#"{"data":[{"id":1}]"#,
        r#"{"data":[{"id":1}]}{}"#,
        r#"{"data":[{"id":1,"\u0069d":2}]}"#,
        r#"{"data":[{"id":1}],"data":[{"id":2}]}"#,
        r#"{"data[].id":1}"#,
        r#"{"data[]":{"id":1}}"#,
        r#"{"data":[{"":1}]}"#,
        r#"{"data":[{"id":1}],"meta":{"a":1,"a":2}}"#,
    ] {
        reject(bad.as_bytes());
    }
    reject(b"{\"data\":\"\xff\"}");
    for (body, readable) in [
        (
            r#"{"params":{"@type":"java.util.HashMap","住院号":1,"a.b":2}}"#,
            true,
        ),
        (r#"{"params":{"@type":"a","\u0040type":"b"}}"#, false),
    ] {
        reject(body.as_bytes());
        assert_eq!(Rule::readable_document(body.as_bytes()), readable);
    }
    let nested = |depth| format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
    assert!(Rule::valid_document(nested(16).as_bytes()));
    reject(nested(17).as_bytes());
    let mut full = good.to_vec();
    full.resize(1024 * 1024, b' ');
    assert!(Rule::valid_document(&full));
    full.push(b' ');
    reject(&full);
}
