//! Public site configuration contract shared by the gateway and control plane.

use serde_json::{Value, json};
use xshield_core::context::{ActionMode, ActionRule, ConfigError, SiteSpec, VisitorActions};

fn proposal() -> Value {
    json!({
        "name":"juice", "hosts":["judge.example.com"], "origin":"http://localhost:3000",
        "session":{"cookie":"SID"}, "entries":["/"], "bypass":["/main.js"],
        "visitor_actions": {"mode":"preview", "rules":[{
            "key":"POST /rest/chat",
            "from":{"entry":"/", "html_sha256":"a".repeat(64),
                "scripts":[{"path":"/main.js", "sha256":"b".repeat(64)}]},
            "json":{"messages":[{"role":["user","assistant"],"content":"string"}]}
        }]}
    })
}

#[test]
fn continuation_can_tighten_an_entry_but_requires_distinct_declared_sources() {
    let mut value = proposal();
    value["entries"] = json!(["/", "/catalog/*"]);
    value["advanced"] = json!({"secret_fields":["answer"]});
    let rule = &mut value["visitor_actions"]["rules"][0];
    rule["key"] = json!("POST /create");
    rule["json"] = json!({"fields":[{"path":"choice.id","kind":"number"}]});
    rule["continuation"] = json!({"mode":"preview","key":"POST /catalog/complete","created":"data.id","into":"UserId",
        "fields":[{"path":"UserId","kind":"number"},{"path":"choice","kind":"number"},{"path":"answer","kind":"string"}],
        "selection":{"list":"/catalog/options","items":"data[].id","chosen":"choice.id","into":"choice"}});
    let spec = SiteSpec::from_value(&value).unwrap();
    assert_eq!(
        serde_json::to_value(spec).unwrap()["visitor_actions"]["rules"],
        value["visitor_actions"]["rules"]
    );
    for (pointer, replacement) in [
        ("/key", json!("POST /create")),
        ("/key", json!("POST /main.js")),
        ("/key", json!("POST /catalog/*")),
        ("/created", json!("choice.id")),
        ("/into", json!("answer")),
        ("/selection/into", json!("UserId")),
        ("/selection/items", json!("id")),
        ("/selection/list", json!("/not-public")),
        ("/selection/chosen", json!("unlisted")),
        ("/fields/0/kind", json!("string")),
        ("/mode", json!("auto")),
        ("/selection", Value::Null),
    ] {
        let mut invalid = value.clone();
        *invalid["visitor_actions"]["rules"][0]["continuation"]
            .pointer_mut(pointer)
            .unwrap() = replacement;
        assert!(SiteSpec::from_value(&invalid).is_err(), "{pointer}");
    }
    value["advanced"] = json!({});
    assert!(SiteSpec::from_value(&value).is_err());
}

#[test]
fn visitor_rules_survive_version_storage_and_preserve_old_sites() {
    let mut value = proposal();
    let site = SiteSpec::from_value(&value).unwrap();
    let actions: &VisitorActions = site.visitor_actions().unwrap();
    assert_eq!(actions.mode, ActionMode::Preview);
    assert!(!actions.diagnostics);
    let rule: &ActionRule = &actions.rules[0];
    assert!(!site.action_conflict(rule));
    assert_eq!(rule.from.entry, "/");
    assert_eq!(rule.from.scripts[0].path, "/main.js");
    assert_eq!(rule.json.messages[0].role, ["user", "assistant"]);
    assert!(!site.objects().knows_function("POST", "/rest/chat"));

    value["visitor_actions"]["mode"] = json!("active");
    value["visitor_actions"]["diagnostics"] = json!(true);
    value["visitor_actions"]["rules"][0]["from"]["scripts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"/dist/chat.mjs", "sha256":"c".repeat(64)}));
    let site = SiteSpec::from_json(&value.to_string()).unwrap();
    let actions = site.visitor_actions().unwrap();
    assert_eq!(actions.mode, ActionMode::Active);
    assert!(actions.diagnostics);
    assert_eq!(
        serde_json::from_value::<VisitorActions>(value["visitor_actions"].clone()).unwrap(),
        *actions
    );
    assert_eq!(
        serde_json::to_value(&site).unwrap()["visitor_actions"],
        value["visitor_actions"]
    );
    assert_eq!(
        serde_json::from_value::<SiteSpec>(value.clone()).unwrap(),
        site
    );

    value.as_object_mut().unwrap().remove("visitor_actions");
    value["session"] = json!({"header":"X-Xshield-Action"});
    let old = SiteSpec::from_value(&value).unwrap();
    assert!(old.visitor_actions().is_none());
    assert!(
        serde_json::to_value(old)
            .unwrap()
            .get("visitor_actions")
            .is_none()
    );
}

#[test]
fn invalid_message_contracts_are_not_publishable() {
    let proposal = proposal();
    let rule = &proposal["visitor_actions"]["rules"][0];
    for (field, invalid) in [
        ("", Value::Null),
        ("/mode", json!({"active":null})),
        ("/mode", json!("observe")),
        ("/rules", json!([])),
        ("/rules", json!([rule, rule])),
        ("/rules/0/key", json!("GET /rest/chat")),
        ("/rules/0/key", json!("POST /rest/chat?mode=1")),
        ("/rules/0/key", json!("POST /rest/*")),
        ("/rules/0/key", json!("POST /rest/other")),
        ("/rules/0/from/html_sha256", json!("a".repeat(63))),
        ("/rules/0/from/html_sha256", json!("A".repeat(64))),
        ("/rules/0/from/scripts", json!([])),
        (
            "/rules/0/from/scripts",
            json!([["/main.js", "b".repeat(64)]]),
        ),
        ("/rules/0/from/scripts/0/sha256", json!("g".repeat(64))),
        ("/rules/0/json/messages", json!([])),
        ("/rules/0/json/messages", json!([{}, {}])),
        ("/rules/0/json/messages/0", json!([["user"], "string"])),
        ("/rules/0/json/messages/0/role", json!([])),
        ("/rules/0/json/messages/0/role", json!(["user", "user"])),
        ("/rules/0/json/messages/0/role", json!(["system"])),
        ("/rules/0/json/messages/0/content", json!("number")),
    ] {
        let mut value = proposal.clone();
        *value["visitor_actions"].pointer_mut(field).unwrap() = invalid;
        assert!(
            matches!(
                SiteSpec::from_value(&value),
                Err(ConfigError::VisitorActions(_))
            ),
            "{field}"
        );
    }
    for field in [
        "",
        "/rules/0",
        "/rules/0/from",
        "/rules/0/from/scripts/0",
        "/rules/0/json",
        "/rules/0/json/messages/0",
    ] {
        let mut value = proposal.clone();
        value["visitor_actions"].pointer_mut(field).unwrap()["extra"] = json!(true);
        assert!(SiteSpec::from_value(&value).is_err(), "{field}");
    }
    let text = proposal
        .to_string()
        .replace(r#""role":"#, r#""role":["assistant"],"role":"#);
    assert!(SiteSpec::from_json(&text).is_err());
}

#[test]
fn distinct_operations_share_a_single_consistent_release() {
    let mut spec = proposal();
    let from = spec["visitor_actions"]["rules"][0]["from"].clone();
    let extra = json!({"key":"POST /api/Users/","route":"#/register","from":from,
        "json":{"fields":[{"path":"email","kind":"string"},{"path":"question.id","kind":"number"}]}});
    spec["visitor_actions"]["rules"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    let site = SiteSpec::from_json(&spec.to_string()).unwrap();
    assert_eq!(
        site.visitor_actions().unwrap().rules[1].target(),
        "/api/Users/"
    );
    for (field, value) in [
        ("/key", json!("POST /rest/chat")),
        ("/key", json!("POST /api/*")),
        ("/route", json!("#/register?value=1")),
        ("/from/html_sha256", json!("d".repeat(64))),
        ("/json/fields/1/path", json!("email")),
        ("/json/fields/1/path", json!("email.id")),
        ("/json/fields/0/kind", json!("any")),
    ] {
        let mut candidate = spec.clone();
        *candidate["visitor_actions"]["rules"][1]
            .pointer_mut(field)
            .unwrap() = value;
        assert!(
            SiteSpec::from_json(&candidate.to_string()).is_err(),
            "{field}"
        );
    }
    spec["visitor_actions"]["rules"][1]["json"]["messages"] = json!([]);
    assert!(SiteSpec::from_json(&spec.to_string()).is_err());
}

#[test]
fn a_release_needs_distinct_local_scripts_and_an_exact_entry() {
    for path in [
        "//other/main.js",
        "https://other/main.js",
        "/*.js",
        "/{id}.js",
        "/a/../main.js",
        "/%2e/main.js",
        "/x.js?rev=2",
        "/x.js#fragment",
        "/_xshield/visitor-v1.js",
    ] {
        let mut value = proposal();
        value["visitor_actions"]["rules"][0]["from"]["scripts"][0]["path"] = json!(path);
        assert!(SiteSpec::from_value(&value).is_err(), "{path}");
        value = proposal();
        value["entries"] = json!([path]);
        value["visitor_actions"]["rules"][0]["from"]["entry"] = json!(path);
        assert!(SiteSpec::from_value(&value).is_err(), "{path}");
    }
    let mut value = proposal();
    value["entries"] = json!(["/app/*"]);
    value["visitor_actions"]["rules"][0]["from"]["entry"] = json!("/app/home");
    assert!(SiteSpec::from_value(&value).is_err());
    value["entries"] = json!(["/app/*", "/app/home"]);
    let scripts = |n| {
        (0..n)
            .map(|i| json!({"path":format!("/{i}.js"),"sha256":"f".repeat(64)}))
            .collect::<Vec<_>>()
    };
    value["visitor_actions"]["rules"][0]["from"]["scripts"] = json!(scripts(8));
    assert!(SiteSpec::from_value(&value).is_ok());
    value["visitor_actions"]["rules"][0]["from"]["scripts"] = json!(scripts(9));
    assert!(SiteSpec::from_value(&value).is_err());
    let mut value = proposal();
    value["visitor_actions"]["rules"][0]["from"]["scripts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"/main.js", "sha256":"c".repeat(64)}));
    assert!(SiteSpec::from_value(&value).is_err());
}

#[test]
fn routing_and_reserved_transport_are_checked_before_publication() {
    for change in [
        json!({"entries":["/", "/rest/chat"]}),
        json!({"entries":["/", "/rest/*"]}),
        json!({"bypass":["/"]}),
        json!({"bypass":["/rest/c*"]}),
        json!({"routes":[{"path":"/rest", "name_from":[["query.op"]]}]}),
        json!({"routes":[{"path":"/rest/chat", "name_from":[["body.op"]]}]}),
        json!({"session":{"header":"x-XSHIELD-action"}}),
        json!({"session":{"cookie":"__Host-xshield-visitor"}}),
        json!({"routes":[{"path":"/api", "name_from":[["query.op","header.X-Xshield-Action"]]}]}),
        json!({"entries":["/", "/_xshield/visitor-v1.js"]}),
        json!({"bypass":["/_xshield/*"]}),
        json!({"routes":[{"path":"/_xshield", "name_from":[["query.op"]]}]}),
        json!({"objects":{"functions":[{"key":"GET /_xshield/visitor-v1.js","source":"admin"}]}}),
        json!({"advanced":{"field_kinds":[{"field":"content", "kind":"patient", "in":["/rest/*"]}]}}),
    ] {
        let mut value = proposal();
        value
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert!(
            matches!(
                SiteSpec::from_value(&value),
                Err(ConfigError::VisitorActions(_))
            ),
            "{change}"
        );
    }
}

#[test]
fn object_map_replacement_and_full_writes_agree_on_conflicts() {
    let site = SiteSpec::from_value(&proposal()).unwrap();
    let rule = &site.visitor_actions().unwrap().rules[0];
    for (objects, conflict) in [
        (
            json!({"functions":[{"key":"POST /REST/{name}","source":"admin","tier":"admin","reliability":"high"}]}),
            true,
        ),
        (
            json!({"functions":[{"key":"POST /rest/chat","source":"admin"}]}),
            false,
        ),
        (
            json!({"functions":[{"key":"GET /rest/chat","source":"rule"}],"ask_unknown_functions":true}),
            false,
        ),
        (
            json!({"classes":[{"id":"doc","name":"Doc"}],"slots":[{"key":"POST /rest/chat body.doc","class":"doc","source":"rule"}]}),
            true,
        ),
        (
            json!({"classes":[{"id":"doc","name":"Doc"}],"slots":[{"key":"POST /rest/{id} path[1]","class":"doc","source":"rule","accepts_public":false,"reliability":"high"}]}),
            true,
        ),
        (
            json!({"classes":[{"id":"doc","name":"Doc"}],"slots":[{"key":"POST /rest/chat body.doc","class":"doc","source":"rule","paused":true}]}),
            false,
        ),
    ] {
        let mut value = proposal();
        value["objects"] = objects.clone();
        let updated = site
            .clone()
            .with_objects(serde_json::from_value(objects).unwrap());
        assert_eq!(updated.action_conflict(rule), conflict);
        assert_eq!(updated.validate_visitor_actions().is_err(), conflict);
        assert_eq!(SiteSpec::from_value(&value).is_err(), conflict);
    }
}
