//! Site opt-in, transport ownership and policy-version isolation.

use serde_json::{Value, json};
use xshield_core::context::config::{BusinessAi, ConfigError, Mode, OnJevUnavailable, SiteSpec};

fn site() -> Value {
    json!({
        "name": "orders-example-test", "hosts": ["orders.example.test"],
        "origin": "https://origin.example.test", "session": {"cookie": "SID"},
        "entries": ["GET /", "POST /login"], "business_ai": {}
    })
}

#[test]
fn opt_in_defaults_and_separate_exceptions_round_trip() {
    let mut input = site();
    let standard = SiteSpec::from_json(&input.to_string()).unwrap();
    assert_eq!(standard.mode(), Mode::Observe);
    assert_eq!(standard.business_ai(), Some(&BusinessAi::default()));
    assert_eq!(standard.on_jev_unavailable(), OnJevUnavailable::Deny);
    assert_eq!(
        standard.matching_method_entry("POST", "/login"),
        Some("POST /login")
    );
    assert_eq!(standard.matching_method_entry("GET", "/login"), None);
    assert!(standard.authorization().is_none());
    let stored = serde_json::to_value(&standard).unwrap();
    let wizard: Value = serde_json::from_str(include_str!(
        "../../../web/console/tests/fixtures/business-site.json"
    ))
    .unwrap();
    assert_eq!(stored, wizard);
    assert_eq!(
        stored["business_ai"],
        json!({"evidence_ttl_minutes":480, "on_unknown":"deny"})
    );
    assert_eq!(SiteSpec::from_value(&stored).unwrap(), standard);
    input["mode"] = json!("enforce");
    input["business_ai"] = json!({"on_unknown":"allow"});
    let unknown = SiteSpec::from_value(&input).unwrap();
    assert_eq!(
        unknown.business_ai().unwrap().on_unknown,
        OnJevUnavailable::Allow
    );
    assert_eq!(unknown.on_jev_unavailable(), OnJevUnavailable::Deny);
    input["on_jev_unavailable"] = json!("allow");
    for ttl in [1, 1440] {
        input["business_ai"] = json!({"evidence_ttl_minutes":ttl});
        let fault = SiteSpec::from_value(&input).unwrap();
        assert_eq!(fault.mode(), Mode::Enforce);
        assert_eq!(fault.on_jev_unavailable(), OnJevUnavailable::Allow);
        assert_eq!(
            fault.business_ai(),
            Some(&BusinessAi {
                evidence_ttl_minutes: ttl,
                on_unknown: OnJevUnavailable::Deny,
            })
        );
        assert_eq!(
            serde_json::from_value::<SiteSpec>(serde_json::to_value(&fault).unwrap()).unwrap(),
            fault
        );
        assert_ne!(fault.policy_scope(), unknown.policy_scope());
    }
}

#[test]
fn invalid_sections_cannot_disable_or_weaken_opt_in() {
    let mut input = site();
    for policy in [
        Value::Null,
        json!([]),
        json!([480, "allow"]),
        json!(true),
        json!({"on_unknown":"observe"}),
        json!({"on_unknown":null}),
        json!({"evidence_ttl_minutes":null}),
        json!({"evidence_ttl_minutes":0}),
        json!({"evidence_ttl_minutes":-1}),
        json!({"evidence_ttl_minutes":1441}),
        json!({"evidence_ttl_minutes":1.5}),
        json!({"evidence_ttl_minutes":"480"}),
        json!({"on_jev_unavailable":"allow"}),
        json!({"enabled":false}),
    ] {
        input["business_ai"] = policy;
        assert!(SiteSpec::from_value(&input).is_err());
        assert!(serde_json::from_value::<SiteSpec>(input.clone()).is_err());
    }
    let duplicate = site().to_string().replace(
        r#""business_ai":{}"#,
        r#""business_ai":{"on_unknown":"deny","on_unknown":"allow"}"#,
    );
    assert!(SiteSpec::from_json(&duplicate).is_err());
}

#[test]
fn rollback_preserves_existing_authorization_but_starts_a_new_scope() {
    let mut input = site();
    input["authorization"] = json!({"rules":[{
        "key":"PATCH /orders/{id}", "action":"update", "object":"path[1]",
        "sources":["GET /mine data[].id"], "write_fields":["title"]
    }]});
    let enabled = SiteSpec::from_value(&input).unwrap().with_policy_version(2);
    assert_eq!(
        enabled.authorization_sources("GET", "/mine"),
        ["GET /mine data[].id"]
    );
    input.as_object_mut().unwrap().remove("business_ai");
    let original = SiteSpec::from_value(&input).unwrap().with_policy_version(1);
    assert!(original.business_ai().is_none());
    assert_eq!(original.authorization(), enabled.authorization());
    let stored = serde_json::to_value(&original).unwrap();
    assert!(stored.get("business_ai").is_none());
    let rollback = SiteSpec::from_value(&stored)
        .unwrap()
        .with_policy_version(3);
    assert_eq!(serde_json::to_value(&rollback).unwrap(), stored);
    assert_ne!(original.policy_scope(), rollback.policy_scope());
    assert_ne!(enabled.policy_scope(), rollback.policy_scope());
}

#[test]
fn hook_transport_is_reserved_only_for_opted_in_sites() {
    for change in [
        json!({"session":{"header":"x-Xshield-page"}}),
        json!({"session":{"header":"X-XSHIELD-ACTION"}}),
        json!({"session":{"header":"Cookie"}}),
        json!({"session":{"cookie":"xshield-visitor"}}),
        json!({"session":{"cookie":"__Host-xshield-visitor"}}),
        json!({"entries":["GET /_xshield/visitor-v1.js"]}),
        json!({"entries":["GET /_xshield/{id}"]}),
        json!({"entries":["HEAD /{id}/visitor-v1.js"]}),
        json!({"bypass":["/_xshield/visitor-v1.js"]}),
        json!({"routes":[{"path":"/_xshield","name_from":[["query.op"]]}]}),
        json!({"routes":[{"path":"/api","name_from":[["body.name","header.X-Xshield-Page"]]}]}),
        json!({"routes":[{"path":"/api","name_from":[["header.x-xshield-action"]]}]}),
        json!({"authorization":{"rules":[{"key":"GET /_xshield/{id}","action":"read","role":"admin"}]}}),
    ] {
        let mut input = site();
        input
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert!(SiteSpec::from_value(&input).is_err(), "{change}");
        input.as_object_mut().unwrap().remove("business_ai");
        assert!(SiteSpec::from_value(&input).is_ok(), "{change}");
    }
    let mut input = site();
    input["session"] = json!({"cookie":"SID","header":"Authorization"});
    assert!(SiteSpec::from_value(&input).is_err());
}

#[test]
fn opt_in_requires_method_entries_and_explicit_static_files() {
    let mut input = site();
    for entries in [
        json!(["/login"]),
        json!(["GET /*"]),
        json!(["GET /{id}"]),
        json!(["HEAD /{id}/"]),
        json!(["GET /", "/login"]),
    ] {
        input["entries"] = entries;
        assert_eq!(SiteSpec::from_value(&input), Err(ConfigError::Entries));
    }
    input["entries"] = json!(["POST /login", "GET /share/{id}"]);
    let scoped = SiteSpec::from_value(&input).unwrap();
    assert_eq!(
        scoped.matching_method_entry("GET", "/share/42"),
        Some("GET /share/{id}")
    );
    assert_eq!(scoped.matching_method_entry("GET", "/orders"), None);
    assert_eq!(scoped.matching_method_bypass("GET", "/assets/app.js"), None);
    for path in ["/*", "/assets/*", "GET /assets/*", "/data", "/{id}.js"] {
        input["bypass"] = json!([path]);
        assert_eq!(SiteSpec::from_value(&input), Err(ConfigError::Bypass));
    }
    let path = "/assets/app.js";
    input["bypass"] = json!([path]);
    let spec = SiteSpec::from_value(&input).unwrap();
    for method in ["GET", "HEAD"] {
        assert_eq!(spec.matching_method_bypass(method, path), Some(path));
        assert_eq!(
            spec.matching_method_bypass(method, "/assets/other.js"),
            None
        );
    }
    assert_eq!(spec.matching_method_bypass("POST", path), None);
    assert_eq!(spec.matching_bypass(path), None);
}

#[test]
fn independent_function_edits_recheck_the_reserved_script() {
    let enabled = SiteSpec::from_value(&site()).unwrap();
    let mut legacy = site();
    legacy.as_object_mut().unwrap().remove("business_ai");
    legacy["objects"] = json!({"functions":[{
        "key":"GET /_xshield/visitor-v1.js", "source":"admin"
    }]});
    let legacy = SiteSpec::from_value(&legacy).unwrap();
    assert_eq!(legacy.validate_business_ai(), Ok(()));
    let edited = enabled.with_objects(legacy.objects().clone());
    assert!(matches!(
        edited.validate_business_ai(),
        Err(ConfigError::Objects(_))
    ));
    assert!(matches!(
        SiteSpec::from_value(&serde_json::to_value(edited).unwrap()),
        Err(ConfigError::Objects(_))
    ));
}

#[test]
fn the_existing_budget_applies_to_both_site_policies() {
    let mut input = site();
    for _ in 0..2 {
        let defaults = SiteSpec::from_value(&input).unwrap();
        assert_eq!(defaults.advanced().session_calls_per_minute(), None);
        assert_eq!(defaults.advanced().address_calls_per_minute(), None);
        for limit in [1, 60, 600, 601] {
            input["advanced"] = json!({"session_calls_per_minute":limit});
            let loaded = SiteSpec::from_value(&input);
            if limit == 601 {
                assert!(loaded.is_err());
            } else {
                assert_eq!(
                    loaded.unwrap().advanced().session_calls_per_minute(),
                    Some(limit)
                );
            }
        }
        let fields = input.as_object_mut().unwrap();
        fields.remove("advanced");
        fields.remove("business_ai");
    }
}
