//! Site entry, bypass and authorization contracts shared by the judge and edge.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use xshield_core::context::{ConfigError, IdentityRole, SiteSpec};

fn site(entries: &[&str]) -> Value {
    json!({
        "name": "orders", "hosts": ["Orders.example.com"], "origin": "http://localhost:3000",
        "session": {"cookie": "SID"}, "entries": entries
    })
}

fn policy(key: &str) -> Value {
    json!({"rules": [{"key": key, "action": "read", "role": "admin"}]})
}

fn visitor_site() -> Value {
    let mut input = site(&["GET /", "GET /register"]);
    input["bypass"] = json!(["/main.js"]);
    input["visitor_actions"] = json!({"mode":"active", "rules":[{
        "key":"POST /register",
        "from":{"entry":"/register", "html_sha256":"a".repeat(64),
            "scripts":[{"path":"/main.js", "sha256":"b".repeat(64)}]},
        "json":{"fields":[{"path":"choice.id", "kind":"number"}]}
    }]});
    input
}

fn visitor_with_follow_up() -> Value {
    let mut input = visitor_site();
    input["visitor_actions"]["rules"][0]["continuation"] = json!({
        "mode":"active", "key":"POST /finish", "created":"data.id", "into":"userId",
        "fields":[{"path":"userId", "kind":"number"}, {"path":"choice", "kind":"number"}]
    });
    input
}

#[test]
fn legacy_sites_keep_prefix_order_and_method_independent_matching() {
    let mut input = site(&["/share/*", "/share/index", "/api/Users/"]);
    input["bypass"] = json!(["/static/*"]);
    let spec = SiteSpec::from_value(&input).unwrap();
    assert!(!spec.strict_entries());
    assert_eq!(spec.policy_scope(), spec.name());
    assert_eq!(spec.clone().with_policy_version(7), spec);
    assert!(spec.function_overlaps_entry("POST", "/share/{id}"));
    assert!(!spec.function_overlaps_entry("GET", "/api/{name}/"));
    assert!(spec.authorization_sources("GET", "/share/index").is_empty());
    assert!(spec.is_exact_entry("/share/index"));
    assert!(!spec.is_entry("/api/Users"));
    assert!(spec.is_entry("/api/Users/"));
    for method in ["GET", "POST", "DELETE"] {
        assert_eq!(
            spec.matching_method_entry(method, "/share/index"),
            Some("/share/*")
        );
        assert_eq!(
            spec.matching_method_entry(method, "/share/a/b"),
            Some("/share/*")
        );
        assert_eq!(
            spec.matching_method_bypass(method, "/static/api"),
            Some("/static/*")
        );
    }
    let stored = serde_json::to_value(&spec).unwrap();
    assert_eq!(stored["entries"], input["entries"]);
    assert_eq!(stored["bypass"], input["bypass"]);
    assert!(stored.get("authorization").is_none());
    assert_eq!(SiteSpec::from_value(&stored).unwrap(), spec);
}

#[test]
fn function_templates_intersect_strict_entries_without_becoming_request_paths() {
    let spec = SiteSpec::from_value(&site(&[
        "GET /teams/{id}/reports",
        "GET /users/7",
        "POST /public/start",
    ]))
    .unwrap();
    for (method, template) in [
        ("GET", "/teams/{id}/reports"),
        ("GET", "/teams/east/{id}"),
        ("GET", "/users/{id}"),
        ("POST", "/public/{name}"),
    ] {
        assert!(spec.function_overlaps_entry(method, template), "{template}");
        assert_eq!(spec.matching_method_entry(method, template), None);
    }
    for (method, template) in [
        ("POST", "/teams/{id}/reports"),
        ("GET", "/teams/{id}/billing"),
        ("GET", "/teams/{id}/reports/"),
        ("GET", "/users/{id}/reports"),
    ] {
        assert!(
            !spec.function_overlaps_entry(method, template),
            "{template}"
        );
    }
}

#[test]
fn explicit_methods_keep_the_configured_key_and_the_exact_get_page() {
    let input = site(&["GET /", "POST /login", "GET /share/{id}", "GET /api/Users/"]);
    let spec = SiteSpec::from_json(&input.to_string()).unwrap();
    assert!(spec.strict_entries());
    assert!(spec.authorization().is_none());
    assert_eq!(spec.matching_method_entry("GET", "/"), Some("GET /"));
    assert_eq!(
        spec.matching_method_entry("POST", "/login"),
        Some("POST /login")
    );
    assert_eq!(
        spec.matching_method_entry("GET", "/share/SHR-23_4"),
        Some("GET /share/{id}")
    );
    assert!(spec.is_exact_entry("/"));
    assert!(!spec.is_exact_entry("/login"));
    assert!(!spec.is_exact_entry("/share/7"));
    assert!(!spec.is_exact_entry("/share/{id}"));
    assert!(!spec.is_entry("/"));
    assert!(spec.matching_entry("/login").is_none());
    for (method, path) in [
        ("POST", "/"),
        ("HEAD", "/"),
        ("GET", "/login"),
        ("post", "/login"),
        ("GET", "/api/Users"),
        ("GET", "/api/users/"),
        ("POST", "/share/7"),
    ] {
        assert_eq!(
            spec.matching_method_entry(method, path),
            None,
            "{method} {path}"
        );
    }
    assert_eq!(
        serde_json::to_value(&spec).unwrap()["entries"],
        input["entries"]
    );
}

#[test]
fn a_placeholder_consumes_one_plain_nonempty_segment() {
    let spec = SiteSpec::from_value(&site(&["GET /share/{id}", "HEAD /groups/{id}/logo"])).unwrap();
    assert_eq!(
        spec.matching_method_entry("HEAD", "/groups/7/logo"),
        Some("HEAD /groups/{id}/logo")
    );
    for path in [
        "/share",
        "/share/",
        "/share//",
        "/share/code/",
        "/share/code/sub",
        "/share/../",
        "/share/.",
        "/share/a;b",
        "/share/a?b",
        "/share/a#b",
        "/share/a\\b",
        "/share/a b",
        "/share/a\0b",
        "/share/%2f",
        "/share/%252F",
        "/share/%2E",
        "/share/{id}",
        "/share/*",
    ] {
        assert!(
            spec.matching_method_entry("GET", path).is_none(),
            "{path:?}"
        );
    }
    let path = format!("/share/{}", "x".repeat(249));
    assert!(spec.matching_method_entry("GET", &path).is_some());
    assert!(
        spec.matching_method_entry("GET", &format!("{path}x"))
            .is_none()
    );
}

#[test]
fn invalid_or_mixed_entry_grammars_fail_on_every_load_path() {
    for entries in [
        vec!["GET /", "/login"],
        vec!["/login", "GET /"],
        vec!["POST /login", "POST /login"],
        vec!["get /"],
        vec!["* /"],
        vec!["GET  /"],
        vec!["GET /login "],
        vec!["GET /share/*"],
        vec!["GET /share/{code}"],
        vec!["GET /share/a{id}"],
        vec!["GET /{id}/{id}"],
        vec!["GET /a//b"],
        vec!["GET /a/../b"],
        vec!["GET /a;b"],
        vec!["GET /a%2Fb"],
    ] {
        let input = site(&entries);
        assert_eq!(
            SiteSpec::from_value(&input),
            Err(ConfigError::Entries),
            "{entries:?}"
        );
        assert_eq!(
            SiteSpec::from_json(&input.to_string()),
            Err(ConfigError::Entries)
        );
        assert!(serde_json::from_value::<SiteSpec>(input).is_err());
    }
}

#[test]
fn only_declared_static_files_can_bypass_on_get_or_head() {
    let mut input = site(&["GET /"]);
    input["bypass"] = json!([
        "/app.js",
        "/static/style.css",
        "/font.woff2",
        "/favicon.ico"
    ]);
    let spec = SiteSpec::from_value(&input).unwrap();
    for method in ["GET", "HEAD"] {
        assert_eq!(
            spec.matching_method_bypass(method, "/app.js"),
            Some("/app.js")
        );
        assert_eq!(
            spec.matching_method_bypass(method, "/static/other.css"),
            None
        );
    }
    assert!(!spec.is_bypass("/app.js"));
    assert!(spec.matching_bypass("/app.js").is_none());
    for method in ["POST", "PATCH", "DELETE", "OPTIONS", "get"] {
        assert!(spec.matching_method_bypass(method, "/app.js").is_none());
    }
    for pattern in [
        "/",
        "/login",
        "/api/data.json",
        "/static/*",
        "/app.js*",
        "/{id}.css",
        "/a;v.js",
        "/a%2Fb.js",
    ] {
        input["bypass"] = json!([pattern]);
        assert_eq!(
            SiteSpec::from_value(&input),
            Err(ConfigError::Bypass),
            "{pattern}"
        );
    }
}

#[test]
fn visitor_page_and_action_use_their_own_methods() {
    let input = visitor_site();
    let spec = SiteSpec::from_value(&input).unwrap();
    let rule = &spec.visitor_actions().unwrap().rules[0];
    assert!(!spec.action_conflict(rule));
    let admin = json!({"functions":[{"key":"POST /register", "source":"admin", "tier":"admin"}]});
    let updated = spec
        .clone()
        .with_objects(serde_json::from_value(admin).unwrap());
    assert!(updated.action_conflict(rule));
    assert!(updated.validate_visitor_actions().is_err());

    // A public script on GET and a visitor action on POST are distinct.
    let mut separate = input.clone();
    separate["visitor_actions"]["rules"][0]["key"] = json!("POST /main.js");
    assert!(SiteSpec::from_value(&separate).is_ok());

    for entries in [
        json!(["GET /", "POST /register"]),
        json!(["GET /", "GET /{id}"]),
        json!(["GET /register", "POST /register"]),
        json!(["GET /register", "POST /{id}"]),
        json!(["GET /register", "GET /_xshield/visitor-v1.js"]),
    ] {
        let mut candidate = input.clone();
        candidate["entries"] = entries;
        assert!(
            matches!(
                SiteSpec::from_value(&candidate),
                Err(ConfigError::VisitorActions(_))
            ),
            "{}",
            candidate["entries"]
        );
    }
    let mut reserved = input.clone();
    reserved["bypass"] = json!(["/_xshield/visitor-v1.js"]);
    assert!(matches!(
        SiteSpec::from_value(&reserved),
        Err(ConfigError::VisitorActions(_))
    ));
    let mut bypassed = input;
    bypassed["entries"] = json!(["GET /start.js"]);
    bypassed["visitor_actions"]["rules"][0]["from"]["entry"] = json!("/start.js");
    bypassed["bypass"] = json!(["/start.js"]);
    assert!(matches!(
        SiteSpec::from_value(&bypassed),
        Err(ConfigError::VisitorActions(_))
    ));
}

#[test]
fn visitor_continuation_can_tighten_a_post_entry_and_needs_a_get_list() {
    let mut input = visitor_with_follow_up();
    input["entries"] = json!(["GET /register", "GET /options", "POST /finish"]);
    input["visitor_actions"]["rules"][0]["continuation"]["selection"] = json!({
        "list":"/options", "items":"data[].id", "chosen":"choice.id", "into":"choice"
    });
    let spec = SiteSpec::from_value(&input).unwrap();
    assert!(!spec.action_conflict(&spec.visitor_actions().unwrap().rules[0]));
    input["entries"] = json!(["GET /register", "POST /options"]);
    assert!(matches!(
        SiteSpec::from_value(&input),
        Err(ConfigError::VisitorActions("invalid_continuation"))
    ));
    input["entries"] = json!(["GET /register", "GET /options.js"]);
    input["visitor_actions"]["rules"][0]["continuation"]["selection"]["list"] =
        json!("/options.js");
    assert!(SiteSpec::from_value(&input).is_ok());
    input["bypass"] = json!(["/options.js"]);
    assert_eq!(
        SiteSpec::from_value(&input),
        Err(ConfigError::VisitorActions("invalid_continuation"))
    );
}

#[test]
fn visitor_posts_cannot_overlap_protected_operations() {
    let mut input = visitor_with_follow_up();
    input["authorization"] = policy("GET /finish");
    assert!(SiteSpec::from_value(&input).is_ok());
    for key in ["POST /register", "POST /finish", "POST /{id}"] {
        input["authorization"] = policy(key);
        assert_eq!(
            SiteSpec::from_value(&input),
            Err(ConfigError::Authorization),
            "{key}"
        );
    }
}

#[test]
fn protected_routes_are_disjoint_from_entries_and_static_exceptions() {
    let mut input = site(&[
        "GET /",
        "GET /share/{id}",
        "POST /login",
        "GET /users/7",
        "GET /a/{id}/end",
    ]);
    input["bypass"] = json!(["/static/main.js"]);
    for key in [
        "GET /",
        "GET /share/{id}",
        "GET /share/public",
        "POST /login",
        "GET /users/{id}",
        "GET /a/x/{id}",
        "HEAD /static/main.js",
        "GET /static/{id}",
    ] {
        input["authorization"] = policy(key);
        assert_eq!(
            SiteSpec::from_value(&input),
            Err(ConfigError::Authorization),
            "{key}"
        );
    }
    for key in [
        "GET /login",
        "POST /share/{id}",
        "GET /share/{id}/more",
        "GET /static/other.js",
        "POST /static/main.js",
    ] {
        input["authorization"] = policy(key);
        let spec = SiteSpec::from_value(&input).unwrap();
        assert_eq!(spec.authorization().unwrap().rules[0].key, key);
        let stored = serde_json::to_value(&spec).unwrap();
        assert_eq!(stored["authorization"], input["authorization"]);
        assert_eq!(SiteSpec::from_json(&stored.to_string()).unwrap(), spec);
    }
}

#[test]
fn authorization_requires_explicit_entries_and_a_valid_table() {
    let mut input = site(&["/login"]);
    input["authorization"] = policy("GET /orders/{id}");
    assert_eq!(
        SiteSpec::from_value(&input),
        Err(ConfigError::Authorization)
    );
    input["entries"] = json!(["POST /login"]);
    let duplicate = input
        .to_string()
        .replace("\"role\":", "\"role\":\"editor\",\"role\":");
    assert_eq!(
        SiteSpec::from_json(&duplicate),
        Err(ConfigError::Authorization)
    );
    for invalid in [
        Value::Null,
        json!({"rules": []}),
        json!([[{"key":"GET /orders", "action":"read"}]]),
        json!({"rules":[{"key":"GET /orders", "action":"unknown"}]}),
        json!({"rules":[{"key":"GET /orders", "action":"read", "extra":true}]}),
    ] {
        input["authorization"] = invalid;
        assert_eq!(
            SiteSpec::from_value(&input),
            Err(ConfigError::Authorization)
        );
        assert!(serde_json::from_value::<SiteSpec>(input.clone()).is_err());
    }
}

#[test]
fn policy_hash_tracks_entries_session_authorization_and_replaced_identity_slots() {
    let mut input = site(&["POST /login"]);
    let base = SiteSpec::from_value(&input).unwrap();
    assert_eq!(base.policy_digest().len(), 32);
    assert_eq!(
        base.policy_scope(),
        format!(
            "orders:{:x}",
            Sha256::digest(serde_json::to_vec(&base).unwrap())
        )
    );
    assert!(base.authorization_sources("POST", "/login").is_empty());
    for (field, value) in [
        ("entries", json!(["GET /login"])),
        ("session", json!({"header":"Authorization"})),
        ("authorization", policy("GET /orders/{id}")),
        ("bypass", json!(["/main.js"])),
    ] {
        let mut changed = input.clone();
        changed[field] = value;
        let version = SiteSpec::from_value(&changed).unwrap();
        assert_ne!(version.policy_digest(), base.policy_digest(), "{field}");
    }
    input["objects"] = json!({
        "classes":[{"id":"user", "name":"User"}],
        "slots":[{"key":"POST /login user.id", "class":"user", "source":"admin", "identity":"user"}]
    });
    let rebuilt = SiteSpec::from_value(&input).unwrap();
    let updated = base.clone().with_objects(rebuilt.objects().clone());
    assert_ne!(base.policy_digest(), updated.policy_digest());
    assert_eq!(updated.policy_digest(), rebuilt.policy_digest());
    assert_ne!(updated.policy_scope(), base.policy_scope());
    assert_eq!(updated.policy_scope(), rebuilt.policy_scope());
    input["objects"]["slots"][0]["identity"] = json!("org");
    let changed = SiteSpec::from_value(&input).unwrap();
    assert_ne!(updated.policy_digest(), changed.policy_digest());
    let stored = serde_json::to_vec(&updated).unwrap();
    assert_eq!(updated.policy_digest(), &Sha256::digest(&stored)[..]);
    let json = serde_json::to_value(&updated).unwrap();
    for field in [
        "compiled",
        "policy_digest",
        "policy_scope",
        "authorization_sources",
    ] {
        assert!(json.get(field).is_none(), "{field}");
    }
    assert_eq!(
        serde_json::from_slice::<SiteSpec>(&stored).unwrap(),
        updated
    );
}

#[test]
fn strict_policy_versions_isolate_rollbacks_and_survive_object_replacement() {
    let base = SiteSpec::from_value(&site(&["POST /login"])).unwrap();
    let first = base.clone().with_policy_version(1);
    let mut changed = site(&["POST /login"]);
    changed["objects"] = json!({"functions":[{"key":"GET /orders/{id}", "source":"admin"}]});
    let second = SiteSpec::from_value(&changed)
        .unwrap()
        .with_policy_version(2);
    let restored = second
        .clone()
        .with_objects(base.objects().clone())
        .with_policy_version(3);
    assert_ne!(first.policy_scope(), restored.policy_scope());
    assert_ne!(first.policy_digest(), restored.policy_digest());
    assert_eq!(restored, base.clone().with_policy_version(3));

    let updated = first.clone().with_objects(second.objects().clone());
    assert_ne!(updated.policy_scope(), first.policy_scope());
    assert_ne!(updated.policy_scope(), second.policy_scope());
    assert_eq!(updated, second.with_policy_version(1));
    let stored = serde_json::to_vec(&restored).unwrap();
    assert_eq!(stored, serde_json::to_vec(&base).unwrap());
    assert_eq!(serde_json::from_slice::<SiteSpec>(&stored).unwrap(), base);
}

#[test]
fn identity_lookup_groups_active_slots_by_exact_route_and_refreshes_with_objects() {
    let mut input = site(&["POST /login"]);
    input["objects"] = json!({
        "classes":[{"id":"user", "name":"User"}],
        "slots":[
            {"key":"GET /teams/{id} user.org", "class":"user", "source":"admin", "identity":"org"},
            {"key":"POST /teams/{id} role", "class":"user", "source":"admin", "identity":"role"},
            {"key":"GET /teams/{id} role", "class":"user", "source":"admin", "identity":"role", "paused":true},
            {"key":"GET /teams/{id} user.name", "class":"user", "source":"admin"},
            {"key":"GET /teams/{id} user.id", "class":"user", "source":"admin", "identity":"user"}
        ]
    });
    let spec = SiteSpec::from_value(&input).unwrap().with_policy_version(7);
    let route = "GET /teams/{id}";
    assert_eq!(
        spec.authorization_identities(route),
        [IdentityRole::Org, IdentityRole::User]
    );
    assert_eq!(
        spec.authorization_identities("POST /teams/{id}"),
        [IdentityRole::Role]
    );
    for other in [
        "GET /teams/7",
        "GET /teams",
        "GET /teams/{id}/",
        "POST /login",
    ] {
        assert!(spec.authorization_identities(other).is_empty(), "{other}");
    }
    let paused = spec
        .objects()
        .clone()
        .with_paused(&[format!("{route} user.org")]);
    let updated = spec.with_objects(paused);
    assert_eq!(
        updated.authorization_identities(route),
        [IdentityRole::User]
    );
    let legacy = SiteSpec::from_value(&site(&["/login"]))
        .unwrap()
        .with_objects(updated.objects().clone());
    assert!(legacy.authorization_identities(route).is_empty());
}

#[test]
fn source_lookup_preserves_first_declarations_across_rules_and_routes() {
    let mut input = site(&["GET /"]);
    let group = "GET /teams/{id}/orders data[].id";
    let exact = "GET /teams/7/orders pinned.id";
    let other = "GET /teams/7/{id} shared[].id";
    let extra = "GET /teams/{id}/orders data[].owner.id";
    let post = "POST /teams/{id}/orders order.id";
    input["authorization"] = json!({"rules":[
        {"key":"GET /orders/{id}", "action":"read", "object":"path[1]",
            "sources":[group, exact, post]},
        {"key":"DELETE /orders/{id}", "action":"delete", "object":"path[1]",
            "sources":[other, group, extra, exact]}
    ]});
    let spec = SiteSpec::from_value(&input).unwrap();
    let stored = serde_json::to_value(&spec).unwrap();
    assert_eq!(stored["authorization"], input["authorization"]);
    let objects = json!({"functions":[{"key":"GET /orders/{id}", "source":"admin"}]});
    let replaced = spec
        .clone()
        .with_objects(serde_json::from_value(objects).unwrap());
    assert_ne!(replaced.policy_scope(), spec.policy_scope());
    for site in [spec, SiteSpec::from_value(&stored).unwrap(), replaced] {
        let sources = site.authorization_sources("GET", &format!("/teams/{}/orders", 7));
        assert_eq!(sources, [group, exact, other, extra]);
        assert_eq!(
            site.authorization_sources("GET", "/teams/8/orders"),
            [group, extra]
        );
        assert_eq!(
            site.authorization_sources("POST", "/teams/7/orders"),
            [post]
        );
        for (method, path) in [
            ("HEAD", "/teams/7/orders"),
            ("get", "/teams/7/orders"),
            ("GET", "/teams/7/orders/"),
            ("GET", "/teams/{id}/orders"),
            ("GET", "/teams//orders"),
            ("GET", "/teams/%2f/orders"),
            ("GET", "/teams/7/orders?q"),
            ("GET", "/Teams/7/orders"),
        ] {
            assert!(
                site.authorization_sources(method, path).is_empty(),
                "{method} {path}"
            );
        }
    }
}

#[test]
fn the_directory_of_an_application_may_hold_a_digit() {
    let methods = site(&[
        "GET /his3/login",
        "POST /his3/login",
        "GET /his3/share/{id}",
    ]);
    let prefixes = site(&["/his3/share/*", "/his3/login"]);
    for input in [methods, prefixes] {
        let spec = SiteSpec::from_value(&input).unwrap();
        for (path, rest) in [
            ("/his3/patients/101", "/patients/101"),
            (
                "/his3/patients/101?from=/his3/login",
                "/patients/101?from=/his3/login",
            ),
            ("/his3/share/101", "/share/101"),
            ("/his3", ""),
            // Nobody registered any of these.
            ("/his4/patients/101", "/his4/patients/101"),
            ("/HIS3/patients/101", "/HIS3/patients/101"),
            ("//his3/patients/101", "//his3/patients/101"),
            ("/patients/his3/101", "/patients/his3/101"),
            ("his3/patients/101", "his3/patients/101"),
            ("?id=/his3/101", "?id=/his3/101"),
            ("", ""),
        ] {
            assert_eq!(spec.below_home(path), rest, "{path}");
        }
    }
    let plain = SiteSpec::from_value(&site(&["GET /his/login", "GET /v2/home"])).unwrap();
    assert_eq!(plain.below_home("/his/patients/101"), "/his/patients/101");
    assert_eq!(plain.below_home("/v2/patients/101"), "/patients/101");
}
