//! HTTP behaviour of the control plane (docs/07-console-architecture.md section
//! 7.9). Most tests never touch a database: the session gate, the sign-in
//! limit, body limits, request validation and the console files all answer
//! before the first storage call. A `connect_lazy` pool defers connecting until
//! it is used. The tests that need PostgreSQL are `#[ignore]`d and run with
//! `XSHIELD_DATABASE_URL=... cargo test -p xshield-control -- --ignored`.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::Response,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use xshield_postgres::key_seal::KeySealer;

use crate::{
    BODY_LIMIT_BYTES, ControlState, TrustedProxies, auth::SESSION_COOKIE, hash_password, router,
    static_files::ConsoleFile,
};

const TEST_PASSWORD: &str = "correct-horse-battery-staple";
const UNREACHABLE_DATABASE: &str =
    "postgres://xshield:xshield@127.0.0.1:1/xshield_test_unreachable";

/// A console build with an index page and one hashed asset.
const TEST_CONSOLE: &[ConsoleFile] = &[
    ConsoleFile {
        path: "index.html",
        bytes: b"<!doctype html><title>console</title>",
    },
    ConsoleFile {
        path: "assets/app-abc123.js",
        bytes: b"console.log(1);",
    },
];

// --- Helpers ---

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy(UNREACHABLE_DATABASE)
        .expect("connect_lazy never touches the network")
}

fn state_with_console(console: &'static [ConsoleFile]) -> Arc<ControlState> {
    let hash = hash_password(TEST_PASSWORD).expect("hash_password");
    ControlState::with_console(
        lazy_pool(),
        hash,
        None,
        false,
        None,
        TrustedProxies::default(),
        console,
    )
    .expect("valid admin password hash")
}

fn test_state() -> Arc<ControlState> {
    state_with_console(TEST_CONSOLE)
}

/// A state whose sign-ins may come through the reverse proxies listed in `proxies`.
fn state_behind_proxies(proxies: &str) -> Arc<ControlState> {
    let hash = hash_password(TEST_PASSWORD).expect("hash_password");
    ControlState::with_console(
        lazy_pool(),
        hash,
        None,
        false,
        None,
        TrustedProxies::parse(proxies).expect("valid proxy list"),
        TEST_CONSOLE,
    )
    .expect("valid admin password hash")
}

/// Signs in with `password` over a connection from `peer`, carrying `X-Forwarded-For:
/// forwarded` when given, and returns the status.
async fn sign_in(app: &Router, peer: &str, forwarded: Option<&str>, password: &str) -> StatusCode {
    let peer: IpAddr = peer.parse().expect("peer address");
    let mut request = json_request("POST", "/api/login", None, &json!({ "password": password }));
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer, 40_000)));
    if let Some(forwarded) = forwarded {
        request.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_str(forwarded).expect("ascii header value"),
        );
    }
    send(app, request).await.status()
}

fn session_cookie(state: &ControlState) -> String {
    let token = crate::auth::issue_session_token(&state.session_key).expect("session token");
    format!("{SESSION_COOKIE}={token}")
}

fn request(
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    content_type: Option<&str>,
    body: Body,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder.body(body).expect("request")
}

fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    request("GET", uri, cookie, None, Body::empty())
}

fn json_request(method: &str, uri: &str, cookie: Option<&str>, value: &Value) -> Request<Body> {
    let body = serde_json::to_vec(value).expect("json body");
    request(
        method,
        uri,
        cookie,
        Some("application/json"),
        Body::from(body),
    )
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone()
        .oneshot(request)
        .await
        .expect("router is infallible")
}

async fn body_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("response body");
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn body_json(response: Response) -> Value {
    serde_json::from_str(&body_text(response).await).unwrap_or(Value::Null)
}

fn header_text(headers: &HeaderMap, name: header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

// --- Sign-in and session ---

#[tokio::test]
async fn health_is_public_and_answers_ok() {
    let app = router(test_state());
    let response = send(&app, get("/health", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(response).await, "ok");
}

#[tokio::test]
async fn login_sets_a_host_prefixed_session_cookie() {
    let app = router(test_state());
    let response = send(
        &app,
        json_request(
            "POST",
            "/api/login",
            None,
            &json!({ "password": TEST_PASSWORD }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = header_text(response.headers(), header::SET_COOKIE).unwrap_or_default();
    assert!(cookie.starts_with("__Host-xshield-session="), "{cookie}");
    assert!(cookie.contains("Secure"));
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    assert!(cookie.contains("Max-Age=43200"));
}

#[tokio::test]
async fn over_plain_http_the_session_cookie_is_unprefixed_and_not_secure() {
    let hash = hash_password(TEST_PASSWORD).expect("hash_password");
    let state = ControlState::with_console(
        lazy_pool(),
        hash,
        None,
        true,
        None,
        TrustedProxies::default(),
        TEST_CONSOLE,
    )
    .expect("valid admin password hash");
    let app = router(state);
    let response = send(
        &app,
        json_request(
            "POST",
            "/api/login",
            None,
            &json!({ "password": TEST_PASSWORD }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = header_text(response.headers(), header::SET_COOKIE).unwrap_or_default();
    assert!(cookie.starts_with("xshield-session="), "{cookie}");
    assert!(!cookie.contains("Secure"), "{cookie}");

    // A browser sends back only the name=value pair.
    let pair = cookie.split(';').next().unwrap_or_default();
    let session = send(&app, get("/api/session", Some(pair))).await;
    assert_eq!(session.status(), StatusCode::OK);
    assert_eq!(body_json(session).await["authenticated"], true);

    // The HTTPS cookie name is not accepted over plain HTTP.
    let token = pair.trim_start_matches("xshield-session=");
    let host_prefixed = format!("{SESSION_COOKIE}={token}");
    let refused = send(&app, get("/api/session", Some(&host_prefixed))).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn behind_a_trusted_proxy_each_client_is_limited_and_the_administrator_is_not_locked_out() {
    let app = router(state_behind_proxies("10.0.0.1"));
    for _ in 0..10 {
        let status = sign_in(&app, "10.0.0.1", Some("198.51.100.7"), "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // The client that failed ten times is locked out, whatever the password.
    let locked = sign_in(&app, "10.0.0.1", Some("198.51.100.7"), TEST_PASSWORD).await;
    assert_eq!(locked, StatusCode::TOO_MANY_REQUESTS);
    // Another client behind the same proxy signs in: the lock is not shared through the proxy.
    let other = sign_in(&app, "10.0.0.1", Some("198.51.100.8"), TEST_PASSWORD).await;
    assert_eq!(other, StatusCode::OK);
}

#[tokio::test]
async fn a_forwarded_address_from_a_peer_that_is_not_a_trusted_proxy_is_ignored() {
    let app = router(state_behind_proxies("10.0.0.1"));
    // The client claims a new address on every attempt; each attempt still counts
    // against the connection it came from.
    for attempt in 1..=10 {
        let claimed = format!("198.51.100.{attempt}");
        let status = sign_in(&app, "203.0.113.9", Some(&claimed), "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let locked = sign_in(&app, "203.0.113.9", Some("198.51.100.99"), TEST_PASSWORD).await;
    assert_eq!(locked, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_wrong_password_is_refused_and_repeated_failures_are_rate_limited() {
    let app = router(test_state());
    for _ in 0..10 {
        let response = send(
            &app,
            json_request("POST", "/api/login", None, &json!({ "password": "wrong" })),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let limited = send(
        &app,
        json_request("POST", "/api/login", None, &json!({ "password": "wrong" })),
    )
    .await;
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body_json(limited).await["error"], "LOGIN_RATE_LIMITED");
}

#[tokio::test]
async fn logout_clears_the_session_cookie() {
    let app = router(test_state());
    let response = send(
        &app,
        request(
            "POST",
            "/api/logout",
            None,
            Some("application/json"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = header_text(response.headers(), header::SET_COOKIE).unwrap_or_default();
    assert!(cookie.contains("Max-Age=0"), "{cookie}");
}

#[tokio::test]
async fn a_write_that_a_page_of_another_site_could_send_is_refused() {
    let app = router(test_state());
    // Refused before the session is looked at: a form, plain text, or no type at all,
    // with or without a body.
    for (uri, content_type) in [
        ("/api/logout", None),
        ("/api/logout", Some("text/plain")),
        ("/api/sites/emr/objects/run", None),
        (
            "/api/sites/emr/rollback",
            Some("application/x-www-form-urlencoded"),
        ),
        ("/api/import", Some("text/plain")),
        ("/api/import", Some("application/json")),
        ("/api/import", None),
    ] {
        let response = send(
            &app,
            request("POST", uri, None, content_type, Body::empty()),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{uri} {content_type:?}"
        );
        assert_eq!(body_json(response).await["error"], "UNSUPPORTED_MEDIA_TYPE");
    }
    let put = send(
        &app,
        request("PUT", "/api/sites/emr", None, None, Body::empty()),
    )
    .await;
    assert_eq!(put.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // The right type goes on to the session check.
    for (uri, content_type) in [
        (
            "/api/sites/emr/objects/run",
            "application/json; charset=utf-8",
        ),
        ("/api/import", "application/x-ndjson"),
    ] {
        let response = send(
            &app,
            request("POST", uri, None, Some(content_type), Body::empty()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
    // Reads and deletes are not form-sendable writes and are left alone.
    let read = send(&app, get("/api/requests", None)).await;
    assert_eq!(read.status(), StatusCode::UNAUTHORIZED);
    let delete = send(
        &app,
        request("DELETE", "/api/sites/emr", None, None, Body::empty()),
    )
    .await;
    assert_eq!(delete.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn protected_routes_need_a_valid_session_cookie() {
    let state = test_state();
    let app = router(Arc::clone(&state));

    let anonymous = send(&app, get("/api/requests", None)).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        header_text(anonymous.headers(), header::CACHE_CONTROL).as_deref(),
        Some("no-store")
    );
    assert_eq!(body_json(anonymous).await["error"], "UNAUTHENTICATED");

    let forged = send(
        &app,
        get(
            "/api/requests",
            Some("__Host-xshield-session=not-a-real-token"),
        ),
    )
    .await;
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);

    // With a valid session the request passes the gate and then fails
    // validation, which happens before any storage call.
    let cookie = session_cookie(&state);
    let signed_in = send(
        &app,
        get("/api/requests?outcome=not_an_outcome", Some(&cookie)),
    )
    .await;
    assert_eq!(signed_in.status(), StatusCode::BAD_REQUEST);
    let body = body_json(signed_in).await;
    assert_eq!(body["error"], "INVALID_FILTER");
    assert_eq!(body["field"], "outcome");
}

#[tokio::test]
async fn the_function_table_routes_need_a_valid_session() {
    let app = router(test_state());
    // The read and both writes pass the content-type check and stop at the session check.
    let read = send(&app, get("/api/sites/emr/objects/functions", None)).await;
    assert_eq!(read.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(read).await["error"], "UNAUTHENTICATED");
    for uri in [
        "/api/sites/emr/objects/functions/changes",
        "/api/sites/emr/objects/functions/proposals/dismiss",
    ] {
        let response = send(
            &app,
            request("POST", uri, None, Some("application/json"), Body::empty()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(body_json(response).await["error"], "UNAUTHENTICATED");
    }
}

#[tokio::test]
async fn the_body_learning_clear_needs_a_valid_session() {
    let app = router(test_state());
    let response = send(
        &app,
        request(
            "POST",
            "/api/sites/emr/objects/body-learning/clear",
            None,
            Some("application/json"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"], "UNAUTHENTICATED");
}

#[tokio::test]
async fn the_session_endpoint_reflects_the_cookie() {
    let state = test_state();
    let app = router(Arc::clone(&state));

    let anonymous = send(&app, get("/api/session", None)).await;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let cookie = session_cookie(&state);
    let signed_in = send(&app, get("/api/session", Some(&cookie))).await;
    assert_eq!(signed_in.status(), StatusCode::OK);
}

// --- Requests, bodies and site validation (answered before storage) ---

#[tokio::test]
async fn an_unknown_api_path_is_a_json_not_found_and_never_cached() {
    let app = router(test_state());
    let response = send(&app, get("/api/nothing-here", None)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        header_text(response.headers(), header::CACHE_CONTROL).as_deref(),
        Some("no-store")
    );
    assert_eq!(body_json(response).await["error"], "NOT_FOUND");
}

#[tokio::test]
async fn a_write_must_declare_json_and_stay_within_the_body_limit() {
    let state = test_state();
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);

    let plain = send(
        &app,
        request(
            "POST",
            "/api/sites",
            Some(&cookie),
            Some("text/plain"),
            Body::from("{}"),
        ),
    )
    .await;
    assert_eq!(plain.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(body_json(plain).await["error"], "UNSUPPORTED_MEDIA_TYPE");

    let oversized = vec![b' '; BODY_LIMIT_BYTES + 1];
    let large = send(
        &app,
        request(
            "POST",
            "/api/sites",
            Some(&cookie),
            Some("application/json"),
            Body::from(oversized),
        ),
    )
    .await;
    assert_eq!(large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_json(large).await["error"], "BODY_TOO_LARGE");
}

#[tokio::test]
async fn an_invalid_site_is_refused_with_its_config_code_before_the_database() {
    let state = test_state();
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let response = send(
        &app,
        json_request(
            "POST",
            "/api/sites",
            Some(&cookie),
            &json!({ "spec": { "name": "shop" } }),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    let error = body["error"].as_str().unwrap_or_default();
    assert!(error.starts_with("SITE_CONFIG_"), "got {error}");
}

fn visitor_site(name: &str) -> Value {
    json!({
        "name":name, "hosts":[format!("{name}.example.com")], "origin":"http://localhost:3000",
        "session":{"cookie":"SID"}, "entries":["/"],
        "visitor_actions":{"mode":"preview", "rules":[{
            "key":"POST /rest/chat",
            "from":{"entry":"/", "html_sha256":"a".repeat(64),
                "scripts":[{"path":"/main.js", "sha256":"b".repeat(64)}]},
            "json":{"messages":[{"role":["user","assistant"], "content":"string"}]}
        }]}
    })
}

#[tokio::test]
async fn visitor_action_validation_and_writes_report_the_same_error() {
    let state = test_state();
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let mut write = json!({"spec":visitor_site("juice"), "expected_version":1});
    let duplicate = write
        .to_string()
        .replace(r#""mode":"preview""#, r#""mode":"active","mode":"preview""#);
    write["spec"]["entries"] = json!(["/", "/rest/*"]);
    for (input, reason) in [
        (duplicate, "invalid_shape"),
        (write.to_string(), "policy_conflict"),
    ] {
        for (method, uri) in [
            ("POST", "/api/sites/validate"),
            ("POST", "/api/sites/juice/preview"),
            ("POST", "/api/sites"),
            ("PUT", "/api/sites/juice"),
        ] {
            let response = send(
                &app,
                request(
                    method,
                    uri,
                    Some(&cookie),
                    Some("application/json"),
                    Body::from(input.clone()),
                ),
            )
            .await;
            let validation = uri == "/api/sites/validate";
            assert_eq!(
                response.status(),
                if validation {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_REQUEST
                }
            );
            let body = body_json(response).await;
            if validation {
                assert_eq!(body["valid"], false);
            }
            assert_eq!(body["error"], "SITE_CONFIG_VISITOR_ACTIONS_INVALID");
            assert_eq!(body["field"], "visitor_actions");
            assert_eq!(body["reason"], reason);
        }
    }
}

#[tokio::test]
async fn renaming_a_site_through_its_path_is_refused_before_the_database() {
    let state = test_state();
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let body = json!({
        "spec": {
            "name": "other",
            "hosts": ["other.example.com"],
            "origin": "http://10.0.0.1:80",
            "session": {"cookie": "SESSIONID"},
            "entries": ["/login"]
        },
        "expected_version": 1
    });
    let response = send(
        &app,
        json_request("PUT", "/api/sites/emr", Some(&cookie), &body),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(response).await["error"], "SITE_NAME_MISMATCH");
}

// --- The console files on the same origin ---

#[tokio::test]
async fn the_console_is_served_with_a_spa_fallback_and_security_headers() {
    let app = router(test_state());

    let index = send(&app, get("/", None)).await;
    assert_eq!(index.status(), StatusCode::OK);
    assert_eq!(
        header_text(index.headers(), header::CONTENT_TYPE).as_deref(),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        header_text(index.headers(), header::CACHE_CONTROL).as_deref(),
        Some("no-cache")
    );
    assert_eq!(
        header_text(index.headers(), header::X_FRAME_OPTIONS).as_deref(),
        Some("DENY")
    );
    assert!(index.headers().contains_key("content-security-policy"));
    assert!(body_text(index).await.contains("console"));

    let asset = send(&app, get("/assets/app-abc123.js", None)).await;
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(
        header_text(asset.headers(), header::CONTENT_TYPE).as_deref(),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        header_text(asset.headers(), header::CACHE_CONTROL).as_deref(),
        Some("public, max-age=31536000, immutable")
    );

    let deep_link = send(&app, get("/sites/emr", None)).await;
    assert_eq!(deep_link.status(), StatusCode::OK);
    assert!(body_text(deep_link).await.contains("console"));

    let missing = send(&app, get("/assets/missing.js", None)).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let traversal = send(&app, get("/../../etc/passwd", None)).await;
    let served = body_text(traversal).await;
    assert!(
        !served.contains("root:"),
        "path traversal must not read files"
    );

    let post = send(&app, request("POST", "/", None, None, Body::empty())).await;
    assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn an_unbuilt_console_answers_503_until_it_is_built() {
    let app = router(state_with_console(&[]));
    let response = send(&app, get("/", None)).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_text(response).await, "console assets are not built");
}

// --- Against a live database (run with --ignored) ---

async fn connect_live_state() -> Arc<ControlState> {
    let url = std::env::var("XSHIELD_DATABASE_URL").expect("XSHIELD_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .connect(&url)
        .await
        .expect("connect to XSHIELD_DATABASE_URL");
    let hash = hash_password(TEST_PASSWORD).expect("hash_password");
    ControlState::new(pool, hash, None, false, None, TrustedProxies::default())
        .expect("valid admin password hash")
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
#[allow(clippy::similar_names)] // `stale` is the request sent with a stale version; `state` is the app state.
async fn a_site_is_created_reported_with_its_rollout_and_guarded_by_versions() {
    let state = connect_live_state().await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("control-test-{}", std::process::id());
    let host = format!("{name}.example.com");
    let spec = json!({
        "name": name,
        "hosts": [host],
        "origin": "http://10.0.0.9:8080",
        "session": {"cookie": "SESSIONID"},
        "entries": ["/login"]
    });

    let create = send(
        &app,
        json_request(
            "POST",
            "/api/sites",
            Some(&cookie),
            &json!({ "spec": spec, "note": "first version" }),
        ),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);

    let get_site = send(&app, get(&format!("/api/sites/{name}"), Some(&cookie))).await;
    assert_eq!(get_site.status(), StatusCode::OK);
    let site = body_json(get_site).await;
    assert_eq!(site["version"], 1);
    assert_eq!(site["rollout"]["version"], 1);

    let stale = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/sites/{name}"),
            Some(&cookie),
            &json!({ "spec": spec, "expected_version": 0 }),
        ),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let conflict = body_json(stale).await;
    assert_eq!(conflict["error"], "VERSION_CONFLICT");
    assert_eq!(conflict["current_version"], 1);

    let updated = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/sites/{name}"),
            Some(&cookie),
            &json!({ "spec": spec, "expected_version": 1 }),
        ),
    )
    .await;
    assert_eq!(updated.status(), StatusCode::OK);

    let versions = send(
        &app,
        get(&format!("/api/sites/{name}/versions"), Some(&cookie)),
    )
    .await;
    assert_eq!(versions.status(), StatusCode::OK);

    let deleted = send(
        &app,
        json_request(
            "DELETE",
            &format!("/api/sites/{name}"),
            Some(&cookie),
            &json!({ "expected_version": 2 }),
        ),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
async fn visitor_actions_follow_site_versions_and_rollback() {
    let state = connect_live_state().await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("visitor-actions-{}", std::process::id());
    let uri = format!("/api/sites/{name}");
    let mut spec = visitor_site(&name);
    let create = send(
        &app,
        json_request("POST", "/api/sites", Some(&cookie), &json!({"spec":spec})),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    let preview = body_json(create).await["spec"]["visitor_actions"].clone();
    assert_eq!(preview["mode"], "preview");
    assert_eq!(preview["diagnostics"], false);
    spec["visitor_actions"]["mode"] = json!("active");
    let update = send(
        &app,
        json_request(
            "PUT",
            &uri,
            Some(&cookie),
            &json!({"spec":spec,"expected_version":1}),
        ),
    )
    .await;
    assert_eq!(update.status(), StatusCode::OK);
    let version = send(&app, get(&format!("{uri}/versions/2"), Some(&cookie))).await;
    let version = body_json(version).await;
    assert_eq!(version["spec"]["visitor_actions"]["mode"], "active");
    assert_eq!(version["summary"][0]["field"], "visitor_actions.mode");
    let rollback = send(
        &app,
        json_request(
            "POST",
            &format!("{uri}/rollback"),
            Some(&cookie),
            &json!({"to_version":1,"expected_version":2}),
        ),
    )
    .await;
    let restored = body_json(rollback).await;
    assert_eq!(restored["version"], 3);
    assert_eq!(restored["spec"]["visitor_actions"], preview);
}

/// Posts the body-learning clear of a site: an empty JSON body, as the console sends it.
async fn post_clear(app: &Router, uri: &str, cookie: &str) -> Response {
    send(
        app,
        request(
            "POST",
            uri,
            Some(cookie),
            Some("application/json"),
            Body::empty(),
        ),
    )
    .await
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
async fn the_body_learning_clear_needs_learning_off_and_drops_the_list_and_tallies() {
    let state = connect_live_state().await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("body-clear-{}", std::process::id());
    let spec = json!({
        "name": name,
        "hosts": [format!("{name}.example.com")],
        "origin": "http://10.0.0.9:8080",
        "session": {"cookie": "SESSIONID"},
        "entries": ["/login"],
        "objects": {
            "small_bodies": ["/api/survey"],
            "learning": {"over_budget_bodies": "refuse"}
        }
    });
    let create = send(
        &app,
        json_request(
            "POST",
            "/api/sites",
            Some(&cookie),
            &json!({ "spec": spec, "note": "first version" }),
        ),
    )
    .await;
    assert_eq!(create.status(), StatusCode::CREATED);
    sqlx::query(
        "INSERT INTO object_body_evidence (site, route, day, bodies, oversized)
         VALUES ($1, '/api/survey', 0, 300, 0)",
    )
    .bind(&name)
    .execute(&state.pool)
    .await
    .expect("record the bodies");
    let clear_uri = format!("/api/sites/{name}/objects/body-learning/clear");

    // Learning is on: the clear is refused, and nothing is cleared.
    let refused = post_clear(&app, &clear_uri, &cookie).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["error"], "LEARNING_ON");

    let mut off_spec = spec.clone();
    off_spec["objects"]["learning"]["auto_learn"] = json!(false);
    let off = send(
        &app,
        json_request(
            "PUT",
            &format!("/api/sites/{name}"),
            Some(&cookie),
            &json!({ "spec": off_spec, "expected_version": 1 }),
        ),
    )
    .await;
    assert_eq!(off.status(), StatusCode::OK);

    let cleared = post_clear(&app, &clear_uri, &cookie).await;
    assert_eq!(cleared.status(), StatusCode::NO_CONTENT);
    let record = xshield_postgres::site_spec_store::get(&state.pool, &name)
        .await
        .expect("read the site")
        .expect("the site exists");
    assert_eq!(record.version, 3, "the clear writes one version");
    assert!(record.spec.objects().small_bodies().is_empty());
    assert_eq!(
        record.spec.objects().learning().over_budget_bodies,
        xshield_core::context::OverBudgetBodies::Observe
    );
    assert!(!record.spec.objects().learning().auto_learn);
    let tallies: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM object_body_evidence WHERE site = $1")
            .bind(&name)
            .fetch_one(&state.pool)
            .await
            .expect("count the tallies");
    assert_eq!(tallies, 0);

    // Nothing left to clear: the clear is repeated without a new version.
    let again = post_clear(&app, &clear_uri, &cookie).await;
    assert_eq!(again.status(), StatusCode::NO_CONTENT);
    let repeated = xshield_postgres::site_spec_store::get(&state.pool, &name)
        .await
        .expect("read the site")
        .expect("the site exists");
    assert_eq!(repeated.version, 3);

    let deleted = send(
        &app,
        json_request(
            "DELETE",
            &format!("/api/sites/{name}"),
            Some(&cookie),
            &json!({ "expected_version": 3 }),
        ),
    )
    .await;
    assert_eq!(deleted.status(), StatusCode::OK);
}

/// A live state that can store takeover secrets, sealed under a context secret of `byte`.
async fn sealing_state(byte: u8) -> Arc<ControlState> {
    let url = std::env::var("XSHIELD_DATABASE_URL").expect("XSHIELD_DATABASE_URL");
    let pool = PgPoolOptions::new()
        .connect(&url)
        .await
        .expect("connect to XSHIELD_DATABASE_URL");
    let hash = hash_password(TEST_PASSWORD).expect("hash_password");
    let sealer = KeySealer::from_context_secret(&[byte; 32]).expect("a 32-byte secret");
    ControlState::new(
        pool,
        hash,
        None,
        false,
        Some(sealer),
        TrustedProxies::default(),
    )
    .expect("valid admin password hash")
}

fn takeover_site(name: &str, data: &str) -> Value {
    json!({
        "name": name,
        "hosts": [format!("{name}.example.com")],
        "origin": "http://10.0.0.9:8080",
        "session": {"cookie": "SESSIONID"},
        "entries": ["/login"],
        "takeover": {"recipes": [{
            "name": "login",
            "when": {"path": ["/login"]},
            "request": {"data": data}
        }]}
    })
}

async fn stored_secrets(pool: &PgPool, site: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM site_secrets WHERE site = $1")
        .bind(site)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// The status and body of a request, whose text must nowhere hold `secret`.
async fn exchange(app: &Router, request: Request<Body>, secret: &str) -> (StatusCode, Value) {
    let response = send(app, request).await;
    let status = response.status();
    let text = body_text(response).await;
    assert!(
        !text.contains(secret),
        "the answer holds the secret: {text}"
    );
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// Under another context secret the stored text does not open: saving and restoring are refused.
async fn assert_unreadable_under_another_secret(uri: &str, spec: &Value, id: &str, secret: &str) {
    let other = sealing_state(8).await;
    let elsewhere = router(Arc::clone(&other));
    let session = session_cookie(&other);
    let mut current = spec.clone();
    current["takeover"]["secrets"] = json!({"k": id});
    for request in [
        json_request(
            "PUT",
            uri,
            Some(&session),
            &json!({"spec": current, "expected_version": 5}),
        ),
        json_request(
            "POST",
            &format!("{uri}/rollback"),
            Some(&session),
            &json!({"to_version": 2, "expected_version": 5}),
        ),
    ] {
        let (status, refusal) = exchange(&elsewhere, request, secret).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refusal}");
        assert_eq!(refusal["error"], "SITE_CONFIG_TAKEOVER_INVALID");
        assert_eq!(refusal["field"], "takeover.secrets.k");
        assert_eq!(refusal["reason"], "secret_unreadable");
    }
}

/// The history and its summaries name the secret by id alone, and no table holds its text.
async fn assert_stored_by_id_alone(
    state: &Arc<ControlState>,
    site: &str,
    id: &str,
    texts: [&str; 2],
) {
    let app = router(Arc::clone(state));
    let cookie = session_cookie(state);
    let versions = format!("/api/sites/{site}/versions");
    let (_, history) = exchange(&app, get(&versions, Some(&cookie)), texts[0]).await;
    assert!(history.to_string().contains(id));
    assert!(!history.to_string().contains(texts[1]));
    let everything: String = sqlx::query_scalar(
        "SELECT coalesce(string_agg(row, ''), '') FROM (
             SELECT spec::text AS row FROM site_configs WHERE name = $1
             UNION ALL SELECT coalesce(spec::text, '') FROM site_config_history WHERE site = $1
             UNION ALL SELECT encode(sealed, 'escape') FROM site_secrets WHERE site = $1
         ) rows",
    )
    .bind(site)
    .fetch_one(&state.pool)
    .await
    .expect("rows");
    assert!(everything.contains(id));
    assert!(texts.iter().all(|text| !everything.contains(text)));
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
async fn takeover_secrets_are_stored_sealed_and_named_by_id() {
    const DATA: &str = "json:d | base64 | aes-ecb secret:k";
    // 16 bytes, so that it fits the cipher.
    const SECRET: &str = "zebra-quartz-987";
    const NEXT: &str = "other-quartz-654";
    let state = sealing_state(7).await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("takeover-{}", std::process::id());
    let uri = format!("/api/sites/{name}");
    let spec = takeover_site(&name, DATA);
    let post = |uri: &str, body: Value| json_request("POST", uri, Some(&cookie), &body);
    let put = |body: Value| json_request("PUT", &uri, Some(&cookie), &body);

    // Checking stores nothing.
    let body = json!({"spec": spec, "takeover_secrets": {"k": SECRET}});
    let (status, report) = exchange(&app, post("/api/sites/validate", body.clone()), SECRET).await;
    assert_eq!(
        (status, &report["valid"]),
        (StatusCode::OK, &json!(true)),
        "{report}"
    );
    assert_eq!(stored_secrets(&state.pool, &name).await, 0);

    // Surrounding space is not part of a secret.
    let created = json!({"spec": spec, "takeover_secrets": {"k": format!("  {SECRET}\n")}});
    let (status, site) = exchange(&app, post("/api/sites", created), SECRET).await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    let first = site["spec"]["takeover"]["secrets"]["k"]
        .as_str()
        .expect("an id")
        .to_owned();
    assert_eq!(first.len(), 32);
    assert_eq!(stored_secrets(&state.pool, &name).await, 1);
    let mut kept = spec.clone();
    kept["takeover"]["secrets"] = json!({"k": first});

    // A stale version writes neither the configuration nor the secret.
    let outdated = json!({"spec": kept, "takeover_secrets": {"k": NEXT}, "expected_version": 0});
    let (status, answer) = exchange(&app, put(outdated), NEXT).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(stored_secrets(&state.pool, &name).await, 1);

    // A kept id stays; a typed text replaces it under a new id.
    let (status, site) = exchange(
        &app,
        put(json!({"spec": kept, "expected_version": 1})),
        SECRET,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["spec"]["takeover"]["secrets"]["k"], first.as_str());
    let replaced = json!({"spec": kept, "takeover_secrets": {"k": NEXT}, "expected_version": 2});
    let (status, site) = exchange(&app, put(replaced), NEXT).await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_ne!(site["spec"]["takeover"]["secrets"]["k"], first.as_str());
    assert_eq!(stored_secrets(&state.pool, &name).await, 2);

    // Removing the section keeps the rows, and an earlier version comes back.
    let mut without = spec.clone();
    without.as_object_mut().expect("object").remove("takeover");
    let (status, _) = exchange(
        &app,
        put(json!({"spec": without, "expected_version": 3})),
        SECRET,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rollback = json!({"to_version": 1, "expected_version": 4});
    let (status, site) = exchange(&app, post(&format!("{uri}/rollback"), rollback), SECRET).await;
    assert_eq!(status, StatusCode::OK, "{site}");
    assert_eq!(site["spec"]["takeover"]["secrets"]["k"], first.as_str());

    assert_unreadable_under_another_secret(&uri, &spec, &first, SECRET).await;
    assert_stored_by_id_alone(&state, &name, &first, [SECRET, NEXT]).await;

    let deleted = json_request(
        "DELETE",
        &uri,
        Some(&cookie),
        &json!({"expected_version": 5}),
    );
    assert_eq!(send(&app, deleted).await.status(), StatusCode::OK);
    assert_eq!(stored_secrets(&state.pool, &name).await, 2);
}

/// Writes that would not load, each with the item and the reason the answer must name.
fn refused_takeovers(
    name: &str,
    spec: &Value,
    secret: &str,
) -> Vec<(Value, &'static str, &'static str)> {
    let with_id = |id: &str| {
        let mut spec = spec.clone();
        spec["takeover"]["secrets"] = json!({"k": id});
        spec
    };
    let long = "x".repeat(16 * 1024 + 1);
    vec![
        (
            json!({"spec": spec}),
            "takeover.secrets.k",
            "secret_missing",
        ),
        (
            json!({"spec": spec, "takeover_secrets": {"k": "   "}}),
            "takeover.secrets.k",
            "secret_invalid",
        ),
        (
            json!({"spec": spec, "takeover_secrets": {"k": long}}),
            "takeover.secrets.k",
            "secret_invalid",
        ),
        (
            json!({"spec": spec, "takeover_secrets": {"k": "a\u{0}b"}}),
            "takeover.secrets.k",
            "secret_invalid",
        ),
        // A key of a size the cipher does not take.
        (
            json!({"spec": spec, "takeover_secrets": {"k": "short"}}),
            "takeover.secrets.k",
            "secret_invalid",
        ),
        (
            json!({"spec": spec, "takeover_secrets": {"k": secret, "unused": secret}}),
            "takeover.secrets.unused",
            "secret_unused",
        ),
        (
            json!({"spec": spec, "takeover_secrets": {"not a name": secret}}),
            "takeover.secrets",
            "name",
        ),
        (
            json!({"spec": spec, "takeover_secrets": [secret]}),
            "takeover_secrets",
            "shape",
        ),
        (
            json!({"spec": with_id("0123456789abcdef0123456789abcdef")}),
            "takeover.secrets.k",
            "secret_unknown",
        ),
        (
            json!({"spec": with_id("nonsense")}),
            "takeover.secrets.k",
            "syntax",
        ),
        (
            json!({"spec": takeover_site(name, "json:d | rot13"), "takeover_secrets": {"k": secret}}),
            "takeover.recipes[0].request.data",
            "syntax",
        ),
        (
            json!({"spec": takeover_site(name, "json:d | base64 | rsa-pkcs1 swap")}),
            "takeover.swap",
            "parts",
        ),
    ]
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
async fn a_takeover_that_would_not_load_is_refused_naming_the_item_and_stores_nothing() {
    const DATA: &str = "json:d | base64 | aes-ecb secret:k";
    const SECRET: &str = "zebra-quartz-987";
    let state = sealing_state(7).await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("takeover-refused-{}", std::process::id());
    let spec = takeover_site(&name, DATA);
    for (body, field, reason) in refused_takeovers(&name, &spec, SECRET) {
        let request = json_request("POST", "/api/sites/validate", Some(&cookie), &body);
        let (status, report) = exchange(&app, request, SECRET).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(report["valid"], false, "{field} {reason}: {report}");
        assert_eq!(report["error"], "SITE_CONFIG_TAKEOVER_INVALID", "{report}");
        assert_eq!(report["field"], field, "{report}");
        assert_eq!(report["reason"], reason, "{report}");
        let request = json_request("POST", "/api/sites", Some(&cookie), &body);
        let (status, refusal) = exchange(&app, request, SECRET).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refusal}");
        assert_eq!(refusal["field"], field, "{refusal}");
    }
    assert_eq!(stored_secrets(&state.pool, &name).await, 0);

    // Typed secrets on a site without the section.
    let mut plain = spec.clone();
    plain.as_object_mut().expect("object").remove("takeover");
    let body = json!({"spec": plain, "takeover_secrets": {"k": SECRET}});
    let request = json_request("POST", "/api/sites", Some(&cookie), &body);
    let (status, refusal) = exchange(&app, request, SECRET).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refusal["field"], "takeover");
    assert_eq!(refusal["reason"], "parts");

    // Without a context secret there is nowhere to keep one, and other sites are unaffected.
    let bare = connect_live_state().await;
    let app = router(Arc::clone(&bare));
    let cookie = session_cookie(&bare);
    let body = json!({"spec": spec, "takeover_secrets": {"k": SECRET}});
    let request = json_request("POST", "/api/sites", Some(&cookie), &body);
    let (status, refusal) = exchange(&app, request, SECRET).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal["error"], "SITE_SECRET_UNAVAILABLE");
    let request = json_request("POST", "/api/sites", Some(&cookie), &json!({"spec": plain}));
    assert_eq!(send(&app, request).await.status(), StatusCode::CREATED);
    let request = json_request(
        "DELETE",
        &format!("/api/sites/{name}"),
        Some(&cookie),
        &json!({"expected_version": 1}),
    );
    assert_eq!(send(&app, request).await.status(), StatusCode::OK);
}

/// The origin's public key and private key of a protocol of the engine's test data.
fn origin_pair(vector: &str) -> (String, String) {
    let data: Value = serde_json::from_str(vector).expect("test data");
    let pair = &data["keys"]["swap"][0];
    let text = |name: &str| pair[name].as_str().expect("a key").to_owned();
    (text("origin"), text("originPrivate"))
}

/// A site whose pages wrap a key with the origin's `key`, and open answers with their own.
fn swapping_site(name: &str, key: &str) -> Value {
    let mut spec = takeover_site(name, "body | base64 | aes-ecb key");
    let recipe = &mut spec["takeover"]["recipes"][0];
    recipe["request"]["let"] = json!({"key": "header:k | base64 | rsa-pkcs1 swap"});
    recipe["response"] = json!({
        "let": {"key": "header:k | base64 | rsa-pkcs1 page"},
        "data": "body | base64 | aes-ecb key"
    });
    spec["takeover"]["swap"] = json!([{"in": "html", "key": key}]);
    spec["takeover"]["page"] = json!([{"in": "html", "key": "pagekey"}]);
    spec
}

async fn swap_rows(pool: &PgPool, site: &str) -> Vec<(String, String)> {
    sqlx::query_as("SELECT id, origin FROM site_swap_keys WHERE site = $1 ORDER BY made_at, id")
        .bind(site)
        .fetch_all(pool)
        .await
        .expect("rows")
}

/// The gateway's private keys of a site, as the sealed rows hold them.
async fn gateway_private_keys(state: &Arc<ControlState>, site: &str) -> Vec<String> {
    let sealer = state.key_sealer.as_ref().expect("a context secret");
    xshield_postgres::site_swap_store::load(&state.pool, site)
        .await
        .expect("rows")
        .iter()
        .map(|row| {
            let text = xshield_postgres::site_swap_store::open(sealer, site, row).expect("open");
            let pair: Value = serde_json::from_str(&text).expect("a pair");
            pair["gateway"].as_str().expect("the key").to_owned()
        })
        .collect()
}

/// A page key has to be an RSA private key, and a key to swap a public key.
async fn refuses_keys_that_do_not_fit(
    state: &Arc<ControlState>,
    site: &str,
    origin: &str,
    page_private: &str,
) {
    let app = router(Arc::clone(state));
    let cookie = session_cookie(state);
    let not_a_key = "M".repeat(128);
    for (key, texts, field, reason) in [
        (
            origin,
            json!({"pagekey": "text"}),
            "takeover.secrets.pagekey",
            "secret_invalid",
        ),
        (
            origin,
            json!({}),
            "takeover.secrets.pagekey",
            "secret_missing",
        ),
        (
            &not_a_key,
            json!({"pagekey": page_private}),
            "takeover.swap[0].key",
            "key_invalid",
        ),
    ] {
        let body = json!({"spec": swapping_site(site, key), "takeover_secrets": texts});
        let request = json_request("POST", "/api/sites", Some(&cookie), &body);
        let (status, refusal) = exchange(&app, request, page_private).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refusal}");
        assert_eq!(
            (&refusal["field"], &refusal["reason"]),
            (&json!(field), &json!(reason))
        );
    }
}

/// Under another context secret the stored pairs do not open, and a save makes one anew.
async fn makes_a_pair_anew_under_another_secret(
    uri: &str,
    site: &str,
    origin: &str,
    page_private: &str,
) {
    let other = sealing_state(8).await;
    let app = router(Arc::clone(&other));
    let cookie = session_cookie(&other);
    let mut body = json!({"spec": swapping_site(site, origin), "expected_version": 6});
    body["takeover_secrets"] = json!({"pagekey": page_private});
    let request = json_request("PUT", uri, Some(&cookie), &body);
    let (status, answer) = exchange(&app, request, page_private).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(swap_rows(&other.pool, site).await.len(), 3);
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
async fn each_swapped_origin_key_keeps_one_pair_of_the_gateways_own() {
    let (first, page_private) = origin_pair(include_str!(
        "../../xshield-judge/tests/data/takeover/b1.json"
    ));
    let (second, _) = origin_pair(include_str!(
        "../../xshield-judge/tests/data/takeover/b2.json"
    ));
    let state = sealing_state(7).await;
    let app = router(Arc::clone(&state));
    let cookie = session_cookie(&state);
    let name = format!("swap-{}", std::process::id());
    let uri = format!("/api/sites/{name}");
    let post = |uri: &str, body: Value| json_request("POST", uri, Some(&cookie), &body);
    let put = |body: Value| json_request("PUT", &uri, Some(&cookie), &body);
    let secrets = json!({"pagekey": page_private});

    refuses_keys_that_do_not_fit(&state, &name, &first, &page_private).await;
    let body = json!({"spec": swapping_site(&name, &first), "takeover_secrets": secrets});
    let (status, report) = exchange(
        &app,
        post("/api/sites/validate", body.clone()),
        &page_private,
    )
    .await;
    assert_eq!(
        (status, &report["valid"]),
        (StatusCode::OK, &json!(true)),
        "{report}"
    );
    assert!(
        swap_rows(&state.pool, &name).await.is_empty(),
        "checking made a pair"
    );

    let (status, site) = exchange(&app, post("/api/sites", body), &page_private).await;
    assert_eq!(status, StatusCode::CREATED, "{site}");
    let made = swap_rows(&state.pool, &name).await;
    assert_eq!(made.len(), 1);
    let id = site["spec"]["takeover"]["secrets"]["pagekey"].clone();
    let spec = |key: &str| {
        let mut spec = swapping_site(&name, key);
        spec["takeover"]["secrets"] = json!({"pagekey": id});
        spec
    };

    // A stale version makes no row; the same origin key keeps its pair.
    let outdated = json!({"spec": spec(&second), "expected_version": 0});
    let (status, _) = exchange(&app, put(outdated), &page_private).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(swap_rows(&state.pool, &name).await, made);
    for (version, key, rows) in [(1, &first, 1), (2, &second, 2), (3, &first, 2)] {
        let body = json!({"spec": spec(key), "expected_version": version});
        let (status, answer) = exchange(&app, put(body), &page_private).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(swap_rows(&state.pool, &name).await.len(), rows, "{version}");
        assert_eq!(swap_rows(&state.pool, &name).await[0], made[0]);
    }

    // Removing the section keeps the pairs for the pages that are open.
    let plain = takeover_site(&name, "body | base64");
    let body = json!({"spec": plain, "expected_version": 4});
    let (status, _) = exchange(&app, put(body), &page_private).await;
    assert_eq!(status, StatusCode::OK);
    let rollback = json!({"to_version": 1, "expected_version": 5});
    let (status, answer) = exchange(
        &app,
        post(&format!("{uri}/rollback"), rollback),
        &page_private,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(swap_rows(&state.pool, &name).await.len(), 2);

    // The private keys are in no answer and no configuration.
    let (_, history) = exchange(
        &app,
        get(&format!("{uri}/versions"), Some(&cookie)),
        &page_private,
    )
    .await;
    for private in gateway_private_keys(&state, &name).await {
        assert!(!history.to_string().contains(&private));
        assert!(!answer.to_string().contains(&private));
    }

    makes_a_pair_anew_under_another_secret(&uri, &name, &first, &page_private).await;
    let deleted = json_request(
        "DELETE",
        &uri,
        Some(&cookie),
        &json!({"expected_version": 7}),
    );
    assert_eq!(send(&app, deleted).await.status(), StatusCode::OK);
    assert!(swap_rows(&state.pool, &name).await.is_empty());
}
