//! The `PostgreSQL` adapters against a real database (docs/07 sections 7.7.6
//! and 7.8.1). Ignored by default because they require
//! `XSHIELD_TEST_DATABASE_BASE_URL` (a server URL without a database name);
//! run through `scripts/test_postgres.sh` or with `-- --ignored`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;
use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgPool, Row};
use xshield_core::context::log::BusinessAiEvent;
use xshield_core::context::takeover::PublicKey;
use xshield_core::context::trace::TraceBusinessAi;
use xshield_core::context::{
    Api, Conclusion, ContextKind, DecisionPath, DecisionRecord, JevRecord, Outcome, Timing, Trace,
};
use xshield_core::model::{ApiKey, JEV_TIMEOUT_MS, JevRoute, JevSpec};
use xshield_edge::jev_settings::JevLoader;
use xshield_edge::sink::{Counters, DecisionSink, Gap, now_millis, write_analysis, write_postgres};
use xshield_edge::sites::{ORIGIN_INVALID, SECRET_UNREADABLE, SiteStatus, SiteTable};
use xshield_edge::source::{SiteLoader, SiteSource};
use xshield_edge::status::{self, Beat, Instance};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::Judge;
use xshield_judge::jev::{JevFailure, JevPort, environment_settings_from};
use xshield_judge::slot::{JevSlot, Source};
use xshield_judge::state::Prompt;
use xshield_judge::takeover::{OriginKey, SwapPair};
use xshield_postgres::key_seal::KeySealer;
use xshield_postgres::model_config_store::{JevSave, revert_jev_to_env, save_jev};
use xshield_postgres::{site_secret_store, site_swap_store};

// The schema comes from `migrations/`, the same files the control plane applies
// (docs/07 section 7.8.1), so a column the edge reads or writes cannot drift from
// the real tables. There is deliberately no default partition for `decision_log`.
fn migrations() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../migrations")
}

const DAY_MS: i64 = 86_400_000;

/// A fresh database with every migration applied. `tag` names it, so tests in one process
/// never drop each other's database.
async fn database(tag: &str) -> PgPool {
    let base = std::env::var("XSHIELD_TEST_DATABASE_BASE_URL")
        .ok()
        .map(|value| value.trim_end_matches('/').to_owned())
        .filter(|value| !value.is_empty())
        .expect("XSHIELD_TEST_DATABASE_BASE_URL must be set");
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(&format!("{base}/postgres"))
        .await
        .expect("admin connection");
    let name = format!("edge_test_{}_{tag}", std::process::id());
    sqlx::query(AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name}")))
        .execute(&admin)
        .await
        .expect("drop");
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .expect("create");
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{base}/{name}"))
        .await
        .expect("connect");
    Migrator::new(migrations())
        .await
        .expect("the migrations")
        .run(&pool)
        .await
        .expect("schema");
    pool
}

/// Creates the UTC day partition `decision_log_pYYYYMMDD` that holds
/// `at_millis`, as the control plane does (docs/07 section 7.8.2). The gateway
/// never does this itself.
async fn partition_for(pool: &PgPool, at_millis: i64) {
    let start = at_millis - at_millis.rem_euclid(DAY_MS);
    let day: String = sqlx::query_scalar(
        "SELECT to_char(to_timestamp($1::bigint::double precision / 1000) AT TIME ZONE 'UTC', \
         'YYYYMMDD')",
    )
    .bind(start)
    .fetch_one(pool)
    .await
    .expect("day name");
    sqlx::query(AssertSqlSafe(format!(
        "CREATE TABLE IF NOT EXISTS decision_log_p{day} PARTITION OF decision_log \
         FOR VALUES FROM ({start}) TO ({})",
        start + DAY_MS
    )))
    .execute(pool)
    .await
    .expect("partition");
}

fn now() -> i64 {
    i64::try_from(now_millis()).expect("the clock is in range")
}

fn spec(host: &str, origin: &str) -> serde_json::Value {
    json!({
        "name": "emr", "hosts": [host], "origin": origin,
        "session": {"cookie": "SID"}, "entries": ["/login"]
    })
}

fn judged(request_id: &str, at_millis: u64) -> DecisionRecord {
    DecisionRecord {
        at_millis,
        request_id: request_id.to_owned(),
        site: Some("emr".to_owned()),
        site_version: Some(3),
        edge: "edge-test".to_owned(),
        host: "emr.test".to_owned(),
        client: "192.0.2.7".to_owned(),
        session: "ab12cd34ef567890".to_owned(),
        context: Some(ContextKind::Session),
        method: "GET".to_owned(),
        path: "/api/patients/patient-D".to_owned(),
        logical_path: "/api/patients/patient-D/getPatient".to_owned(),
        api: Some(Api::Named {
            name: "getPatient".to_owned(),
            from: vec!["header.x-method".to_owned()],
        }),
        request_headers: vec![
            "accept".to_owned(),
            "x-method".to_owned(),
            "x-request-id".to_owned(),
        ],
        query: Some("page=2".to_owned()),
        status: Some(403),
        decision_path: DecisionPath::JevDeny,
        outcome: Outcome::Blocked,
        trace: Trace {
            timing: Timing {
                total_ms: Some(12),
                judge_ms: 9,
                origin_ms: None,
                ..Timing::default()
            },
            ..Trace::new()
        },
        jev: Some(JevRecord {
            prompt: "jq_0123456789abcdef".to_owned(),
            route: "fake".to_owned(),
            timeout_ms: 2000,
            millis: 12,
            access: BTreeMap::from([
                ("ALLOW".to_owned(), 0.2),
                ("DENY".to_owned(), 0.7),
                ("UNKNOWN".to_owned(), 0.1),
            ]),
            attack: BTreeMap::from([
                ("ATTACK".to_owned(), 0.05),
                ("BENIGN".to_owned(), 0.9),
                ("UNKNOWN".to_owned(), 0.05),
            ]),
            conclusion: Some(Conclusion::Deny),
            ..JevRecord::default()
        }),
    }
}

fn bypass(request_id: &str, at_millis: u64) -> DecisionRecord {
    DecisionRecord {
        request_id: request_id.to_owned(),
        decision_path: DecisionPath::Bypass,
        outcome: Outcome::Allowed,
        status: Some(200),
        path: "/assets/logo.png".to_owned(),
        logical_path: "/assets/logo.png".to_owned(),
        request_headers: Vec::new(),
        query: None,
        context: None,
        session: String::new(),
        trace: Trace {
            timing: Timing {
                total_ms: Some(6),
                judge_ms: 0,
                origin_ms: Some(5),
                ..Timing::default()
            },
            ..Trace::new()
        },
        jev: None,
        ..judged(request_id, at_millis)
    }
}

/// The Jev stand-in for the heartbeat test: never called, only described.
struct Unreachable;

#[async_trait]
impl JevPort for Unreachable {
    fn model(&self) -> String {
        "fake-model".to_owned()
    }
    fn route(&self) -> String {
        "fake".to_owned()
    }
    fn endpoint(&self) -> String {
        "https://jev.test/v1/systemone".to_owned()
    }
    fn endpoint_host(&self) -> String {
        "jev.test".to_owned()
    }
    fn default_timeout(&self) -> Duration {
        Duration::from_millis(2000)
    }
    async fn ask(&self, _body: Vec<u8>, _timeout: Duration) -> Result<Vec<u8>, JevFailure> {
        Err(JevFailure::Timeout)
    }
}

/// Polls `check` for up to five seconds.
async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < deadline, "not reached within 5 s: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn edge_sites(pool: &PgPool, edge: &str) -> Option<serde_json::Value> {
    sqlx::query_scalar("SELECT sites FROM edge_status WHERE edge = $1")
        .bind(edge)
        .fetch_optional(pool)
        .await
        .expect("edge_status read")
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn analysis_before_insert_and_duplicate_results_keep_the_original_refusal() {
    let pool = database("analysis").await;
    let at = now();
    partition_for(&pool, at).await;
    let id = "req_00000000000000000000000000000363";
    let at_millis = u64::try_from(at).expect("positive");
    let (sink, rx) = DecisionSink::channel(10);
    let counters = sink.counters();
    let (events, updates) = tokio::sync::mpsc::channel(10);
    let merger = tokio::spawn(write_analysis(
        Some(pool.clone()),
        updates,
        counters.clone(),
    ));
    let pending = TraceBusinessAi {
        mode: "async".into(),
        status: "queued".into(),
        policy: "expired_session".into(),
        action: "edit".into(),
        batches: 1,
        ..TraceBusinessAi::default()
    };
    let event = |status: &str, model| BusinessAiEvent {
        at_millis,
        request_id: id.into(),
        business_ai: TraceBusinessAi {
            mode: "async".into(),
            status: status.into(),
            model,
            attempts: 1,
            ..TraceBusinessAi::default()
        },
    };
    let first = event("completed", Some(Conclusion::Allow));
    events.send(first.clone()).await.expect("early result");
    tokio::time::sleep(xshield_edge::sink::BATCH_WAIT * 2).await;
    let writer = tokio::spawn(write_postgres(pool.clone(), rx, counters.clone()));
    let mut row = judged(id, at_millis);
    row.status = Some(401);
    row.decision_path = DecisionPath::NoSession;
    row.trace.business_ai = Some(pending);
    row.jev = None;
    sink.send(row);
    drop(sink);
    writer.await.expect("insert");
    events
        .send(event("started", None))
        .await
        .expect("out of order");
    events.send(first).await.expect("duplicate");
    events
        .send(event("completed", Some(Conclusion::Deny)))
        .await
        .expect("late reply");
    drop(events);
    tokio::time::timeout(Duration::from_secs(5), merger)
        .await
        .expect("drain")
        .expect("merger task");
    assert_eq!(counters.written(), 1);
    assert_eq!(counters.write_errors(), 0);
    let rows = sqlx::query(
        "SELECT status, outcome, decision_path, trace -> 'business_ai' AS audit,
                jev IS NULL AS no_inline_call FROM decision_log WHERE request_id = $1",
    )
    .bind(id)
    .fetch_all(&pool)
    .await
    .expect("select");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<i16, _>("status"), 401);
    assert_eq!(row.get::<String, _>("outcome"), "blocked");
    assert_eq!(row.get::<String, _>("decision_path"), "no_session");
    assert!(row.get::<bool, _>("no_inline_call"));
    let sqlx::types::Json(audit) = row.get::<sqlx::types::Json<TraceBusinessAi>, _>("audit");
    assert_eq!(audit.action, "edit");
    assert_eq!(audit.policy, "expired_session");
    assert_eq!(audit.status, "completed");
    assert_eq!(audit.model, Some(Conclusion::Allow));
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn unavailable_pool_expires_a_batch_of_analysis_events_within_one_retry_window() {
    let pool = database("analysis_pool").await;
    let mut busy = Vec::new();
    for _ in 0..4 {
        busy.push(pool.acquire().await.expect("reserve every connection"));
    }
    let (sink, _) = DecisionSink::channel(10);
    let counters = sink.counters();
    let (events, updates) = tokio::sync::mpsc::channel(10);
    let at_millis = now_millis();
    for i in 0..3 {
        events
            .try_send(BusinessAiEvent {
                at_millis,
                request_id: format!("req_{i:032x}"),
                business_ai: TraceBusinessAi::default(),
            })
            .expect("enqueue analysis");
    }
    drop(events);
    tokio::time::timeout(
        Duration::from_secs(15),
        write_analysis(Some(pool), updates, counters.clone()),
    )
    .await
    .expect("the retry window includes waiting for the pool");
    assert_eq!(counters.write_errors(), 3);
    assert_eq!(counters.written(), 0);
    drop(busy);
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn sites_follow_the_table_and_report_their_status() {
    let pool = database("sites").await;

    sqlx::query("INSERT INTO site_configs (name, spec, version) VALUES ($1, $2, 1)")
        .bind("emr")
        .bind(spec("a.test", "http://127.0.0.1:1"))
        .execute(&pool)
        .await
        .expect("insert site");
    let table = Arc::new(SiteTable::new());
    let mut loader = SiteLoader::new(SiteSource::Postgres(pool.clone()), Arc::clone(&table));
    loader.refresh().await.expect("first refresh");
    assert!(table.find("a.test").is_some());
    assert_eq!(table.statuses()["emr"].version, Some(1));

    // A new version moves the host.
    sqlx::query("UPDATE site_configs SET spec = $1, version = version + 1 WHERE name = 'emr'")
        .bind(spec("b.test", "http://127.0.0.1:1"))
        .execute(&pool)
        .await
        .expect("update");
    loader.refresh().await.expect("second refresh");
    assert!(table.find("a.test").is_none() && table.find("b.test").is_some());
    assert_eq!(table.statuses()["emr"].version, Some(2));
    let loaded_v2 = table.statuses()["emr"].loaded_at_millis;

    // An invalid version leaves the old one serving, and the status says both.
    sqlx::query("UPDATE site_configs SET spec = $1, version = version + 1 WHERE name = 'emr'")
        .bind(spec("c.test", "ftp://nope"))
        .execute(&pool)
        .await
        .expect("bad update");
    loader.refresh().await.expect("third refresh");
    assert!(table.find("b.test").is_some() && table.find("c.test").is_none());
    // Version 2 is still served, with the time it was loaded at.
    let stale = &table.statuses()["emr"];
    assert_eq!(stale.version, Some(2));
    assert_eq!(stale.loaded_at_millis, loaded_v2);
    assert_eq!(stale.error.as_deref(), Some(ORIGIN_INVALID));

    sqlx::query("DELETE FROM site_configs")
        .execute(&pool)
        .await
        .expect("delete");
    loader.refresh().await.expect("fourth refresh");
    assert!(table.find("b.test").is_none());
    assert!(table.statuses().is_empty());
}

fn takeover_spec(secret_id: &str, data: &str) -> serde_json::Value {
    let mut spec = spec("a.test", "http://127.0.0.1:1");
    spec["takeover"] = json!({
        "recipes": [{
            "name": "login",
            "when": {"path": ["/login"]},
            "request": {"data": data}
        }],
        "secrets": {"k": secret_id}
    });
    spec
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn takeover_secrets_are_loaded_with_the_site_and_a_bad_version_keeps_the_old_one() {
    const DATA: &str = "json:d | base64 | aes-ecb secret:k";
    let pool = database("takeover").await;
    let sealer = Arc::new(KeySealer::from_context_secret(&[7; 32]).expect("a 32-byte secret"));
    let other = KeySealer::from_context_secret(&[8; 32]).expect("a 32-byte secret");
    let store = async |sealer: &KeySealer, site: &str, text: &str| {
        let id = site_secret_store::new_id().expect("id");
        let row = site_secret_store::seal(sealer, site, id.clone(), text).expect("seal the secret");
        let mut transaction = pool.begin().await.expect("begin");
        sqlx::query("INSERT INTO site_secrets (id, site, sealed) VALUES ($1, $2, $3)")
            .bind(row.id())
            .bind(site)
            .bind(row.sealed())
            .execute(&mut *transaction)
            .await
            .expect("insert secret");
        transaction.commit().await.expect("commit");
        id
    };
    let save = async |version: i64, spec: serde_json::Value| {
        sqlx::query(
            "INSERT INTO site_configs (name, spec, version) VALUES ('emr', $1, $2)
             ON CONFLICT (name) DO UPDATE SET spec = $1, version = $2",
        )
        .bind(spec)
        .bind(version)
        .execute(&pool)
        .await
        .expect("save site");
    };
    let table = Arc::new(SiteTable::new());
    let mut loader = SiteLoader::new(SiteSource::Postgres(pool.clone()), Arc::clone(&table))
        .with_sealer(sealer.clone());
    let engine = |table: &SiteTable| {
        let site = table.find("a.test").expect("served");
        Arc::clone(site.takeover().expect("recipes loaded"))
    };

    let first = store(&sealer, "emr", "0123456789abcdef").await;
    save(1, takeover_spec(&first, DATA)).await;
    loader.refresh().await.expect("first");
    assert_eq!(table.statuses()["emr"].error, None);
    let recipes = engine(&table);

    // A changed key has a new id, so the new version loads it.
    let second = store(&sealer, "emr", "fedcba9876543210").await;
    save(2, takeover_spec(&second, DATA)).await;
    loader.refresh().await.expect("second");
    assert_eq!(table.statuses()["emr"].version, Some(2));
    let current = engine(&table);
    assert!(!Arc::ptr_eq(&recipes, &current));

    // Sealed under another context secret, stored for another site, never stored, or of a size the
    // cipher does not take: the site keeps the version it has and says why.
    let foreign = store(&other, "emr", "0123456789abcdef").await;
    let elsewhere = store(&sealer, "other", "0123456789abcdef").await;
    let short = store(&sealer, "emr", "short").await;
    let missing = site_secret_store::new_id().expect("id");
    for (version, spec, code) in [
        (3, takeover_spec(&foreign, DATA), "SITE_SECRET_UNREADABLE"),
        (4, takeover_spec(&elsewhere, DATA), "SITE_SECRET_UNREADABLE"),
        (5, takeover_spec(&missing, DATA), "SITE_SECRET_UNREADABLE"),
        (
            6,
            takeover_spec(&short, DATA),
            "SITE_CONFIG_TAKEOVER_INVALID",
        ),
        (
            7,
            takeover_spec(&second, "json:d | rot13"),
            "SITE_CONFIG_TAKEOVER_INVALID",
        ),
    ] {
        save(version, spec).await;
        loader.refresh().await.expect("refresh");
        let status = &table.statuses()["emr"];
        assert_eq!(status.version, Some(2), "version {version}");
        assert_eq!(status.error.as_deref(), Some(code), "version {version}");
        assert!(Arc::ptr_eq(&current, &engine(&table)), "version {version}");
    }

    // Without takeover the site has no engine.
    save(8, self::spec("a.test", "http://127.0.0.1:1")).await;
    loader.refresh().await.expect("removed");
    assert!(table.find("a.test").expect("served").takeover().is_none());
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn a_batch_lands_with_its_derived_columns() {
    let pool = database("batch").await;
    let at = now();
    partition_for(&pool, at).await;

    let (sink, rx) = DecisionSink::channel(10);
    let counters = sink.counters();
    let writer = tokio::spawn(write_postgres(pool.clone(), rx, counters.clone()));
    let at = u64::try_from(at).expect("positive");
    sink.send(judged("req_00000000000000000000000000000001", at));
    sink.send(bypass("req_00000000000000000000000000000002", at));
    drop(sink);
    tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("writer drains")
        .expect("writer task");
    assert_eq!(counters.written(), 2);
    assert_eq!(counters.write_errors(), 0);

    let rows = sqlx::query(
        "SELECT request_id, at_millis, edge, site_version, context, logical_path, api, \
         request_headers, query, status, decision_path, outcome, total_ms, jev_ms, jev_access, \
         jev_attack, jev_confidence, jev_failure, trace, jev FROM decision_log ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("rows");
    assert_eq!(rows.len(), 2);

    let first = &rows[0];
    assert_eq!(
        first.get::<String, _>("request_id"),
        "req_00000000000000000000000000000001"
    );
    assert_eq!(
        first.get::<i64, _>("at_millis"),
        i64::try_from(at).expect("in range")
    );
    assert_eq!(first.get::<String, _>("edge"), "edge-test");
    assert_eq!(first.get::<Option<i64>, _>("site_version"), Some(3));
    assert_eq!(
        first.get::<Option<String>, _>("context").as_deref(),
        Some("session")
    );
    assert_eq!(
        first.get::<Option<String>, _>("query").as_deref(),
        Some("page=2")
    );
    assert_eq!(first.get::<Option<i16>, _>("status"), Some(403));
    assert_eq!(first.get::<String, _>("decision_path"), "jev_deny");
    assert_eq!(first.get::<String, _>("outcome"), "blocked");
    // The route fields: the logical path, the interface name as JSON, and the
    // header names, which are names and never values.
    assert_eq!(
        first.get::<Option<String>, _>("logical_path").as_deref(),
        Some("/api/patients/patient-D/getPatient")
    );
    assert_eq!(
        first.get::<Option<serde_json::Value>, _>("api"),
        Some(json!({"name": "getPatient", "from": ["header.x-method"]}))
    );
    assert_eq!(
        first.get::<Vec<String>, _>("request_headers"),
        ["accept", "x-method", "x-request-id"]
    );
    assert_eq!(first.get::<Option<i32>, _>("total_ms"), Some(12));
    assert_eq!(first.get::<Option<i32>, _>("jev_ms"), Some(12));
    assert_eq!(
        first.get::<Option<String>, _>("jev_access").as_deref(),
        Some("DENY")
    );
    assert_eq!(
        first.get::<Option<String>, _>("jev_attack").as_deref(),
        Some("BENIGN")
    );
    // The smaller of the two highest probabilities: 0.7 and 0.9.
    let confidence = first
        .get::<Option<f32>, _>("jev_confidence")
        .expect("confidence");
    assert!((confidence - 0.7).abs() < 1e-4, "{confidence}");
    assert_eq!(first.get::<Option<String>, _>("jev_failure"), None);
    let trace: serde_json::Value = first.get("trace");
    assert_eq!(trace["v"], 1);
    assert_eq!(trace["timing"]["total_ms"], 12);
    let jev: serde_json::Value = first.get("jev");
    assert_eq!(jev["prompt"], "jq_0123456789abcdef");

    let second = &rows[1];
    assert_eq!(second.get::<String, _>("decision_path"), "bypass");
    assert_eq!(second.get::<String, _>("outcome"), "allowed");
    assert_eq!(second.get::<Option<i32>, _>("total_ms"), Some(6));
    assert_eq!(second.get::<Option<i32>, _>("jev_ms"), None);
    assert_eq!(second.get::<Option<String>, _>("jev_access"), None);
    assert!(second.get::<Option<serde_json::Value>, _>("jev").is_none());
    assert_eq!(second.get::<Option<String>, _>("context"), None);
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn a_failed_batch_is_retried_once() {
    let pool = database("retry").await;
    // The first attempt at any row fails; sequences are not rolled back, so the
    // retry gets past it. The trigger is cloned into the partition below.
    let at = now();
    for statement in [
        "CREATE SEQUENCE injected_failures START 1",
        "CREATE FUNCTION fail_first_insert() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN IF nextval('injected_failures') = 1 THEN \
         RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$",
    ] {
        sqlx::query(AssertSqlSafe(statement))
            .execute(&pool)
            .await
            .expect("injection setup");
    }
    partition_for(&pool, at).await;
    sqlx::query(
        "CREATE TRIGGER fail_first_insert BEFORE INSERT ON decision_log \
         FOR EACH ROW EXECUTE FUNCTION fail_first_insert()",
    )
    .execute(&pool)
    .await
    .expect("trigger");

    let (sink, rx) = DecisionSink::channel(10);
    let counters = sink.counters();
    let writer = tokio::spawn(write_postgres(pool.clone(), rx, counters.clone()));
    let at = u64::try_from(at).expect("positive");
    sink.send(judged("req_00000000000000000000000000000011", at));
    sink.send(judged("req_00000000000000000000000000000012", at));
    drop(sink);
    tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("writer drains")
        .expect("writer task");

    assert_eq!(counters.written(), 2);
    assert_eq!(counters.write_errors(), 0);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM decision_log")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(stored, 2);
    // The failed attempt used up number 1, so the retry used a later number.
    let last: i64 = sqlx::query_scalar("SELECT last_value FROM injected_failures")
        .fetch_one(&pool)
        .await
        .expect("sequence");
    assert!(last >= 2, "last value {last}");
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn a_batch_without_its_partition_is_counted_as_write_errors() {
    let pool = database("partition").await;
    let at = now();
    partition_for(&pool, at).await;

    let (sink, rx) = DecisionSink::channel(10);
    let counters: Counters = sink.counters();
    let writer = tokio::spawn(write_postgres(pool.clone(), rx, counters.clone()));
    // Ten years before any partition exists: no partition takes this row.
    let long_ago = u64::try_from(at - 3_650 * DAY_MS).expect("positive");
    sink.send(judged("req_00000000000000000000000000000021", long_ago));
    eventually("the lost batch is counted", || counters.write_errors() == 1).await;

    let at = u64::try_from(at).expect("positive");
    sink.send(judged("req_00000000000000000000000000000022", at));
    drop(sink);
    tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("writer drains")
        .expect("writer task");

    assert_eq!(counters.write_errors(), 1);
    assert_eq!(counters.written(), 1);
    let ids: Vec<String> = sqlx::query_scalar("SELECT request_id FROM decision_log")
        .fetch_all(&pool)
        .await
        .expect("ids");
    assert_eq!(ids, ["req_00000000000000000000000000000022"]);
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn the_heartbeat_is_one_row_per_instance_and_is_rewritten() {
    let pool = database("heartbeat").await;
    let instance = Instance {
        edge: "edge-a".to_owned(),
        started_at_millis: now() - 60_000,
        listen: "8080,8443".to_owned(),
        tls: true,
    };
    let mut beat = Beat {
        sites: BTreeMap::from([
            ("bad".to_owned(), SiteStatus::failed(None, ORIGIN_INVALID)),
            ("emr".to_owned(), SiteStatus::serving(2, 1_793_537_900_000)),
        ]),
        sessions: 3,
        queue: 4,
        written: 10,
        dropped: 2,
        dropped_bypass: 5,
        write_errors: 1,
        gaps: vec![Gap {
            from_ms: 60_000,
            to_ms: 120_000,
            dropped: 2,
            dropped_bypass: 5,
            write_errors: 1,
        }],
        jev: json!({
            "route": "fake", "endpoint_host": "jev.test", "model": "fake-model",
            "timeout_ms": 2000, "prompt": "jq_0123456789abcdef"
        }),
        params: json!({"fixed": {"queue_capacity": 10_000}}),
    };
    status::write_heartbeat(&pool, &instance, &beat)
        .await
        .expect("first beat");
    beat.written = 20;
    beat.sessions = 5;
    status::write_heartbeat(&pool, &instance, &beat)
        .await
        .expect("second beat");

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM edge_status")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 1);
    let row = sqlx::query(
        "SELECT sessions, written, dropped_bypass, listen, tls, build, sites, gaps, params, jev, \
         (extract(epoch FROM started_at) * 1000)::bigint AS started, \
         now() - seen_at < interval '30 seconds' AS fresh FROM edge_status WHERE edge = 'edge-a'",
    )
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(row.get::<i32, _>("sessions"), 5);
    assert_eq!(row.get::<i64, _>("written"), 20);
    assert_eq!(row.get::<i64, _>("dropped_bypass"), 5);
    assert_eq!(row.get::<String, _>("listen"), "8080,8443");
    assert!(row.get::<bool, _>("tls"));
    assert_eq!(row.get::<String, _>("build"), env!("CARGO_PKG_VERSION"));
    assert!(row.get::<bool, _>("fresh"));
    assert!((row.get::<i64, _>("started") - instance.started_at_millis).abs() <= 1);

    let sites: serde_json::Value = row.get("sites");
    assert_eq!(
        sites["emr"],
        json!({"version": 2, "loaded_at_millis": 1_793_537_900_000_i64})
    );
    assert_eq!(sites["bad"], json!({"error": "SITE_CONFIG_ORIGIN_INVALID"}));
    let gaps: serde_json::Value = row.get("gaps");
    assert_eq!(gaps[0]["from_ms"], 60_000);
    assert_eq!(gaps[0]["to_ms"], 120_000);
    assert_eq!(gaps[0]["dropped_bypass"], 5);
    let params: serde_json::Value = row.get("params");
    assert_eq!(params["fixed"]["queue_capacity"], 10_000);
    let jev: serde_json::Value = row.get("jev");
    assert_eq!(jev["prompt"], "jq_0123456789abcdef");
    assert!(!jev.to_string().to_ascii_lowercase().contains("key"));
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn the_instruction_version_is_stored_once() {
    let pool = database("prompt").await;
    let prompt = Prompt::new();
    assert!(prompt.id().starts_with("jq_"));
    assert_eq!(prompt.id().len(), 19);
    status::register_prompt(&pool, &prompt)
        .await
        .expect("first registration");
    status::register_prompt(&pool, &prompt)
        .await
        .expect("second registration");

    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM jev_prompts WHERE id = $1")
        .bind(prompt.id())
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(rows, 1);
    let same: bool =
        sqlx::query_scalar("SELECT questions = $1::jsonb FROM jev_prompts WHERE id = $2")
            .bind(prompt.questions_json())
            .bind(prompt.id())
            .fetch_one(&pool)
            .await
            .expect("questions");
    assert!(same, "the stored questions are the prompt's");
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn a_site_change_is_reported_without_waiting_for_the_interval() {
    let pool = database("notify").await;
    let table = Arc::new(SiteTable::new());
    let (sink, _rx) = DecisionSink::channel(10);
    let judge = Arc::new(Judge::new(ContextKey::new(vec![7; 32]), Unreachable));
    let instance = Instance {
        edge: "edge-n".to_owned(),
        started_at_millis: now(),
        listen: "8080".to_owned(),
        tls: false,
    };
    // No Jev settings are loaded here: the beat reports that, and nothing is called.
    let jev = Arc::new(JevLoader::new(
        Arc::new(JevSlot::new()),
        environment_settings_from(|_| None),
        Arc::new(KeySealer::from_context_secret(&[7; 32]).expect("a 32-byte secret")),
    ));
    let mut expected = [
        judge.prompt().id().to_owned(),
        judge.business_prompt().id().to_owned(),
    ];
    expected.sort();
    let heartbeat = tokio::spawn(status::run(
        pool.clone(),
        judge,
        Arc::clone(&table),
        sink.counters(),
        instance,
        jev,
    ));
    // The first beat registers the legacy and per-request questions before reporting.
    let deadline = Instant::now() + Duration::from_secs(5);
    while edge_sites(&pool, "edge-n").await.is_none() {
        assert!(Instant::now() < deadline, "the first beat was not written");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let before = edge_sites(&pool, "edge-n").await.expect("first beat");
    assert_eq!(before, json!({}));
    let prompts: Vec<String> = sqlx::query_scalar("SELECT id FROM jev_prompts ORDER BY id")
        .fetch_all(&pool)
        .await
        .expect("registered prompt versions");
    assert_eq!(prompts, expected);

    sqlx::query("INSERT INTO site_configs (name, spec, version) VALUES ('emr', $1, 1)")
        .bind(spec("a.test", "http://127.0.0.1:1"))
        .execute(&pool)
        .await
        .expect("insert site");
    let mut loader = SiteLoader::new(SiteSource::Postgres(pool.clone()), Arc::clone(&table));
    loader.refresh().await.expect("refresh");

    // The interval is ten seconds; this must come much sooner.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if edge_sites(&pool, "edge-n")
            .await
            .is_some_and(|sites| sites.get("emr").is_some())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the site change was not sent at once"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    heartbeat.abort();
}

/// The gateway's Jev settings follow the console. A saved key is picked up on the
/// next refresh; a version it cannot open keeps the one in use and reports why; the
/// next version that opens clears the failure; and giving the settings back to the
/// environment empties the slot when the environment holds nothing.
#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn the_gateway_follows_the_saved_jev_settings() {
    let pool = database("jev_settings").await;
    let saver = KeySealer::from_context_secret(&[7_u8; 32]).expect("a 32-byte secret");
    let gateway = Arc::new(KeySealer::from_context_secret(&[7_u8; 32]).expect("a 32-byte secret"));
    let slot = Arc::new(JevSlot::new());
    let loader = JevLoader::new(
        Arc::clone(&slot),
        environment_settings_from(|_| None),
        gateway,
    );

    // Nothing saved and no environment: nothing is loaded, and nothing fails.
    loader.refresh(&pool).await;
    assert_eq!(slot.status().source, None);
    assert_eq!(slot.status().error, None);

    // A key saved in the console is picked up on the next refresh.
    let first = JevSave {
        expected_version: 0,
        spec: JevSpec::new(JevRoute::Gateway, None, None, JEV_TIMEOUT_MS).expect("a valid spec"),
        key: Some(ApiKey::new("sk-console-9f3a").expect("a valid key")),
        note: None,
        tested: false,
    };
    assert_eq!(save_jev(&pool, Some(&saver), first).await.expect("save"), 1);
    loader.refresh(&pool).await;
    let status = slot.status();
    assert_eq!(status.source, Some(Source::Console));
    assert_eq!(status.version, Some(1));
    assert_eq!(status.error, None);

    // A version that cannot be opened keeps the one in use and says why.
    let other = Arc::new(KeySealer::from_context_secret(&[8_u8; 32]).expect("a 32-byte secret"));
    let wrong_key = JevLoader::new(
        Arc::clone(&slot),
        environment_settings_from(|_| None),
        other,
    );
    wrong_key.refresh(&pool).await;
    let status = slot.status();
    assert_eq!(status.source, Some(Source::Console));
    assert_eq!(status.version, Some(1));
    assert_eq!(status.error.as_deref(), Some("MODEL_KEY_UNREADABLE"));

    // The next version that opens clears the failure.
    let rotated = JevSave {
        expected_version: 1,
        spec: JevSpec::new(JevRoute::Gateway, None, None, JEV_TIMEOUT_MS).expect("a valid spec"),
        key: Some(ApiKey::new("sk-console-abcd").expect("a valid key")),
        note: None,
        tested: false,
    };
    let saver = KeySealer::from_context_secret(&[7_u8; 32]).expect("a 32-byte secret");
    assert_eq!(
        save_jev(&pool, Some(&saver), rotated)
            .await
            .expect("rotate"),
        2
    );
    loader.refresh(&pool).await;
    let status = slot.status();
    assert_eq!(status.version, Some(2));
    assert_eq!(status.error, None);

    // Giving the settings back to the environment empties the slot.
    revert_jev_to_env(&pool, 2, Some("back to environment"))
        .await
        .expect("revert");
    loader.refresh(&pool).await;
    assert_eq!(slot.status().source, None);
}

/// The origin's public key and the gateway's private key of a protocol of the engine's test data.
fn swap_keys_of(vector: &str) -> (String, String) {
    let data: serde_json::Value = serde_json::from_str(vector).expect("test data");
    let pair = &data["keys"]["swap"][0];
    let text = |name: &str| pair[name].as_str().expect("a key").to_owned();
    (text("origin"), text("gateway"))
}

fn fingerprint(origin: &str) -> String {
    OriginKey::parse(&PublicKey::Rsa(origin.to_owned()))
        .expect("the origin's key")
        .fingerprint()
}

#[tokio::test]
#[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_BASE_URL)"]
async fn every_key_pair_of_a_site_is_loaded_and_a_listed_key_without_one_is_not_served() {
    let (listed, listed_private) = swap_keys_of(include_str!(
        "../../xshield-judge/tests/data/takeover/b1.json"
    ));
    let (gone, gone_private) = swap_keys_of(include_str!(
        "../../xshield-judge/tests/data/takeover/b2.json"
    ));
    let (third, third_private) = swap_keys_of(include_str!(
        "../../xshield-judge/tests/data/takeover/b4.json"
    ));
    let pool = database("swap").await;
    let sealer = Arc::new(KeySealer::from_context_secret(&[7; 32]).expect("a 32-byte secret"));
    let keep = async |sealer: &KeySealer, origin: &str, private: &str| {
        let origin =
            OriginKey::parse(&PublicKey::Rsa(origin.to_owned())).expect("the origin's key");
        let pair = SwapPair::from_text(origin, private, "html".to_owned()).expect("a pair");
        let row = site_swap_store::seal(
            sealer,
            "emr",
            pair.id(),
            pair.origin().fingerprint(),
            &pair.encode().expect("a text"),
        )
        .expect("sealed");
        sqlx::query("INSERT INTO site_swap_keys (site, id, origin, sealed, made_at) VALUES ('emr', $1, $2, $3, now())")
            .bind(&row.id)
            .bind(&row.origin)
            .bind(&row.sealed)
            .execute(&pool)
            .await
            .expect("insert");
    };
    let mut spec = spec("a.test", "http://127.0.0.1:1");
    spec["takeover"] = json!({
        "recipes": [{
            "name": "login",
            "when": {"path": ["/login"]},
            "request": {"data": "body | base64 | rsa-pkcs1 swap"}
        }],
        "swap": [{"in": "html", "key": listed}]
    });
    sqlx::query("INSERT INTO site_configs (name, spec, version) VALUES ('emr', $1, 1)")
        .bind(spec)
        .execute(&pool)
        .await
        .expect("save site");
    let table = Arc::new(SiteTable::new());
    let mut loader = SiteLoader::new(SiteSource::Postgres(pool.clone()), Arc::clone(&table))
        .with_sealer(sealer.clone());
    let pairs = |table: &SiteTable| {
        let site = table.find("a.test").expect("served");
        site.takeover().expect("loaded").keys().swap.len()
    };

    // A key that is listed with no pair that opens is not served.
    keep(&sealer, &gone, &gone_private).await;
    let other = KeySealer::from_context_secret(&[8; 32]).expect("a 32-byte secret");
    keep(&other, &listed, &listed_private).await;
    loader.refresh().await.expect("refresh");
    assert!(table.find("a.test").is_none());
    assert_eq!(
        table.statuses()["emr"].error.as_deref(),
        Some(SECRET_UNREADABLE)
    );

    // With a pair that opens, it is held with that of a key listed no longer. A row that does not
    // open is left out.
    sqlx::query("DELETE FROM site_swap_keys WHERE origin = $1")
        .bind(fingerprint(&listed))
        .execute(&pool)
        .await
        .expect("delete");
    keep(&sealer, &listed, &listed_private).await;
    keep(&other, &third, &third_private).await;
    sqlx::query("UPDATE site_configs SET version = 2")
        .execute(&pool)
        .await
        .expect("a new version");
    loader.refresh().await.expect("refresh");
    assert_eq!(table.statuses()["emr"].error, None);
    assert_eq!(pairs(&table), 2);

    // Taking the takeover out keeps the keys: open pages still wrap with them.
    sqlx::query("UPDATE site_configs SET spec = spec - 'takeover', version = 3")
        .execute(&pool)
        .await
        .expect("no takeover");
    loader.refresh().await.expect("refresh");
    assert_eq!(table.statuses()["emr"].error, None);
    let site = table.find("a.test").expect("served");
    assert!(site.takeover().expect("keys").engine().is_none());
    assert_eq!(pairs(&table), 2);
}
