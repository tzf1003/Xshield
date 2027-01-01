//! Decision log requests: the list, the counts, one request in full, batch
//! lookup, export and import (docs/07-console-architecture.md sections 7.3.1,
//! 7.9.3 to 7.9.5 and 7.9.9).
//!
//! A request id names its own time: its first twelve hex digits are Unix
//! milliseconds, so the lookup reads only the day partitions around that time.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    sync::Arc,
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use xshield_core::context::{
    Api, Conclusion, JevRecord,
    log::BusinessAiEvent,
    trace::{SafetyScope, SafetyVerdict, TraceBusinessAi},
};
use xshield_judge::state::{ACCESS_OPTIONS, ATTACK_OPTIONS, JEV_BATCHES_MAX};
use xshield_postgres::{
    decision_log_store::{
        self, ApiMatch, NewDecision, PathMatch, RequestDetail, RequestFilter, RequestSummary,
        StatusMatch,
    },
    partitions,
};

use crate::{
    ControlState,
    error::{ApiError, ApiResult},
    params::{Params, format_cursor, json_body, now_millis},
};

/// Outcomes a request may filter on, as the gateway writes them.
const OUTCOMES: &[&str] = &["allowed", "blocked", "would_block", "unjudged"];
/// Deciding steps a request may filter on, as the gateway writes them (7.4.1).
const DECISION_PATHS: &[&str] = &[
    "fast_allow",
    "cached_allow",
    "jev_allow",
    "jev_deny",
    "jev_unavailable",
    "no_session",
    "visitor_rejected",
    "authorization_denied",
    "body_not_inspectable",
    "bypass",
    "unknown_site",
];
/// Paths that are not a judgement of a site's request, so judged views leave them out.
const HIDDEN_PATHS: &[&str] = &["bypass", "unknown_site"];
const DEFAULT_PAGE: i64 = 100;
const MAX_PAGE: i64 = 500;
const SITE_MAX_CHARS: usize = 64;
const TEXT_MAX_CHARS: usize = 64;
const PATH_MAX_CHARS: usize = 512;
/// How far a request may trail its own id in time: the gateway writes the row after the response.
const LOOKBACK_MILLIS: i64 = 60_000;
const LOOKUP_MAX_IDS: usize = 1_000;
const SOURCES_MAX: usize = 1_000;
const EXPORT_MAX_ROWS: usize = 100_000;
const EXPORT_PAGE: i64 = 1_000;
/// Rows an import reads, checks for duplicates and writes together.
const IMPORT_BATCH: usize = 1_000;
const IMPORT_WRITE_CHUNK: usize = 500;
const IMPORT_ERROR_LINES: usize = 20;
const CSV_HEADER: &str = "id,request_id,at_millis,site,site_version,edge,host,client,session,\
context,method,path,query,status,decision_path,outcome,total_ms,jev_ms,jev_access,jev_attack,\
jev_confidence,jev_failure,logical_path,api\n";

/// The time a request id encodes, in Unix milliseconds: the first twelve hex
/// digits after `req_`. `None` for anything that is not `req_` and 32 lowercase hex.
#[must_use]
pub fn request_time_millis(request_id: &str) -> Option<i64> {
    let hex = request_id.strip_prefix("req_")?;
    if hex.len() != 32
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let millis = u64::from_str_radix(hex.get(..12)?, 16).ok()?;
    i64::try_from(millis).ok()
}

/// The window that covers every time in `times`, with the lookback on both ends.
fn window_around(times: &[i64]) -> Option<(i64, i64)> {
    let earliest = times.iter().min()?;
    let latest = times.iter().max()?;
    Some((
        earliest.saturating_sub(LOOKBACK_MILLIS),
        latest.saturating_add(LOOKBACK_MILLIS),
    ))
}

fn method_param(params: &Params) -> ApiResult<Option<String>> {
    match params.text("method") {
        None => Ok(None),
        Some(method)
            if method.len() <= 16 && method.bytes().all(|byte| byte.is_ascii_uppercase()) =>
        {
            Ok(Some(method.to_owned()))
        }
        Some(_) => Err(ApiError::invalid_filter("method")),
    }
}

/// `404` for one code, `4xx` for a class.
fn status_param(params: &Params) -> ApiResult<Option<StatusMatch>> {
    let Some(raw) = params.text("status") else {
        return Ok(None);
    };
    if let Some(class) = raw.strip_suffix("xx") {
        return match class.parse::<i16>() {
            Ok(class) if (1..=5).contains(&class) => Ok(Some(StatusMatch::Class(class))),
            _ => Err(ApiError::invalid_filter("status")),
        };
    }
    match raw.parse::<i16>() {
        Ok(code) if (100..=599).contains(&code) => Ok(Some(StatusMatch::Exact(code))),
        _ => Err(ApiError::invalid_filter("status")),
    }
}

/// An exact path, or a prefix when the parameter ends in `*`.
fn path_param(params: &Params) -> ApiResult<Option<PathMatch>> {
    let Some(raw) = params.bounded_text("path", PATH_MAX_CHARS)? else {
        return Ok(None);
    };
    if !raw.starts_with('/') {
        return Err(ApiError::invalid_filter("path"));
    }
    Ok(Some(match raw.strip_suffix('*') {
        Some(prefix) => PathMatch::Prefix(prefix.to_owned()),
        None => PathMatch::Exact(raw),
    }))
}

/// `api=<interface name>` for one interface, `api_unknown=true` for any unknown
/// interface, or `api_unknown=<reason>` for one reason code such as `missing`.
fn api_param(params: &Params) -> ApiResult<Option<ApiMatch>> {
    match (params.text("api"), params.text("api_unknown")) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(ApiError::invalid_filter("api")),
        (Some(_), None) => Ok(params
            .bounded_text("api", TEXT_MAX_CHARS)?
            .map(ApiMatch::Name)),
        (None, Some("true")) => Ok(Some(ApiMatch::Unknown(None))),
        (None, Some(code)) if is_reason_code(code) => {
            Ok(Some(ApiMatch::Unknown(Some(code.to_owned()))))
        }
        (None, Some(_)) => Err(ApiError::invalid_filter("api_unknown")),
    }
}

/// A reason code as the gateway writes it: lower case words joined by `_`.
fn is_reason_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 32
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

fn confidence_param(params: &Params) -> ApiResult<Option<f32>> {
    match params.text("max_confidence") {
        None => Ok(None),
        Some(raw) => raw
            .parse::<f32>()
            .ok()
            .filter(|value| (0.0..=1.0).contains(value))
            .map(Some)
            .ok_or_else(|| ApiError::invalid_filter("max_confidence")),
    }
}

fn min_ms_param(params: &Params) -> ApiResult<Option<i32>> {
    match params.int("min_ms")? {
        None => Ok(None),
        Some(value) => i32::try_from(value)
            .ok()
            .filter(|millis| *millis >= 0)
            .map(Some)
            .ok_or_else(|| ApiError::invalid_filter("min_ms")),
    }
}

/// `risk=scored` lists the requests that added to an attacker score, `risk=would_ban` those
/// where a ban would have followed.
fn risk_param(params: &Params) -> ApiResult<Option<bool>> {
    match params.text("risk") {
        None => Ok(None),
        Some("scored") => Ok(Some(false)),
        Some("would_ban") => Ok(Some(true)),
        Some(_) => Err(ApiError::invalid_filter("risk")),
    }
}

/// The filter the list, the counts and the export share (docs/07 section
/// 7.9.3). `scope=all`, or naming `bypass` or `unknown_site` in
/// `decision_path`, lets those rows in.
fn filter_from(params: &Params, now: i64) -> ApiResult<RequestFilter> {
    let window = params.window(now)?;
    let decision_paths = params.list("decision_path", DECISION_PATHS)?;
    let authorization_reason = params.bounded_text("authorization_reason", 32)?;
    if authorization_reason.as_deref().is_some_and(|value| {
        value.is_empty() || !value.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    }) {
        return Err(ApiError::invalid_filter("authorization_reason"));
    }
    let scope_all = match params.text("scope") {
        None | Some("judged") => false,
        Some("all") => true,
        Some(_) => return Err(ApiError::invalid_filter("scope")),
    };
    let names_hidden = decision_paths
        .iter()
        .any(|path| HIDDEN_PATHS.contains(&path.as_str()));
    Ok(RequestFilter {
        site: params.bounded_text("site", SITE_MAX_CHARS)?,
        since_millis: window.since_millis,
        until_millis: window.until_millis,
        outcomes: params.list("outcome", OUTCOMES)?,
        decision_paths,
        authorization_reason,
        include_unjudged: scope_all || names_hidden,
        method: method_param(params)?,
        status: status_param(params)?,
        path: path_param(params)?,
        api: api_param(params)?,
        object: params.bounded_text("object", TEXT_MAX_CHARS)?,
        session: params.bounded_text("session", TEXT_MAX_CHARS)?,
        client: params.bounded_text("client", TEXT_MAX_CHARS)?,
        request_id: params.bounded_text("request_id", TEXT_MAX_CHARS)?,
        jev_access: params.bounded_text("jev_access", TEXT_MAX_CHARS)?,
        jev_attack: params.bounded_text("jev_attack", TEXT_MAX_CHARS)?,
        jev_failure: params.bounded_text("jev_failure", TEXT_MAX_CHARS)?,
        max_confidence: confidence_param(params)?,
        min_ms: min_ms_param(params)?,
        min_jev_ms: None,
        jev_trimmed: None,
        has_jev: None,
        site_version: params.int("site_version")?,
        entry: params.flag("entry")?,
        would_ban: risk_param(params)?,
    })
}

/// One list row as the console shows it (docs/07 section 7.9.3). The trace and
/// the Jev document are left out: they come with the detail. The contract tests
/// round-trip the console's fixtures through this type (section 7.10.8).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestRow {
    /// Row id.
    pub id: i64,
    /// Gateway-assigned request id.
    pub request_id: String,
    /// When the gateway received the request, Unix milliseconds.
    pub at_millis: i64,
    /// Site name; `None` when the host matched no site.
    pub site: Option<String>,
    /// Site configuration version the request was judged with.
    pub site_version: Option<i64>,
    /// HTTP method.
    pub method: String,
    /// Host header, lower case.
    pub host: String,
    /// Request path without the query.
    pub path: String,
    /// The path the request was judged by: `path` plus the interface name a route
    /// read. Equals `path` when no route covers the request.
    #[serde(default)]
    pub logical_path: String,
    /// The interface name, or why there is none. `None` when no route covers the request.
    #[serde(default)]
    pub api: Option<Api>,
    /// Redacted query string, if any.
    pub query: Option<String>,
    /// Status returned to the client.
    pub status: Option<i16>,
    /// The deciding step, as stored.
    pub decision_path: String,
    /// Local authorization result, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_reason: Option<String>,
    /// Model task and progress are independent of the request outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub business_ai_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub business_ai_status: Option<String>,
    /// What the gateway did.
    pub outcome: String,
    /// Session label; empty when the request had no session.
    pub session: String,
    /// `session`, `address`, or `None` when no context applied.
    pub context: Option<String>,
    /// Client address.
    pub client: String,
    /// Total handling time in milliseconds.
    pub total_ms: Option<i32>,
    /// The Jev figures, present when a Jev document is stored for the row.
    pub jev: Option<JevRow>,
}

/// The Jev figures a list row shows; the whole document comes with the detail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JevRow {
    /// Top answer of the access question.
    pub access: Option<String>,
    /// Top answer of the attack question.
    pub attack: Option<String>,
    /// The smaller of the two top probabilities, as the shortest decimal that reads
    /// back to the stored value (`0.88`, not `0.8799999952316284`).
    pub confidence: Option<f64>,
    /// Jev round trip in milliseconds.
    pub ms: Option<i32>,
    /// Failure code when Jev gave no usable answer.
    pub failure: Option<String>,
}

impl From<&RequestSummary> for RequestRow {
    fn from(row: &RequestSummary) -> Self {
        Self {
            id: row.id,
            request_id: row.request_id.clone(),
            at_millis: row.at_millis,
            site: row.site.clone(),
            site_version: row.site_version,
            method: row.method.clone(),
            host: row.host.clone(),
            path: row.path.clone(),
            logical_path: row.logical_path.clone(),
            api: row.api.clone(),
            query: row.query.clone(),
            status: row.status,
            decision_path: row.decision_path.clone(),
            authorization_reason: row.authorization_reason.clone(),
            business_ai_mode: row.business_ai_mode.clone(),
            business_ai_status: row.business_ai_status.clone(),
            outcome: row.outcome.clone(),
            session: row.session.clone(),
            context: row.context.clone(),
            client: row.client.clone(),
            total_ms: row.total_ms,
            jev: row.has_jev.then(|| JevRow {
                access: row.jev_access.clone(),
                attack: row.jev_attack.clone(),
                confidence: row.jev_confidence.map(shortest_decimal),
                ms: row.jev_ms,
                failure: row.jev_failure.clone(),
            }),
        }
    }
}

/// The shortest decimal that reads back to `value`. An `f32` widens to an `f64`
/// with noise (`0.88f32` is `0.8799999952316284`), and the console shows the figure
/// the gateway wrote.
fn shortest_decimal(value: f32) -> f64 {
    value
        .to_string()
        .parse()
        .unwrap_or_else(|_| f64::from(value))
}

/// `GET /api/requests` (docs/07 section 7.9.3): one page of requests, newest first, and
/// the cursor of the next page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestsPageBody {
    pub rows: Vec<RequestRow>,
    /// Null when the page is not full, so there is no next page.
    pub next_cursor: Option<String>,
}

/// `POST /api/requests/lookup`: one row per requested id, in the order given.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LookupBody {
    pub rows: Vec<LookupRowBody>,
}

/// One id of a lookup. `summary` is set only when `found` is true.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LookupRowBody {
    pub request_id: String,
    pub found: bool,
    pub summary: Option<RequestRow>,
}

/// `GET /api/requests/{request_id}`: one request in full, with its session neighbours
/// and the summaries of the requests its trace refers to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestDetailBody {
    pub summary: RequestRow,
    pub edge: String,
    /// The stored trace (docs/07 section 7.4.3), kept as the gateway wrote it. The
    /// `Trace` type reads it, and the contract tests check it against the fixtures.
    pub trace: Value,
    /// The stored Jev document (docs/07 section 7.5.1), null when Jev was not involved.
    pub jev: Option<Value>,
    /// Names of the request headers, lower case and never their values.
    pub request_headers: Vec<String>,
    pub neighbors: NeighborsBody,
    /// The summaries of the requests the trace refers to, by request id. Ids past
    /// retention are missing.
    pub sources: BTreeMap<String, SourceBody>,
}

/// The requests before and after this one in its session, by request id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborsBody {
    pub prev: Option<String>,
    pub next: Option<String>,
}

/// A request the trace of another refers to, summarized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceBody {
    pub method: String,
    pub path: String,
    pub status: Option<i16>,
    pub decision_path: String,
    pub at_millis: i64,
}

/// `GET /api/requests`: one page of requests, newest first. Live mode asks
/// the same endpoint with a `since_millis` a minute behind the newest row.
///
/// # Errors
/// `INVALID_FILTER` naming the bad parameter, `WINDOW_TOO_LARGE` for a window
/// over seven days, `INTERNAL` for a database failure.
pub async fn list(
    State(state): State<Arc<ControlState>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<RequestsPageBody>> {
    let params = Params::from(query);
    let filter = filter_from(&params, now_millis())?;
    let limit = params.limit(DEFAULT_PAGE, MAX_PAGE)?;
    let cursor = params.cursor("cursor")?;
    let rows = decision_log_store::list(&state.pool, &filter, cursor, limit).await?;
    let full_page = i64::try_from(rows.len()).unwrap_or(i64::MAX) == limit;
    let next_cursor = rows
        .last()
        .filter(|_| full_page)
        .map(|row| format_cursor(row.at_millis, row.id));
    Ok(Json(RequestsPageBody {
        rows: rows.iter().map(RequestRow::from).collect(),
        next_cursor,
    }))
}

/// `GET /api/requests/counts` (docs/07 section 7.9.1): the quick-filter counts of the
/// window. `scanned` is written only when `complete` is false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CountsBody {
    pub judged: i64,
    pub attention: i64,
    pub blocked: i64,
    pub would_block: i64,
    pub unjudged: i64,
    pub jev: i64,
    pub no_session: i64,
    pub bypass: i64,
    pub unknown_site: i64,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned: Option<i64>,
}

/// `GET /api/requests/counts`: the quick-filter counts, from one scan of the window.
/// The page and the outcome and path selections are not part of it.
///
/// # Errors
/// The same as [`list`] for the filters it shares, `INTERNAL` when the database
/// cannot be read.
pub async fn counts(
    State(state): State<Arc<ControlState>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<CountsBody>> {
    let params = Params::from(query);
    let filter = filter_from(&params, now_millis())?;
    let counts = decision_log_store::counts(&state.pool, &filter).await?;
    // Every row the count read is judged, bypassed or an unknown-site stub, so their sum is the scan.
    let scanned = counts.judged + counts.bypass + counts.unknown_site;
    Ok(Json(CountsBody {
        judged: counts.judged,
        attention: counts.attention,
        blocked: counts.blocked,
        would_block: counts.would_block,
        unjudged: counts.unjudged,
        jev: counts.jev,
        no_session: counts.no_session,
        bypass: counts.bypass,
        unknown_site: counts.unknown_site,
        complete: counts.complete,
        scanned: (!counts.complete).then_some(scanned),
    }))
}

/// The request ids a trace refers to: value sources, the cached decision, the
/// recent requests of the session and the entries it passed (docs/07 section 7.3.2).
fn collect_trace_ids(trace: &Value, out: &mut BTreeSet<String>) {
    if let Some(targets) = trace
        .pointer("/business_ai/targets")
        .and_then(Value::as_array)
    {
        for target in targets {
            push_id(out, target.get("source"));
        }
    }
    if let Some(values) = trace.get("values").and_then(Value::as_array) {
        for value in values {
            if let Some(sources) = value.get("sources").and_then(Value::as_array) {
                for source in sources {
                    push_id(out, source.get("request_id"));
                }
            }
        }
    }
    push_id(out, trace.get("cache_source"));
    push_id(out, trace.get("asset_source"));
    push_id(out, trace.pointer("/action/page_source"));
    push_id(out, trace.pointer("/action/flow/root"));
    push_id(out, trace.pointer("/action/flow/list"));
    if let Some(scripts) = trace
        .pointer("/action/script_sources")
        .and_then(Value::as_array)
    {
        for id in scripts {
            push_id(out, Some(id));
        }
    }
    for key in ["recent", "entries_passed"] {
        if let Some(items) = trace
            .pointer(&format!("/session/{key}"))
            .and_then(Value::as_array)
        {
            for item in items {
                push_id(out, item.get("request_id"));
            }
        }
    }
}

fn push_id(out: &mut BTreeSet<String>, value: Option<&Value>) {
    if let Some(id) = value.and_then(Value::as_str) {
        out.insert(id.to_owned());
    }
}

/// The summaries of the requests a detail refers to, keyed by request id. Ids
/// past retention are missing from the result, which the console shows as such.
async fn sources_for(
    pool: &PgPool,
    detail: &RequestDetail,
) -> ApiResult<BTreeMap<String, SourceBody>> {
    let mut ids = BTreeSet::new();
    collect_trace_ids(&detail.trace, &mut ids);
    if !detail.summary.session.is_empty() {
        let issued = decision_log_store::issuing_requests(
            pool,
            std::slice::from_ref(&detail.summary.session),
        )
        .await?;
        if let Some(id) = issued.get(&detail.summary.session) {
            ids.insert(id.to_owned());
        }
    }
    let times: Vec<i64> = ids
        .iter()
        .filter_map(|id| request_time_millis(id))
        .take(SOURCES_MAX)
        .collect();
    let Some((from, to)) = window_around(&times) else {
        return Ok(BTreeMap::new());
    };
    let wanted: Vec<String> = ids.into_iter().take(SOURCES_MAX).collect();
    let found = decision_log_store::find_summaries(pool, &wanted, from, to).await?;
    let mut sources = BTreeMap::new();
    for row in found {
        sources.insert(
            row.request_id.clone(),
            SourceBody {
                method: row.method,
                path: row.path,
                status: row.status,
                decision_path: row.decision_path,
                at_millis: row.at_millis,
            },
        );
    }
    Ok(sources)
}

/// `GET /api/requests/{request_id}`: one request in full, with its session
/// neighbours and the summaries of the requests its trace refers to.
///
/// # Errors
/// `REQUEST_NOT_FOUND` for an unknown id or one whose time cannot be read.
pub async fn detail(
    State(state): State<Arc<ControlState>>,
    Path(request_id): Path<String>,
) -> ApiResult<Json<RequestDetailBody>> {
    let not_found = || ApiError::new(axum::http::StatusCode::NOT_FOUND, "REQUEST_NOT_FOUND");
    let at = request_time_millis(&request_id).ok_or_else(not_found)?;
    let found = decision_log_store::get_detail(&state.pool, &request_id, at)
        .await?
        .ok_or_else(not_found)?;
    let (prev, next) = if found.summary.session.is_empty() {
        (None, None)
    } else {
        decision_log_store::session_neighbors(
            &state.pool,
            &found.summary.session,
            found.summary.at_millis,
            found.summary.id,
        )
        .await?
    };
    let sources = sources_for(&state.pool, &found).await?;
    Ok(Json(RequestDetailBody {
        summary: RequestRow::from(&found.summary),
        edge: found.summary.edge,
        trace: found.trace,
        jev: found.jev,
        request_headers: found.request_headers,
        neighbors: NeighborsBody { prev, next },
        sources,
    }))
}

/// The request body of a batch lookup: `{"ids": [...]}`, deduplicated in order.
fn lookup_ids(body: &Value) -> ApiResult<Vec<String>> {
    let items = body
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::invalid_body("ids"))?;
    let mut seen = BTreeSet::new();
    let mut ids = Vec::new();
    for item in items {
        let id = item.as_str().ok_or_else(|| ApiError::invalid_body("ids"))?;
        if seen.insert(id.to_owned()) {
            ids.push(id.to_owned());
        }
    }
    if ids.len() > LOOKUP_MAX_IDS {
        return Err(
            ApiError::new(axum::http::StatusCode::BAD_REQUEST, "TOO_MANY_IDS").in_field("ids"),
        );
    }
    Ok(ids)
}

/// `POST /api/requests/lookup`: finds many requests at once, one row per id in
/// the order given. Ids that are not found, or whose time cannot be read, come
/// back with `found: false`.
///
/// # Errors
/// `INVALID_BODY` for a body without an `ids` array, `TOO_MANY_IDS` above 1000.
pub async fn lookup(
    State(state): State<Arc<ControlState>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> ApiResult<Json<LookupBody>> {
    let body: Value = json_body(&headers, &body)?;
    let ids = lookup_ids(&body)?;
    let readable: Vec<String> = ids
        .iter()
        .filter(|id| request_time_millis(id).is_some())
        .cloned()
        .collect();
    let times: Vec<i64> = readable
        .iter()
        .filter_map(|id| request_time_millis(id))
        .collect();
    let found: BTreeMap<String, RequestSummary> = match window_around(&times) {
        Some((from, to)) => decision_log_store::find_summaries(&state.pool, &readable, from, to)
            .await?
            .into_iter()
            .map(|row| (row.request_id.clone(), row))
            .collect(),
        None => BTreeMap::new(),
    };
    let rows = ids
        .iter()
        .map(|id| match found.get(id) {
            Some(row) => LookupRowBody {
                request_id: id.clone(),
                found: true,
                summary: Some(RequestRow::from(row)),
            },
            None => LookupRowBody {
                request_id: id.clone(),
                found: false,
                summary: None,
            },
        })
        .collect();
    Ok(Json(LookupBody { rows }))
}

/// A decision-log row as the gateway's file mode writes it (docs/07 section 7.9.9).
fn jsonl_line(detail: &RequestDetail) -> String {
    let row = &detail.summary;
    let line = json!({
        "at_millis": row.at_millis,
        "request_id": row.request_id,
        "site": row.site,
        "site_version": row.site_version,
        "edge": row.edge,
        "host": row.host,
        "client": row.client,
        "session": row.session,
        "context": row.context,
        "method": row.method,
        "path": row.path,
        "logical_path": row.logical_path,
        "api": row.api,
        "request_headers": detail.request_headers,
        "query": row.query,
        "status": row.status,
        "decision_path": row.decision_path,
        "outcome": row.outcome,
        "trace": detail.trace,
        "jev": detail.jev,
    });
    format!("{line}\n")
}

/// One CSV cell. A value that a spreadsheet would read as a formula gets a
/// leading quote (section 7.9.9), and the cell is quoted when it needs to be.
#[must_use]
pub fn csv_cell(value: &str) -> String {
    let mut cell = value.to_owned();
    if cell.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        cell.insert(0, '\'');
    }
    if cell.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell
    }
}

fn csv_line(detail: &RequestDetail) -> String {
    let row = &detail.summary;
    let cells = [
        json!(row.id),
        json!(row.request_id),
        json!(row.at_millis),
        json!(row.site),
        json!(row.site_version),
        json!(row.edge),
        json!(row.host),
        json!(row.client),
        json!(row.session),
        json!(row.context),
        json!(row.method),
        json!(row.path),
        json!(row.query),
        json!(row.status),
        json!(row.decision_path),
        json!(row.outcome),
        json!(row.total_ms),
        json!(row.jev_ms),
        json!(row.jev_access),
        json!(row.jev_attack),
        json!(row.jev_confidence),
        json!(row.jev_failure),
        json!(row.logical_path),
        json!(row.api),
    ];
    let line: Vec<String> = cells
        .iter()
        .map(|cell| match cell {
            Value::Null => String::new(),
            Value::String(text) => csv_cell(text),
            other => csv_cell(&other.to_string()),
        })
        .collect();
    format!("{}\n", line.join(","))
}

/// Writes the rows of a filter into `sender` a page at a time, so a large
/// export never sits whole in memory. A database failure ends the body early;
/// the client sees the truncation rather than a silently short file.
async fn stream_export(
    pool: PgPool,
    filter: RequestFilter,
    csv: bool,
    sender: mpsc::Sender<Result<Bytes, io::Error>>,
) {
    if csv
        && sender
            .send(Ok(Bytes::from_static(CSV_HEADER.as_bytes())))
            .await
            .is_err()
    {
        return;
    }
    let mut cursor = None;
    let mut written = 0_usize;
    while written < EXPORT_MAX_ROWS {
        let page = match decision_log_store::export_page(&pool, &filter, cursor, EXPORT_PAGE).await
        {
            Ok(page) => page,
            Err(error) => {
                eprintln!("xshield-control: export failed: {error}");
                let _ = sender.send(Err(io::Error::other("export failed"))).await;
                return;
            }
        };
        let Some(last) = page.last() else {
            return;
        };
        cursor = Some((last.summary.at_millis, last.summary.id));
        let last_page = i64::try_from(page.len()).unwrap_or(i64::MAX) < EXPORT_PAGE;
        let mut chunk = String::new();
        for detail in page.iter().take(EXPORT_MAX_ROWS - written) {
            chunk.push_str(&if csv {
                csv_line(detail)
            } else {
                jsonl_line(detail)
            });
            written += 1;
        }
        if sender.send(Ok(Bytes::from(chunk))).await.is_err() || last_page {
            return;
        }
    }
}

/// `GET /api/requests/export?format=jsonl|csv`: the rows of a filter, newest
/// first, streamed. At most 100 000 rows.
///
/// # Errors
/// `INVALID_FILTER` for an unknown format or a bad filter.
pub async fn export(
    State(state): State<Arc<ControlState>>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ApiResult<Response> {
    let params = Params::from(query);
    let now = now_millis();
    let csv = match params.text("format") {
        None | Some("jsonl") => false,
        Some("csv") => true,
        Some(_) => return Err(ApiError::invalid_filter("format")),
    };
    let filter = filter_from(&params, now)?;
    let (sender, receiver) = mpsc::channel(8);
    tokio::spawn(stream_export(state.pool.clone(), filter, csv, sender));
    let mut response = Body::from_stream(ReceiverStream::new(receiver)).into_response();
    let (content_type, extension) = if csv {
        ("text/csv; charset=utf-8", "csv")
    } else {
        ("application/x-ndjson; charset=utf-8", "jsonl")
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(disposition) = HeaderValue::from_str(&format!(
        "attachment; filename=\"xshield-requests-{now}.{extension}\""
    )) {
        headers.insert(header::CONTENT_DISPOSITION, disposition);
    }
    Ok(response)
}

// Required by the v1 decision schema for both main rows and progress events.
// Older records can lack the distinct batch counters.
const BUSINESS_AUDIT_REQUIRED: &[&str] = &[
    "version",
    "mode",
    "action",
    "targets",
    "targets_omitted",
    "hook",
    "partial",
    "status",
    "attempts",
    "batches",
    "reason_source",
    "references_supported",
    "references_complete",
    "policy",
];

/// A required field must survive sanitization unchanged. In particular, an
/// absent mode or an invalid mode must never turn into a synchronous result.
fn normalize_imported_audit(raw: &Value, audit: &mut TraceBusinessAi) -> bool {
    audit.sanitize();
    let Ok(clean) = serde_json::to_value(&*audit) else {
        return false;
    };
    if raw.get("assessment").is_some()
        && (audit.assessment.is_none() || raw.get("model") != clean.get("model"))
    {
        // In particular, a late analysis cannot claim synchronous coverage.
        return false;
    }
    if audit.version != 1
        || BUSINESS_AUDIT_REQUIRED
            .iter()
            .any(|key| raw.get(*key) != clean.get(*key))
        || audit.started_batches > audit.batches
        || audit.started_batches > audit.attempts
        || audit.finished_batches > audit.started_batches
        || (audit.status == "completed") != audit.model.is_some()
        || (audit.mode == "static") != (audit.status == "skipped")
    {
        return false;
    }
    match audit.status.as_str() {
        "started" | "completed" if audit.attempts == 0 || audit.batches == 0 => return false,
        "queued" | "started" if audit.mode != "async" => return false,
        "skipped" | "queued" if audit.attempts != 0 => return false,
        "skipped" if audit.batches != 0 => return false,
        // A pending snapshot can still finish every batch. Once a result is
        // final, absent counters cannot establish complete coverage.
        "completed" | "failed" => audit.partial |= audit.finished_batches < audit.batches,
        _ => {}
    }
    true
}

const EVIDENCE_MODEL: &str = "xshield-evidence-v1";

// The log contains the decisive batch's probabilities, not the original
// receipt. They can contradict a positive assessment, never supply one.
fn recorded_choice(
    scores: &BTreeMap<String, f64>,
    options: [&'static str; 3],
) -> Option<&'static str> {
    if scores.len() != options.len()
        || !options.iter().all(|key| scores.contains_key(*key))
        || (scores.values().sum::<f64>() - 1.0).abs() > 1e-3
        || !scores.values().all(|p| (0.0..=1.0).contains(p))
    {
        return None;
    }
    let best = scores.values().copied().fold(f64::MIN, f64::max);
    let mut winners = options
        .into_iter()
        .filter(|key| scores.get(*key).is_some_and(|score| best - score < 1e-12));
    let winner = winners.next()?;
    Some(if winners.next().is_none() {
        winner
    } else {
        "UNKNOWN"
    })
}

fn consistent_call(row: &Value, audit: &TraceBusinessAi, call: &JevRecord) -> bool {
    let trace = &row["trace"];
    if call.conclusion != audit.model
        || call.failure != audit.failure
        || call.http_status != Some(200)
        || audit.queue_ms.is_some()
        || audit.finished_batches == 0
    {
        return false;
    }
    // Trace fitting may clear values after the model has seen them.
    if audit.model == Some(Conclusion::Allow)
        && (audit.action == "unknown"
            || trace["body_over_limit"] == true
            || (trace["values_truncated"] == true && trace["trimmed"] != true)
            || !matches!(
                row["decision_path"].as_str(),
                Some("jev_allow" | "authorization_denied" | "no_session")
            ))
    {
        return false;
    }
    let usable = call.failure.is_none()
        || (call.failure.as_deref() == Some("JEV_UNKNOWN")
            && audit.model == Some(Conclusion::Unknown));
    usable
        && match audit.policy.as_str() {
            "model" => matches!(audit.model, Some(Conclusion::Allow | Conclusion::Deny)),
            "unknown_deny" => audit.model == Some(Conclusion::Unknown),
            "gateway_deny" | "stale_evidence" | "missing_evidence" | "release_changed"
            | "response_denied" | "high_risk_deny" | "partial_deny" => true,
            _ => false,
        }
}

fn consistent_assessment(row: &Value, audit: &TraceBusinessAi) -> bool {
    let jev = &row["jev"];
    let allowed = row["outcome"] == "allowed";
    if allowed != (row["decision_path"] == "jev_allow") || row["outcome"] == "unjudged" {
        return false;
    }
    // Only an actual gateway allow must also pass the operation review.
    // A later refusal can preserve both positive answers in the audit.
    if allowed
        && (audit.policy != "model"
            || audit.model != Some(Conclusion::Allow)
            || !row["trace"]["refused"].is_null()
            || !row["trace"]["cache_source"].is_null()
            || (audit.targets.is_empty()
                && !matches!(audit.action.as_str(), "entry" | "list" | "create"))
            || audit.targets.iter().any(|target| {
                target.source.is_none()
                    || matches!(
                        target.origin.as_str(),
                        "absent" | "expired" | "revoked" | "deny" | "prefetch"
                    )
                    || (target.origin == "unknown"
                        && target.page != "enabled"
                        && audit.action != "view")
            }))
    {
        return false;
    }
    let Some(check) = audit.assessment else {
        // An unsent or failed call has no assessment.
        return audit.model != Some(Conclusion::Allow) && jev["conclusion"] != "allow";
    };
    if jev["model"] != EVIDENCE_MODEL
        || jev["route"] != "custom"
        || row["trace"]["v"] != 1
        || row["request_id"]
            .as_str()
            .and_then(request_time_millis)
            .is_none()
    {
        return false;
    }
    let Ok(call) = JevRecord::deserialize(jev) else {
        return false;
    };
    // Omitted values are distinct from incomplete business context. Older
    // traces may lack the redundant flag on the enclosing decision.
    let omitted = call.left_out.is_some();
    if call.left_out == Some(0)
        || row["trace"]
            .get("partly_judged")
            .is_some_and(|v| v != omitted)
        || (omitted
            && (!audit.partial
                || check.scope == SafetyScope::Request
                || check.access == Conclusion::Allow))
    {
        return false;
    }
    if !consistent_call(row, audit, &call)
        || ((check.access == Conclusion::Deny || check.safety == SafetyVerdict::Attack)
            && audit.model != Some(Conclusion::Deny))
    {
        return false;
    }

    // JevRecord omits both batch fields for one batch.
    let batches = match (call.batches, call.batch) {
        (None, None) => 1,
        (Some(total), Some(index)) if total > 1 && (1..=total).contains(&index) => u32::from(total),
        _ => return false,
    };
    if batches != audit.batches || batches as usize > JEV_BATCHES_MAX {
        return false;
    }
    let (Some(access), Some(attack)) = (
        recorded_choice(&call.access, ACCESS_OPTIONS),
        recorded_choice(&call.attack, ATTACK_OPTIONS),
    ) else {
        return false;
    };
    // The first denial stops collection. A target or an independent check
    // can also deny, so the decisive choices need not themselves be negative.
    let access_matches = match check.access {
        Conclusion::Allow => access == "ALLOW",
        Conclusion::Deny => access == "DENY",
        // Another batch or omitted values can invalidate a local ALLOW.
        Conclusion::Unknown => {
            access == "UNKNOWN" || ((batches > 1 || omitted) && access == "ALLOW")
        }
    };
    access_matches
        && (check.safety != SafetyVerdict::Benign || attack == "BENIGN")
        && (attack != "ATTACK" || check.safety == SafetyVerdict::Attack)
}

/// Reads one imported line, or returns `None` when it is not a decision row
/// this build understands. A line without `trace` is an older v4 row; it gets
/// `{"v": 0}` and the console labels it as an old format.
fn decision_from_json(value: &Value) -> Option<NewDecision> {
    let text = |key: &str| {
        value
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let decision_path = text("decision_path")?;
    let outcome = text("outcome")?;
    if !DECISION_PATHS.contains(&decision_path.as_str()) || !OUTCOMES.contains(&outcome.as_str()) {
        return None;
    }
    let status = match value.get("status") {
        None | Some(Value::Null) => None,
        Some(status) => Some(i16::try_from(status.as_i64()?).ok()?),
    };
    let path = text("path")?;
    // Lines from a build before routes carry no logical path: their path is it.
    let logical_path = text("logical_path").unwrap_or_else(|| path.clone());
    // A line that names an interface this build cannot read is not a row it understands.
    let api = match value.get("api") {
        None | Some(Value::Null) => None,
        Some(api) => Some(serde_json::from_value::<Api>(api.clone()).ok()?),
    };
    let request_headers = value
        .get("request_headers")
        .and_then(Value::as_array)
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut trace = value
        .get("trace")
        .filter(|trace| !trace.is_null())
        .cloned()
        .unwrap_or_else(|| json!({ "v": 0 }));
    let checked = value
        .pointer("/jev/model")
        .is_some_and(|m| m == EVIDENCE_MODEL);
    if let Some(doc) = trace.get_mut("business_ai") {
        let mut audit = TraceBusinessAi::deserialize(&*doc).ok()?;
        if !normalize_imported_audit(doc, &mut audit)
            || ((checked || audit.assessment.is_some()) && !consistent_assessment(value, &audit))
        {
            return None;
        }
        *doc = serde_json::to_value(audit).ok()?;
    } else if checked
        && (outcome == "allowed"
            || decision_path == "jev_allow"
            || value["jev"]["conclusion"] == "allow")
    {
        return None;
    }
    Some(NewDecision {
        at_millis: value.get("at_millis").and_then(Value::as_i64)?,
        request_id: text("request_id")?,
        site: text("site"),
        site_version: value.get("site_version").and_then(Value::as_i64),
        edge: "import".to_owned(),
        host: text("host").unwrap_or_default(),
        client: text("client").unwrap_or_default(),
        session: text("session").unwrap_or_default(),
        context: text("context"),
        method: text("method")?,
        path,
        logical_path,
        api,
        request_headers,
        query: text("query"),
        status,
        decision_path,
        outcome,
        trace,
        jev: value.get("jev").filter(|jev| !jev.is_null()).cloned(),
    })
}

/// One non-blank line of an import body, read against the day partitions that exist and
/// the kept window (section 7.9.9).
enum ImportLine<'a> {
    /// A row to write. Boxed, because a row is much larger than the other two variants.
    Row(Box<NewDecision>),
    /// Borrow the original bytes until the decision batches are committed.
    Analysis(&'a [u8]),
    /// A row whose time lies outside the kept window. It has no partition to go to, which
    /// is counted as out of range, not as an error.
    OutOfRange,
    /// A line that is not a row, or whose day has no partition.
    Failed,
}

/// Reads the non-blank lines of an import body, each with its line number, one at a time,
/// so an import never holds all of its rows in memory at once.
fn import_lines<'a>(
    body: &'a [u8],
    days: &'a HashSet<chrono::NaiveDate>,
    window: (i64, i64),
) -> impl Iterator<Item = (usize, ImportLine<'a>)> + 'a {
    body.split(|byte| *byte == b'\n')
        .enumerate()
        .filter_map(move |(index, line)| {
            let text = line.trim_ascii();
            (!text.is_empty()).then(|| (index + 1, classify_import_line(text, days, window)))
        })
}

/// Classifies one line against the kept `window` (both ends included) and the days that
/// have a partition.
fn classify_import_line<'a>(
    text: &'a [u8],
    days: &HashSet<chrono::NaiveDate>,
    window: (i64, i64),
) -> ImportLine<'a> {
    let Ok(value) = serde_json::from_slice::<Value>(text) else {
        return ImportLine::Failed;
    };
    if value.get("business_ai").is_some() {
        return match value.get("at_millis").and_then(Value::as_i64) {
            Some(time) if time < window.0 || time > window.1 => ImportLine::OutOfRange,
            Some(_) => ImportLine::Analysis(text),
            None => ImportLine::Failed,
        };
    }
    let row = decision_from_json(&value);
    match row {
        Some(row) if row.at_millis < window.0 || row.at_millis > window.1 => ImportLine::OutOfRange,
        Some(row)
            if DateTime::from_timestamp_millis(row.at_millis)
                .is_some_and(|time| days.contains(&time.date_naive())) =>
        {
            ImportLine::Row(Box::new(row))
        }
        _ => ImportLine::Failed,
    }
}

/// What an import has counted so far.
#[derive(Default)]
struct ImportTally {
    imported: u64,
    skipped: i64,
    out_of_range: i64,
    failed: i64,
    error_lines: Vec<usize>,
}

impl ImportTally {
    fn fail(&mut self, line: usize) {
        self.failed += 1;
        if self.error_lines.len() < IMPORT_ERROR_LINES {
            self.error_lines.push(line);
        }
    }
}

/// Apply progress after the last insert, including events preceding their
/// decision in the file or arriving in another import. Orphans are reported
/// by line number so the operator can reimport after the decision arrives.
async fn merge_import_event(pool: &PgPool, line: &[u8]) -> ApiResult<bool> {
    let Ok(raw) = serde_json::from_slice::<Value>(line) else {
        return Ok(false);
    };
    let Ok(mut event) = BusinessAiEvent::deserialize(&raw) else {
        return Ok(false);
    };
    let Ok(time) = i64::try_from(event.at_millis) else {
        return Ok(false);
    };
    let audit = &mut event.business_ai;
    if request_time_millis(&event.request_id).is_none()
        || !normalize_imported_audit(&raw["business_ai"], audit)
        || !audit.is_analysis_update()
    {
        return Ok(false);
    }
    Ok(
        decision_log_store::merge_imported_business_ai(pool, time, &event.request_id, audit)
            .await?,
    )
}

/// Writes one batch of rows: a row that already exists is skipped, and the others are written
/// in chunks of [`IMPORT_WRITE_CHUNK`]. Each statement commits on its own, so a failure keeps
/// the rows written before it. Importing the same file again skips those rows, so an import
/// that failed part way can simply be run again. The batch is emptied.
async fn write_import_batch(
    pool: &PgPool,
    batch: &mut Vec<NewDecision>,
    tally: &mut ImportTally,
) -> ApiResult<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let existing = decision_log_store::existing_keys(pool, batch.as_slice()).await?;
    let mut fresh = Vec::with_capacity(batch.len());
    for row in batch.drain(..) {
        if existing.contains(&(row.request_id.clone(), row.at_millis)) {
            tally.skipped += 1;
        } else {
            fresh.push(row);
        }
    }
    for chunk in fresh.chunks(IMPORT_WRITE_CHUNK) {
        tally.imported += decision_log_store::insert_many(pool, chunk).await?;
    }
    Ok(())
}

/// `POST /api/import`: imports gateway file-mode output, one JSON row per line.
/// A row that already exists is skipped. A row outside the kept window is counted as
/// `out_of_range`, and a line that cannot be used is an error; the reply says which
/// lines failed. The rows are read and written in batches of [`IMPORT_BATCH`], and the
/// import is not one transaction (section 7.9.9).
///
/// # Errors
/// `INTERNAL` for a database failure while writing.
pub async fn import(State(state): State<Arc<ControlState>>, body: Bytes) -> ApiResult<Json<Value>> {
    import_decisions(&state.pool, &body).await
}

async fn import_decisions(pool: &PgPool, body: &[u8]) -> ApiResult<Json<Value>> {
    let days: HashSet<chrono::NaiveDate> = partitions::list_partitions(pool)
        .await?
        .iter()
        .filter_map(|partition| partition.day)
        .collect();
    let window = partitions::kept_window_millis(now_millis());
    let mut tally = ImportTally::default();
    // A row repeated within the file is skipped here; a row already stored is skipped by the
    // lookup in each batch.
    let mut seen = HashSet::new();
    let mut analyses = Vec::new();
    let mut batch = Vec::with_capacity(IMPORT_BATCH);
    for (line, read) in import_lines(body, &days, window) {
        match read {
            ImportLine::Row(row) => {
                if seen.insert((row.request_id.clone(), row.at_millis)) {
                    batch.push(*row);
                } else {
                    tally.skipped += 1;
                }
                if batch.len() == IMPORT_BATCH {
                    write_import_batch(pool, &mut batch, &mut tally).await?;
                }
            }
            ImportLine::Analysis(bytes) => analyses.push((line, bytes)),
            ImportLine::OutOfRange => tally.out_of_range += 1,
            ImportLine::Failed => tally.fail(line),
        }
    }
    write_import_batch(pool, &mut batch, &mut tally).await?;
    for (line, bytes) in analyses {
        if !merge_import_event(pool, bytes).await? {
            tally.fail(line);
        }
    }
    tally.error_lines.sort_unstable();
    Ok(Json(json!({
        "imported": tally.imported,
        "skipped": tally.skipped,
        "out_of_range": tally.out_of_range,
        "errors": tally.failed,
        "error_lines": tally.error_lines,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_id_names_its_time_and_nothing_else_is_read() {
        assert_eq!(
            request_time_millis("req_01a19741107477ff9224781077354552"),
            Some(1_793_538_986_100)
        );
        assert_eq!(
            request_time_millis("req_01A19741107477FF9224781077354552"),
            None
        );
        assert_eq!(request_time_millis("req_short"), None);
        assert_eq!(
            request_time_millis("01a19741107477ff9224781077354552"),
            None
        );
    }

    #[test]
    fn csv_cells_neutralise_formulas_and_quote_separators() {
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("-1"), "'-1");
        assert_eq!(csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(csv_cell("\r=1+1"), "\"'\r=1+1\"");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("plain"), "plain");
    }

    #[test]
    fn a_window_covers_every_time_with_the_lookback_on_both_ends() {
        assert_eq!(
            window_around(&[10 * 60_000, 3 * 60_000]),
            Some((2 * 60_000, 11 * 60_000))
        );
        assert_eq!(window_around(&[]), None);
    }

    #[test]
    fn an_imported_row_needs_a_known_path_and_outcome() {
        let row = json!({
            "at_millis": 1_793_538_986_100_i64, "request_id": "req_x", "site": "juice",
            "method": "GET", "path": "/", "decision_path": "fast_allow", "outcome": "allowed",
        });
        let parsed = decision_from_json(&row).expect("a valid row");
        assert_eq!(parsed.edge, "import");
        assert_eq!(parsed.trace, json!({ "v": 0 }));
        let unknown = json!({
            "at_millis": 1, "request_id": "req_x", "method": "GET", "path": "/",
            "decision_path": "teleport", "outcome": "allowed",
        });
        assert!(decision_from_json(&unknown).is_none());
    }

    fn business_row(time: i64, id: &str, audit: &TraceBusinessAi) -> Value {
        json!({
            "at_millis":time, "request_id":id, "site":"business-coverage",
            "method":"GET", "path":"/", "status":403, "decision_path":"jev_deny",
            "outcome":"blocked", "trace":{"v":1,"business_ai":audit}
        })
    }

    fn completed_audit() -> TraceBusinessAi {
        TraceBusinessAi {
            status: "completed".into(),
            policy: "model".into(),
            model: Some(xshield_core::context::Conclusion::Deny),
            attempts: 3,
            batches: 2,
            started_batches: 2,
            finished_batches: 2,
            ..TraceBusinessAi::default()
        }
    }

    fn assessed_row() -> Value {
        let mut row = business_row(
            1,
            "req_00000000000100000000000000000001",
            &completed_audit(),
        );
        row["status"] = json!(200);
        row["decision_path"] = json!("jev_allow");
        row["outcome"] = json!("allowed");
        let audit = &mut row["trace"]["business_ai"];
        audit["action"] = json!("entry");
        audit["model"] = json!("allow");
        audit["assessment"] = json!({"access":"allow", "safety":"benign", "scope":"request"});
        row["jev"] = json!({
            "model":EVIDENCE_MODEL, "route":"custom", "http_status":200, "conclusion":"allow",
            "batches":2, "batch":1, "failure":null,
            "access":{"ALLOW":1,"DENY":0,"UNKNOWN":0}, "attack":{"BENIGN":1,"ATTACK":0,"UNKNOWN":0}
        });
        row
    }

    #[test]
    fn assessment_import_requires_matching_synchronous_calls_and_consistent_decision() {
        let row = assessed_row();
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.trace, row["trace"]);
        for (field, value) in [
            ("/trace/business_ai/mode", json!("async")),
            ("/trace/business_ai/action", json!("unknown")),
            ("/trace/business_ai/action", json!("edit")),
            ("/trace/business_ai/references_supported", json!(true)),
            ("/trace/business_ai/partial", json!(true)),
            ("/trace/business_ai/status", json!("failed")),
            ("/trace/business_ai/attempts", json!(1)),
            ("/trace/business_ai/finished_batches", json!(1)),
            ("/trace/business_ai/assessment/scope", json!("partial")),
            ("/trace/business_ai/assessment/scope", json!("unverified")),
            ("/trace/business_ai/assessment/access", json!("deny")),
            ("/trace/business_ai/assessment/safety", json!("attack")),
            ("/trace/business_ai/assessment/safety", json!("unknown")),
            ("/trace/business_ai/policy", json!("unknown_allow")),
            ("/trace/business_ai/model", json!("unknown")),
            ("/jev/model", json!("other")),
            ("/jev/route", json!("gateway")),
            ("/jev/batches", json!(3)),
            ("/jev/batch", json!(3)),
            ("/jev/conclusion", json!("deny")),
            ("/jev/failure", json!("JEV_TIMEOUT")),
            ("/jev/http_status", json!(503)),
            (
                "/jev/attack",
                json!({"BENIGN":0.5,"ATTACK":0.5,"UNKNOWN":0}),
            ),
            ("/jev/access", json!({"ALLOW":0,"DENY":0,"UNKNOWN":1})),
            ("/decision_path", json!("cached_allow")),
            ("/outcome", json!("would_block")),
        ] {
            let mut bad = row.clone();
            *bad.pointer_mut(field).unwrap() = value;
            assert!(decision_from_json(&bad).is_none(), "{field}");
        }
        for key in ["assessment", "started_batches", "finished_batches"] {
            let mut bad = row.clone();
            bad["trace"]["business_ai"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(decision_from_json(&bad).is_none(), "{key}");
        }
        let mut bad = row.clone();
        bad["trace"]["business_ai"]["failure"] = json!("JEV_CHANGED");
        assert!(decision_from_json(&bad).is_none());
        for (key, value) in [
            ("partly_judged", json!(true)),
            ("values_truncated", json!(true)),
            ("body_over_limit", json!(true)),
            ("refused", json!("forbidden")),
            (
                "cache_source",
                json!("req_00000000000100000000000000000002"),
            ),
        ] {
            let mut bad = row.clone();
            bad["trace"][key] = value;
            assert!(decision_from_json(&bad).is_none(), "{key}");
        }
        let mut bad = row.clone();
        bad["jev"]["left_out"] = json!(1);
        assert!(decision_from_json(&bad).is_none());
        let mut bad = row;
        bad["trace"]["business_ai"]["assessment"]["extra"] = json!(1);
        assert!(decision_from_json(&bad).is_none());
    }

    #[test]
    fn assessment_import_keeps_the_gateway_refusal_for_a_missing_order_source() {
        let mut row = assessed_row();
        let audit = &mut row["trace"]["business_ai"];
        audit["action"] = json!("edit");
        audit["targets"] = json!([{
            "object":"obj_0123456789abcdef", "source":null, "origin":"absent",
            "page":"enabled", "conflict":false
        }]);
        assert!(decision_from_json(&row).is_none());
        row["outcome"] = json!("would_block");
        row["decision_path"] = json!("authorization_denied");
        row["trace"]["business_ai"]["policy"] = json!("missing_evidence");
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.outcome, "would_block");
        assert_eq!(saved.trace, row["trace"]);
    }

    #[test]
    fn assessment_import_preserves_refusals_and_downgrades_partial_positive_axes() {
        let mut row = assessed_row();
        row["outcome"] = json!("would_block");
        row["decision_path"] = json!("authorization_denied");
        row["trace"]["business_ai"]["policy"] = json!("stale_evidence");
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.outcome, "would_block");
        assert_eq!(saved.decision_path, "authorization_denied");
        row["decision_path"] = json!("jev_deny");
        row["jev"]["conclusion"] = json!("deny");
        row["jev"]["access"] = json!({"ALLOW":0,"DENY":1,"UNKNOWN":0});
        let audit = &mut row["trace"]["business_ai"];
        audit["policy"] = json!("model");
        audit["model"] = json!("deny");
        audit["assessment"]["access"] = json!("deny");
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.trace["business_ai"]["assessment"]["safety"], "benign");
        row["trace"]["business_ai"]["finished_batches"] = json!(1);
        let saved = decision_from_json(&row).unwrap();
        let audit = &saved.trace["business_ai"];
        assert_eq!(audit["partial"], true);
        assert_eq!(audit["model"], "deny");
        assert_eq!(
            audit["assessment"],
            json!({"access":"deny","safety":"unknown","scope":"partial"})
        );
        row["trace"]["business_ai"]["assessment"] =
            json!({"access":"allow","safety":"attack","scope":"unverified"});
        // The previous DENY choice would have ended collection on its own.
        assert!(decision_from_json(&row).is_none());
        row["jev"]["access"] = json!({"ALLOW":1,"DENY":0,"UNKNOWN":0});
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.trace["business_ai"]["assessment"]["safety"], "attack");
        assert_eq!(
            saved.trace["business_ai"]["assessment"]["access"],
            "unknown"
        );
    }

    #[test]
    fn assessment_import_checks_nonpositive_axes_before_accepting_batch_metadata() {
        let mut row = assessed_row();
        row["outcome"] = json!("blocked");
        row["decision_path"] = json!("jev_deny");
        row["jev"]["conclusion"] = json!("deny");
        row["jev"]["access"] = json!({"ALLOW":0,"DENY":1,"UNKNOWN":0});
        let audit = &mut row["trace"]["business_ai"];
        audit["policy"] = json!("model");
        audit["model"] = json!("deny");
        audit["assessment"] = json!({"access":"deny", "safety":"unknown", "scope":"partial"});
        assert!(decision_from_json(&row).is_some());

        // A tied choice is a valid UNKNOWN when the receipt is unverified.
        let mut tied = row.clone();
        tied["jev"]["attack"] = json!({"BENIGN":0.5,"ATTACK":0.5,"UNKNOWN":0});
        tied["trace"]["business_ai"]["assessment"]["scope"] = json!("unverified");
        assert!(decision_from_json(&tied).is_some());
        for (field, value) in [
            ("/jev/batches", json!(3)),
            ("/jev/batch", json!(3)),
            ("/jev/access", json!({"ALLOW":0,"DENY":0,"UNKNOWN":1})),
            ("/jev/attack", json!({"BENIGN":0,"ATTACK":1,"UNKNOWN":0})),
            ("/jev/attack", json!({"BENIGN":1,"ATTACK":1,"UNKNOWN":0})),
            ("/jev/http_status", json!(503)),
            ("/jev/failure", json!("JEV_TIMEOUT")),
        ] {
            let mut invalid = row.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            assert!(decision_from_json(&invalid).is_none(), "{field}");
        }
    }

    fn unknown_row() -> Value {
        let mut row = assessed_row();
        row["outcome"] = json!("blocked");
        row["status"] = json!(403);
        row["decision_path"] = json!("jev_unavailable");
        row["jev"]["conclusion"] = json!("unknown");
        row["jev"]["failure"] = json!("JEV_UNKNOWN");
        let audit = &mut row["trace"]["business_ai"];
        audit["model"] = json!("unknown");
        audit["failure"] = json!("JEV_UNKNOWN");
        audit["policy"] = json!("unknown_deny");
        row
    }

    fn single_batch(row: &mut Value) {
        for key in ["batches", "batch"] {
            row["jev"].as_object_mut().unwrap().remove(key);
        }
        for key in ["batches", "attempts", "started_batches", "finished_batches"] {
            row["trace"]["business_ai"][key] = json!(1);
        }
    }

    #[test]
    fn assessment_import_distinguishes_decisive_choices_from_aggregate_unknowns() {
        let mut row = unknown_row();
        row["trace"]["business_ai"]["assessment"]["access"] = json!("unknown");
        // The logged batch has ALLOW, another batch had unknown access.
        assert_eq!(decision_from_json(&row).unwrap().trace, row["trace"]);
        row["trace"]["business_ai"]["assessment"]["safety"] = json!("unknown");
        assert_eq!(decision_from_json(&row).unwrap().trace, row["trace"]);
        for (field, value) in [
            ("/jev/batches", json!(3)),
            ("/jev/batch", json!(0)),
            ("/jev/access", json!({"ALLOW":0,"DENY":1,"UNKNOWN":0})),
            ("/jev/attack", json!({"BENIGN":0,"ATTACK":1,"UNKNOWN":0})),
            ("/jev/attack", json!({})),
        ] {
            let mut invalid = row.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            assert!(decision_from_json(&invalid).is_none(), "{field}");
        }
        single_batch(&mut row);
        assert!(decision_from_json(&row).is_none());
    }

    #[test]
    fn assessment_import_keeps_omitted_values_unknown_even_with_positive_choices() {
        for single in [false, true] {
            let mut row = unknown_row();
            if single {
                single_batch(&mut row);
            }
            row["jev"]["left_out"] = json!(1);
            let audit = &mut row["trace"]["business_ai"];
            audit["partial"] = json!(true);
            audit["assessment"] = json!({"access":"unknown","safety":"unknown","scope":"partial"});
            assert_eq!(decision_from_json(&row).unwrap().trace, row["trace"]);
            row["trace"]["partly_judged"] = json!(true);
            let saved = decision_from_json(&row).unwrap();
            assert_eq!(saved.trace, row["trace"]);
            assert_eq!(saved.outcome, "blocked");
            for (field, value) in [
                ("/trace/business_ai/assessment/access", json!("allow")),
                ("/trace/business_ai/assessment/scope", json!("request")),
                ("/trace/business_ai/partial", json!(false)),
                ("/jev/left_out", json!(0)),
            ] {
                let mut bad = row.clone();
                *bad.pointer_mut(field).unwrap() = value;
                assert!(decision_from_json(&bad).is_none(), "{field}");
            }
            row["decision_path"] = json!("jev_deny");
            row["jev"]["conclusion"] = json!("deny");
            row["jev"]["failure"] = Value::Null;
            row["jev"]["access"] = json!({"ALLOW":0,"DENY":1,"UNKNOWN":0});
            let audit = &mut row["trace"]["business_ai"];
            audit.as_object_mut().unwrap().remove("failure");
            audit["model"] = json!("deny");
            audit["policy"] = json!("model");
            audit["assessment"]["access"] = json!("deny");
            assert_eq!(decision_from_json(&row).unwrap().trace, row["trace"]);
        }
    }

    #[test]
    fn assessment_import_handles_one_batch_unknown_and_legacy_logs_separately() {
        let mut row = assessed_row();
        single_batch(&mut row);
        assert!(decision_from_json(&row).is_some());
        let mut legacy = row.clone();
        legacy["jev"]["model"] = json!("legacy");
        legacy["trace"]["business_ai"]
            .as_object_mut()
            .unwrap()
            .remove("assessment");
        assert_eq!(decision_from_json(&legacy).unwrap().trace, legacy["trace"]);
        legacy["jev"]["left_out"] = json!(1);
        legacy["trace"]["partly_judged"] = json!(true);
        legacy["trace"]["business_ai"]["partial"] = json!(true);
        assert_eq!(decision_from_json(&legacy).unwrap().trace, legacy["trace"]);

        let mut row = unknown_row();
        single_batch(&mut row);
        let audit = &mut row["trace"]["business_ai"];
        audit["action"] = json!("edit");
        audit["references_supported"] = json!(true);
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.trace["business_ai"]["assessment"]["safety"], "benign");
        assert_eq!(saved.trace["business_ai"]["assessment"]["access"], "allow");
        assert_eq!(saved.outcome, "blocked");

        let mut partial = row.clone();
        partial["trace"]["business_ai"]["partial"] = json!(true);
        let saved = decision_from_json(&partial).unwrap();
        assert_eq!(saved.trace["business_ai"]["model"], "unknown");
        assert_eq!(
            saved.trace["business_ai"]["assessment"],
            json!({
                "access":"allow", "safety":"benign", "scope":"request"
            })
        );

        row["trace"]["business_ai"]["action"] = json!("unknown");
        row["trace"]["business_ai"]["assessment"]["access"] = json!("unknown");
        row["jev"]["access"] = json!({"ALLOW":0,"DENY":0,"UNKNOWN":1});
        let saved = decision_from_json(&row).unwrap();
        assert_eq!(saved.trace["business_ai"]["assessment"]["safety"], "benign");
        assert_eq!(saved.trace["business_ai"]["model"], "unknown");
        assert_eq!(saved.outcome, "blocked");
        row["jev"]["failure"] = json!("JEV_TIMEOUT");
        assert!(decision_from_json(&row).is_none());
    }

    #[test]
    fn business_ai_import_requires_the_schema_fields_before_applying_defaults() {
        let schema: Value =
            serde_json::from_str(include_str!("../../../schemas/decision-record.schema.json"))
                .unwrap();
        let row = business_row(
            1,
            "req_00000000000100000000000000000001",
            &completed_audit(),
        );
        assert!(decision_from_json(&row).is_some());
        for field in schema["$defs"]["trace_business_ai"]["required"]
            .as_array()
            .unwrap()
        {
            let mut missing = row.clone();
            missing["trace"]["business_ai"]
                .as_object_mut()
                .unwrap()
                .remove(field.as_str().unwrap());
            assert!(decision_from_json(&missing).is_none(), "missing {field}");
        }
        for (key, invalid) in [
            ("mode", json!("other")),
            ("mode", json!("static")),
            ("version", json!(2)),
            ("partial", json!("false")),
            ("status", json!("other")),
            ("status", json!("queued")),
            ("attempts", json!(0)),
            ("started_batches", json!(3)),
            ("finished_batches", json!(3)),
            ("references_complete", json!(true)),
            ("model", Value::Null),
        ] {
            let mut bad = row.clone();
            bad["trace"]["business_ai"][key] = invalid;
            assert!(decision_from_json(&bad).is_none(), "invalid {key}");
        }
    }

    #[test]
    fn business_ai_import_marks_unfinished_and_unrecorded_batches_partial() {
        let mut audit = completed_audit();
        for (started, finished, partial, expected) in [
            (2, 2, false, false),
            (2, 2, true, true),
            (2, 1, false, true),
            (2, 0, false, true),
            (0, 0, false, true),
        ] {
            audit.started_batches = started;
            audit.finished_batches = finished;
            audit.partial = partial;
            let row = business_row(1, "req_00000000000100000000000000000001", &audit);
            let parsed = decision_from_json(&row).unwrap();
            assert_eq!(parsed.trace["business_ai"]["partial"], expected);
            assert_eq!(parsed.trace["business_ai"]["model"], "deny");
            assert_eq!(parsed.outcome, "blocked");
        }
    }

    #[test]
    fn an_import_counts_a_row_outside_the_kept_window_apart_from_an_error() {
        const DAY: i64 = 86_400_000;
        // 2026-11-01 12:00 UTC, with the window and the partitions that hold it.
        let now: i64 = 1_793_491_200_000 + 12 * 3_600_000;
        let window = partitions::kept_window_millis(now);
        let days: HashSet<chrono::NaiveDate> =
            partitions::partition_days(chrono::NaiveDate::from_ymd_opt(2026, 11, 1).expect("date"))
                .into_iter()
                .collect();
        let row = |at_millis: i64, request_id: &str| {
            json!({
                "at_millis": at_millis, "request_id": request_id, "site": "juice",
                "method": "GET", "path": "/", "decision_path": "fast_allow", "outcome": "allowed",
            })
            .to_string()
        };
        let body = format!(
            "{}\n{}\n{{not json\n",
            row(now - 5 * DAY, "req_five"),
            row(now - 9 * DAY, "req_nine"),
        );
        let (rows, out_of_range, failed) = count_import_lines(&body, &days, window);
        assert_eq!(rows, 1);
        assert_eq!(out_of_range, 1);
        assert_eq!(failed, vec![3]);

        // Inside the window but with no partition for its day: an error, not out of range.
        let (rows, out_of_range, failed) = count_import_lines(&body, &HashSet::new(), window);
        assert_eq!(rows, 0);
        assert_eq!(out_of_range, 1);
        assert_eq!(failed, vec![1, 3]);
    }

    /// The rows, the out-of-range lines and the failed line numbers of an import body.
    fn count_import_lines(
        body: &str,
        days: &HashSet<chrono::NaiveDate>,
        window: (i64, i64),
    ) -> (usize, usize, Vec<usize>) {
        let (mut rows, mut out_of_range, mut failed) = (0, 0, Vec::new());
        for (line, read) in import_lines(body.as_bytes(), days, window) {
            match read {
                ImportLine::Row(_) => rows += 1,
                ImportLine::Analysis(_) => {}
                ImportLine::OutOfRange => out_of_range += 1,
                ImportLine::Failed => failed.push(line),
            }
        }
        (rows, out_of_range, failed)
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database (XSHIELD_DATABASE_URL)"]
    async fn business_ai_import_rejects_incomplete_documents_and_preserves_partial_denials() {
        use xshield_postgres::decision_stats::{Scope, business_ai_summary};

        let pool = PgPool::connect(&std::env::var("XSHIELD_DATABASE_URL").unwrap())
            .await
            .unwrap();
        partitions::ensure_partition(&pool, chrono::Utc::now().date_naive())
            .await
            .unwrap();
        let time = now_millis();
        let id = |n: u32| format!("req_{time:012x}{n:020x}");
        let mut missing_partial = business_row(time, &id(1), &completed_audit());
        missing_partial["trace"]["business_ai"]
            .as_object_mut()
            .unwrap()
            .remove("partial");
        let mut missing_mode = business_row(time, &id(2), &completed_audit());
        missing_mode["trace"]["business_ai"]
            .as_object_mut()
            .unwrap()
            .remove("mode");
        let queued = TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            batches: 2,
            policy: "gateway_deny".into(),
            ..TraceBusinessAi::default()
        };
        let mut pending = business_row(time, &id(3), &queued);
        pending["decision_path"] = json!("authorization_denied");
        let mut bad_event = json!({
            "at_millis": time, "request_id": id(3), "business_ai": completed_audit()
        });
        bad_event["business_ai"]["mode"] = json!("async");
        bad_event["business_ai"]
            .as_object_mut()
            .unwrap()
            .remove("partial");
        let incomplete = TraceBusinessAi {
            finished_batches: 1,
            ..completed_audit()
        };
        let sync = business_row(time, &id(4), &incomplete);
        let mut late = json!({
            "at_millis": time, "request_id": id(3), "business_ai": incomplete
        });
        late["business_ai"]["mode"] = json!("async");
        let complete = business_row(time, &id(5), &completed_audit());
        let lines = format!(
            "{missing_partial}\n{missing_mode}\n{bad_event}\n{late}\n{pending}\n{sync}\n{complete}\n"
        );
        let Json(tally) = import_decisions(&pool, lines.as_bytes()).await.unwrap();
        assert_eq!(tally["imported"], 3);
        assert_eq!(tally["errors"], 3);
        assert_eq!(tally["error_lines"], json!([1, 2, 3]));
        for n in [3, 4] {
            let row = decision_log_store::get_detail(&pool, &id(n), time)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.trace["business_ai"]["partial"], true);
            assert_eq!(row.trace["business_ai"]["finished_batches"], 1);
            assert_eq!(row.trace["business_ai"]["model"], "deny");
        }
        let scope = Scope {
            site: Some("business-coverage".into()),
            since_millis: time,
            until_millis: time,
        };
        let stats = business_ai_summary(&pool, &scope).await.unwrap().unwrap();
        assert_eq!((stats.requests, stats.attempted, stats.blocked), (3, 3, 3));
        assert_eq!(
            (stats.completed, stats.late, stats.pre_decision_completed),
            (3, 1, 2)
        );
        assert_eq!(
            (stats.partial, stats.conclusive, stats.pre_decision),
            (2, 1, 1)
        );
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database (XSHIELD_DATABASE_URL)"]
    async fn business_ai_import_joins_out_of_order_progress_and_reports_orphans() {
        let url = std::env::var("XSHIELD_DATABASE_URL").unwrap();
        let pool = PgPool::connect(&url).await.unwrap();
        partitions::ensure_partition(&pool, chrono::Utc::now().date_naive())
            .await
            .unwrap();
        let time = now_millis();
        let id = format!("req_{time:012x}00000000000000000001");
        let source = format!("req_{time:012x}00000000000000000002");
        let queued = TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            policy: "expired_session".into(),
            batches: 1,
            ..TraceBusinessAi::default()
        };
        let mut decision = json!({
            "at_millis": time, "request_id": id, "site": "business-import",
            "method": "GET", "path": "/", "status":401,
            "decision_path": "no_session", "outcome": "blocked",
            "trace": {"v": 1, "business_ai": queued}
        });
        decision["trace"]["business_ai"]["targets"] = json!([{
            "object":"0123456789abcdef","source":source,
            "origin":"expired","page":"missing","conflict":false
        }]);
        let event = |request_id: &str, status: &str| {
            let mut audit = json!(queued);
            audit["status"] = json!(status);
            audit["attempts"] = json!(1);
            audit["started_batches"] = json!(1);
            audit["queue_ms"] = json!(0);
            if status == "completed" {
                audit["finished_batches"] = json!(1);
                audit["model"] = json!("allow");
                audit["model_ms"] = json!(5);
                audit["policy"] = json!("model");
                audit["reason"] = json!("synthetic_note");
            }
            json!({"at_millis":time, "request_id":request_id, "business_ai":audit})
        };
        let done = event(&id, "completed");
        let started = event(&id, "started");
        let orphan = event(&source, "completed");
        let lines = format!("{done}\n{decision}\n{started}\n{done}\n{orphan}\n");
        let Json(tally) = import_decisions(&pool, lines.as_bytes()).await.unwrap();
        assert_eq!(tally["imported"], 1);
        assert_eq!(tally["errors"], 1);
        assert_eq!(tally["error_lines"], json!([5]));
        let Json(again) = import_decisions(&pool, lines.as_bytes()).await.unwrap();
        assert_eq!(again["imported"], 0);
        assert_eq!(again["skipped"], 1);
        let detail = decision_log_store::get_detail(&pool, &id, time)
            .await
            .unwrap()
            .unwrap();
        let list_row = RequestRow::from(&detail.summary);
        assert_eq!(list_row.business_ai_status.as_deref(), Some("completed"));
        assert_eq!(list_row.business_ai_mode.as_deref(), Some("async"));
        assert_eq!(list_row.outcome, "blocked");
        let mut ids = BTreeSet::new();
        collect_trace_ids(&detail.trace, &mut ids);
        assert_eq!(ids, BTreeSet::from([source]));
        let exported = jsonl_line(&detail);
        assert!(!exported.contains("synthetic_note"));
        let row = decision_from_json(&serde_json::from_str(&exported).unwrap()).unwrap();
        assert_eq!(row.trace["business_ai"]["policy"], "expired_session");
        assert_eq!(row.trace["business_ai"]["model"], "allow");
        assert_eq!(row.trace["business_ai"]["queue_ms"], 0);
        assert_eq!(row.trace["business_ai"]["partial"], false);
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database (XSHIELD_DATABASE_URL)"]
    async fn business_ai_import_preserves_admission_and_body_refusals_in_coverage() {
        use xshield_postgres::decision_stats::{Scope, business_ai_summary};

        let pool = PgPool::connect(&std::env::var("XSHIELD_DATABASE_URL").unwrap())
            .await
            .unwrap();
        partitions::ensure_partition(&pool, chrono::Utc::now().date_naive())
            .await
            .unwrap();
        let time = now_millis();
        let admission_id = format!("req_{time:012x}00000000000000000503");
        let body_id = format!("req_{time:012x}00000000000000000413");
        let dropped = TraceBusinessAi {
            status: "dropped".into(),
            policy: "limited".into(),
            failure: Some("JEV_QUEUE_TIMEOUT".into()),
            partial: true,
            ..TraceBusinessAi::default()
        };
        let queued = TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            policy: "body_not_inspectable".into(),
            partial: true,
            batches: 1,
            ..TraceBusinessAi::default()
        };
        let admission = json!({
            "at_millis": time, "request_id": admission_id, "site": "business-refusals",
            "method": "GET", "path": "/", "status":503,
            "decision_path": "jev_unavailable", "outcome": "blocked",
            "trace": {"v":1,"refused":"judging_unavailable","business_ai":dropped}
        });
        let body = json!({
            "at_millis": time, "request_id": body_id, "site": "business-refusals",
            "method": "POST", "path": "/", "status":413,
            "decision_path": "body_not_inspectable", "outcome": "blocked",
            "trace": {"v":1,"refused":"body_not_inspectable","business_ai":queued}
        });
        let event = json!(BusinessAiEvent {
            at_millis: u64::try_from(time).unwrap(),
            request_id: body_id.clone(),
            business_ai: TraceBusinessAi {
                status: "completed".into(),
                attempts: 1,
                started_batches: 1,
                finished_batches: 1,
                model: Some(xshield_core::context::Conclusion::Allow),
                partial: false,
                ..queued
            },
        });
        let lines = format!("{event}\n{admission}\n{body}\n");
        let Json(tally) = import_decisions(&pool, lines.as_bytes()).await.unwrap();
        assert_eq!(tally["imported"], 2);
        assert_eq!(tally["errors"], 0);
        for (id, status, reason) in [
            (admission_id, 503, "judging_unavailable"),
            (body_id, 413, "body_not_inspectable"),
        ] {
            let row = decision_log_store::get_detail(&pool, &id, time)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.summary.status, Some(status));
            assert_eq!(row.trace["refused"], reason);
            assert_eq!(row.trace["business_ai"]["partial"], true);
        }
        let scope = Scope {
            site: Some("business-refusals".into()),
            since_millis: time,
            until_millis: time,
        };
        let stats = business_ai_summary(&pool, &scope).await.unwrap().unwrap();
        assert_eq!((stats.requests, stats.blocked, stats.partial), (2, 2, 2));
        assert_eq!((stats.attempted, stats.unsent, stats.dropped), (1, 1, 1));
        assert_eq!((stats.completed, stats.late, stats.conclusive), (1, 1, 0));
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_DATABASE_URL)"]
    async fn an_import_batch_skips_stored_rows_and_empties_itself() {
        let url = std::env::var("XSHIELD_DATABASE_URL").expect("XSHIELD_DATABASE_URL");
        let pool = PgPool::connect(&url).await.expect("connect");
        for day in partitions::partition_days(chrono::Utc::now().date_naive()) {
            partitions::ensure_partition(&pool, day)
                .await
                .expect("partition");
        }
        // The request ids carry this run's clock, so a rerun on the same database writes new rows.
        let now = now_millis();
        let row = |index: i64| {
            decision_from_json(&json!({
                "at_millis": now - index,
                "request_id": format!("req_import_probe_{now}_{index}"),
                "site": "import-probe", "method": "GET", "path": "/",
                "decision_path": "fast_allow", "outcome": "allowed",
            }))
            .expect("a valid row")
        };

        let mut tally = ImportTally::default();
        let mut batch = vec![row(1), row(2)];
        write_import_batch(&pool, &mut batch, &mut tally)
            .await
            .expect("first batch");
        assert!(batch.is_empty());
        assert_eq!((tally.imported, tally.skipped), (2, 0));

        // Row 2 was stored by the first batch, so it is skipped; row 3 is new.
        let mut batch = vec![row(2), row(3)];
        write_import_batch(&pool, &mut batch, &mut tally)
            .await
            .expect("second batch");
        assert_eq!((tally.imported, tally.skipped), (3, 1));
    }

    #[test]
    fn filter_accepts_an_exact_authorization_reason() {
        let filter = |v: &str| {
            filter_from(
                &Params::from(BTreeMap::from([(
                    "authorization_reason".into(),
                    v.to_owned(),
                )])),
                1_800_000_000_000,
            )
        };
        assert_eq!(
            filter("object_denied")
                .unwrap()
                .authorization_reason
                .as_deref(),
            Some("object_denied")
        );
        assert!(filter("unrecognized format").is_err());
    }

    #[test]
    fn the_object_parameter_reaches_the_filter() {
        let filter = |value: &str| {
            let query = BTreeMap::from([("object".to_owned(), value.to_owned())]);
            filter_from(&Params::from(query), 1_800_000_000_000)
        };
        assert_eq!(filter("doctor").unwrap().object.as_deref(), Some("doctor"));
        assert_eq!(filter("").unwrap().object, None);
        assert!(filter(&"d".repeat(TEXT_MAX_CHARS + 1)).is_err());
    }

    #[test]
    fn a_nul_in_a_text_filter_is_refused_by_name() {
        for name in ["site", "path", "object", "session", "request_id"] {
            let query = BTreeMap::from([(name.to_owned(), "/a\0b".to_owned())]);
            let error = filter_from(&Params::from(query), 1_800_000_000_000)
                .expect_err("PostgreSQL text cannot hold a NUL");
            assert_eq!(error.code(), "INVALID_FILTER", "{name}");
        }
    }

    #[test]
    fn a_status_filter_takes_a_code_or_a_class() {
        let params = Params::from(BTreeMap::from([("status".to_owned(), "4xx".to_owned())]));
        assert_eq!(
            status_param(&params).expect("class"),
            Some(StatusMatch::Class(4))
        );
        let params = Params::from(BTreeMap::from([("status".to_owned(), "9xx".to_owned())]));
        assert!(status_param(&params).is_err());
    }

    #[test]
    fn lookups_are_deduplicated_in_order_and_capped() {
        let body = json!({ "ids": ["req_b", "req_a", "req_b"] });
        assert_eq!(
            lookup_ids(&body).expect("ids"),
            vec!["req_b".to_owned(), "req_a".to_owned()]
        );
        let many: Vec<String> = (0..=LOOKUP_MAX_IDS)
            .map(|index| format!("req_{index}"))
            .collect();
        let error = lookup_ids(&json!({ "ids": many })).expect_err("too many");
        assert_eq!(error.code(), "TOO_MANY_IDS");
    }

    #[test]
    fn a_trace_refers_to_its_sources_entries_and_cached_decision() {
        let trace = json!({
            "values": [{"sources": [{"request_id": "req_a"}, {"request_id": null}]}],
            "cache_source": "req_b",
            "asset_source": "req_e",
            "action": {"page_source":"req_e", "script_sources":["req_f","req_g"],"flow":{"root":"req_h","list":"req_i"}},
            "session": {
                "recent": [{"request_id": "req_c"}],
                "entries_passed": [{"request_id": "req_d"}],
            },
        });
        let mut ids = BTreeSet::new();
        collect_trace_ids(&trace, &mut ids);
        assert_eq!(
            ids.into_iter().collect::<Vec<_>>(),
            vec![
                "req_a".to_owned(),
                "req_b".to_owned(),
                "req_c".to_owned(),
                "req_d".to_owned(),
                "req_e".to_owned(),
                "req_f".to_owned(),
                "req_g".to_owned(),
                "req_h".to_owned(),
                "req_i".to_owned()
            ]
        );
    }
}
