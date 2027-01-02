//! The Pingora `ProxyHttp` implementation: judge before forwarding, observe
//! after the origin answers, log when the exchange ends (docs/01 section 1.4).

mod bound;
mod protected;
pub(crate) mod takeover;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::{HttpPeer, ProxyHttp, Session};
use pingora::proxy::FailToProxy;
use pingora::{Error, ErrorSource, ErrorType, Result};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit, oneshot};
use xshield_core::context::risk::{Fetch, RiskLedger};
use xshield_core::context::trace::{SafetyVerdict, TraceBusinessAi, TraceTakeover};
use xshield_core::context::{
    Body, DecisionPath, DecisionRecord, Mode, ObservationSummary, OnBodyOverLimit, Outcome,
    RequestView, Resolved, SessionCredential, SiteSpec, Skip, header_names,
};
use xshield_judge::context::Digest16;
use xshield_judge::engine::files::FileRead;
use xshield_judge::engine::{Delivery, Judge, RequestFacts, Visitor, refused_row, renews_token};
use xshield_judge::jev::JevPort;
use xshield_judge::takeover::Engine;
use xshield_judge::values::{
    RESPONSE_PARSE_MAX, is_data_media, is_json_media, media_kind, page_resource,
};

use crate::diagnostics::{self, Report, Reports, Rewrite};
use crate::judging::{Judging, ObservationAudit, OwnedFacts, OwnedObservation};
use crate::sink::DecisionSink;
use crate::sites::{EdgeSite, SiteTable};
use crate::visitor;

/// Most request body bytes the edge reads to judge a request. A body that is larger, chunked or unsized
/// is read up to this, judged by what was read, and forwarded whole: the part after it is never judged
/// (docs/01 section 1.4).
pub const REQUEST_BODY_MAX: usize = 1024 * 1024;
/// A declared body up to this many bytes is read without a pre-read slot.
const PREREAD_SMALL_MAX: usize = 64 * 1024;
/// Requests whose body is declared larger than [`PREREAD_SMALL_MAX`], chunked or unsized, that may be
/// read at the same time. Each holds up to about 3 MiB.
const PREREAD_SLOTS: usize = 64;
/// The longest the pre-read of one request may take, waiting for a slot included. Pingora's own read
/// timeout is per read, and an HTTP/2 downstream has none.
const PREREAD_WINDOW: Duration = Duration::from_secs(30);
/// The longest a response with no declared length may be held back, waiting
/// for it to finish, before its bytes so far are let through unrewritten. An
/// old system's hidden, indefinitely-open push channel must still render.
const CAPTURE_HOLD_WINDOW: Duration = Duration::from_secs(5);
const ORIGIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const ORIGIN_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest `Host` value a decision row keeps (docs/07 section 7.4.2).
const HOST_CHARS_MAX: usize = 253;

/// The proxy: one per process, shared by all listeners.
pub struct EdgeProxy<J: JevPort + 'static> {
    inspector: Option<Arc<Inspector>>,
    sites: Arc<SiteTable>,
    judging: Judging<J>,
    sink: DecisionSink,
    edge: String,
    preread: Preread,
    reports: Reports,
    bound: bound::Bound,
    /// Attacker scores, record only: nothing is refused because of them.
    risk: Mutex<RiskLedger>,
}

type Inspector = dyn Fn(&str, &RequestHeader, &[u8]) -> SafetyVerdict + Send + Sync;

/// How many large request bodies are read at once, and for how long.
struct Preread {
    slots: Arc<Semaphore>,
    window: Duration,
}

impl<J: JevPort + 'static> EdgeProxy<J> {
    /// Wires the proxy to its site table, judge and decision log. `edge` names
    /// this gateway instance in every row it writes. Judging runs on threads of
    /// its own, so the proxy's workers never wait for it (#318).
    ///
    /// # Errors
    /// When those threads cannot be started.
    pub fn new(
        sites: Arc<SiteTable>,
        judge: Arc<Judge<J>>,
        sink: DecisionSink,
        edge: String,
    ) -> std::io::Result<Self> {
        Ok(Self {
            inspector: None,
            sites,
            judging: Judging::new(judge)?,
            sink,
            edge,
            reports: Reports::default(),
            bound: bound::Bound::default(),
            risk: Mutex::default(),
            preread: Preread {
                slots: Arc::new(Semaphore::new(PREREAD_SLOTS)),
                window: PREREAD_WINDOW,
            },
        })
    }

    /// Install a trusted extra veto for per-request business decisions using
    /// the checked protocol. The callback receives the gateway-generated request
    /// ID used for the model call, then the parsed header and buffered body
    /// before origin header rewrites. It cannot create an allow, supply a
    /// missing provider receipt or prove object ownership.
    /// It runs on a proxy worker and must be bounded, nonblocking and keep no
    /// secrets. Return Unknown for any unsupported content or coverage gap.
    #[must_use]
    pub fn with_request_inspector(
        mut self,
        inspect: impl Fn(&str, &RequestHeader, &[u8]) -> SafetyVerdict + Send + Sync + 'static,
    ) -> Self {
        self.inspector = Some(Arc::new(inspect));
        self
    }

    /// Replaces the pre-read limits (64 slots, 30 seconds): a test that must reach them cannot wait
    /// for the defaults, and they are not a setting.
    #[must_use]
    pub fn with_preread(mut self, slots: usize, window: Duration) -> Self {
        self.preread = Preread {
            slots: Arc::new(Semaphore::new(slots)),
            window,
        };
        self
    }
}

/// What the judge said about a request that its response observation needs back.
#[derive(Default, Clone, Copy)]
struct Learning {
    file: Option<FileRead>,
    skip: bool,
    password: bool,
    bound: Option<Digest16>,
}

/// Per-request state.
pub struct RequestContext {
    page: Option<xshield_core::context::business::PageReport>,
    hook: &'static str,
    request_id: String,
    started: Instant,
    site: Option<Arc<EdgeSite>>,
    host: String,
    credential: Option<String>,
    visit: visitor::Visit,
    origin: visitor::Origin,
    client: String,
    record: Option<DecisionRecord>,
    observation_audit: Option<Arc<ObservationAudit>>,
    origin_started: Option<Instant>,
    origin_ms: Option<u32>,
    capture: Option<Capture>,
    unread: Option<Skip>,
    content_type: Option<String>,
    delivery: Delivery,
    issued: Option<String>,
    location: Option<String>,
    status: u16,
    authorization_cancelled: bool,
    /// Covers both the inspected packet and its copy in the ordered learner.
    response_slot: Option<SemaphorePermit<'static>>,
    admission: Option<OwnedSemaphorePermit>,
    /// Digests of the request values sent as references/routes (or tokens of a
    /// truncated request) that were not verified, handed to the judge with this
    /// request's response only (see `Judgement::sent`).
    sent: Vec<Digest16>,
    /// Digests of the request values sent as inputs in a structured request,
    /// handed to the judge with this request's response only (see
    /// `Judgement::typed`).
    typed: Vec<Digest16>,
    /// Digests of the request values the tiers turned down, handed to the judge
    /// with this request's response only (see `Judgement::echo`).
    echo: Vec<Digest16>,
    /// Whether this response must teach nothing because a truncated request had
    /// more distinct tokens than may be tracked (see `Judgement::skip_learning`), and whether it
    /// carried a password field (see `Judgement::password`).
    learning: Learning,
    /// The request's logical path and interface name, once the request is routed.
    resolved: Option<Resolved>,
    /// The request was bypassed: forwarded as it arrived, never judged.
    bypass: bool,
    /// The recipe the request matched on a site whose application encrypts its traffic.
    sealed: Option<Box<takeover::Sealed>>,
    /// What is forwarded instead of what came, when a wrapped key had to be changed.
    rewrapped: Option<Box<takeover::Rewrapped>>,
    /// The row of the keys wrapped again on a request that is not judged by its recipe.
    unjudged_keys: Option<TraceTakeover>,
    /// The headers of a response the recipe opens before it is learned from.
    sealed_headers: Option<Vec<(String, Vec<u8>)>>,
    /// The edge answered `100 Continue` itself, so the origin must not answer it again.
    continued: bool,
    /// Body bytes that passed the edge, counted only for a body that was over the read limit.
    forwarded: Option<u64>,
    /// Set once when the observation is submitted, consumed at `logging`.
    learned: Option<oneshot::Receiver<ObservationSummary>>,
}

/// What the row of a forwarded or refused request says of the takeover.
fn takeover_row(
    ctx: &mut RequestContext,
    sealed: Option<&takeover::Sealed>,
    forwarded: bool,
) -> Option<TraceTakeover> {
    let unjudged = ctx.unjudged_keys.take();
    match sealed {
        Some(sealed) => Some(TraceTakeover {
            rewrapped: forwarded && ctx.rewrapped.is_some(),
            ..sealed.trace()
        }),
        None => unjudged.filter(|_| forwarded),
    }
}

/// A request body as the edge read it.
struct Buffered {
    /// The body, or its first [`REQUEST_BODY_MAX`] bytes when `over_limit`.
    bytes: Bytes,
    /// The body is larger than the edge reads: the rest goes to the origin unread.
    over_limit: bool,
    /// The pre-read slot, held until the request is judged.
    _slot: Option<OwnedSemaphorePermit>,
}

impl Buffered {
    fn whole(bytes: Bytes) -> Self {
        Self {
            bytes,
            over_limit: false,
            _slot: None,
        }
    }
}

/// A response body being copied for observation while it streams through.
struct Capture {
    bytes: Vec<u8>,
    /// Set once the body outgrows its byte budget: capture gives up for
    /// good, and further chunks pass through unobserved.
    overflow: bool,
    limit: usize,
    /// Held back from the browser until the body finishes, to rewrite it as
    /// one piece.
    hold: bool,
    expected: Option<usize>,
    rewrite: Option<Rewrite>,
    started: Instant,
    window: Duration,
}

impl Capture {
    fn new(limit: usize, expected: Option<usize>, hold: bool, rewrite: Option<Rewrite>) -> Self {
        Self {
            bytes: Vec::new(),
            overflow: false,
            limit,
            hold: hold || rewrite.is_some(),
            expected,
            rewrite,
            started: Instant::now(),
            window: CAPTURE_HOLD_WINDOW,
        }
    }

    fn complete(&self) -> bool {
        !self.overflow
            && !self.bytes.is_empty()
            && self.expected.is_none_or(|n| n == self.bytes.len())
    }

    /// Whether a body without a declared length has been held back long
    /// enough to stop waiting on it. The script goes near the top, so it can
    /// still go into what has arrived; the rest keeps streaming and is still
    /// read, since what it carries (a list's rows, say) still teaches.
    fn late(&self) -> bool {
        self.expected.is_none() && self.started.elapsed() >= self.window
    }

    // Hold dependency sources until observe() can enqueue them before the browser sees the body.
    fn push(&mut self, body: &mut Option<Bytes>) {
        let Some(chunk) = body.as_ref() else { return };
        if self.overflow {
            return;
        }
        if self.bytes.len().saturating_add(chunk.len()) > self.limit {
            self.overflow = true;
            let mut held = std::mem::take(&mut self.bytes);
            if self.hold && !held.is_empty() {
                held.extend_from_slice(chunk);
                *body = Some(Bytes::from(held));
            }
            return;
        }
        self.bytes.extend_from_slice(chunk);
        if self.hold {
            *body = None;
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

fn millis_since(started: Instant) -> u32 {
    u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX)
}

fn header_text<'a>(header: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    header.get(name).and_then(|value| value.to_str().ok())
}

/// The declared body length and whether the request is chunked. The length is set only when every
/// `Content-Length` line is the same plain number: a comma list such as `5, 5` is left unset, so its body is
/// read up to the limit as before. Refusing a declared over-limit body early relies on this, and that is sound
/// because Pingora's `validate_content_length` has already answered a `+N`, a non-digit or a conflicting
/// `Content-Length` with 400 before the filter runs. (`str::parse` alone would accept `+N`.)
fn declared_body_framing(headers: &http::HeaderMap) -> (Option<usize>, bool) {
    let mut lengths = headers.get_all("content-length").iter().map(|value| {
        value
            .to_str()
            .ok()
            .and_then(|text| text.trim().parse::<usize>().ok())
    });
    let first = lengths.next().flatten();
    let declared = first.filter(|&length| lengths.all(|next| next == Some(length)));
    (declared, headers.contains_key("transfer-encoding"))
}

/// The headers an origin may read a method from instead of the transport method (docs/07 section 7.9.18).
pub(crate) const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Some frameworks run the address in these headers instead of the one that was
/// judged (CVE-2018-14773). No browser sends them.
const ADDRESS_OVERRIDE_HEADERS: [&str; 2] = ["x-original-url", "x-rewrite-url"];

/// The values of the method override headers, one per occurrence and in the order sent, for the judge to
/// read as the methods the request names for itself. A value that is not text is left out: the judge reads
/// only ASCII letters as a method, so such a value could not name one.
fn method_overrides(headers: &http::HeaderMap) -> Vec<String> {
    let mut values = Vec::new();
    for name in METHOD_OVERRIDE_HEADERS {
        for value in headers.get_all(name) {
            if let Ok(text) = value.to_str() {
                values.push(text.to_owned());
            }
        }
    }
    values
}

/// The interface name a route reads from the request, or the reason it has none.
/// `body` is the request body when it was read, `None` when it was not.
fn resolve_request(spec: &SiteSpec, header: &RequestHeader, body: Option<&[u8]>) -> Resolved {
    let content_type = header_text(&header.headers, "content-type");
    let query = header.uri.query();
    resolve_message(spec, header, query, content_type, body)
}

/// [`resolve_request`] over a query, a media type and a body that may differ from what was sent.
fn resolve_message(
    spec: &SiteSpec,
    header: &RequestHeader,
    query: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Resolved {
    let headers: Vec<(&str, &str)> = header
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.to_str().unwrap_or("")))
        .collect();
    let body = match body {
        Some(bytes) => Body::Read {
            content_type,
            bytes,
        },
        None => Body::Unread,
    };
    spec.resolve(&RequestView {
        path: judged_path(spec, header),
        query,
        headers: &headers,
        body,
    })
}

/// The path without the session that Java servers add to it for a browser whose
/// cookies they have not seen yet: `/login.do;jsessionid=0A1B`. They read both
/// alike. The origin receives the path as it was sent.
fn judged_path<'a>(spec: &SiteSpec, header: &'a RequestHeader) -> &'a str {
    let path = header.uri.path();
    if !spec.strict_entries() {
        return path;
    }
    path.split_once(';')
        .filter(|(_, rest)| xshield_judge::values::is_path_session(rest))
        .map_or(path, |(path, _)| path)
}

/// Whether the origin sends a stored file, which a user may have uploaded, and
/// not an answer that it wrote for this login. Servers of files state its date
/// and offer parts of it.
fn delivery(headers: &http::HeaderMap) -> Delivery {
    // Spring names every answer like this, so that no browser runs it.
    let named = header_text(headers, "content-disposition")
        .is_some_and(|value| value.replace(' ', "") != "inline;filename=f.txt");
    let parts = header_text(headers, "accept-ranges").is_some_and(|unit| unit.trim() == "bytes");
    if named || parts && headers.contains_key("last-modified") {
        Delivery::File
    } else {
        Delivery::Answer
    }
}

/// Whether the request is refused for a declared size over the limit: such a site does not read
/// one, so the 413 goes out before any of the body, and nothing is judged or forwarded. A bypassed
/// request is forwarded as it arrives, so it is exempt. A request whose route is named from the
/// body is not known to be bypassed until that body is read, so it is refused too.
fn declared_over_limit(
    spec: &SiteSpec,
    session: &mut Session,
    unread: &Resolved,
    (declared, chunked): (Option<usize>, bool),
) -> bool {
    spec.on_body_over_limit() == OnBodyOverLimit::Reject
        && !chunked
        && declared.is_some_and(|length| length > REQUEST_BODY_MAX)
        && !bypassed(spec, session, unread)
}

fn bypassed(spec: &SiteSpec, session: &mut Session, route: &Resolved) -> bool {
    let request = session.req_header();
    let Some(path) = route.entry_path() else {
        return false;
    };
    spec.matching_method_bypass(request.method.as_str(), path)
        .is_some()
        && (!spec.strict_entries()
            || (route.api().is_none()
                && path == request.uri.path()
                && request.uri.query().is_none()
                && !METHOD_OVERRIDE_HEADERS
                    .iter()
                    .any(|name| request.headers.contains_key(*name))
                && !request.headers.contains_key("transfer-encoding")
                && (!request.headers.contains_key("content-length")
                    || declared_body_framing(&request.headers).0 == Some(0))
                && session.as_downstream_mut().is_body_empty()))
}

/// The names of the request's headers: lower case, never their values.
fn request_header_names(header: &RequestHeader) -> Vec<String> {
    header_names(header.headers.keys().map(http::HeaderName::as_str))
}

/// The request headers with their values, in the order sent, one entry per occurrence, for the judge
/// to read the values that carry special characters (docs/01 section 1.3). A value that is not
/// plain ASCII text is decoded leniently rather than left out: its bytes are what the origin reads.
fn request_headers(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

/// All `Cookie` headers joined, since HTTP/2 clients may split them.
fn cookie_header(header: &http::HeaderMap) -> Option<String> {
    let joined = header
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ");
    (!joined.is_empty()).then_some(joined)
}

fn request_host(request: &RequestHeader) -> Option<String> {
    header_text(&request.headers, "host")
        .map(str::to_owned)
        .or_else(|| {
            request
                .uri
                .authority()
                .map(|authority| authority.as_str().to_owned())
        })
}

/// The `Host` a row keeps: lower case, at most [`HOST_CHARS_MAX`] characters.
fn host_label(host: &str) -> String {
    host.to_ascii_lowercase()
        .chars()
        .take(HOST_CHARS_MAX)
        .collect()
}

/// The value of the configured credential in a response, if it issues one.
fn issued_credential(site: &SiteSpec, response: &ResponseHeader) -> Option<String> {
    match site.session() {
        SessionCredential::Header(name) => response
            .headers
            .get(name.as_str())
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        SessionCredential::Cookie(name) => response
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                let (key, rest) = cookie.split_once('=')?;
                let value = rest.split(';').next()?.trim();
                (key.trim() == name && !value.is_empty()).then(|| value.to_owned())
            }),
    }
}

/// A new token that the origin puts into the body of its answer, for a client
/// that sends it in the credential header from then on.
pub(crate) fn renewed_credential(
    site: &SiteSpec,
    path: &str,
    credential: Option<&str>,
    body: &[u8],
) -> Option<String> {
    let SessionCredential::Header(_) = site.session() else {
        return None;
    };
    let credential = credential?;
    if !renews_token(path) {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(body).ok()?;
    let token = [Some(&root), root.get("data"), root.get("result")]
        .into_iter()
        .flatten()
        .find_map(|answer| {
            ["access_token", "accessToken", "token"]
                .iter()
                .find_map(|name| answer.get(name)?.as_str())
        })
        .filter(|token| !token.is_empty() && !token.contains(char::is_whitespace))?;
    let scheme = credential.split_once(' ').map(|(scheme, _)| scheme);
    Some(scheme.map_or_else(|| token.to_owned(), |scheme| format!("{scheme} {token}")))
}

fn observable_type(kind: &str) -> bool {
    is_json_media(kind) || kind.starts_with("text/html")
}

/// Business sites also read the types under which older applications return
/// rows. A file with a script has none.
fn observable(spec: &SiteSpec, path: &str, content_type: Option<&str>) -> bool {
    let kind = content_type.map(media_kind).unwrap_or_default();
    let script = path.rsplit_once('.').is_some_and(|(_, end)| end == "js");
    observable_type(&kind) || spec.business_ai().is_some() && is_data_media(&kind) && !script
}

/// Scripts and styles, whose content names further files.
fn names_parts(mime: &str) -> bool {
    ["text/javascript", "application/javascript", "text/css"]
        .iter()
        .any(|kind| visitor::utf8_media(mime, kind))
}

/// Why a response's body will not be read, if any.
fn skip_reason(
    bypass: bool,
    method: &http::Method,
    headers: &http::HeaderMap,
    sized: Option<usize>,
    limit: usize,
) -> Option<Skip> {
    if bypass {
        Some(Skip::Bypass)
    } else if *method == http::Method::HEAD {
        Some(Skip::Head)
    } else if headers.contains_key("content-encoding") {
        Some(Skip::Compressed)
    } else if sized.is_some_and(|length| length > limit) {
        Some(Skip::TooLarge)
    } else {
        None
    }
}

/// Visitor pages, dependencies and flow documents need a single media type
/// and a complete, unencoded representation within their own size limit.
fn visitor_document(headers: &http::HeaderMap, sized: Option<usize>, limit: usize) -> bool {
    !headers.contains_key("content-encoding")
        && !headers.contains_key("content-range")
        && headers.get_all("content-type").iter().count() == 1
        && headers
            .get_all("transfer-encoding")
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(b"chunked"))
        && (!headers.contains_key("content-length")
            || (headers.get_all("content-length").iter().count() == 1
                && !headers.contains_key("transfer-encoding")
                && sized.is_some_and(|n| (1..=limit).contains(&n))))
}

/// The reason an upstream failure is logged under (docs/07 section 7.4.3).
fn upstream_error_label(error: &Error) -> &'static str {
    match error.etype() {
        ErrorType::ConnectRefused => "connect_refused",
        ErrorType::ConnectTimedout => "connect_timeout",
        ErrorType::ReadTimedout => "read_timeout",
        ErrorType::TLSHandshakeFailure
        | ErrorType::TLSHandshakeTimedout
        | ErrorType::InvalidCert
        | ErrorType::HandshakeError => "tls",
        _ => "other",
    }
}

/// The body of a bypassed path is not read, but a client that waits for `100 Continue` is still
/// answered here, and the origin is not asked again (the `Expect` header is dropped before it is
/// forwarded).
async fn answer_continue_without_reading(
    session: &mut Session,
    ctx: &mut RequestContext,
) -> Result<()> {
    if expects_continue(session.req_header()) && !session.as_downstream_mut().is_body_empty() {
        session
            .as_downstream_mut()
            .write_continue_response()
            .await?;
        ctx.continued = true;
    }
    Ok(())
}

async fn refuse(session: &mut Session, status: u16, request_id: &str, error: &str) -> Result<()> {
    let body = Bytes::from(format!(
        "{{\"error\":\"{error}\",\"request_id\":\"{request_id}\"}}"
    ));
    let mut response = ResponseHeader::build(status, Some(4))?;
    response.insert_header("Content-Type", "application/json")?;
    response.insert_header("Cache-Control", "private, no-store")?;
    response.insert_header("X-Xshield-Request-Id", request_id)?;
    response.insert_header("Content-Length", body.len().to_string())?;
    session
        .write_response_header(Box::new(response), false)
        .await?;
    session.write_response_body(Some(body), true).await
}

fn status_error(code: u16, why: &'static str) -> Error {
    *Error::explain(ErrorType::HTTPStatus(code), why)
}

fn expects_continue(header: &RequestHeader) -> bool {
    header_text(&header.headers, "expect")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
}

/// The session credential the request carries, where the site says it is.
fn request_credential<J: JevPort>(site: &SiteSpec, header: &RequestHeader) -> Option<String> {
    let cookies = cookie_header(&header.headers);
    let from_header = match site.session() {
        SessionCredential::Header(name) => header_text(&header.headers, name),
        SessionCredential::Cookie(_) => None,
    };
    Judge::<J>::credential_from(site, cookies.as_deref(), from_header).map(str::to_owned)
}

impl RequestContext {
    fn rewrite(
        &self,
        site: &SiteSpec,
        request: &RequestHeader,
        response: &ResponseHeader,
        readable: bool,
        asset: bool,
        sized: Option<usize>,
    ) -> Option<Rewrite> {
        let rewrite = if self.visit.collect && self.origin.eligible && !asset && sized.is_some() {
            Rewrite::candidate(site, request, response)
        } else {
            None
        };
        rewrite.or_else(|| {
            if readable
                && !asset
                && !self.origin.authority.is_empty()
                && self.record.as_ref().is_some_and(|r| {
                    // A page passed on in observe mode, or unjudged, is
                    // observed too; the script only reports. A WebForms or
                    // JSP postback's own body was already judged and does
                    // not disqualify the full page it answers with.
                    r.outcome != Outcome::Blocked
                        && (request.method == http::Method::POST
                            || (r.trace.body_bytes == 0 && !r.trace.body_over_limit))
                })
            {
                Rewrite::business(site, request, response)
            } else {
                None
            }
        })
    }

    /// Whether the body may go out only once it is complete and learned. The
    /// browser asks for the files of a page as soon as it sees their names.
    fn holds(&self, site: &SiteSpec, readable: Option<&str>) -> bool {
        self.visit.collect
            || self.visit.flow
            || (site.business_ai().is_some()
                && self.credential.is_some()
                && readable.is_some_and(|mime| media_kind(mime) == "text/html"))
    }

    /// Prepare the response to a file that a page named. Returns whether its
    /// content has to be read.
    fn file_response(
        &mut self,
        request: &RequestHeader,
        response: &mut ResponseHeader,
        sized: Option<usize>,
    ) -> Result<bool> {
        let Some(FileRead::Bundle | FileRead::Unread) = self.learning.file else {
            return Ok(false);
        };
        if !self.visit.collect {
            visitor::revalidated_cache(response)?;
        }
        let parts = self.learning.file == Some(FileRead::Unread)
            && self.status == 200
            && request.method == http::Method::GET
            && visitor_document(&response.headers, sized, 2 * RESPONSE_PARSE_MAX)
            && header_text(&response.headers, "content-type").is_some_and(names_parts);
        if !parts {
            self.learning.file = None;
        }
        Ok(parts)
    }

    fn request_facts(
        &mut self,
        spec: &SiteSpec,
        header: &RequestHeader,
        visitor_cookie: Option<String>,
        buffered: &Buffered,
        route: &Resolved,
    ) -> OwnedFacts {
        OwnedFacts {
            inspection: None,
            page: self.page.take(),
            hook: self.hook,
            visitor_cookie,
            origin: self.origin.clone(),
            request_id: self.request_id.clone(),
            method: header.method.as_str().to_owned(),
            path: judged_path(spec, header).to_owned(),
            query: header.uri.query().map(str::to_owned),
            content_type: header_text(&header.headers, "content-type").map(str::to_owned),
            body: buffered.bytes.clone(),
            credential: self.credential.clone(),
            client: self.client.clone(),
            now_ms: now_ms(),
            route: route.clone(),
            request_headers: request_header_names(header),
            headers: request_headers(&header.headers),
            method_overrides: method_overrides(&header.headers),
            body_over_limit: buffered.over_limit,
        }
    }
}

impl<J: JevPort + 'static> EdgeProxy<J> {
    /// A request the browser added a page report to ("valid") that the site
    /// sends to another host would take the report along on XHR.
    fn note_redirect(
        &self,
        site: &EdgeSite,
        hook: &str,
        request: &RequestHeader,
        response: &ResponseHeader,
    ) {
        if hook == "valid"
            && response.status.is_redirection()
            && header_text(&response.headers, "location")
                .zip(request_host(request))
                .is_some_and(|(location, host)| visitor::leaves_host(location, &host))
        {
            self.reports.redirects_away(site.spec().name());
        }
    }

    /// The page script's settings for this site.
    fn configured(&self, site: &EdgeSite, rewrite: Rewrite) -> Rewrite {
        let rewrite = rewrite
            .with_local_context(self.judging.judge.local_context())
            .with_reported_xhr(self.reports.may_report_xhr(site.spec().name()));
        if takeover::judges(site)
            && site
                .takeover()
                .and_then(|opener| opener.engine())
                .is_some_and(Engine::opens_responses)
        {
            let tag = self.judging.judge.site_tag(site.spec().name());
            rewrite.with_sealed(&format!("x-{tag}"))
        } else {
            rewrite
        }
    }

    async fn evaluate(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        site: &Arc<EdgeSite>,
        visitor_cookie: Option<String>,
        report: Report,
    ) -> Result<bool> {
        let spec = site.spec();
        // Resolved before any body is read. A request whose route names it from the body is
        // resolved again once that body is read; every other request keeps this resolution.
        let unread = resolve_request(spec, session.req_header(), None);
        let (declared, chunked) = declared_body_framing(&session.req_header().headers);
        if declared_over_limit(spec, session, &unread, (declared, chunked)) {
            self.refuse_over_limit(session, ctx, spec, unread, 0)
                .await?;
            return Ok(true);
        }
        let (resolved, buffered, mut bypass) =
            self.resolve_and_read(session, ctx, site, unread).await?;
        let (body, over_limit) = (&buffered.bytes, buffered.over_limit);
        if over_limit && !bypass && spec.on_body_over_limit() == OnBodyOverLimit::Reject {
            self.refuse_over_limit(session, ctx, spec, resolved, body.len())
                .await?;
            return Ok(true);
        }
        ctx.credential = request_credential::<J>(spec, session.req_header());
        let read = (body, over_limit);
        let prepared = match self
            .open_sealed(session, ctx, site, resolved, read, &mut bypass)
            .await?
        {
            Ok(prepared) => prepared,
            Err(answered) => return Ok(answered),
        };
        let (resolved, sealed, permit) = prepared.into_parts();
        let header = session.req_header();
        let bodyless = body.is_empty() && !chunked && declared.unwrap_or_default() == 0;
        ctx.origin.eligible &= resolved.api().is_none()
            && resolved.logical_path() == header.uri.path()
            && !over_limit
            && (header.method != http::Method::GET || bodyless);
        let mut facts = ctx.request_facts(spec, header, visitor_cookie, &buffered, &resolved);
        if let Some(sealed) = &sealed {
            sealed.apply(&mut facts);
        }
        if !bypass && spec.business_ai().is_some() {
            facts.inspection = self.inspect(&facts, header, (body, over_limit), sealed.as_deref());
        }
        let inspected_attack = facts.inspection == Some(SafetyVerdict::Attack);
        let queued = Instant::now();
        let Some((judgement, visitor, permit)) =
            self.judging.judge(Arc::clone(site), facts, permit).await
        else {
            self.refuse_unavailable(session, ctx, spec, &resolved, queued.elapsed())
                .await?;
            return Ok(true);
        };
        ctx.admission = Some(permit);
        ctx.forwarded = over_limit.then_some(0);
        ctx.visit.visitor = visitor;
        ctx.visit.collect = header.method == http::Method::GET
            && header.uri.query().is_none()
            && bodyless
            && !over_limit
            && resolved.api().is_none()
            && ctx.credential.is_none()
            && judgement.record.outcome == Outcome::Allowed
            && !judgement.password
            && (visitor.is_some_and(Visitor::asset)
                || (!bypass && spec.is_exact_entry(header.uri.path())));
        ctx.learning = Learning {
            file: judgement.file,
            skip: judgement.skip_learning,
            password: judgement.password,
            bound: judgement.bound,
        };
        (ctx.sent, ctx.typed, ctx.echo) = (judgement.sent, judgement.typed, judgement.echo);
        (ctx.bypass, ctx.resolved) = (bypass, Some(resolved));
        let mut record = judgement.record;
        record.trace.takeover = takeover_row(ctx, sealed.as_deref(), judgement.forward);
        ctx.sealed = sealed;
        // Before the deferred analysis, which marks its own audit partial.
        self.score(session, spec, inspected_attack, &mut record);
        if let Some(job) = judgement.analysis {
            ctx.observation_audit = self.judging.analyze(*job, &mut record, &self.sink);
        }
        record.edge.clone_from(&self.edge);
        record.host.clone_from(&ctx.host);
        record.site_version = Some(site.version());
        let authority = &ctx.origin.authority;
        self.reports
            .attach(&mut record, authority, &report, ctx.started, spec);
        let refuse_status = judgement.refuse_status;
        ctx.record = Some(record);
        if judgement.forward {
            if self.stale_action(header, ctx) {
                refuse(session, 401, &ctx.request_id, "unauthenticated").await?;
                return Ok(true);
            }
            return Ok(false);
        }
        let error = match refuse_status {
            401 => "unauthenticated",
            429 => "rate_limited",
            _ => "forbidden",
        };
        refuse(session, refuse_status, &ctx.request_id, error).await?;
        Ok(true)
    }

    async fn refuse_unavailable(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        spec: &SiteSpec,
        resolved: &Resolved,
        waited: Duration,
    ) -> Result<()> {
        if spec.business_ai().is_none() {
            return Err(Box::new(status_error(503, "judging unavailable")));
        }
        let mut record = self.refusal(
            session,
            ctx,
            Some(spec),
            DecisionPath::JevUnavailable,
            503,
            Some(resolved),
        );
        record.trace.timing.queue_us = u64::try_from(waited.as_micros()).ok();
        record.trace.business_ai = Some(TraceBusinessAi {
            status: "dropped".into(),
            partial: true,
            policy: "limited".into(),
            failure: Some(
                if waited >= Duration::from_secs(1) {
                    "JEV_QUEUE_TIMEOUT"
                } else {
                    "JEV_QUEUE_CLOSED"
                }
                .into(),
            ),
            ..TraceBusinessAi::default()
        });
        ctx.record = Some(record);
        refuse(session, 503, &ctx.request_id, "judging_unavailable").await
    }

    // Check at the last possible point before writing the upstream request.
    // This also covers the separately buffered response transport and retries.
    fn recheck_operation(
        &self,
        header: &RequestHeader,
        site: &EdgeSite,
        ctx: &mut RequestContext,
    ) -> Result<()> {
        let Some(record) = ctx.record.as_mut() else {
            return Ok(());
        };
        let changed = self.changed_release(header, Some(site));
        if let Some(audit) = record.trace.business_ai.as_mut()
            && audit.form_pair.is_some()
            && (changed.is_some()
                || !self.judging.judge.recheck_form_pair(
                    site.spec(),
                    ctx.learning.bound,
                    ctx.credential.as_deref(),
                    &ctx.request_id,
                    now_ms(),
                ))
        {
            audit.form_pair = None;
        }
        let (mode, reason) = if let Some(mode) = changed {
            (mode, "release_changed")
        } else if record.outcome != Outcome::WouldBlock
            && !self.judging.judge.recheck_business(
                site.spec(),
                ctx.learning.bound,
                ctx.credential.as_deref(),
                &ctx.request_id,
                now_ms(),
            )
        {
            (site.spec().mode(), "stale_evidence")
        } else {
            return Ok(());
        };
        ctx.learning.skip = true;
        if let Some(audit) = record.trace.business_ai.as_mut() {
            reason.clone_into(&mut audit.policy);
            audit.reason_source = "gateway".into();
        }
        record.decision_path = DecisionPath::AuthorizationDenied;
        if mode == Mode::Observe {
            record.outcome = Outcome::WouldBlock;
            return Ok(());
        }
        record.outcome = Outcome::Blocked;
        record.trace.refused = Some("forbidden".into());
        Err(Box::new(status_error(403, "business evidence changed")))
    }

    fn stale_action(&self, header: &RequestHeader, ctx: &mut RequestContext) -> bool {
        let Some(record) = ctx.record.as_mut() else {
            return false;
        };
        let Some(action) = record
            .trace
            .action
            .as_mut()
            .filter(|a| a.mode == xshield_core::context::ActionMode::Active)
        else {
            return false;
        };
        let Some(mode) = self.changed_release(header, ctx.site.as_deref()) else {
            return false;
        };
        "release_changed".clone_into(&mut action.reason);
        record.decision_path = DecisionPath::NoSession;
        if mode == Mode::Observe {
            record.outcome = Outcome::WouldBlock;
            return false;
        }
        record.outcome = Outcome::Blocked;
        record.trace.refused = Some("unauthenticated".to_owned());
        true
    }

    // Only a reload within the same observing site and destination may
    // continue delivery using the previous release's decision.
    fn changed_release(&self, header: &RequestHeader, previous: Option<&EdgeSite>) -> Option<Mode> {
        let current = request_host(header).and_then(|host| self.sites.find(&host));
        if let (Some(previous), Some(current)) = (previous, current)
            && previous.spec().name() == current.spec().name()
            && previous.spec().origin() == current.spec().origin()
        {
            // A file rollback can restore the same version in a new session scope.
            if previous.version() == current.version()
                && previous.spec().policy_scope() == current.spec().policy_scope()
            {
                return None;
            }
            if previous.spec().mode() == Mode::Observe && current.spec().mode() == Mode::Observe {
                return Some(Mode::Observe);
            }
        }
        Some(Mode::Enforce)
    }

    /// Reads the request body to judge it, up to [`REQUEST_BODY_MAX`] bytes (docs/01 section 1.4).
    ///
    /// A body that ends inside the limit is returned whole, whatever its framing. A longer one is
    /// returned as its first [`REQUEST_BODY_MAX`] bytes with `over_limit` set. Either way Pingora
    /// replays what was read, through its retry buffer, ahead of what is still to come, so the
    /// origin receives the body byte for byte. A declared size over 64 KiB, chunked or unsized,
    /// takes a pre-read slot, and the whole read, the wait for a slot included, has one time limit.
    async fn buffer_body(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
    ) -> Result<Buffered> {
        if session.as_downstream_mut().is_body_empty() {
            return Ok(Buffered::whole(Bytes::new()));
        }
        let header = session.req_header();
        let (length, chunked) = declared_body_framing(&header.headers);
        let expect = expects_continue(header);
        let started = Instant::now();
        let slot =
            if chunked || length.is_none_or(|length| length > PREREAD_SMALL_MAX) {
                let taken = tokio::time::timeout(
                    self.preread.window,
                    Arc::clone(&self.preread.slots).acquire_owned(),
                )
                .await
                .map_err(|_| Box::new(status_error(503, "no pre-read slot free")))?;
                Some(taken.map_err(|_| {
                    Error::explain(ErrorType::InternalError, "pre-read slots closed")
                })?)
            } else {
                None
            };
        let window = self.preread.window.saturating_sub(started.elapsed());
        let read = tokio::time::timeout(window, async {
            // The client that waits for 100 Continue sends nothing until it has it.
            if expect {
                session
                    .as_downstream_mut()
                    .write_continue_response()
                    .await?;
                ctx.continued = true;
            }
            // Pingora replays what was read through the retry buffer, which is how the origin still
            // receives the body after the edge consumed it. The buffer holds the limit and one more
            // read (vendor/pingora-core/XSHIELD-VENDOR.md).
            session.as_downstream_mut().enable_retry_buffering();
            let mut body =
                Vec::with_capacity(length.map_or(0, |length| length.min(REQUEST_BODY_MAX)));
            while let Some(chunk) = session.as_downstream_mut().read_request_body().await? {
                body.extend_from_slice(&chunk);
                if session.as_downstream().retry_buffer_truncated() {
                    return Err(Error::explain(
                        ErrorType::InternalError,
                        "request body outgrew the replay buffer",
                    ));
                }
                if body.len() > REQUEST_BODY_MAX {
                    body.truncate(REQUEST_BODY_MAX);
                    return Ok((body, true));
                }
            }
            Ok((body, false))
        })
        .await
        .map_err(|_| Box::new(status_error(408, "request body not received in time")))??;
        let (body, over_limit) = read;
        if !over_limit && !chunked && length.is_some_and(|length| length != body.len()) {
            return Err(Box::new(status_error(
                400,
                "request body does not match Content-Length",
            )));
        }
        Ok(Buffered {
            bytes: Bytes::from(body),
            over_limit,
            _slot: slot,
        })
    }

    /// The interface name comes from the URL, the headers and the query, and from the body only when
    /// a route names the request from it. A bypassed request is forwarded as it arrives: its body is
    /// never read, so an upload of any size reaches the origin untouched, unless it had to be read to
    /// be named, a takeover recipe may name it otherwise (see [`EdgeProxy::open_sealed`]), or a
    /// recipe for its path swaps a key: the origin cannot open a key wrapped for the gateway.
    /// Returns the route, the body to judge, and whether the route is bypassed.
    async fn resolve_and_read(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        site: &EdgeSite,
        unread: Resolved,
    ) -> Result<(Resolved, Buffered, bool)> {
        let spec = site.spec();
        let url_path = judged_path(spec, session.req_header()).to_owned();
        let read_first = if spec.names_from_body(&url_path) {
            Some(self.buffer_body(session, ctx).await?)
        } else {
            None
        };
        // A body over the read limit is too large to name the request from, as before it was read.
        let resolved = match &read_first {
            Some(read) => resolve_request(
                spec,
                session.req_header(),
                (!read.over_limit).then_some(&read.bytes[..]),
            ),
            None => unread,
        };
        let bypass = bypassed(spec, session, &resolved);
        // A key the page wrapped for the gateway has to be wrapped again, bypassed or not.
        let wrapped = takeover::reads_body(site, session.req_header());
        // A name the request itself states is not taken before a recipe had its turn: the
        // recipe may read another one out of the ciphertext.
        let named = resolved.api().is_some()
            && takeover::judges(site)
            && site
                .takeover()
                .is_some_and(|opener| opener.engine().is_some());
        let buffered = match read_first {
            Some(read) => read,
            None if bypass && !named && !wrapped => {
                answer_continue_without_reading(session, ctx).await?;
                Buffered::whole(Bytes::new())
            }
            None => self.buffer_body(session, ctx).await?,
        };
        Ok((resolved, buffered, bypass))
    }

    /// Opens what the application encrypted itself, before anything reads the request. `Err`
    /// holds what [`EdgeProxy::evaluate`] returns for a request that is settled here.
    ///
    /// `bypass` is settled here too. A path bypassed by its address is not judged, and is opened
    /// only for the keys that have to be wrapped again, as a paused takeover is. One bypassed by a
    /// name the request states (`routes`) is opened first when a recipe is for it, and the bypass
    /// is decided again by what was opened, so that a bypassed name written beside the ciphertext
    /// releases nothing.
    async fn open_sealed(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        site: &EdgeSite,
        resolved: Resolved,
        (body, over_limit): (&Bytes, bool),
        bypass: &mut bool,
    ) -> Result<std::result::Result<takeover::Prepared, bool>> {
        let by_address = *bypass && resolved.api().is_none();
        let judged = !by_address && takeover::judges(site);
        let Some(opener) = site
            .takeover()
            .filter(|opener| judged || !opener.keys().swap.is_empty())
        else {
            return Ok(Ok(takeover::Prepared::plain(resolved)));
        };
        let opener = Arc::clone(opener);
        let spec = site.spec();
        let sent = takeover::Sent::new(session.req_header(), body.clone(), over_limit);
        let queued = Instant::now();
        let Some((matched, permit)) = self.judging.prepare(move || sent.open(opener)).await else {
            self.refuse_unavailable(session, ctx, spec, &resolved, queued.elapsed())
                .await?;
            return Ok(Err(true));
        };
        ctx.rewrapped = matched.as_ref().and_then(takeover::Matched::rewrapped);
        let mut prepared = takeover::Prepared::plain(resolved);
        prepared.permit = Some(permit);
        if !judged {
            if ctx.rewrapped.is_some() {
                ctx.unjudged_keys = matched.as_ref().map(takeover::Matched::not_judged);
            }
            return Ok(Ok(prepared));
        }
        if let Some(trace) = matched.as_ref().and_then(takeover::Matched::failure) {
            let read = (body.len(), over_limit);
            let answered = self
                .refuse_sealed(session, ctx, site, prepared.resolved, trace, read)
                .await?;
            return Ok(Err(answered));
        }
        if let Some(takeover::Matched::Opened(sealed)) = matched {
            // The interface name is read from what the recipe opened.
            let header = session.req_header();
            if let Some(opened) = sealed.opened_request(header, body) {
                prepared.resolved = resolve_message(
                    spec,
                    header,
                    opened.query.as_deref(),
                    opened.content_type.as_deref(),
                    Some(&opened.body),
                );
            }
            prepared.sealed = Some(sealed);
            *bypass = bypassed(spec, session, &prepared.resolved);
        }
        Ok(Ok(prepared))
    }

    /// The optional request inspector's verdict, over what the judge reads.
    fn inspect(
        &self,
        facts: &OwnedFacts,
        header: &RequestHeader,
        (body, over_limit): (&Bytes, bool),
        sealed: Option<&takeover::Sealed>,
    ) -> Option<SafetyVerdict> {
        let inspect = self.inspector.as_ref()?;
        if !self.judging.judge.request_inspection_enabled() {
            return None;
        }
        Some(if over_limit {
            SafetyVerdict::Unknown
        } else if let Some(sealed) = sealed {
            sealed.inspect(facts, header, inspect.as_ref())
        } else {
            inspect(&facts.request_id, header, body)
        })
    }

    /// Marks a response the request's recipe opens, and keeps the headers it is opened with.
    /// It is copied whatever type it declares: a page is read as one, and the parts of a page
    /// hold no business rows.
    fn mark_sealed(
        &self,
        site: &EdgeSite,
        ctx: &mut RequestContext,
        response: &mut ResponseHeader,
        content_type: Option<&str>,
        unread: Option<Skip>,
    ) -> Result<bool> {
        let open = ctx
            .sealed
            .as_ref()
            .is_some_and(|sealed| sealed.opens_response())
            && unread.is_none()
            && (200..300).contains(&ctx.status)
            && content_type.is_none_or(|mime| {
                let media = media_kind(mime);
                !media.starts_with("text/html") && !page_resource(&media)
            });
        if open {
            let tag = self.judging.judge.site_tag(site.spec().name());
            response.insert_header(format!("x-{tag}"), "+")?;
            ctx.sealed_headers = Some(takeover::headers(&response.headers));
        }
        Ok(open)
    }

    /// A request a recipe is for, that does not open: nothing is judged and no model is asked.
    /// An enforcing site answers as for any refusal; an observing one forwards it as it came
    /// and learns nothing from the answer. Returns whether the request was answered here.
    async fn refuse_sealed(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        site: &EdgeSite,
        resolved: Resolved,
        trace: TraceTakeover,
        (read, over_limit): (usize, bool),
    ) -> Result<bool> {
        let spec = site.spec();
        let mut record = self.refusal(
            session,
            ctx,
            Some(spec),
            DecisionPath::BodyNotInspectable,
            403,
            Some(&resolved),
        );
        record.session =
            self.judging
                .judge
                .session_label(spec, ctx.credential.as_deref(), now_ms());
        record.trace.takeover = Some(TraceTakeover {
            rewrapped: spec.mode() != Mode::Enforce && ctx.rewrapped.is_some(),
            ..trace
        });
        // An application may put its ciphertext in the query, and none of it is recorded.
        record.query = None;
        record.trace.body_over_limit = over_limit;
        record.trace.body_bytes = read as u64;
        ctx.resolved = Some(resolved);
        ctx.origin.eligible = false;
        if spec.mode() == Mode::Enforce {
            ctx.record = Some(record);
            refuse(session, 403, &ctx.request_id, "forbidden").await?;
            return Ok(true);
        }
        record.outcome = Outcome::WouldBlock;
        record.status = None;
        record.trace.refused = None;
        record.trace.response = None;
        ctx.forwarded = over_limit.then_some(0);
        ctx.learning.skip = true;
        ctx.record = Some(record);
        Ok(false)
    }

    /// A site that asked for it refuses what it cannot judge whole, as the gateway once did for
    /// every site: before any Jev call, whatever the mode, and nothing is cached or learned.
    async fn refuse_over_limit(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        spec: &SiteSpec,
        resolved: Resolved,
        read: usize,
    ) -> Result<()> {
        let mut record = self.refusal(
            session,
            ctx,
            Some(spec),
            DecisionPath::BodyNotInspectable,
            413,
            Some(&resolved),
        );
        record.trace.body_over_limit = true;
        record.trace.body_bytes = read as u64;
        ctx.resolved = Some(resolved);
        ctx.record = Some(record);
        refuse(session, 413, &ctx.request_id, "body_too_large").await
    }

    /// Adds what a judged request earned to the attacker scores and writes it to the row.
    fn score(
        &self,
        session: &Session,
        spec: &SiteSpec,
        inspected_attack: bool,
        record: &mut DecisionRecord,
    ) {
        let header = session.req_header();
        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let text = |name| header_text(&header.headers, name);
        let host = request_host(header).unwrap_or_default();
        self.risk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .score(
                record,
                spec.policy_scope(),
                Fetch {
                    site: text("sec-fetch-site"),
                    dest: text("sec-fetch-dest"),
                    origin: text("origin"),
                    accept: text("accept"),
                    host: &host,
                    tls,
                },
                inspected_attack,
                now_ms(),
            );
    }

    /// The row of a request refused before judging (docs/07 section 7.4.1): no
    /// site owns its host, its body cannot be inspected, or the judge cannot admit it.
    /// Only an unread body in business mode receives a deferred analysis.
    fn refusal(
        &self,
        session: &Session,
        ctx: &RequestContext,
        site: Option<&SiteSpec>,
        decision_path: DecisionPath,
        status: u16,
        route: Option<&Resolved>,
    ) -> DecisionRecord {
        let header = session.req_header();
        let names = request_header_names(header);
        // The row still redacts the session credential from the path and the query.
        let credential = site.and_then(|site| request_credential::<J>(site, header));
        let overrides = method_overrides(&header.headers);
        let facts = RequestFacts {
            request_id: &ctx.request_id,
            method: header.method.as_str(),
            path: site.map_or(header.uri.path(), |site| judged_path(site, header)),
            query: header.uri.query(),
            content_type: header_text(&header.headers, "content-type"),
            body: &[],
            credential: credential.as_deref(),
            client: &ctx.client,
            now_ms: now_ms(),
            route,
            request_headers: &names,
            headers: &[],
            method_overrides: &overrides,
            // The 413 refusal alone is of a body that was not read.
            body_over_limit: decision_path == DecisionPath::BodyNotInspectable && status == 413,
        };
        let mut record = refused_row(site, &facts, decision_path, status);
        record.site_version = ctx.site.as_ref().map(|site| site.version());
        if facts.body_over_limit
            && let Some(spec) = site
            && let Some(job) = self.judging.judge.defer_unread(spec, &facts, &mut record)
        {
            let _ = self.judging.analyze(job, &mut record, &self.sink);
        }
        record.edge.clone_from(&self.edge);
        record.host.clone_from(&ctx.host);
        record
    }

    /// Only a judged, successful entry can start a visitor. A business login
    /// ends its anonymous context and keeps the origin's Set-Cookie intact.
    fn visitor_response(
        &self,
        site: &EdgeSite,
        ctx: &mut RequestContext,
        method: &http::Method,
        response: &mut ResponseHeader,
        tls: bool,
    ) -> Result<()> {
        let Some(record) = ctx.record.as_mut() else {
            return Ok(());
        };
        if !visitor::enabled(site.spec().session())
            || record.outcome != Outcome::Allowed
            || !(200..400).contains(&ctx.status)
        {
            return Ok(());
        }
        if ctx.issued.is_some()
            || (ctx.learning.password && !ctx.visit.flow)
            || (ctx.credential.is_some() && !ctx.bypass)
        {
            ctx.visit.collect = false;
            if let Some(visitor) = ctx.visit.visitor.take() {
                self.judging
                    .judge
                    .forget_visitor(site.spec().name(), visitor);
                visitor::set(response, tls, None)?;
            }
        } else if ctx.visit.visitor.is_none()
            && ctx.credential.is_none()
            && !ctx.bypass
            && (!site.spec().strict_entries() || method == http::Method::GET)
            && ctx
                .resolved
                .as_ref()
                .and_then(Resolved::entry_path)
                .and_then(|path| site.spec().matching_method_entry(method.as_str(), path))
                .is_some()
            && ctx.status < 300
        {
            let (visitor, cookie) = self.judging.judge.issue_visitor(
                site.spec().name(),
                site.visitor_generation(),
                &ctx.request_id,
            );
            visitor::set(response, tls, Some(&cookie))?;
            ctx.visit.visitor = Some(ctx.origin.bind(visitor));
            record.trace.visitor = Some(visitor.label());
        }
        Ok(())
    }

    fn flow_response(
        &self,
        site: &EdgeSite,
        ctx: &mut RequestContext,
        request: &RequestHeader,
        response: &ResponseHeader,
    ) {
        let root = ctx.status == 201
            && ctx
                .record
                .as_ref()
                .and_then(|r| r.trace.action.as_ref())
                .and_then(|a| a.flow.as_ref())
                .is_some_and(|f| f.stage == "create" && f.reason == "pending");
        let list = ctx.status == 200
            && request.method == http::Method::GET
            && site.spec().visitor_actions().is_some_and(|cfg| {
                cfg.rules
                    .iter()
                    .filter_map(|r| r.continuation.as_ref()?.selection.as_ref())
                    .any(|s| s.list == request.uri.path())
            });
        ctx.visit.flow = (list || root)
            && ctx.origin.eligible
            && ctx.visit.visitor.is_some()
            && ctx.issued.is_none()
            && ctx.credential.is_none()
            && ctx
                .record
                .as_ref()
                .is_some_and(|r| r.outcome == Outcome::Allowed && !r.trace.partly_judged)
            && header_text(&response.headers, "content-type")
                .is_some_and(|mime| visitor::utf8_media(mime, "application/json"))
            && visitor_document(
                &response.headers,
                header_text(&response.headers, "content-length").and_then(|s| s.parse().ok()),
                65536,
            );
        if root
            && ctx.visit.flow
            && ctx.learning.password
            && let Some(visitor) = ctx.visit.visitor
            && ctx
                .record
                .as_ref()
                .and_then(|r| r.trace.action.as_ref())
                .and_then(|a| a.flow.as_ref())
                .is_some_and(|f| f.mode == xshield_core::context::ActionMode::Preview)
        {
            self.judging
                .judge
                .retire_for_preview(site.spec().name(), visitor, now_ms());
        }
    }

    /// Hands the finished response to the judge's learner (docs/01 section 1.4
    /// step 8), once per request. The summary reaches the row in `logging`.
    fn observe(&self, session: &Session, ctx: &mut RequestContext) {
        if ctx.learned.is_some() {
            return;
        }
        let Some(site) = ctx.site.clone() else {
            return;
        };
        let capture = ctx.capture.take();
        let overflow = capture.as_ref().is_some_and(|capture| capture.overflow);
        ctx.visit.collect = ctx.visit.collect && capture.as_ref().is_some_and(Capture::complete);
        let file = ctx
            .learning
            .file
            .filter(|_| capture.as_ref().is_some_and(Capture::complete));
        let body = match capture {
            Some(capture) if !capture.overflow => capture.bytes,
            _ => Vec::new(),
        };
        let unread = ctx.unread.or(overflow.then_some(Skip::TooLarge));
        let would_block = ctx
            .record
            .as_ref()
            .is_some_and(|record| record.outcome == Outcome::WouldBlock);
        let sealed = ctx
            .sealed_headers
            .take()
            .zip(ctx.sealed.take())
            .map(|(headers, sealed)| sealed.answered(headers));
        let request = session.req_header();
        let path = judged_path(site.spec(), request).to_owned();
        ctx.learned = Some(self.judging.observe(
            site,
            OwnedObservation {
                _admission: ctx.admission.take(),
                bound: ctx.learning.bound,
                visit: ctx.visit,
                request_id: ctx.request_id.clone(),
                credential: ctx.credential.clone(),
                client: ctx.client.clone(),
                issued_credential: ctx.issued.clone(),
                location: ctx.location.take(),
                method: request.method.as_str().to_owned(),
                path,
                query: request.uri.query().map(str::to_owned),
                file,
                status: ctx.status,
                route: ctx.resolved.clone(),
                content_type: ctx.content_type.clone(),
                body,
                unread,
                would_block,
                now_ms: now_ms(),
                sent: ctx.sent.clone(),
                typed: ctx.typed.clone(),
                echo: ctx.echo.clone(),
                skip_learning: ctx.learning.skip,
                password: ctx.learning.password,
                delivery: ctx.delivery,
                sealed,
            },
        ));
    }
}

#[async_trait]
impl<J: JevPort + 'static> ProxyHttp for EdgeProxy<J> {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext {
            page: None,
            hook: "missing",
            request_id: format!("req_{}", uuid::Uuid::now_v7().simple()),
            started: Instant::now(),
            site: None,
            host: String::new(),
            credential: None,
            visit: visitor::Visit::default(),
            origin: visitor::Origin::default(),
            client: String::new(),
            record: None,
            observation_audit: None,
            origin_started: None,
            origin_ms: None,
            capture: None,
            unread: None,
            content_type: None,
            delivery: Delivery::Answer,
            issued: None,
            location: None,
            status: 0,
            authorization_cancelled: false,
            response_slot: None,
            admission: None,
            sent: Vec::new(),
            typed: Vec::new(),
            echo: Vec::new(),
            learning: Learning::default(),
            resolved: None,
            bypass: false,
            sealed: None,
            sealed_headers: None,
            continued: false,
            forwarded: None,
            rewrapped: None,
            unjudged_keys: None,
            learned: None,
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        ctx.client = session
            .client_addr()
            .and_then(|address| address.as_inet())
            .map_or_else(String::new, |address| address.ip().to_string());
        let host = request_host(session.req_header());
        ctx.host = host.as_deref().map(host_label).unwrap_or_default();
        let site = host.as_deref().and_then(|host| self.sites.find(host));
        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        (ctx.page, ctx.hook) = self.reports.take_page(
            session.req_header_mut(),
            site.as_deref(),
            tls,
            &ctx.request_id,
            ctx.started,
        );
        let report = Report::take(
            session.req_header_mut(),
            site.as_deref().map(EdgeSite::spec),
        );
        let Some(site) = site else {
            let record = self.refusal(session, ctx, None, DecisionPath::UnknownSite, 404, None);
            ctx.record = Some(record);
            refuse(session, 404, &ctx.request_id, "unknown_site").await?;
            return Ok(true);
        };
        ctx.site = Some(Arc::clone(&site));
        let spec = site.spec();
        ctx.origin = visitor::Origin::read(
            session.req_header(),
            host.as_deref().unwrap_or_default(),
            tls,
            spec.visitor_actions().is_some_and(|actions| {
                actions.rules.iter().any(|rule| {
                    rule.target() == session.req_header().uri.path()
                        || rule
                            .continuation
                            .as_ref()
                            .is_some_and(|next| next.target() == session.req_header().uri.path())
                })
            }),
        );
        if session.req_header().method == http::Method::GET {
            ctx.origin.eligible &= session.as_downstream_mut().is_body_empty();
            if ctx.origin.eligible
                && session.req_header().uri.path() == diagnostics::SCRIPT
                && diagnostics::enabled(spec)
            {
                diagnostics::serve(session, &ctx.request_id).await?;
                return Ok(true);
            }
        }
        let visitor_cookie = visitor::from_request(session, spec.session())?;

        if self
            .evaluate(session, ctx, &site, visitor_cookie, report)
            .await?
        {
            return Ok(true);
        }
        // Match the resolved path before redaction. Only a route with response
        // restrictions needs a different transport from Pingora's proxy loop.
        if let Some(policy) = spec.authorization()
            && let Some(route) = &ctx.resolved
            && let Some(rule) =
                policy.find(session.req_header().method.as_str(), route.logical_path())
            && !rule.deny_response_fields.is_empty()
        {
            self.forward_protected(session, ctx, spec.mode(), rule)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let site = ctx
            .site
            .as_ref()
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "request without a site"))?;
        let (host, port) = site.address();
        let address = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| Error::because(ErrorType::ConnectNoRoute, "origin lookup", error))?
            .next()
            .ok_or_else(|| Error::explain(ErrorType::ConnectNoRoute, "origin has no address"))?;
        let mut peer = Box::new(HttpPeer::new(address, site.tls(), host.to_owned()));
        peer.options.connection_timeout = Some(ORIGIN_CONNECT_TIMEOUT);
        peer.options.read_timeout = Some(ORIGIN_READ_TIMEOUT);
        peer.group_key = self.bound.group(site.spec().name(), session);
        Ok(peer)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // DNS resolution, connection setup and retries can span a reload or a visitor change.
        let action = ctx
            .record
            .as_ref()
            .and_then(|r| r.trace.action.as_ref())
            .is_some_and(|a| a.mode == xshield_core::context::ActionMode::Active);
        let authorization = ctx
            .record
            .as_ref()
            .is_some_and(|r| r.trace.authorization.is_some());
        let business = ctx.record.as_ref().is_some_and(|r| {
            r.trace
                .business_ai
                .as_ref()
                .is_some_and(|a| a.mode != "static")
        });
        if action || authorization || business {
            let site = ctx.site.clone().ok_or_else(|| {
                Error::explain(ErrorType::InternalError, "request without a site")
            })?;
            self.judging
                .learned_pending_responses(site.spec().name())
                .await
                .ok_or_else(|| Error::explain(ErrorType::InternalError, "learning stopped"))?;
            if self.stale_action(session.req_header(), ctx) {
                return Err(Box::new(status_error(401, "visitor site version changed")));
            }
            if business {
                self.recheck_operation(session.req_header(), &site, ctx)?;
            }
            if let Some(record) = ctx.record.as_mut() {
                if (action || business)
                    && !self.judging.judge.recheck_forwarding(
                        site.spec(),
                        ctx.visit.visitor,
                        record,
                        now_ms(),
                    )
                {
                    return Err(Box::new(status_error(401, "visitor evidence expired")));
                }
                if authorization {
                    self.recheck_authorization(
                        session.req_header(),
                        &site,
                        record,
                        ctx.credential.as_deref(),
                    )?;
                    ctx.learning.skip |= record.outcome == Outcome::WouldBlock;
                }
            }
        }
        ctx.origin_started = Some(Instant::now());
        for name in ADDRESS_OVERRIDE_HEADERS {
            upstream.remove_header(name);
        }
        // A declared script or stylesheet can name further dependencies even
        // if the file itself has an explicit bypass.
        let unread = ctx.learning.file == Some(FileRead::Unread);
        if ctx.learning.file.is_none() && !ctx.bypass || ctx.visit.collect || unread {
            upstream.remove_header("Accept-Encoding");
        }
        if ctx.visit.collect || unread || business {
            // "Not modified" cannot seed a new visitor's import graph, and does
            // not show a new login which records its page lists.
            upstream.remove_header("If-None-Match");
            upstream.remove_header("If-Modified-Since");
        }
        if !ctx.client.is_empty() {
            let forwarded = match header_text(&upstream.headers, "x-forwarded-for") {
                Some(chain) => format!("{chain}, {}", ctx.client),
                None => ctx.client.clone(),
            };
            upstream.insert_header("X-Forwarded-For", forwarded)?;
        }
        upstream.insert_header("X-Xshield-Request-Id", &ctx.request_id)?;
        // The edge has answered `100 Continue`: the origin must not send a second one.
        if ctx.continued {
            upstream.remove_header("Expect");
        }
        if let Some(rewrapped) = &ctx.rewrapped {
            rewrapped.apply(upstream)?;
        }
        Ok(())
    }

    /// Counts the bytes of a body that was over the read limit, to record how much passed unjudged.
    /// That body is never touched. One that was read whole and holds a key wrapped for the gateway
    /// is replaced by the one that holds it wrapped for the origin, at its end; this runs again on
    /// a retry.
    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(replaced) = ctx.rewrapped.as_ref().and_then(|r| r.body()) {
            *body = Some(if end_of_stream {
                replaced.clone()
            } else {
                Bytes::new()
            });
            return Ok(());
        }
        if let (Some(total), Some(chunk)) = (ctx.forwarded.as_mut(), body.as_ref()) {
            *total = total.saturating_add(chunk.len() as u64);
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        response.insert_header("X-Xshield-Request-Id", &ctx.request_id)?;
        if ctx.origin_ms.is_none() || (100..200).contains(&ctx.status) {
            ctx.origin_ms = ctx.origin_started.map(millis_since);
        }
        let Some(site) = ctx.site.as_ref() else {
            return Ok(());
        };
        self.bound.learn(site.spec().name(), response);
        ctx.status = response.status.as_u16();
        if response.status.is_informational()
            && response.status != http::StatusCode::SWITCHING_PROTOCOLS
        {
            return Ok(());
        }
        // An observed authorization refusal must not issue a visitor, publish a
        // successor or capture a second copy of an uninspectable response.
        if ctx.record.as_ref().is_some_and(|record| {
            record.trace.authorization.is_some() && record.outcome == Outcome::WouldBlock
        }) {
            ctx.visit.collect = false;
            ctx.visit.flow = false;
            return Ok(());
        }
        ctx.issued = issued_credential(site.spec(), response);
        // An empty credential header can explicitly end a session. Even a
        // successful record receipt must never override that signal.
        if site.spec().business_ai().is_some()
            && response.headers.contains_key(match site.spec().session() {
                SessionCredential::Header(name) => name.as_str(),
                SessionCredential::Cookie(_) => "set-cookie",
            })
            && ctx
                .resolved
                .as_ref()
                .is_some_and(|route| xshield_judge::engine::is_logout_path(route.logical_path()))
        {
            ctx.learning.skip = true;
        }
        let site = Arc::clone(site);
        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        self.flow_response(&site, ctx, session.req_header(), response);
        self.visitor_response(&site, ctx, &session.req_header().method, response, tls)?;
        let content_type = header_text(&response.headers, "content-type").map(str::to_owned);
        ctx.delivery = delivery(&response.headers);
        let sized = header_text(&response.headers, "content-length")
            .and_then(|value| value.trim().parse::<usize>().ok());
        let request = session.req_header();
        let asset = ctx.visit.visitor.is_some_and(Visitor::asset);
        let limit = if ctx.visit.collect && asset {
            2 * RESPONSE_PARSE_MAX
        } else {
            RESPONSE_PARSE_MAX
        };
        let unread = skip_reason(ctx.bypass, &request.method, &response.headers, sized, limit);
        self.note_redirect(&site, ctx.hook, request, response);
        let readable = unread.is_none()
            && observable(site.spec(), request.uri.path(), content_type.as_deref())
            && (200..300).contains(&ctx.status);
        ctx.visit.collect &= ctx.status == 200
            && ctx.visit.visitor.is_some()
            && visitor_document(&response.headers, sized, limit)
            && content_type.as_deref().is_some_and(|mime| {
                if asset {
                    names_parts(mime)
                } else {
                    visitor::utf8_media(mime, "text/html")
                }
            });
        if ctx.visit.collect && asset {
            visitor::private_cache(response)?;
        }
        let parts = ctx.file_response(request, response, sized)?;
        let limit = if parts { 2 * RESPONSE_PARSE_MAX } else { limit };
        let hold = parts || ctx.holds(site.spec(), content_type.as_deref().filter(|_| readable));
        let open = self.mark_sealed(&site, ctx, response, content_type.as_deref(), unread)?;
        if readable || ctx.visit.collect || parts || open {
            let rewrite = ctx
                .rewrite(site.spec(), request, response, readable, asset, sized)
                .map(|rewrite| self.configured(&site, rewrite));
            if rewrite.is_some() {
                Rewrite::prepare(response, request.version)?;
            }
            ctx.capture = Some(Capture::new(limit, sized, hold, rewrite));
        }
        // A response with no body may never reach the body filter, so it is
        // observed here, before its header is written: the client's next request
        // must already see what this response taught (docs/01 section 1.4 step 8).
        let bodiless = request.method == http::Method::HEAD
            || matches!(ctx.status, 204 | 304)
            || sized == Some(0);
        (ctx.unread, ctx.content_type) = (unread, content_type);
        ctx.location = header_text(&response.headers, "location").map(str::to_owned);
        if bodiless {
            self.observe(session, ctx);
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(capture) = ctx.capture.as_mut() {
            capture.push(body);
            // Visitor evidence wants the whole page; only the page script does not.
            let late = !ctx.visit.flow && !ctx.visit.collect && capture.late();
            if (end_of_stream || late) && capture.hold && !capture.overflow {
                capture.hold = false;
                if ctx.visit.flow
                    && capture.complete()
                    && std::str::from_utf8(&capture.bytes).is_ok()
                    && let (Some(site), Some(visitor), Some(record)) =
                        (&ctx.site, ctx.visit.visitor, ctx.record.as_mut())
                {
                    self.judging.judge.publish_flow(
                        site.spec(),
                        visitor,
                        record,
                        &capture.bytes,
                        now_ms(),
                    );
                }
                // Keep the original bytes in capture for the ordered learner.
                *body = if let Some(rewrite) = capture.rewrite.take()
                    && capture.complete()
                    && let Some(record) = ctx.record.as_ref()
                    && let Some(html) = rewrite.render(&capture.bytes, &ctx.request_id)
                {
                    if ctx.visit.collect {
                        self.reports.register(record, &ctx.origin.authority);
                    }
                    if rewrite.is_business()
                        && let Some(site) = &ctx.site
                    {
                        self.reports
                            .register_business(record, &ctx.origin.authority, site.spec());
                    }
                    Some(html)
                } else {
                    Some(Bytes::copy_from_slice(&capture.bytes))
                };
            }
        }
        if end_of_stream {
            self.observe(session, ctx);
        }
        Ok(None)
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        // Only a completed, allowed response can consume the reservation by learning.
        if ctx.learned.is_none()
            || ctx
                .record
                .as_ref()
                .is_some_and(|r| matches!(r.outcome, Outcome::WouldBlock | Outcome::Unjudged))
        {
            self.cancel_authorization(ctx);
            if let Some(site) = &ctx.site {
                self.judging.judge.cancel_business(
                    site.spec(),
                    ctx.learning.bound,
                    &ctx.request_id,
                    now_ms(),
                );
            }
        }
        // Interrupted 200s still invalidate a previously confirmed release.
        if ctx.learned.is_none()
            && ctx.status == 200
            && ctx.visit.visitor.is_some()
            && ctx
                .site
                .as_ref()
                .is_some_and(|site| site.spec().visitor_actions().is_some())
            && session.req_header().method == http::Method::GET
        {
            ctx.capture = None;
            ctx.learning.skip = true;
            self.observe(session, ctx);
        }
        let Some(mut record) = ctx.record.take() else {
            return;
        };
        if let Some(learned) = ctx.learned.take()
            && let Ok(summary) = learned.await
        {
            record.trace.response = Some(summary);
        }
        record.status = session
            .response_written()
            .map(|response| response.status.as_u16());
        if let Some(total) = ctx.forwarded {
            record.trace.body_bytes = record.trace.body_bytes.max(total);
        }
        record.trace.timing.total_ms = Some(millis_since(ctx.started));
        record.trace.timing.origin_ms = ctx.origin_ms;
        record.trace.upstream_error = error.map(|error| upstream_error_label(error).to_owned());
        // Last, once every part of the trace is set, so the row that is written
        // is the trimmed one (docs/07 section 7.4.4).
        if let Some(flow) = record
            .trace
            .action
            .as_mut()
            .and_then(|action| action.flow.as_mut())
        {
            if flow.stage == "create" && flow.reason == "pending" {
                flow.reason = "unavailable".into();
                if ctx.visit.flow
                    && ctx.learning.password
                    && let (Some(site), Some(visitor)) = (&ctx.site, ctx.visit.visitor)
                {
                    self.judging
                        .judge
                        .forget_visitor(site.spec().name(), visitor);
                }
            } else if flow.stage == "successor"
                && flow.reason == "matched"
                && flow.mode == xshield_core::context::ActionMode::Active
                && error.is_some()
            {
                flow.reason = if ctx.origin_started.is_some() {
                    "unknown"
                } else {
                    "closed"
                }
                .into();
            }
        }
        record.trace.fit();
        self.sink.send(record);
        if let Some(gate) = ctx.observation_audit.take() {
            gate.release(&self.sink);
        }
    }

    /// Writes the answer to a failed forward. Pingora's default answer carries no
    /// request id, so the client could not match its error to the row; this one
    /// does. The codes follow Pingora's defaults, with timeouts answered as 504.
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match (error.esource(), error.etype()) {
            (_, ErrorType::HTTPStatus(code)) => *code,
            (
                ErrorSource::Upstream,
                ErrorType::ConnectTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout,
            ) => 504,
            (ErrorSource::Upstream, _) => 502,
            (
                ErrorSource::Downstream,
                ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed,
            ) => 0,
            (ErrorSource::Downstream, _) => 400,
            (ErrorSource::Internal | ErrorSource::Unset, _) => 500,
        };
        if code > 0
            && session
                .response_written()
                .is_none_or(|r| r.status.is_informational())
        {
            let reason = match code {
                400 => "bad_request",
                401 => "unauthenticated",
                403 => "forbidden",
                408 => "request_timeout",
                500 => "internal_error",
                502 => "bad_gateway",
                503 => "busy",
                504 => "gateway_timeout",
                _ => "error",
            };
            // The client may already be gone; the row is written either way.
            let _ = refuse(session, code, &ctx.request_id, reason).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Bytes, Capture, declared_body_framing};
    use std::time::Duration;

    #[test]
    fn an_unknown_length_page_releases_held_bytes_once_on_overflow() {
        let mut capture = Capture::new(5, None, true, None);
        let mut output = Vec::new();
        for part in ["first", "second", "third"] {
            let mut body = Some(Bytes::from_static(part.as_bytes()));
            capture.push(&mut body);
            if let Some(bytes) = body {
                output.extend_from_slice(&bytes);
            }
        }
        assert_eq!(output, b"firstsecondthird");
        assert!(capture.overflow && capture.bytes.is_empty());
    }

    /// `late()` is what lets an indefinitely open, unsized push channel (an
    /// old system's favorite) stop being held after a while instead of
    /// leaving the page unrendered forever; a sized body is never late,
    /// since its own declared length already says when it is done.
    #[test]
    fn only_an_unsized_body_can_be_late_and_only_once_its_window_has_passed() {
        let mut unsized_body = Capture::new(1024, None, true, None);
        unsized_body.window = Duration::from_millis(1);
        assert!(!unsized_body.late());
        std::thread::sleep(Duration::from_millis(5));
        assert!(unsized_body.late());

        let mut sized_body = Capture::new(1024, Some(13), true, None);
        sized_body.window = Duration::from_millis(1);
        std::thread::sleep(Duration::from_millis(5));
        assert!(!sized_body.late());
    }

    /// `push()` itself only ever gives up on the byte limit; the time budget
    /// is read through `late()` by whoever decides a held body should be
    /// released before it finishes (`response_body_filter`, not `push()`
    /// itself, since only that caller knows whether this capture is the
    /// page script's or something that needs the whole page, like visitor
    /// evidence).
    #[test]
    fn push_keeps_holding_an_unsized_body_past_its_window_on_its_own() {
        let mut capture = Capture::new(1024, None, true, None);
        capture.window = Duration::from_millis(1);
        let mut first = Some(Bytes::from_static(b"<html>"));
        capture.push(&mut first);
        assert_eq!(first, None);
        std::thread::sleep(Duration::from_millis(5));
        let mut second = Some(Bytes::from_static(b"<body>still open"));
        capture.push(&mut second);
        assert_eq!(second, None);
        assert!(capture.late() && capture.hold && !capture.overflow);
        assert_eq!(capture.bytes, b"<html><body>still open");
    }

    /// A GBK or GB2312 page is not valid UTF-8, but it is still a complete
    /// capture: the page script scans it byte by byte without decoding it.
    #[test]
    fn a_complete_capture_need_not_be_valid_utf8() {
        let mut capture = Capture::new(1024, Some(4), true, None);
        let mut body = Some(Bytes::from_static(&[b'<', 0xD5, 0xC5, b'>']));
        capture.push(&mut body);
        assert!(capture.complete());
    }

    fn framing(content_lengths: &[&str], chunked: bool) -> (Option<usize>, bool) {
        let mut headers = http::HeaderMap::new();
        for value in content_lengths {
            headers.append(
                "content-length",
                http::HeaderValue::from_str(value).expect("a header value"),
            );
        }
        if chunked {
            headers.insert(
                "transfer-encoding",
                http::HeaderValue::from_static("chunked"),
            );
        }
        declared_body_framing(&headers)
    }

    #[test]
    fn a_declared_length_is_trusted_only_when_every_line_agrees() {
        assert_eq!(framing(&["5"], false), (Some(5), false));
        assert_eq!(framing(&["5", "5"], false), (Some(5), false));
        assert_eq!(framing(&["5, 5"], false), (None, false));
        assert_eq!(framing(&["5", "6"], false), (None, false));
        assert_eq!(framing(&["x"], false), (None, false));
        assert_eq!(framing(&[], false), (None, false));
    }

    #[test]
    fn transfer_encoding_is_reported_with_the_length() {
        assert_eq!(framing(&["5"], true), (Some(5), true));
        assert_eq!(framing(&[], true), (None, true));
    }
}
