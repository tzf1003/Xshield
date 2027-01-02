//! Whole-response authorization. Pingora's ordinary body filter runs after the
//! header is committed, so these exchanges own their upstream until inspection.

use std::sync::LazyLock;

use http::{Method, StatusCode, Version};
use pingora::connectors::http::v1::Connector;
use pingora::protocols::http::authority::validate_request_authority;
use pingora::protocols::http::v1::client::HttpSession;
use xshield_core::context::authorization::Rule;
use xshield_core::context::{ObservationSummary, Observed, Skip};
use xshield_judge::engine::is_logout_path;

use super::{
    Bytes, DecisionPath, DecisionRecord, EdgeProxy, EdgeSite, Error, ErrorSource, ErrorType,
    JevPort, Mode, ORIGIN_READ_TIMEOUT, Outcome, ProxyHttp, RESPONSE_PARSE_MAX, RequestContext,
    RequestHeader, ResponseHeader, Result, Semaphore, Session, header_text, is_json_media,
    issued_credential, media_kind, millis_since, now_ms, refuse, status_error, visitor,
};

// Shared by every site and worker. Reserve before dispatch so that a busy
// enforcing edge can refuse a write before the origin acts on it.
static BUFFERS: Semaphore = Semaphore::const_new(32);
static ORIGINS: LazyLock<Connector> = LazyLock::new(|| Connector::new(None));

/// Both authorization phases decide according to the same site mode.
fn deny(record: &mut DecisionRecord, mode: Mode, reason: &str) -> bool {
    // The response is independent evidence. Keep the first refusal as the
    // primary reason when an observing site already rejected the request.
    if record.outcome != Outcome::WouldBlock {
        record.decision_path = DecisionPath::AuthorizationDenied;
        if let Some(auth) = record.trace.authorization.as_mut() {
            reason.clone_into(&mut auth.reason);
        }
    }
    record.outcome = match mode {
        Mode::Enforce => {
            record.trace.refused = Some("forbidden".into());
            Outcome::Blocked
        }
        Mode::Observe => Outcome::WouldBlock,
    };
    mode == Mode::Enforce
}

fn deny_before_dispatch(record: &mut DecisionRecord, mode: Mode, reason: &str) -> bool {
    if !deny(record, mode, reason) {
        return false;
    }
    let mut summary = ObservationSummary::new(None, 0, Observed::Skipped);
    summary.skip = Some(Skip::NotForwarded);
    record.trace.response = Some(summary);
    true
}

fn reserve_response(ctx: &mut RequestContext, mode: Mode, buffers: &'static Semaphore) -> bool {
    ctx.response_slot = buffers.try_acquire().ok();
    if ctx.response_slot.is_some() || mode == Mode::Observe {
        return true;
    }
    if let Some(record) = ctx.record.as_mut() {
        deny_before_dispatch(record, mode, "capacity");
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inspection {
    Allowed,
    Denied,
    Uninspectable,
}

impl Inspection {
    /// The fields a rule forbids cannot be looked for inside a response the application
    /// encrypted, and their absence from its wrapping proves nothing.
    fn unless_sealed(self, ctx: &RequestContext) -> Self {
        if ctx.sealed.as_ref().is_some_and(|s| s.opens_response()) {
            Self::Uninspectable
        } else {
            self
        }
    }

    /// This result is written only after dispatch. A request-side refusal has
    /// no response result, even when both refusals have the same client status.
    fn record(self, ctx: &mut RequestContext, mode: Mode) -> bool {
        ctx.learning.skip |= self != Self::Allowed;
        if let Some(record) = ctx.record.as_mut() {
            if let Some(auth) = record.trace.authorization.as_mut() {
                auth.response = Some(
                    match self {
                        Self::Allowed => "allowed",
                        Self::Denied => "denied",
                        Self::Uninspectable => "uninspectable",
                    }
                    .to_owned(),
                );
            }
            let reason = match self {
                Self::Allowed => return false,
                Self::Denied => "response_denied",
                Self::Uninspectable => "response_uninspectable",
            };
            return deny(record, mode, reason);
        }
        self != Self::Allowed && mode == Mode::Enforce
    }
}

/// Pingora's HTTP/1 request normalization is private to its proxy loop. Here
/// the same HTTP/1 peer also serves HTTP/2 clients, whose Host may be implicit.
fn upstream_request(request: &RequestHeader, has_body: bool) -> Result<RequestHeader> {
    let mut upstream = request.clone();
    upstream.set_version(Version::HTTP_11);
    if request.version == Version::HTTP_2
        && let Some(authority) = request.uri.authority()
    {
        upstream.insert_header("Host", authority.as_str())?;
    }
    for (index, token) in request
        .headers
        .get_all("connection")
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|t| !t.is_empty())
        .enumerate()
    {
        let name = http::HeaderName::from_bytes(token)
            .map_err(|_| Box::new(status_error(400, "invalid Connection option")))?;
        if index >= 9
            || matches!(
                name.as_str(),
                "host" | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"
            )
        {
            return Err(Box::new(status_error(400, "invalid Connection option")));
        }
        upstream.remove_header(&name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "http2-settings",
    ] {
        upstream.remove_header(name);
    }
    if has_body && !upstream.headers.contains_key("content-length") {
        upstream.insert_header("Transfer-Encoding", "chunked")?;
    }
    validate_request_authority(&upstream).map_err(Error::into_down)?;
    Ok(upstream)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
}

/// Only an explicit message boundary proves completeness. A clean EOF on a
/// close-delimited connection cannot distinguish a complete document from a cut.
fn framing(header: &ResponseHeader, raw: &[u8]) -> Option<Framing> {
    let headers = &header.headers;
    let mime = header_text(headers, "content-type")?;
    let kind = media_kind(mime);
    if matches!(header.status.as_u16(), 204 | 205 | 206 | 304)
        || headers.contains_key("content-encoding")
        || headers.contains_key("content-range")
        || headers.get_all("content-type").iter().count() != 1
        || !is_json_media(&kind)
        || !kind.strip_prefix("application/").is_some_and(|subtype| {
            subtype
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && subtype
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
        })
        || !visitor::utf8_media(mime, &kind)
    {
        return None;
    }
    if headers.contains_key("transfer-encoding") {
        // The client parser drops Content-Length when both fields are present.
        let ambiguous = raw.split(|b| *b == b'\n').any(|line| {
            line.split(|b| *b == b':')
                .next()
                .is_some_and(|name| name.trim_ascii().eq_ignore_ascii_case(b"content-length"))
        });
        return (header.version == Version::HTTP_11
            && !ambiguous
            && headers.get_all("transfer-encoding").iter().count() == 1
            && header_text(headers, "transfer-encoding")?.eq_ignore_ascii_case("chunked"))
        .then_some(Framing::Chunked);
    }
    let length = header_text(headers, "content-length")?;
    if !length.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let length = length.parse::<usize>().ok()?;
    (headers.get_all("content-length").iter().count() == 1
        && (1..=RESPONSE_PARSE_MAX).contains(&length))
    .then_some(Framing::Length(length))
}

#[derive(Default)]
struct Packet {
    bytes: Vec<u8>,
    /// First chunk past the limit, to forward once in observation mode.
    overflow: Option<Bytes>,
}

impl Packet {
    fn record_usage(&self, ctx: &mut RequestContext, inspection: std::time::Instant) {
        if let Some(record) = &mut ctx.record {
            record.trace.timing.inspection_us =
                u64::try_from(inspection.elapsed().as_micros()).ok();
            record.trace.timing.buffered_bytes = Some(self.bytes.len());
        }
    }

    async fn inspect(
        &mut self,
        origin: &mut HttpSession,
        framing: Framing,
        rule: &Rule,
    ) -> Result<Inspection> {
        self.bytes.reserve_exact(match framing {
            Framing::Length(n) => n,
            Framing::Chunked => RESPONSE_PARSE_MAX,
        });
        while let Some(chunk) = origin.read_body_ref().await? {
            if chunk.len() > RESPONSE_PARSE_MAX - self.bytes.len() {
                self.overflow = Some(Bytes::copy_from_slice(chunk));
                return Ok(Inspection::Uninspectable);
            }
            self.bytes.extend_from_slice(chunk);
        }
        if !origin.is_body_done()
            || matches!(framing, Framing::Length(n) if self.bytes.len() != n)
            || self.bytes.is_empty()
        {
            return Ok(Inspection::Uninspectable);
        }
        Ok(if rule.response_allowed(&self.bytes) {
            Inspection::Allowed
        } else if Rule::valid_document(&self.bytes) {
            Inspection::Denied
        } else {
            Inspection::Uninspectable
        })
    }
}

/// An interim header can itself carry values from the origin. Consume it here
/// and inspect only the final response. A protocol switch has no JSON boundary.
async fn final_header(origin: &mut HttpSession) -> Result<Box<ResponseHeader>> {
    loop {
        let header = origin.read_resp_header_parts().await?;
        if header.status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(Error::new_up(ErrorType::InvalidHTTPHeader));
        }
        if !header.status.is_informational() {
            return Ok(header);
        }
    }
}

// Pingora parser errors can include untrusted header or body bytes. Keep only
// their class and bound the whole read, including any interim headers.
async fn origin_read<T>(read: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(ORIGIN_READ_TIMEOUT, read)
        .await
        .map_err(|_| Error::new_up(ErrorType::ReadTimedout))?
        .map_err(|error| Error::new_up(error.etype().clone()))
}

impl<J: JevPort + 'static> EdgeProxy<J> {
    /// A rejected packet never reaches ordinary session learning. Only the
    /// final origin status and logout route can invalidate the request session.
    fn revoke_on_rejection(&self, ctx: &RequestContext, header: &ResponseHeader) {
        let Some(site) = &ctx.site else {
            return;
        };
        let status = header.status;
        let logout = (status.is_success()
            || status.is_redirection() && issued_credential(site.spec(), header).is_some())
            && ctx
                .resolved
                .as_ref()
                .is_some_and(|route| is_logout_path(route.logical_path()));
        if status == StatusCode::UNAUTHORIZED || logout {
            self.judging.judge.revoke_response(
                site.spec(),
                ctx.credential.as_deref(),
                ctx.learning.bound,
                &ctx.request_id,
                now_ms(),
            );
        }
    }

    pub(super) fn cancel_authorization(&self, ctx: &mut RequestContext) {
        // A snapshot source can have a reservation even without a rule trace.
        if !ctx.authorization_cancelled
            && let Some(site) = &ctx.site
            && site.spec().authorization().is_some()
        {
            self.judging.judge.cancel_authorization(
                site.spec(),
                ctx.credential.as_deref(),
                &ctx.request_id,
                now_ms(),
            );
            ctx.authorization_cancelled = true;
        }
    }

    pub(super) fn recheck_authorization(
        &self,
        request: &RequestHeader,
        site: &EdgeSite,
        record: &mut DecisionRecord,
        credential: Option<&str>,
    ) -> Result<()> {
        let (mode, reason) = if let Some(mode) = self.changed_release(request, Some(site)) {
            (mode, "release_changed")
        } else if record.outcome == Outcome::Unjudged
            && record
                .trace
                .authorization
                .as_ref()
                .is_some_and(|a| a.high_risk)
        {
            (site.spec().mode(), "model_unavailable")
        } else if matches!(record.outcome, Outcome::Allowed | Outcome::Unjudged)
            && !self
                .judging
                .judge
                .recheck_authorization(site.spec(), record, credential, now_ms())
        {
            (site.spec().mode(), "revoked")
        } else {
            return Ok(());
        };
        if deny_before_dispatch(record, mode, reason) {
            return Err(Box::new(status_error(403, "authorization expired")));
        }
        Ok(())
    }

    async fn send_chunk(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        origin: &mut HttpSession,
        mut chunk: Option<Bytes>,
        end: bool,
    ) -> Result<()> {
        self.request_body_filter(session, &mut chunk, end, ctx)
            .await?;
        if let Some(bytes) = chunk.filter(|b| !b.is_empty())
            && origin.write_body(&bytes).await.map_err(Error::into_up)? != Some(bytes.len())
        {
            return Err(Box::new(status_error(400, "request body framing mismatch")));
        }
        if end {
            origin.finish_body().await.map_err(Error::into_up)?;
        }
        Ok(())
    }

    /// The replay buffer includes the *whole* read crossing the judgement
    /// limit. Replay that once, then stream the outstanding upload. A server
    /// can reply before the client has finished sending the request.
    async fn exchange_body(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        origin: &mut HttpSession,
    ) -> Result<Box<ResponseHeader>> {
        let mut chunk = session.as_downstream().get_retry_buffer();
        let header = loop {
            let end = session.as_downstream_mut().is_body_done();
            self.send_chunk(session, ctx, origin, chunk, end).await?;
            if end {
                break origin_read(final_header(origin)).await?;
            }
            chunk = tokio::select! {
                result = origin_read(final_header(origin)) => {
                    session.set_keepalive(None);
                    break result?;
                }
                result = session.as_downstream_mut().read_request_body() => result.map_err(Error::into_down)?,
            };
        };
        if let Some(site) = &ctx.site {
            // An answer that is refused never reaches the response filter.
            self.bound.learn(site.spec().name(), &header);
        }
        Ok(header)
    }

    pub(super) async fn forward_protected(
        &self,
        session: &mut Session,
        ctx: &mut RequestContext,
        mode: Mode,
        rule: &Rule,
    ) -> Result<()> {
        if !reserve_response(ctx, mode, &BUFFERS) {
            self.cancel_authorization(ctx);
            return refuse(session, 403, &ctx.request_id, "forbidden").await;
        }
        let has_body = !session.as_downstream_mut().is_body_empty();
        let mut request = upstream_request(session.req_header(), has_body)?;
        let peer = self
            .upstream_peer(session, ctx)
            .await
            .map_err(Error::into_up)?;
        let (mut origin, _) = ORIGINS
            .get_http_session(&*peer)
            .await
            .map_err(Error::into_up)?;
        origin.read_timeout = peer.options.read_timeout;
        origin.write_timeout = peer.options.write_timeout.or(peer.options.read_timeout);
        self.upstream_request_filter(session, &mut request, ctx)
            .await?;
        origin
            .write_request_header(Box::new(request))
            .await
            .map_err(Error::into_up)?;
        let mut header = match self.exchange_body(session, ctx, &mut origin).await {
            Ok(header) => header,
            Err(error) => {
                self.cancel_authorization(ctx);
                if matches!(error.esource(), ErrorSource::Upstream)
                    && Inspection::Uninspectable.record(ctx, mode)
                {
                    return refuse(session, 403, &ctx.request_id, "forbidden").await;
                }
                return Err(error);
            }
        };
        ctx.origin_ms = ctx.origin_started.map(millis_since);
        let inspection = std::time::Instant::now();
        let mut packet = Packet::default();
        let mut interrupted = None;
        let result = if ctx.response_slot.is_some()
            && session.req_header().method != Method::HEAD
            && let Some(frame) = framing(&header, &origin.get_headers_raw_bytes())
        {
            match origin_read(packet.inspect(&mut origin, frame, rule)).await {
                Ok(result) => result,
                Err(error) => {
                    interrupted = Some(error);
                    Inspection::Uninspectable
                }
            }
        } else {
            Inspection::Uninspectable
        };
        packet.record_usage(ctx, inspection);
        let result = result.unless_sealed(ctx);
        if result != Inspection::Allowed
            || ctx
                .record
                .as_ref()
                .is_some_and(|r| r.outcome == Outcome::WouldBlock)
        {
            self.cancel_authorization(ctx);
            self.revoke_on_rejection(ctx, &header);
        }
        if result.record(ctx, mode) {
            return refuse(session, 403, &ctx.request_id, "forbidden").await;
        }

        let complete = interrupted.is_none() && packet.overflow.is_none() && origin.is_body_done();
        if !complete
            && !header.headers.contains_key("content-length")
            && !header.headers.contains_key("transfer-encoding")
        {
            header.set_version(Version::HTTP_11);
            header.insert_header("Transfer-Encoding", "chunked")?;
        }
        self.response_filter(session, &mut header, ctx).await?;
        session.write_response_header(header, false).await?;
        let mut body = Some(Bytes::from(packet.bytes));
        self.response_body_filter(session, &mut body, complete, ctx)?;
        session.write_response_body(body, complete).await?;
        if let Some(error) = interrupted {
            return Err(error);
        }
        if !complete {
            // Only observe mode reaches this path. Preserve both the buffered
            // prefix and all following chunks, with no second capture.
            session.write_response_body(packet.overflow, false).await?;
            ctx.response_slot = None;
            while let Some(bytes) = origin_read(origin.read_body_bytes()).await? {
                session.write_response_body(Some(bytes), false).await?;
            }
            self.response_body_filter(session, &mut None, true, ctx)?;
            session.write_response_body(None, true).await?;
        }
        if session.as_downstream_mut().is_body_done() {
            ORIGINS
                .release_http_session(origin, &*peer, peer.options.idle_timeout)
                .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc::Receiver;
    use tokio::time::timeout;
    use xshield_core::context::SiteSpec;
    use xshield_judge::context::ContextKey;
    use xshield_judge::engine::Judge;
    use xshield_judge::slot::JevSlot;

    use super::super::{bypassed, resolve_request};
    use super::*;
    use crate::sink::DecisionSink;
    use crate::sites::SiteTable;

    const SUMMARY: &str = "GET /summary HTTP/1.1\r\nCookie: SID=blue\r\n";
    const HOME: &str = "GET /home HTTP/1.1\r\nCookie: SID=blue\r\n";
    const READ: &str = "GET /health?q=998244 HTTP/1.1\r\nCookie: SID=blue\r\n";
    const UNAUTHORIZED: &str = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
    const JSON: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n";

    async fn downstream(request: &str) -> (Session, DuplexStream) {
        let (server, mut client) = duplex(2 * RESPONSE_PARSE_MAX);
        let (header, body) = request.split_once("\r\n\r\n").unwrap_or((request, ""));
        let request = format!(
            "{}\r\nHost: orders.test\r\nAccept-Encoding: gzip\r\n\r\n{body}",
            header.trim_end()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap());
        (session, client)
    }

    struct Gateway {
        proxy: EdgeProxy<JevSlot>,
        origin: TcpListener,
        records: Receiver<DecisionRecord>,
    }

    impl Gateway {
        async fn new(mode: &str) -> Self {
            Self::with_unavailable(mode, "deny").await
        }

        async fn with_unavailable(mode: &str, on_unavailable: &str) -> Self {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let spec = SiteSpec::from_value(&json!({
                "name":"orders", "hosts":["orders.test"], "session":{"cookie":"SID"},
                "origin":format!("http://{}", origin.local_addr().unwrap()), "mode":mode,
                "on_jev_unavailable":on_unavailable,
                "entries":["GET /home", "POST /login"], "bypass":["/app.js"],
                "authorization":{"rules":[
                    {"key":"GET /summary", "action":"read", "deny_response_fields":["data.internal"]},
                    {"key":"GET /logout", "action":"read", "deny_response_fields":["data.internal"]},
                    {"key":"GET /health", "action":"read"},
                    {"key":"POST /drafts", "action":"create", "deny_response_fields":["internal"],
                     "flow":{"name":"approve", "from":[], "to":"open", "capture":"id", "ttl_seconds":60}},
                    {"key":"POST /approve/{id}", "action":"approve",
                     "flow":{"name":"approve", "from":["open"], "to":"", "bind":"path[1]", "ttl_seconds":60}}
                ]}
            })).unwrap();
            let sites = Arc::new(SiteTable::new());
            sites.replace(vec![Arc::new(EdgeSite::new(spec, 1, 1).unwrap())]);
            let judge = Judge::new(ContextKey::new(vec![9; 32]), JevSlot::new());
            let (sink, records) = DecisionSink::channel(32);
            let proxy = EdgeProxy::new(sites, Arc::new(judge), sink, "local".into()).unwrap();
            let gateway = Self {
                proxy,
                origin,
                records,
            };
            let (mut session, _client, mut ctx) = gateway.start(HOME).await;
            gateway.answer(&mut session, &mut ctx, b"{}").await;
            assert!(ctx.learned.take().unwrap().await.unwrap().entry_passed);
            gateway
        }

        async fn start(&self, request: &str) -> (Session, DuplexStream, RequestContext) {
            let (mut session, client) = downstream(request).await;
            let mut ctx = self.proxy.new_ctx();
            assert!(
                !self
                    .proxy
                    .request_filter(&mut session, &mut ctx)
                    .await
                    .unwrap()
            );
            let mut header = session.req_header().clone();
            self.proxy
                .upstream_request_filter(&mut session, &mut header, &mut ctx)
                .await
                .unwrap();
            (session, client, ctx)
        }

        async fn answer(
            &self,
            session: &mut Session,
            ctx: &mut RequestContext,
            body: &'static [u8],
        ) {
            let mut header = ResponseHeader::build(200, None).unwrap();
            header
                .insert_header("Content-Type", "application/json")
                .unwrap();
            self.proxy
                .response_filter(session, &mut header, ctx)
                .await
                .unwrap();
            self.proxy
                .response_body_filter(session, &mut Some(Bytes::from_static(body)), true, ctx)
                .unwrap();
        }

        // Pause before the final fragment so even a leaked interim response is visible.
        async fn exchange(
            &mut self,
            request: &str,
            first: &str,
            last: &str,
        ) -> (String, DecisionRecord) {
            let (mut session, mut client) = downstream(request).await;
            let mut ctx = self.proxy.new_ctx();
            let edge = async {
                assert!(
                    self.proxy
                        .request_filter(&mut session, &mut ctx)
                        .await
                        .unwrap()
                );
                assert!(
                    ctx.origin_started.is_some(),
                    "{:?}",
                    ctx.record.as_ref().unwrap().trace.authorization
                );
                self.proxy.logging(&mut session, None, &mut ctx).await;
            };
            let reply = async {
                let (mut stream, _) = self.origin.accept().await.unwrap();
                let mut received = Vec::new();
                while !received.ends_with(b"\r\n\r\n") {
                    received.push(stream.read_u8().await.unwrap());
                }
                let head = String::from_utf8(received).unwrap().to_ascii_lowercase();
                assert!(head.contains("x-xshield-request-id:"));
                assert!(!head.contains("accept-encoding:"));
                if let Some((_, body)) = request.split_once("\r\n\r\n") {
                    assert!(!head.contains("x-remove:"));
                    let mut forwarded = vec![0; body.len()];
                    stream.read_exact(&mut forwarded).await.unwrap();
                    assert_eq!(forwarded, body.as_bytes());
                }
                stream.write_all(first.as_bytes()).await.unwrap();
                if !last.is_empty() {
                    assert!(
                        timeout(Duration::from_millis(40), client.read_u8())
                            .await
                            .is_err()
                    );
                    stream.write_all(last.as_bytes()).await.unwrap();
                }
            };
            timeout(Duration::from_secs(5), async { tokio::join!(edge, reply) })
                .await
                .unwrap();
            drop(session);
            let mut wire = String::new();
            client.read_to_string(&mut wire).await.unwrap();
            (wire, self.records.try_recv().unwrap())
        }

        async fn check_session(&self, credential: &str) -> DecisionRecord {
            let request = format!("GET /health HTTP/1.1\r\nCookie: SID={credential}\r\n");
            let (mut session, _client) = downstream(&request).await;
            let mut ctx = self.proxy.new_ctx();
            self.proxy
                .request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            self.proxy.cancel_authorization(&mut ctx);
            ctx.record.unwrap()
        }
    }

    #[tokio::test]
    async fn late_denial_withholds_early_hints_headers_and_body() {
        let mut gateway = Gateway::new("enforce").await;
        let prefix = r#"{"data":{"id":8404,"int"#;
        let end = r#"ernal":"private"}}"#;
        let head = format!(
            "HTTP/1.1 103 Early Hints\r\nX-Origin: hint\r\n\r\n{JSON}X-Origin: final\r\nSet-Cookie: SID=red\r\nContent-Length: {}\r\n\r\n{prefix}",
            prefix.len() + end.len()
        );
        let (wire, row) = gateway.exchange(SUMMARY, &head, end).await;
        assert!(wire.starts_with("HTTP/1.1 403 "));
        assert!(!wire.to_ascii_lowercase().contains("x-origin:"));
        assert!(!wire.to_ascii_lowercase().contains("set-cookie:"));
        // The refusal carries a random number, which may contain 8404.
        assert!(!wire.contains(":8404") && !wire.contains("internal"));
        assert_eq!(row.status, Some(403));
        assert_eq!(row.outcome, Outcome::Blocked);
        assert_eq!(row.decision_path, DecisionPath::AuthorizationDenied);
        let auth = row.trace.authorization.unwrap();
        assert_eq!(auth.response.as_deref(), Some("denied"));
        assert_eq!(auth.reason, "response_denied");
        assert!(row.trace.timing.origin_ms.is_some());
        assert!(row.trace.response.is_none());
        assert_eq!(
            gateway.check_session("blue").await.outcome,
            Outcome::Allowed
        );
        assert_eq!(
            gateway.check_session("red").await.decision_path,
            DecisionPath::NoSession
        );
    }

    #[tokio::test]
    async fn rejected_responses_still_end_the_origin_session() {
        let denied = r#"{"data":{"internal":true}}"#;
        for mode in ["enforce", "observe"] {
            for (path, status, body, inspection) in [
                ("/summary", "401 Unauthorized", denied, "denied"),
                ("/summary", "401 Unauthorized", "{", "uninspectable"),
                ("/logout", "200 OK", denied, "denied"),
                ("/logout", "302 Found", "", "uninspectable"),
            ] {
                let mut gateway = Gateway::new(mode).await;
                let request = SUMMARY.replace("/summary", path);
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nSet-Cookie: SID=red\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let (wire, row) = gateway.exchange(&request, &reply, "").await;
                assert_eq!(
                    row.trace.authorization.unwrap().response.as_deref(),
                    Some(inspection)
                );
                if mode == "enforce" {
                    assert_eq!(row.status, Some(403));
                    assert!(!wire.contains("internal"));
                    assert!(row.trace.response.is_none());
                } else {
                    assert!(wire.starts_with(&format!("HTTP/1.1 {status}")));
                    assert_eq!(row.outcome, Outcome::WouldBlock);
                    assert_eq!(row.trace.response.unwrap().new_values, 0);
                }
                for credential in ["blue", "red"] {
                    assert_eq!(
                        gateway.check_session(credential).await.decision_path,
                        DecisionPath::NoSession,
                        "{mode} {path} {status} {inspection}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn a_late_entry_response_cannot_restore_a_revoked_session() {
        let mut gateway = Gateway::new("enforce").await;
        let (mut session, _client, mut ctx) = gateway.start(HOME).await;
        gateway.exchange(SUMMARY, UNAUTHORIZED, "").await;
        gateway
            .answer(&mut session, &mut ctx, br#"{"id":8404}"#)
            .await;
        gateway.proxy.logging(&mut session, None, &mut ctx).await;
        let evidence = gateway.records.try_recv().unwrap().trace.response.unwrap();
        assert!(!evidence.entry_passed);
        assert_eq!(evidence.new_values, 0);
        assert_eq!(
            gateway.check_session("blue").await.decision_path,
            DecisionPath::NoSession
        );
    }

    #[tokio::test]
    async fn observation_preserves_the_first_decision_and_learns_nothing() {
        let mut gateway = Gateway::new("observe").await;
        let body = r#"{"data":{"id":8404,"internal":true}}"#;
        let response = format!("{JSON}Content-Length: {}\r\n\r\n{body}", body.len());
        for (request, reason) in [
            (SUMMARY, "response_denied"),
            ("GET /summary HTTP/1.1\r\n", "user_missing"),
        ] {
            let (wire, row) = gateway.exchange(request, &response, "").await;
            assert!(wire.ends_with(body));
            assert_eq!(row.status, Some(200));
            assert_eq!(row.outcome, Outcome::WouldBlock);
            let auth = row.trace.authorization.unwrap();
            assert_eq!(auth.reason, reason);
            assert_eq!(auth.response.as_deref(), Some("denied"));
            let evidence = row.trace.response.unwrap();
            assert_eq!(evidence.skip, Some(Skip::WouldBlock));
            assert_eq!(evidence.new_values, 0);
        }
    }

    #[tokio::test]
    async fn success_at_the_limit_reaches_the_ordered_learner() {
        let mut gateway = Gateway::new("enforce").await;
        let mut body = r#"{"data":{"id":8403}}"#.to_owned();
        body.push_str(&" ".repeat(RESPONSE_PARSE_MAX - body.len()));
        let response = format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/vnd.api+json; charset=utf-8\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (wire, row) = gateway.exchange(SUMMARY, &response, "").await;
        assert!(wire.ends_with(&body));
        assert_eq!(row.status, Some(201));
        assert_eq!(row.outcome, Outcome::Allowed);
        assert_eq!(
            row.trace.authorization.unwrap().response.as_deref(),
            Some("allowed")
        );
        let evidence = row.trace.response.unwrap();
        assert_eq!(evidence.observed, Observed::Json);
        assert!(evidence.new_values > 0);
    }

    #[tokio::test]
    async fn a_protected_creation_replays_the_upload_and_publishes_only_an_allowed_step() {
        let mut gateway = Gateway::new("enforce").await;
        let create = concat!(
            "POST /drafts HTTP/1.1\r\nCookie: SID=blue\r\nContent-Type: application/json\r\n",
            "Connection: X-Remove\r\nX-Remove: yes\r\nContent-Length: 2\r\n\r\n{}"
        );
        for (body, allowed) in [
            (r#"{"id":8505,"internal":true}"#, false),
            (r#"{"id":8505}"#, true),
        ] {
            let reply = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                body.len()
            );
            let (_, row) = gateway.exchange(create, &reply, "").await;
            assert_eq!(row.status, Some(if allowed { 201 } else { 403 }));
            let (mut session, _client) =
                downstream("POST /approve/8505 HTTP/1.1\r\nCookie: SID=blue\r\n").await;
            let mut ctx = gateway.proxy.new_ctx();
            let handled = gateway
                .proxy
                .request_filter(&mut session, &mut ctx)
                .await
                .unwrap();
            assert_eq!(
                handled,
                !allowed,
                "{:?}",
                ctx.record.unwrap().trace.authorization
            );
        }
    }

    #[tokio::test]
    async fn chunked_overflow_blocks_or_streams_every_byte_once() {
        let padding = " ".repeat(RESPONSE_PARSE_MAX - 2);
        let reply = format!(
            "{JSON}Transfer-Encoding: chunked\r\n\r\n100000\r\n{{}}{padding}\r\n1\r\n \r\n0\r\n\r\n"
        );
        for mode in ["enforce", "observe"] {
            let mut gateway = Gateway::new(mode).await;
            let (wire, row) = gateway.exchange(SUMMARY, &reply, "").await;
            assert_eq!(
                row.trace.authorization.unwrap().response.as_deref(),
                Some("uninspectable")
            );
            if mode == "enforce" {
                assert_eq!(row.status, Some(403));
                assert!(wire.len() < 1024);
            } else {
                assert_eq!(row.status, Some(200));
                assert_eq!(row.outcome, Outcome::WouldBlock);
                let mut client =
                    HttpSession::new(Box::new(std::io::Cursor::new(wire.into_bytes())));
                client.read_response().await.unwrap();
                let mut body = Vec::new();
                while let Some(chunk) = client.read_body_ref().await.unwrap() {
                    body.extend_from_slice(chunk);
                }
                assert_eq!(body.len(), RESPONSE_PARSE_MAX + 1);
                assert!(body.starts_with(b"{}") && body[2..].iter().all(|&b| b == b' '));
            }
        }
    }

    #[tokio::test]
    async fn low_risk_unjudged_reads_require_a_live_reservation_until_dispatch() {
        for mode in ["enforce", "observe"] {
            let mut gateway = Gateway::with_unavailable(mode, "allow").await;
            let (mut session, _client, mut ctx) = gateway.start(READ).await;
            let record = ctx.record.as_ref().unwrap();
            assert_eq!(record.outcome, Outcome::Unjudged);
            assert_eq!(record.decision_path, DecisionPath::JevUnavailable);

            // A concurrent response ends the session before Pingora retries.
            gateway.exchange(SUMMARY, UNAUTHORIZED, "").await;
            let mut header = session.req_header().clone();
            let result = gateway
                .proxy
                .upstream_request_filter(&mut session, &mut header, &mut ctx)
                .await;
            let record = ctx.record.as_ref().unwrap();
            assert_eq!(record.decision_path, DecisionPath::AuthorizationDenied);
            assert_eq!(
                record.trace.authorization.as_ref().unwrap().reason,
                "revoked"
            );
            if mode == "enforce" {
                assert_eq!(result.unwrap_err().etype(), &ErrorType::HTTPStatus(403));
                assert_eq!(record.outcome, Outcome::Blocked);
            } else {
                result.unwrap();
                assert_eq!(record.outcome, Outcome::WouldBlock);
            }
            gateway.proxy.logging(&mut session, None, &mut ctx).await;
        }
    }

    #[tokio::test]
    async fn completed_unjudged_reads_release_the_reservation_and_teach_nothing() {
        let mut gateway = Gateway::with_unavailable("enforce", "allow").await;
        let proxy = &gateway.proxy;
        let (mut session, _client, mut ctx) = gateway.start(READ).await;
        gateway
            .answer(&mut session, &mut ctx, br#"{"id":8404}"#)
            .await;
        proxy.logging(&mut session, None, &mut ctx).await;
        let record = gateway.records.try_recv().unwrap();
        assert_eq!(record.outcome, Outcome::Unjudged);
        assert!(ctx.authorization_cancelled);
        assert!(!proxy.judging.judge.recheck_authorization(
            ctx.site.as_ref().unwrap().spec(),
            &record,
            Some("blue"),
            now_ms(),
        ));
        assert_eq!(record.trace.response.unwrap().new_values, 0);
        assert_eq!(
            gateway.check_session("blue").await.outcome,
            Outcome::Allowed
        );
    }

    #[tokio::test]
    async fn ordinary_forwarding_rechecks_the_credential_and_release_on_each_attempt() {
        for mode in ["enforce", "observe"] {
            for reload in [None, Some(1), Some(2)] {
                let gateway = Gateway::new(mode).await;
                let proxy = &gateway.proxy;
                let (mut session, _client, mut ctx) = gateway
                    .start("GET /health HTTP/1.1\r\nCookie: SID=blue\r\n")
                    .await;
                let mut header = session.req_header().clone();
                if let Some(version) = reload {
                    let spec = ctx.site.as_ref().unwrap().spec().clone();
                    proxy
                        .sites
                        .replace(vec![Arc::new(EdgeSite::new(spec, version, 1).unwrap())]);
                } else {
                    ctx.credential = None;
                }
                let result = proxy
                    .upstream_request_filter(&mut session, &mut header, &mut ctx)
                    .await;
                let record = ctx.record.unwrap();
                assert_eq!(record.decision_path, DecisionPath::AuthorizationDenied);
                let auth = record.trace.authorization.unwrap();
                assert_eq!(
                    auth.reason,
                    if reload.is_some() {
                        "release_changed"
                    } else {
                        "revoked"
                    }
                );
                assert!(auth.response.is_none());
                if mode == "enforce" {
                    assert_eq!(result.unwrap_err().etype(), &ErrorType::HTTPStatus(403));
                    assert_eq!(record.outcome, Outcome::Blocked);
                    assert_eq!(
                        record.trace.response.unwrap().skip,
                        Some(Skip::NotForwarded)
                    );
                } else {
                    result.unwrap();
                    assert_eq!(record.outcome, Outcome::WouldBlock);
                    assert!(ctx.learning.skip);
                }
            }
        }
    }

    #[tokio::test]
    async fn capacity_is_shared_and_only_enforcement_refuses_before_dispatch() {
        static ONE: Semaphore = Semaphore::const_new(1);
        let gateway = Gateway::new("enforce").await;
        let mut first = gateway.proxy.new_ctx();
        assert!(reserve_response(&mut first, Mode::Observe, &ONE));
        let mut next = gateway.proxy.new_ctx();
        let (mut session, _client) =
            downstream("GET /health HTTP/1.1\r\nCookie: SID=blue\r\n").await;
        assert!(
            !gateway
                .proxy
                .request_filter(&mut session, &mut next)
                .await
                .unwrap()
        );
        assert!(!reserve_response(&mut next, Mode::Enforce, &ONE));
        let blocked = next.record.unwrap();
        assert_eq!(blocked.outcome, Outcome::Blocked);
        let auth = blocked.trace.authorization.unwrap();
        assert_eq!(auth.reason, "capacity");
        assert!(auth.response.is_none());
        let mut observing = gateway.proxy.new_ctx();
        assert!(reserve_response(&mut observing, Mode::Observe, &ONE));
        assert!(observing.response_slot.is_none());
        drop(first);
        assert!(reserve_response(&mut observing, Mode::Enforce, &ONE));
    }

    #[tokio::test]
    async fn logging_releases_aborted_and_observe_only_reservations() {
        let gateway = Gateway::new("observe").await;
        let proxy = &gateway.proxy;
        for aborted in [true, false] {
            let (mut session, _client) =
                downstream("GET /health HTTP/1.1\r\nCookie: SID=blue\r\n").await;
            let mut ctx = proxy.new_ctx();
            assert!(!proxy.request_filter(&mut session, &mut ctx).await.unwrap());
            let record = ctx.record.clone().unwrap();
            let active = || {
                proxy.judging.judge.recheck_authorization(
                    gateway.proxy.sites.find("orders.test").unwrap().spec(),
                    &record,
                    Some("blue"),
                    now_ms(),
                )
            };
            assert!(active());
            if !aborted {
                ctx.record.as_mut().unwrap().outcome = Outcome::WouldBlock;
                ctx.status = 200;
                proxy.observe(&session, &mut ctx);
            }
            proxy.logging(&mut session, None, &mut ctx).await;
            assert!(!active());
        }
    }

    #[tokio::test]
    async fn ambiguous_incomplete_and_unreadable_responses_fail_closed() {
        let mut gateway = Gateway::new("enforce").await;
        for tail in [
            "Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Range: bytes 0-1/10\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}",
            "\r\n{}",
            "Content-Length: 1048577\r\n\r\n{}",
            "Content-Length: 3\r\n\r\n{}",
            "Content-Length: 1\r\n\r\n{",
            "Content-Length: 13\r\n\r\n{\"a\":1,\"a\":2}",
            "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
            "Content-Length: 2\r\n",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        ] {
            let (wire, row) = gateway
                .exchange(SUMMARY, &format!("{JSON}{tail}"), "")
                .await;
            assert!(wire.starts_with("HTTP/1.1 403 "), "{tail}");
            let auth = row.trace.authorization.unwrap();
            assert_eq!(auth.response.as_deref(), Some("uninspectable"), "{tail}");
            assert_eq!(auth.reason, "response_uninspectable");
            assert_eq!(row.outcome, Outcome::Blocked);
        }
    }

    #[tokio::test]
    async fn strict_bypass_needs_a_plain_bodyless_static_request() {
        let gateway = Gateway::new("enforce").await;
        let site = gateway.proxy.sites.find("orders.test").unwrap();
        for (request, expected) in [
            ("GET /app.js HTTP/1.1\r\n", true),
            ("HEAD /app.js HTTP/1.1\r\nContent-Length: 0\r\n", true),
            ("POST /app.js HTTP/1.1\r\n", false),
            ("GET /app.js?x HTTP/1.1\r\n", false),
            ("GET /app.js HTTP/1.1\r\nX-Method-Override: POST\r\n", false),
            ("GET /app.js HTTP/1.1\r\nContent-Length: 1\r\n", false),
            (
                "HEAD /app.js HTTP/1.1\r\nTransfer-Encoding: chunked\r\n",
                false,
            ),
        ] {
            let (mut session, _client) = downstream(request).await;
            let route = resolve_request(site.spec(), session.req_header(), None);
            assert_eq!(
                bypassed(site.spec(), &mut session, &route),
                expected,
                "{request}"
            );
        }
    }
}
