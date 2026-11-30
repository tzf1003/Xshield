//! Request bodies up to and beyond the 1 MiB read limit, end to end (docs/01 section 1.4, #269): a
//! real Pingora edge, a plain-socket origin that records the exact bytes it receives, and a scripted
//! Jev that records how often it was asked about each request.
//!
//! Every test uses its own session cookie and path, and puts a `mk-…` token in the query so the Jev
//! call count can be read per request.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::prelude::Opt;
use serde_json::{Value, json};
use xshield_core::context::{DecisionPath, DecisionRecord, Outcome, SiteSpec};
use xshield_edge::proxy::{EdgeProxy, REQUEST_BODY_MAX};
use xshield_edge::server::build_server;
use xshield_edge::sink::DecisionSink;
use xshield_edge::sites::{EdgeSite, SiteTable};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::Judge;
use xshield_judge::jev::{JevFailure, JevPort};
use xshield_judge::state::{ACCESS_OPTIONS, ATTACK_OPTIONS};

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

/// How often Jev was asked about each `mk-…` token a request carried.
type JevCalls = Arc<Mutex<HashMap<String, usize>>>;

struct ScriptedJev {
    calls: JevCalls,
}

fn probabilities(options: [&str; 3], winner: &str) -> Value {
    let mut map = serde_json::Map::new();
    for option in options {
        map.insert(
            option.to_owned(),
            json!(if option == winner { 0.9 } else { 0.05 }),
        );
    }
    Value::Object(map)
}

/// The `mk-…` tokens in `text`.
fn markers(text: &str) -> Vec<String> {
    text.match_indices("mk-")
        .map(|(at, _)| {
            text[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect()
        })
        .collect()
}

#[async_trait]
impl JevPort for ScriptedJev {
    fn model(&self) -> String {
        "scripted".to_owned()
    }

    fn route(&self) -> String {
        "scripted".to_owned()
    }

    fn endpoint(&self) -> String {
        "https://scripted.test/v1/systemone".to_owned()
    }

    fn endpoint_host(&self) -> String {
        "scripted.test".to_owned()
    }

    fn default_timeout(&self) -> Duration {
        Duration::from_secs(30)
    }

    async fn ask(&self, body: Vec<u8>, _timeout: Duration) -> Result<Vec<u8>, JevFailure> {
        let document: Value = serde_json::from_slice(&body).expect("request is JSON");
        let text = document["state"]["request"]
            .to_string()
            .to_ascii_lowercase();
        {
            let mut calls = self.calls.lock().unwrap();
            for token in markers(&text) {
                *calls.entry(token).or_default() += 1;
            }
        }
        if text.contains("mk-hang") {
            // Holds the pre-read slot of the request that is being judged.
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        let attack = if text.contains("union select") {
            "ATTACK"
        } else {
            "BENIGN"
        };
        Ok(json!({"model":"scripted","answers":{
            "access":{"type":"choice","choice":"ALLOW","probabilities":probabilities(ACCESS_OPTIONS, "ALLOW")},
            "attack":{"type":"choice","choice":attack,"probabilities":probabilities(ATTACK_OPTIONS, attack)},
        }})
        .to_string()
        .into_bytes())
    }
}

/// What the origin received for one request.
struct Seen {
    target: String,
    body: Vec<u8>,
    /// The request carried an `Expect` header.
    expect: bool,
}

struct Env {
    edge_port: u16,
    origin_hits: Arc<Mutex<Vec<Seen>>>,
    records: Arc<Mutex<Vec<DecisionRecord>>>,
    jev_calls: JevCalls,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        buffer.push(byte[0]);
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

fn header_of<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn read_line(stream: &mut TcpStream) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        line.push(byte[0]);
    }
    Some(String::from_utf8_lossy(&line[..line.len() - 2]).into_owned())
}

/// The request body, whether it is sized or chunked.
fn read_body(stream: &mut TcpStream, head: &str) -> Option<Vec<u8>> {
    if header_of(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut body = Vec::new();
        loop {
            let size = read_line(stream)?;
            let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
            if size == 0 {
                while !read_line(stream)?.is_empty() {}
                return Some(body);
            }
            let mut chunk = vec![0u8; size];
            stream.read_exact(&mut chunk).ok()?;
            read_line(stream)?;
            body.extend_from_slice(&chunk);
        }
    }
    let length: usize = header_of(head, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

/// A tiny origin: `/api/home` starts a session, every `POST` answers with the byte count it got.
fn origin(hits: Arc<Mutex<Vec<Seen>>>, stale: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let hits = Arc::clone(&hits);
            std::thread::spawn(move || {
                let Some(head) = read_head(&mut stream) else {
                    return;
                };
                let Some(body) = read_body(&mut stream, &head) else {
                    return;
                };
                let mut parts = head.lines().next().unwrap_or("").split(' ');
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                let received = body.len();
                hits.lock().unwrap().push(Seen {
                    target: target.clone(),
                    body,
                    expect: header_of(&head, "expect").is_some(),
                });
                let payload = if method == "GET" {
                    br#"{"ok":true}"#.to_vec()
                } else {
                    format!("{{\"received\":{received}}}").into_bytes()
                };
                // A `stale` origin does not announce that it closes: the edge keeps the connection for
                // the next request, which then finds it dead and has to be sent again.
                let close = if stale { "" } else { "Connection: close\r\n" };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{close}\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&payload);
            });
        }
    });
    port
}

/// The site every test but the refusal ones use, and the same site with `on_body_over_limit: reject`.
const HOST: &str = "big.test";
const REJECT_HOST: &str = "reject.test";

fn site(host: &str, origin_port: u16) -> Arc<EdgeSite> {
    let (name, extra) = if host == REJECT_HOST {
        ("bigreject", r#""on_body_over_limit":"reject","#)
    } else {
        ("big", "")
    };
    let json = format!(
        r#"{{"name":"{name}","hosts":["{host}"],"origin":"http://127.0.0.1:{origin_port}",
           "session":{{"cookie":"SID"}},"mode":"enforce",{extra}
           "entries":["/api/home"],"bypass":["/static/*"]}}"#
    );
    Arc::new(EdgeSite::new(SiteSpec::from_json(&json).expect("spec"), 1, 1_700).expect("site"))
}

/// An edge of its own over the shared kind of origin. `preread` sets the slot count and window; the
/// default edge keeps the production numbers.
fn start(
    preread: Option<(usize, Duration)>,
    tls: Option<&(String, String)>,
    stale_origin: bool,
) -> Env {
    let origin_hits = Arc::new(Mutex::new(Vec::new()));
    let origin_port = origin(Arc::clone(&origin_hits), stale_origin);
    let table = Arc::new(SiteTable::new());
    table.replace(vec![
        site(HOST, origin_port),
        site(REJECT_HOST, origin_port),
    ]);
    let (sink, mut rx) = DecisionSink::channel(10_000);
    let records = Arc::new(Mutex::new(Vec::new()));
    let collected = Arc::clone(&records);
    std::thread::spawn(move || {
        while let Some(record) = rx.blocking_recv() {
            collected.lock().unwrap().push(record);
        }
    });
    let jev_calls: JevCalls = Arc::default();
    let judge = Arc::new(Judge::new(
        ContextKey::new(vec![9; 32]),
        ScriptedJev {
            calls: Arc::clone(&jev_calls),
        },
    ));
    let mut proxy = EdgeProxy::new(table, judge, sink, "edge-test".to_owned());
    if let Some((slots, window)) = preread {
        proxy = proxy.with_preread(slots, window);
    }
    let edge_port = free_port();
    let server = build_server(
        proxy,
        &[format!("127.0.0.1:{edge_port}")],
        tls,
        Some(Opt::default()),
    )
    .expect("server");
    std::thread::spawn(move || server.run_forever());
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", edge_port)).is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "edge did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Env {
        edge_port,
        origin_hits,
        records,
        jev_calls,
    }
}

/// The edge with the production limits.
fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| start(None, None, false))
}

/// An edge with two pre-read slots and a 1.5 second window, for the quota and timeout tests. Those
/// tests need the slots to themselves.
fn tight() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| start(Some((2, Duration::from_millis(1_500))), None, false))
}

/// The tests run one at a time: each moves megabytes through a debug build, and together they starve
/// the edge's five-second connect to the origin on a busy machine.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Copy, PartialEq)]
enum Framing {
    Length,
    Chunked,
}

struct Reply {
    status: u16,
    head: String,
    request_id: String,
}

/// `size` bytes of lower-case letters that never spell an attack, the same for every call.
fn filler(size: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            b'a' + u8::try_from(state % 26).unwrap_or(0)
        })
        .collect()
}

fn request_head(
    host: &str,
    method: &str,
    target: &str,
    cookie: &str,
    extra: &[(&str, &str)],
    framing: Framing,
    length: usize,
) -> String {
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    write!(head, "Cookie: SID={cookie}\r\n").unwrap();
    for (name, value) in extra {
        write!(head, "{name}: {value}\r\n").unwrap();
    }
    match framing {
        Framing::Length => write!(head, "Content-Length: {length}\r\n").unwrap(),
        Framing::Chunked => head.push_str("Transfer-Encoding: chunked\r\n"),
    }
    head.push_str("\r\n");
    head
}

fn chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 1024);
    for chunk in body.chunks(24_000) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn read_reply(stream: &mut TcpStream) -> Reply {
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |at| at + 4);
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        request_id: header_of(&head, "x-xshield-request-id")
            .unwrap_or("")
            .to_owned(),
        head,
    }
}

fn connect(env: &Env) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", env.edge_port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(90)))
        .expect("timeout");
    stream
}

/// Sends one request with the whole body and returns the reply.
fn post(
    env: &Env,
    method: &str,
    target: &str,
    cookie: &str,
    framing: Framing,
    body: &[u8],
) -> Reply {
    post_as(env, method, target, cookie, framing, None, body)
}

/// [`post`] with a `Content-Type`.
fn post_as(
    env: &Env,
    method: &str,
    target: &str,
    cookie: &str,
    framing: Framing,
    content_type: Option<&str>,
    body: &[u8],
) -> Reply {
    post_to(
        env,
        HOST,
        method,
        target,
        cookie,
        framing,
        content_type,
        body,
    )
}

/// [`post_as`] to one of the two sites. A refusing edge may answer and close before the whole body
/// is sent, so a write that fails is not an error here; the reply tells what happened.
#[allow(clippy::too_many_arguments)]
fn post_to(
    env: &Env,
    host: &str,
    method: &str,
    target: &str,
    cookie: &str,
    framing: Framing,
    content_type: Option<&str>,
    body: &[u8],
) -> Reply {
    let mut stream = connect(env);
    let extra: Vec<(&str, &str)> = content_type
        .map(|v| ("Content-Type", v))
        .into_iter()
        .collect();
    let head = request_head(host, method, target, cookie, &extra, framing, body.len());
    stream.write_all(head.as_bytes()).expect("write head");
    let payload = match framing {
        Framing::Length => body.to_vec(),
        Framing::Chunked => chunked(body),
    };
    let wrote = stream.write_all(&payload);
    if host != REJECT_HOST {
        wrote.expect("write body");
    }
    read_reply(&mut stream)
}

/// The origin answers an entry for the credential, which starts its session (docs/01 section 1.2).
fn confirm(env: &Env, cookie: &str) {
    confirm_on(env, HOST, cookie);
}

fn confirm_on(env: &Env, host: &str, cookie: &str) {
    let mut stream = connect(env);
    let request = format!(
        "GET /api/home HTTP/1.1\r\nHost: {host}\r\nCookie: SID={cookie}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    assert_eq!(read_reply(&mut stream).status, 200);
}

fn origin_body(env: &Env, target_prefix: &str) -> Option<Vec<u8>> {
    env.origin_hits
        .lock()
        .unwrap()
        .iter()
        .find(|seen| seen.target.starts_with(target_prefix))
        .map(|seen| seen.body.clone())
}

fn origin_expected_continue(env: &Env, target_prefix: &str) -> bool {
    env.origin_hits
        .lock()
        .unwrap()
        .iter()
        .any(|seen| seen.target.starts_with(target_prefix) && seen.expect)
}

fn origin_hits_for(env: &Env, target_prefix: &str) -> usize {
    env.origin_hits
        .lock()
        .unwrap()
        .iter()
        .filter(|seen| seen.target.starts_with(target_prefix))
        .count()
}

fn jev_calls_for(env: &Env, marker: &str) -> usize {
    env.jev_calls
        .lock()
        .unwrap()
        .get(marker)
        .copied()
        .unwrap_or(0)
}

fn record(env: &Env, request_id: &str) -> DecisionRecord {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let found = env
            .records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.request_id == request_id)
            .cloned();
        if let Some(found) = found {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "no decision row for {request_id}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn names() -> Vec<(&'static str, usize)> {
    vec![
        ("48k", 48 * KIB),
        ("64k", 64 * KIB),
        ("64k1", 64 * KIB + 1),
        ("512k", 512 * KIB),
        ("1m", MIB),
        ("1m1", MIB + 1),
        ("3m", 3 * MIB),
    ]
}

/// Design test 1: the origin gets exactly the bytes the client sent, sized or chunked, at every size
/// around the Pingora replay buffer (64 KiB) and the read limit (1 MiB).
#[test]
fn bodies_of_every_size_reach_the_origin_byte_for_byte() {
    let _serial = serial();
    assert_eq!(REQUEST_BODY_MAX, MIB);
    let env = env();
    for framing in [Framing::Length, Framing::Chunked] {
        let tag = if framing == Framing::Length {
            "cl"
        } else {
            "ck"
        };
        for (name, size) in names() {
            let cookie = format!("s-intact-{tag}-{name}");
            confirm(env, &cookie);
            let marker = format!("mk-intact-{tag}-{name}");
            let target = format!("/api/{marker}");
            let body = filler(size);
            let reply = post(env, "POST", &target, &cookie, framing, &body);
            assert_eq!(reply.status, 200, "{tag} {name}: {}", reply.head);
            assert_eq!(
                origin_body(env, &format!("/api/{marker}")).as_deref(),
                Some(body.as_slice()),
                "{tag} {name}: the origin received different bytes"
            );
            let row = record(env, &reply.request_id);
            assert_eq!(row.outcome, Outcome::Allowed, "{tag} {name}");
            assert_ne!(row.decision_path, DecisionPath::BodyNotInspectable);
            // Exactly 1 MiB is read whole; one byte more is the first over-limit size.
            let over = size > MIB;
            assert_eq!(row.trace.body_over_limit, over, "{tag} {name}");
            assert!(!over || row.trace.values_truncated, "{tag} {name}");
            assert_eq!(row.trace.body_bytes, size as u64, "{tag} {name}");
            assert!(
                jev_calls_for(env, &marker) >= 1,
                "{tag} {name}: Jev was not asked"
            );
        }
    }
}

/// A form body: `pad_before` bytes of padding, the `q` field, then `pad_after` bytes of padding.
fn form_body(pad_before: usize, q: &str, pad_after: usize) -> Vec<u8> {
    let before = String::from_utf8(filler(pad_before)).unwrap();
    let after = String::from_utf8(filler(pad_after)).unwrap();
    format!("pad={before}&q={q}&tail={after}").into_bytes()
}

/// Design test 2: an injection inside the first 1 MiB is refused; one after it is forwarded and
/// the row says that the rest of the body was not judged.
#[test]
fn an_injection_is_judged_inside_the_first_mebibyte_and_not_after_it() {
    let _serial = serial();
    let env = env();
    let form = Some("application/x-www-form-urlencoded");
    // 900 KiB of padding, then the payload: inside the first MiB of a 2 MiB body.
    let cookie = "s-inject-in";
    confirm(env, cookie);
    let inside = form_body(900 * KIB, "1+union+select+2", MIB);
    assert!(inside.len() > MIB + 900 * KIB);
    let reply = post_as(
        env,
        "POST",
        "/api/mk-inject-in",
        cookie,
        Framing::Length,
        form,
        &inside,
    );
    assert_eq!(reply.status, 403, "{}", reply.head);
    assert_eq!(origin_hits_for(env, "/api/mk-inject-in"), 0);
    let row = record(env, &reply.request_id);
    assert_eq!(row.decision_path, DecisionPath::JevDeny);
    assert!(row.trace.body_over_limit);

    // 1.2 MiB of padding first: the payload starts after the first MiB.
    let cookie = "s-inject-out";
    confirm(env, cookie);
    let outside = form_body(MIB + 200 * KIB, "1+union+select+2", 4 * KIB);
    let reply = post_as(
        env,
        "POST",
        "/api/mk-inject-out",
        cookie,
        Framing::Length,
        form,
        &outside,
    );
    // A known gap (docs/02 section 2.5): the part after the first MiB is not judged.
    assert_eq!(reply.status, 200, "{}", reply.head);
    assert_eq!(
        origin_body(env, "/api/mk-inject-out").as_deref(),
        Some(outside.as_slice())
    );
    let row = record(env, &reply.request_id);
    assert!(row.trace.body_over_limit);
    assert!(row.trace.values_truncated);
    assert_eq!(row.trace.body_bytes, outside.len() as u64);
}

/// Design test 11: a request that was not read whole is never allowed from the cache, so the
/// same request is judged again.
#[test]
fn an_over_limit_request_is_judged_every_time() {
    let _serial = serial();
    let env = env();
    let cookie = "s-nocache";
    confirm(env, cookie);
    let body = filler(MIB + 4 * KIB);
    for round in 1..=2 {
        let reply = post(
            env,
            "POST",
            "/api/mk-nocache",
            cookie,
            Framing::Length,
            &body,
        );
        assert_eq!(reply.status, 200);
        let row = record(env, &reply.request_id);
        assert_eq!(row.decision_path, DecisionPath::JevAllow, "round {round}");
        assert!(jev_calls_for(env, "mk-nocache") >= round);
    }
}

/// What a site with `on_body_over_limit: reject` answers for a body over the read limit: 413, a
/// row that says so, no Jev call, nothing at the origin.
fn assert_refused_as_too_large(env: &Env, reply: &Reply, marker: &str, label: &str) {
    assert_eq!(reply.status, 413, "{label}: {}", reply.head);
    assert_eq!(jev_calls_for(env, marker), 0, "{label}: Jev was asked");
    assert_eq!(
        origin_hits_for(env, &format!("/api/{marker}")),
        0,
        "{label}"
    );
    let row = record(env, &reply.request_id);
    assert_eq!(
        row.decision_path,
        DecisionPath::BodyNotInspectable,
        "{label}"
    );
    assert_eq!(row.outcome, Outcome::Blocked, "{label}");
    assert_eq!(row.status, Some(413), "{label}");
    assert_eq!(
        row.trace.refused.as_deref(),
        Some("body_not_inspectable"),
        "{label}"
    );
    assert!(row.trace.body_over_limit, "{label}");
    assert_eq!(row.trace.body_bytes, REQUEST_BODY_MAX as u64, "{label}");
}

/// `on_body_over_limit: reject`, Content-Length and chunked: a body over the limit is refused
/// with 413, one that fits (exactly the limit) is judged and forwarded whole, and a refused
/// request is refused again, never cached. The same bodies to a default site are forwarded (see
/// `bodies_of_every_size_reach_the_origin_byte_for_byte`).
#[test]
fn a_site_that_rejects_refuses_a_body_over_the_limit_with_413() {
    let _serial = serial();
    let env = env();
    for framing in [Framing::Length, Framing::Chunked] {
        let tag = if framing == Framing::Length {
            "cl"
        } else {
            "ck"
        };
        let cookie = format!("s-reject-{tag}");
        confirm_on(env, REJECT_HOST, &cookie);
        // At the limit: judged whole and forwarded.
        let fits = filler(MIB);
        let fit_target = format!("/api/mk-reject-fits-{tag}");
        let reply = post_to(
            env,
            REJECT_HOST,
            "POST",
            &fit_target,
            &cookie,
            framing,
            None,
            &fits,
        );
        assert_eq!(reply.status, 200, "{tag}: {}", reply.head);
        assert_eq!(
            origin_body(env, &fit_target).as_deref(),
            Some(fits.as_slice())
        );
        assert!(!record(env, &reply.request_id).trace.body_over_limit);
        // One byte over, and well over: refused, every time.
        for (round, size) in [(1, MIB + 1), (2, MIB + 1), (3, MIB + 8 * KIB)] {
            let marker = format!("mk-reject-{tag}-{round}");
            let body = filler(size);
            let reply = post_to(
                env,
                REJECT_HOST,
                "POST",
                &format!("/api/{marker}"),
                &cookie,
                framing,
                None,
                &body,
            );
            assert_refused_as_too_large(env, &reply, &marker, &format!("{tag} {size}"));
        }
    }
}

/// The default and an explicit `allow` forward the same request that `reject` refuses.
#[test]
fn a_default_site_still_forwards_a_body_over_the_limit() {
    let _serial = serial();
    let env = env();
    let cookie = "s-default-over";
    confirm(env, cookie);
    let body = filler(MIB + 8 * KIB);
    let reply = post(
        env,
        "POST",
        "/api/mk-default-over",
        cookie,
        Framing::Length,
        &body,
    );
    assert_eq!(reply.status, 200, "{}", reply.head);
    assert_eq!(
        origin_body(env, "/api/mk-default-over").as_deref(),
        Some(body.as_slice())
    );
    let row = record(env, &reply.request_id);
    assert_ne!(row.decision_path, DecisionPath::BodyNotInspectable);
    assert!(row.trace.body_over_limit);
}

/// A bypassed path is never read, so a body of any size on it passes even on a rejecting site; and
/// the client that waits for `100 Continue` there is answered by the edge, which keeps `Expect`
/// from the origin.
#[test]
fn a_bypassed_upload_is_not_refused_and_gets_its_continue_from_the_edge() {
    let _serial = serial();
    let env = env();
    let body = filler(MIB + 8 * KIB);
    let mut stream = connect(env);
    let head = request_head(
        REJECT_HOST,
        "POST",
        "/static/mk-bypass-expect",
        "none",
        &[("Expect", "100-continue")],
        Framing::Length,
        body.len(),
    );
    stream.write_all(head.as_bytes()).unwrap();
    let first = read_line(&mut stream).expect("an interim response");
    assert!(first.starts_with("HTTP/1.1 100"), "{first}");
    assert!(read_line(&mut stream).unwrap().is_empty());
    stream.write_all(&body).unwrap();
    let reply = read_reply(&mut stream);
    assert_eq!(reply.status, 200, "{}", reply.head);
    assert_eq!(
        origin_body(env, "/static/mk-bypass-expect").as_deref(),
        Some(body.as_slice())
    );
    assert!(
        !origin_expected_continue(env, "/static/mk-bypass-expect"),
        "the origin was sent Expect"
    );
}

/// Design test 3: a client that waits for `100 Continue` gets it, and then the body is forwarded.
#[test]
fn a_client_that_waits_for_continue_gets_it_and_its_body_is_forwarded() {
    let _serial = serial();
    let env = env();
    for framing in [Framing::Length, Framing::Chunked] {
        let tag = if framing == Framing::Length {
            "cl"
        } else {
            "ck"
        };
        let cookie = format!("s-expect-{tag}");
        confirm(env, &cookie);
        let body = filler(200 * KIB);
        let mut stream = connect(env);
        let head = request_head(
            "big.test",
            "POST",
            &format!("/api/mk-expect-{tag}"),
            &cookie,
            &[("Expect", "100-continue")],
            framing,
            body.len(),
        );
        stream.write_all(head.as_bytes()).unwrap();
        // Nothing of the body is sent until the edge says to.
        let first = read_line(&mut stream).expect("an interim response");
        assert!(first.starts_with("HTTP/1.1 100"), "{first}");
        assert!(read_line(&mut stream).unwrap().is_empty());
        let payload = match framing {
            Framing::Length => body.clone(),
            Framing::Chunked => chunked(&body),
        };
        stream.write_all(&payload).unwrap();
        let reply = read_reply(&mut stream);
        assert_eq!(reply.status, 200, "{tag}: {}", reply.head);
        assert_eq!(
            origin_body(env, &format!("/api/mk-expect-{tag}")).as_deref(),
            Some(body.as_slice())
        );
    }
}

/// Design test 5 (H1): a sender that stops halfway is cut off at the window with 408, nothing is
/// judged and nothing reaches the origin; the slot is free again afterwards.
#[test]
fn a_stalled_upload_is_cut_off_with_408_before_it_is_judged() {
    let _serial = serial();
    let env = tight();
    let cookie = "s-stall";
    confirm(env, cookie);
    let mut stream = connect(env);
    let head = request_head(
        "big.test",
        "POST",
        "/api/mk-stall",
        cookie,
        &[],
        Framing::Length,
        500 * KIB,
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&filler(1_000)).unwrap();
    let started = Instant::now();
    let reply = read_reply(&mut stream);
    assert_eq!(reply.status, 408, "{}", reply.head);
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(origin_hits_for(env, "/api/mk-stall"), 0);
    assert_eq!(jev_calls_for(env, "mk-stall"), 0);
}

/// Design test 9: with every slot held by a request that is being judged (Jev is slow) the next
/// large request is answered 503 without being judged, a small one still goes through, and the
/// slots come back afterwards.
#[test]
fn when_every_slot_is_taken_a_large_request_is_refused_with_503_unjudged() {
    let _serial = serial();
    let env = tight();
    let cookie = "s-quota";
    confirm(env, cookie);
    let mut holders = Vec::new();
    for index in 0..2 {
        let mut stream = connect(env);
        let body = filler(200 * KIB);
        let head = request_head(
            "big.test",
            "POST",
            &format!("/api/mk-hang-{index}"),
            cookie,
            &[],
            Framing::Length,
            body.len(),
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&body).unwrap();
        holders.push(stream);
    }
    // Let the edge take both slots and ask the slow Jev.
    std::thread::sleep(Duration::from_millis(600));

    // A small request needs no slot.
    let small = post(
        env,
        "POST",
        "/api/mk-quota-small",
        cookie,
        Framing::Length,
        &filler(1_000),
    );
    assert_eq!(small.status, 200, "{}", small.head);

    // A large one waits for a slot, finds none inside the window and is refused.
    let started = Instant::now();
    let body = filler(200 * KIB);
    let mut stream = connect(env);
    let head = request_head(
        "big.test",
        "POST",
        "/api/mk-quota-big",
        cookie,
        &[],
        Framing::Length,
        body.len(),
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    let refused = read_reply(&mut stream);
    assert_eq!(refused.status, 503, "{}", refused.head);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(origin_hits_for(env, "/api/mk-quota-big"), 0);
    assert_eq!(jev_calls_for(env, "mk-quota-big"), 0);

    // The holders finish once the slow Jev answers, and the slots are free again.
    for mut holder in holders {
        assert_eq!(read_reply(&mut holder).status, 200);
    }
    let after = post(
        env,
        "POST",
        "/api/mk-quota-after",
        cookie,
        Framing::Length,
        &filler(300 * KIB),
    );
    assert_eq!(after.status, 200, "{}", after.head);
}

/// Design test 7 (reduced): several over-limit requests at once all arrive intact.
#[test]
fn concurrent_over_limit_uploads_all_arrive_intact() {
    let _serial = serial();
    let env = env();
    let handles: Vec<_> = (0..4)
        .map(|index| {
            std::thread::spawn(move || {
                let env = env;
                let cookie = format!("s-conc-{index}");
                confirm(env, &cookie);
                let body = filler(MIB + 64 * KIB + index);
                let reply = post(
                    env,
                    "POST",
                    &format!("/api/mk-conc-{index}"),
                    &cookie,
                    if index % 2 == 0 {
                        Framing::Length
                    } else {
                        Framing::Chunked
                    },
                    &body,
                );
                assert_eq!(reply.status, 200, "{}", reply.head);
                assert_eq!(
                    origin_body(env, &format!("/api/mk-conc-{index}")).as_deref(),
                    Some(body.as_slice())
                );
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("an upload failed");
    }
}

/// A body shorter than its Content-Length is a client error, not a hang: the edge does not forward
/// a partial request.
#[test]
fn a_body_that_ends_before_its_content_length_is_not_forwarded() {
    let _serial = serial();
    let env = env();
    let cookie = "s-short";
    confirm(env, cookie);
    let mut stream = connect(env);
    let head = request_head(
        "big.test",
        "POST",
        "/api/mk-short",
        cookie,
        &[],
        Framing::Length,
        300 * KIB,
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&filler(10 * KIB)).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let reply = read_reply(&mut stream);
    assert_ne!(reply.status, 200, "{}", reply.head);
    assert_eq!(origin_hits_for(env, "/api/mk-short"), 0);
}

/// Runs `program`; `None` when it is not installed.
fn tool(program: &str, args: &[&str]) -> Option<std::process::Output> {
    match std::process::Command::new(program).args(args).output() {
        Ok(output) => Some(output),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("{program}: {error}"),
    }
}

/// A self-signed certificate and key for `big.test` in `dir`, or `None` (with a notice) when
/// `openssl` or `curl` is missing, so that the HTTP/2 test skips instead of failing.
fn self_signed(dir: &std::path::Path) -> Option<(String, String)> {
    std::fs::create_dir_all(dir).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let made = tool(
        "openssl",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=big.test",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ],
    );
    let Some(made) = made else {
        eprintln!("SKIPPED: openssl is not installed");
        return None;
    };
    assert!(made.status.success(), "{made:?}");
    if tool("curl", &["--version"]).is_none() {
        eprintln!("SKIPPED: curl is not installed");
        return None;
    }
    Some((
        cert.to_str().unwrap().to_owned(),
        key.to_str().unwrap().to_owned(),
    ))
}

/// Design test 5: over TLS with HTTP/2 the same bodies reach the origin intact, and one over the
/// limit is judged by its first MiB and flagged. `curl` speaks HTTP/2 and `openssl` makes the
/// certificate; a machine without them cannot run this test (CI has both).
#[test]
fn http2_uploads_reach_the_origin_intact_and_over_limit_ones_are_flagged() {
    let _serial = serial();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("large_body_h2");
    let Some(tls) = self_signed(&dir) else {
        return;
    };
    let env = Box::leak(Box::new(start(None, Some(&tls), false)));
    let base = format!("https://big.test:{}", env.edge_port);
    let resolve = format!("big.test:{}:127.0.0.1", env.edge_port);
    let curl = |args: &[&str]| -> (u16, String) {
        let mut all = vec![
            "--silent",
            "--http2",
            "--insecure",
            "--resolve",
            &resolve,
            "--max-time",
            "120",
            "--output",
            "/dev/null",
            "--dump-header",
            "-",
            "--write-out",
            "\n%{http_version} %{http_code}",
        ];
        all.extend_from_slice(args);
        let out = tool("curl", &all).expect("curl");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let last = text.lines().last().unwrap_or_default().to_owned();
        let mut parts = last.split(' ');
        let version = parts.next().unwrap_or_default();
        assert_eq!(version, "2", "{text}");
        (parts.next().unwrap_or("0").parse().unwrap_or(0), text)
    };
    let cookie = "SID=s-h2";
    let (status, text) = curl(&["--cookie", cookie, &format!("{base}/api/home")]);
    assert_eq!(status, 200, "{text}");
    for (name, size) in [
        ("h2-small", 48 * KIB),
        ("h2-edge", MIB),
        ("h2-over", 3 * MIB),
    ] {
        let body = filler(size);
        let file = dir.join(name);
        std::fs::write(&file, &body).unwrap();
        let (status, text) = curl(&[
            "--cookie",
            cookie,
            "--request",
            "POST",
            "--data-binary",
            &format!("@{}", file.to_str().unwrap()),
            "--header",
            "Content-Type: application/octet-stream",
            &format!("{base}/api/mk-{name}"),
        ]);
        assert_eq!(status, 200, "{name}: {text}");
        assert_eq!(
            origin_body(env, &format!("/api/mk-{name}")).as_deref(),
            Some(body.as_slice()),
            "{name}"
        );
        let id = text
            .lines()
            .find_map(|line| line.strip_prefix("x-xshield-request-id: "))
            .unwrap_or_else(|| panic!("{name}: no request id in {text}"))
            .trim()
            .to_owned();
        let row = record(env, &id);
        assert_eq!(row.trace.body_over_limit, size > MIB, "{name}");
        assert_eq!(row.trace.body_bytes, size as u64, "{name}");
    }
    h2_reject_site(env, &dir, cookie, &curl);
}

/// The same over HTTP/2 against a site with `on_body_over_limit: reject`: the body at the limit
/// goes through, one over it is refused with 413.
fn h2_reject_site(
    env: &Env,
    dir: &std::path::Path,
    cookie: &str,
    curl: &dyn Fn(&[&str]) -> (u16, String),
) {
    let reject_base = format!("https://{REJECT_HOST}:{}", env.edge_port);
    let reject_resolve = format!("{REJECT_HOST}:{}:127.0.0.1", env.edge_port);
    let (status, text) = curl(&[
        "--resolve",
        &reject_resolve,
        "--cookie",
        cookie,
        &format!("{reject_base}/api/home"),
    ]);
    assert_eq!(status, 200, "{text}");
    for (name, size) in [("h2-reject-fits", MIB), ("h2-reject-over", MIB + 8 * KIB)] {
        let file = dir.join(name);
        std::fs::write(&file, filler(size)).unwrap();
        let (status, text) = curl(&[
            "--resolve",
            &reject_resolve,
            "--cookie",
            cookie,
            "--request",
            "POST",
            "--data-binary",
            &format!("@{}", file.to_str().unwrap()),
            "--header",
            "Content-Type: application/octet-stream",
            &format!("{reject_base}/api/mk-{name}"),
        ]);
        if size > MIB {
            assert_eq!(status, 413, "{name}: {text}");
            assert_eq!(jev_calls_for(env, &format!("mk-{name}")), 0, "{name}");
            assert_eq!(
                origin_hits_for(env, &format!("/api/mk-{name}")),
                0,
                "{name}"
            );
            let id = text
                .lines()
                .find_map(|line| line.strip_prefix("x-xshield-request-id: "))
                .unwrap_or_else(|| panic!("{name}: no request id in {text}"))
                .trim()
                .to_owned();
            let row = record(env, &id);
            assert_eq!(
                row.decision_path,
                DecisionPath::BodyNotInspectable,
                "{name}"
            );
            assert_eq!(row.status, Some(413), "{name}");
            assert!(row.trace.body_over_limit, "{name}");
            assert_eq!(row.trace.body_bytes, REQUEST_BODY_MAX as u64, "{name}");
        } else {
            assert_eq!(status, 200, "{name}: {text}");
        }
    }
}

/// Design test 8: a request whose first attempt fails on a connection the origin has already
/// closed is sent again from the replay buffer, and the origin gets the whole body once. A `PUT`
/// larger than the old 64 KiB buffer and a chunked one over a MiB both go through.
#[test]
fn a_request_resent_after_a_dead_connection_carries_its_whole_body() {
    let _serial = serial();
    let env = Box::leak(Box::new(start(None, None, true)));
    let cookie = "s-retry";
    confirm(env, cookie);
    for (index, (framing, size)) in [
        (Framing::Length, 300 * KIB),
        (Framing::Chunked, 300 * KIB),
        (Framing::Length, MIB),
        (Framing::Chunked, MIB),
    ]
    .into_iter()
    .enumerate()
    {
        let body = filler(size);
        let target = format!("/api/mk-retry-{index}");
        let reply = post(env, "PUT", &target, cookie, framing, &body);
        assert_eq!(reply.status, 200, "{index}: {}", reply.head);
        // The origin saw the body whole, however many times the edge had to try.
        assert_eq!(
            origin_body(env, &target).as_deref(),
            Some(body.as_slice()),
            "{index}"
        );
    }
}
