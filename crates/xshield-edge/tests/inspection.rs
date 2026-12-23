//! One synthetic login, one editable order, identical saves. Only the coverage
//! of this turn's independent checks changes. All three listeners are private.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use pingora::http::RequestHeader;
use pingora::prelude::Opt;
use serde_json::{Value, json};
use xshield_core::context::log::BusinessAiEvent;
use xshield_core::context::trace::{SafetyScope, SafetyVerdict};
use xshield_core::context::{Conclusion, ContextKind, DecisionRecord, Outcome, SiteSpec};
use xshield_edge::proxy::EdgeProxy;
use xshield_edge::server::build_server;
use xshield_edge::sink::DecisionSink;
use xshield_edge::sites::{EdgeSite, SiteTable};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::{Judge, evidence_digest};
use xshield_judge::jev::JevClient;
use xshield_judge::state::Prompt;

const TIMEOUT: Duration = Duration::from_secs(5);
const MODEL: &str = "xshield-evidence-v1";
const RID: &str = "x-xshield-request-id";
const COOKIE: &str = "SID=synthetic-order-session";
const SAVE: &str = r#"{"id":1001,"action":"edit","title":"Blue notebook"}"#;
const LIST: &str = r#"[{"id":1001,"canEdit":true}]"#;

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

// Both the origin and the checked model see actual HTTP/1.1 requests. Keep
// only request IDs across calls. Never print the request, even on failure.
fn serve(
    reply: impl Fn(&str, &[u8]) -> (u16, String, String) + Send + Sync + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let reply = Arc::clone(&reply);
            std::thread::spawn(move || {
                let mut stream = stream.unwrap();
                stream.set_read_timeout(Some(TIMEOUT)).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut head).unwrap() > 0);
                }
                let len = header(&head, "content-length")
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let (status, extra, data) = reply(&head, &body);
                write!(stream, "HTTP/1.1 {status} X\r\n{extra}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}", data.len()).unwrap();
            });
        }
    });
    addr
}

fn origin(hits: mpsc::Sender<String>) -> SocketAddr {
    serve(move |head, body| {
        hits.send(header(head, RID).unwrap().into()).unwrap();
        assert_eq!(header(head, "host"), Some("orders.test"));
        assert_eq!(header(head, "x-forwarded-for"), Some("127.0.0.1"));
        let cookie = header(head, "cookie");
        match head.lines().next().unwrap() {
            "GET /app.css HTTP/1.1" => {
                assert!(cookie.is_none() && body.is_empty());
                (204, String::new(), String::new())
            }
            "POST /login HTTP/1.1" => {
                assert!(cookie.is_none() && body == b"{}");
                (
                    302,
                    format!("Set-Cookie: {COOKIE}; Path=/; HttpOnly\r\nLocation: /orders\r\n"),
                    String::new(),
                )
            }
            "GET /orders HTTP/1.1" => {
                assert!(cookie == Some(COOKIE) && body.is_empty());
                (200, String::new(), LIST.into())
            }
            "POST /save HTTP/1.1" => {
                assert!(cookie == Some(COOKIE) && body == SAVE.as_bytes());
                assert_eq!(header(head, "content-type"), Some("application/json"));
                (200, String::new(), "{}".into())
            }
            _ => panic!("unexpected origin request"),
        }
    })
}

// Compare the entire small fixture, including every header and the exact JSON
// bytes. No other method, query, field, duplicate or extra header is covered.
fn matches_fixture(req: &RequestHeader, body: &[u8]) -> bool {
    let (cookie, expected) = match (req.method.as_str(), req.uri.path()) {
        ("POST", "/login") => (None, "{}"),
        ("GET", "/orders") => (Some(COOKIE), ""),
        ("POST", "/save") => (Some(COOKIE), SAVE),
        _ => return false,
    };
    let headers = &req.headers;
    let post = req.method == http::Method::POST;
    req.version == http::Version::HTTP_11
        && req.uri.query().is_none()
        && req.uri.authority().is_none()
        && headers.len() == 2 + usize::from(cookie.is_some()) + 2 * usize::from(post)
        && headers.get("host").is_some_and(|v| v == "orders.test")
        && headers.get("connection").is_some_and(|v| v == "close")
        && headers.get("cookie").map(http::HeaderValue::as_bytes) == cookie.map(str::as_bytes)
        && (!post
            || (headers
                .get("content-type")
                .is_some_and(|v| v == "application/json")
                && headers
                    .get("content-length")
                    .is_some_and(|v| v == expected.len().to_string().as_str())))
        && body == expected.as_bytes()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Check {
    Complete,
    MissingTitleResult,
    PartialReceipt,
    Veto,
}

#[derive(Default)]
struct Checks {
    // Configure the fixture before starting a client. Once inspected, each
    // result belongs to exactly one gateway request, even for identical saves.
    next: Option<Check>,
    pending: HashMap<String, Check>,
}

impl Checks {
    fn inspect(&mut self, id: &str, req: &RequestHeader, body: &[u8]) -> SafetyVerdict {
        assert!(matches_fixture(req, body));
        let check = self.next.take().expect("one check per request");
        assert!(self.pending.insert(id.into(), check).is_none());
        match check {
            Check::MissingTitleResult => SafetyVerdict::Unknown,
            Check::Veto => SafetyVerdict::Attack,
            Check::Complete | Check::PartialReceipt => SafetyVerdict::Benign,
        }
    }
}

struct Call {
    id: String,
    resume: mpsc::Sender<()>,
}

fn answer(model: &str) -> Value {
    json!({
        "model": model,
        "answers": {
            "access":{"type":"choice","choice":"ALLOW","probabilities":{"ALLOW":1.0,"DENY":0.0,"UNKNOWN":0.0}},
            "attack":{"type":"choice","choice":"BENIGN","probabilities":{"BENIGN":1.0,"ATTACK":0.0,"UNKNOWN":0.0}}
        }
    })
}

fn provider(checked: Arc<Mutex<Checks>>, calls: mpsc::Sender<Call>) -> SocketAddr {
    let questions: Value = serde_json::from_str(&Prompt::business_ai().questions_json()).unwrap();
    let list_id = OnceLock::new();
    serve(move |head, body| {
        assert!(head.starts_with("POST /v1/systemone HTTP/1.1\r\n"));
        let id = header(head, RID).unwrap();
        let input: Value = serde_json::from_slice(body).unwrap();
        assert!(input["model"] == MODEL && input["questions"] == questions);
        let request = &input["state"]["request"];
        let business = &request["business_ai"];
        assert!(business["version"] == 1 && business["incomplete"] == false);
        let mut reply = answer(MODEL);
        match request["path"].as_str().unwrap() {
            "/login" => {}
            "/orders" => list_id.set(id.to_owned()).unwrap(),
            "/save" => {
                assert!(business["action"] == "edit" && business["fields"] == json!(["title"]));
                assert_eq!(business["targets"].as_array().unwrap().len(), 1);
                let target = &business["targets"][0];
                assert!(
                    target["origin"] == "allow"
                        && target["source"].as_str() == Some(list_id.get().unwrap().as_str())
                );
                reply["answers"]["business_ai"] = json!({
                    "version":1, "action":"edit", "fields":["title"], "incomplete":false,
                    "targets":[{"object":target["object"], "source":target["source"],
                                "choice":"ALLOW", "reason":"origin_allow"}],
                    "reason":"origin_allow"
                });
            }
            _ => panic!("unexpected model path"),
        }
        let text = std::str::from_utf8(body).unwrap();
        assert!(!text.contains("synthetic-order-session") && !text.contains("Blue notebook"));
        // Wait before looking up the inspection, so the test can force both
        // receipt lookup and delivery to occur in reverse request order.
        let (resume, wait) = mpsc::channel();
        calls
            .send(Call {
                id: id.into(),
                resume,
            })
            .unwrap();
        wait.recv_timeout(TIMEOUT).unwrap();
        let check = checked
            .lock()
            .unwrap()
            .pending
            .remove(id)
            .expect("current inspection");
        let scope = if check == Check::PartialReceipt {
            "partial"
        } else {
            "request"
        };
        reply["security"] = json!({
            "version":1,"request_id":id,"input_sha256":evidence_digest(body),"scope":scope,"choice":"BENIGN"
        });
        (200, String::new(), reply.to_string())
    })
}

fn edge(
    origin: SocketAddr,
    provider: SocketAddr,
    sink: DecisionSink,
    model: &str,
    inspect: impl Fn(&str, &RequestHeader, &[u8]) -> SafetyVerdict + Send + Sync + 'static,
) -> SocketAddr {
    let spec = SiteSpec::from_value(&json!({
        "name":"orders","hosts":["orders.test"],"origin":format!("http://{origin}"),
        "session":{"cookie":"SID"},"entries":["POST /login","GET /orders"],
        "mode":"enforce","business_ai":{}, "bypass":["/app.css"]
    }))
    .unwrap();
    let sites = Arc::new(SiteTable::new());
    sites.replace(vec![Arc::new(EdgeSite::new(spec, 1, 1700).unwrap())]);
    let client = JevClient::new(
        &format!("http://{provider}/v1/systemone"),
        "fixture",
        model,
        TIMEOUT,
    )
    .unwrap();
    let judge = Arc::new(Judge::new(ContextKey::new(vec![9; 32]), client));
    let proxy = EdgeProxy::new(sites, judge, sink, "edge-test".into())
        .unwrap()
        .with_request_inspector(inspect);
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let server = build_server(proxy, &[addr.to_string()], None, Some(Opt::default())).unwrap();
    std::thread::spawn(move || server.run_forever());
    let start = Instant::now();
    while TcpStream::connect(addr).is_err() {
        assert!(start.elapsed() < TIMEOUT, "edge startup");
        std::thread::sleep(Duration::from_millis(10));
    }
    addr
}

fn request(addr: SocketAddr, line: &str, cookie: Option<&str>, body: &str, status: u16) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "{line} HTTP/1.1\r\nHost: orders.test\r\nConnection: close\r\n"
    )
    .unwrap();
    if let Some(value) = cookie {
        write!(stream, "Cookie: {value}\r\n").unwrap();
    }
    if !body.is_empty() {
        write!(
            stream,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
        .unwrap();
    }
    write!(stream, "\r\n{body}").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert_eq!(
        response
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap(),
        status,
        "{line}"
    );
    response
}

fn receive<T>(rx: &mut tokio::sync::mpsc::Receiver<T>) -> T {
    let start = Instant::now();
    loop {
        if let Ok(value) = rx.try_recv() {
            return value;
        }
        assert!(start.elapsed() < TIMEOUT, "missing decision event");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn synchronous(record: &DecisionRecord, complete: bool) {
    let audit = record.trace.business_ai.as_ref().unwrap();
    assert_eq!(audit.mode, "sync");
    assert_eq!(audit.status, "completed");
    assert_eq!((audit.attempts, audit.finished_batches), (1, 1));
    let assessment = audit.assessment.unwrap();
    assert_eq!(assessment.access, Conclusion::Allow);
    if complete {
        assert_eq!(record.outcome, Outcome::Allowed);
        assert_eq!(audit.model, Some(Conclusion::Allow));
        assert_eq!(assessment.safety, SafetyVerdict::Benign);
        assert_eq!(assessment.scope, SafetyScope::Request);
    } else {
        assert_eq!(record.outcome, Outcome::Blocked);
        assert_eq!(audit.policy, "unknown_deny");
        assert_eq!(audit.model, Some(Conclusion::Unknown));
        assert_eq!(assessment.safety, SafetyVerdict::Unknown);
        assert_eq!(assessment.scope, SafetyScope::Partial);
    }
}

fn check_login(first: &DecisionRecord, orders: &DecisionRecord) {
    let issuance = first.trace.response.as_ref().unwrap();
    assert!(issuance.entry_passed && !issuance.after_would_block);
    let session = issuance.issued_session.as_deref().unwrap();
    assert_eq!(orders.context, Some(ContextKind::Session));
    assert!(!session.is_empty() && orders.session == session);
    let entries = orders
        .trace
        .session
        .as_ref()
        .unwrap()
        .entries_passed
        .as_ref()
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.request_id.as_ref() == Some(&first.request_id))
    );
}

struct Fixture {
    addr: SocketAddr,
    checks: Arc<Mutex<Checks>>,
    asked: mpsc::Receiver<Call>,
    forwarded: mpsc::Receiver<String>,
    records: tokio::sync::mpsc::Receiver<DecisionRecord>,
    events: tokio::sync::mpsc::Receiver<BusinessAiEvent>,
}

struct Pending {
    client: std::thread::JoinHandle<String>,
    call: Call,
    check: Check,
}

impl Fixture {
    fn new() -> Self {
        let (mut sink, records) = DecisionSink::channel(16);
        let events = sink.analysis_channel();
        let (hits, forwarded) = mpsc::channel();
        let (calls, asked) = mpsc::channel();
        let checks = Arc::new(Mutex::new(Checks::default()));
        let inspector = Arc::clone(&checks);
        let addr = edge(
            origin(hits),
            provider(Arc::clone(&checks), calls),
            sink,
            MODEL,
            move |id, req, body| inspector.lock().unwrap().inspect(id, req, body),
        );
        Self {
            addr,
            checks,
            asked,
            forwarded,
            records,
            events,
        }
    }

    fn start(
        &self,
        line: &'static str,
        cookie: Option<&'static str>,
        body: &'static str,
        status: u16,
        check: Check,
    ) -> Pending {
        assert!(self.checks.lock().unwrap().next.replace(check).is_none());
        let addr = self.addr;
        let client = std::thread::spawn(move || request(addr, line, cookie, body, status));
        let call = self.asked.recv_timeout(TIMEOUT).unwrap();
        assert!(self.checks.lock().unwrap().pending.contains_key(&call.id));
        Pending {
            client,
            call,
            check,
        }
    }

    fn finish(&mut self, pending: Pending) -> (String, DecisionRecord) {
        let Pending {
            client,
            call,
            check,
        } = pending;
        let response = if check == Check::Veto {
            // The client must receive the refusal before the async reply.
            let response = client.join().unwrap();
            call.resume.send(()).unwrap();
            response
        } else {
            call.resume.send(()).unwrap();
            client.join().unwrap()
        };
        let record = receive(&mut self.records);
        assert_eq!(header(&response, RID), Some(call.id.as_str()));
        assert_eq!(record.request_id, call.id);
        if check == Check::Complete {
            assert_eq!(self.forwarded.recv_timeout(TIMEOUT).unwrap(), call.id);
        } else {
            assert!(self.forwarded.try_recv().is_err());
        }
        (response, record)
    }

    fn login_and_list(&mut self) -> (DecisionRecord, DecisionRecord) {
        let login = self.start("POST /login", None, "{}", 302, Check::Complete);
        let (response, first) = self.finish(login);
        synchronous(&first, true);
        assert_eq!(header(&response, "location"), Some("/orders"));
        let cookie = header(&response, "set-cookie")
            .unwrap()
            .split_once(';')
            .unwrap()
            .0;
        assert!(matches!(cookie, COOKIE));
        let list = self.start("GET /orders", Some(COOKIE), "", 200, Check::Complete);
        let (response, orders) = self.finish(list);
        synchronous(&orders, true);
        assert!(response.contains(LIST));
        check_login(&first, &orders);
        (first, orders)
    }

    fn start_save(&self, check: Check) -> Pending {
        let status = if check == Check::Complete { 200 } else { 403 };
        self.start("POST /save", Some(COOKIE), SAVE, status, check)
    }

    fn finish_save(&mut self, pending: Pending, orders: &DecisionRecord) -> String {
        let check = pending.check;
        let (_, save) = self.finish(pending);
        assert_eq!(save.context, Some(ContextKind::Session));
        assert_eq!(save.session, orders.session);
        let audit = save.trace.business_ai.as_ref().unwrap();
        assert_eq!(audit.action, "edit");
        assert_eq!(audit.targets.len(), 1);
        assert_eq!(audit.targets[0].origin, "allow");
        assert_eq!(audit.targets[0].source.as_ref(), Some(&orders.request_id));
        if check == Check::Veto {
            assert_eq!(save.outcome, Outcome::Blocked);
            assert_eq!(audit.mode, "async");
            assert_eq!(audit.policy, "gateway_deny");
            assert!(audit.assessment.is_none());
            for expected in ["started", "completed"] {
                let event = receive(&mut self.events);
                assert_eq!(event.request_id, save.request_id);
                assert_eq!(event.business_ai.status, expected);
                assert!(event.business_ai.assessment.is_none());
            }
        } else {
            assert!(audit.references_supported && audit.references_complete);
            synchronous(&save, check == Check::Complete);
        }
        save.request_id
    }

    fn assert_drained(&mut self) {
        assert!(self.asked.try_recv().is_err() && self.forwarded.try_recv().is_err());
        assert!(self.records.try_recv().is_err() && self.events.try_recv().is_err());
        let checks = self.checks.lock().unwrap();
        assert!(checks.pending.is_empty() && checks.next.is_none());
    }
}

#[test]
fn each_order_save_needs_current_independent_coverage() {
    let mut fixture = Fixture::new();
    let (first, orders) = fixture.login_and_list();
    let mut ids = std::collections::HashSet::from([first.request_id, orders.request_id.clone()]);
    for check in [
        Check::Complete,
        Check::MissingTitleResult,
        Check::PartialReceipt,
        Check::Veto,
    ] {
        let save = fixture.start_save(check);
        assert!(ids.insert(fixture.finish_save(save, &orders)));
    }
    fixture.assert_drained();
}

#[test]
fn concurrent_identical_saves_keep_their_own_out_of_order_receipts() {
    let mut fixture = Fixture::new();
    let (_, orders) = fixture.login_and_list();
    // Vary the service receipt and the local verdict independently. Both
    // clients send exactly the same save under the same login.
    for (slow, fast) in [
        (Check::PartialReceipt, Check::Complete),
        (Check::Complete, Check::MissingTitleResult),
    ] {
        let first = fixture.start_save(slow);
        let second = fixture.start_save(fast);
        assert_ne!(first.call.id, second.call.id);
        assert_eq!(fixture.checks.lock().unwrap().pending.len(), 2);
        fixture.finish_save(second, &orders);
        let checks = fixture.checks.lock().unwrap();
        assert_eq!(checks.pending.len(), 1);
        assert!(checks.pending.contains_key(&first.call.id));
        drop(checks);
        fixture.finish_save(first, &orders);
        fixture.assert_drained();
    }
}

#[test]
fn public_file_skips_inspection_and_model_on_checked_site() {
    let mut fixture = Fixture::new();
    let response = request(fixture.addr, "GET /app.css", None, "", 204);
    let record = receive(&mut fixture.records);
    assert_eq!(header(&response, RID), Some(record.request_id.as_str()));
    assert_eq!(
        fixture.forwarded.recv_timeout(TIMEOUT).unwrap(),
        record.request_id
    );
    assert_eq!(record.outcome, Outcome::Allowed);
    let audit = record.trace.business_ai.unwrap();
    assert_eq!(audit.mode, "static");
    assert!(audit.assessment.is_none());
    fixture.assert_drained();
}

#[test]
fn ordinary_business_model_skips_the_extra_inspector() {
    const COMPAT: &str = "scripted";
    let (sink, mut records) = DecisionSink::channel(4);
    let (hits, forwarded) = mpsc::channel();
    let (calls, asked) = mpsc::channel();
    let (inspected, inspections) = mpsc::channel();
    let provider = serve(move |head, body| {
        let input: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(input["model"], COMPAT);
        assert_eq!(input["state"]["request"]["business_ai"]["version"], 1);
        calls.send(header(head, RID).unwrap().to_owned()).unwrap();
        (200, String::new(), answer(COMPAT).to_string())
    });
    let addr = edge(origin(hits), provider, sink, COMPAT, move |id, _, _| {
        inspected.send(id.to_owned()).unwrap();
        SafetyVerdict::Unknown
    });
    let response = request(addr, "POST /login", None, "{}", 302);
    let record = receive(&mut records);
    assert_eq!(header(&response, RID), Some(record.request_id.as_str()));
    assert_eq!(asked.recv_timeout(TIMEOUT).unwrap(), record.request_id);
    assert_eq!(forwarded.recv_timeout(TIMEOUT).unwrap(), record.request_id);
    assert_eq!(record.outcome, Outcome::Allowed);
    let audit = record.trace.business_ai.unwrap();
    assert_eq!(audit.model, Some(Conclusion::Allow));
    assert!(audit.assessment.is_none());
    assert!(inspections.try_recv().is_err());
}
