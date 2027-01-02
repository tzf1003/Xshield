//! Traffic an application encrypts itself, end to end (docs/03 section 3.2.4): a real Pingora
//! edge, a plain-socket origin and a scripted model. The recipes and the traffic are those of
//! the engine's tests (`xshield-judge/tests/data/takeover/`), made by real front-end libraries.
//! Every key was made for testing.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, decrypt, encrypt};
use pingora::prelude::Opt;
use serde_json::{Value, json};
use xshield_core::context::takeover::PublicKey;
use xshield_core::context::{DecisionPath, DecisionRecord, Outcome, SiteSpec, Skip};
use xshield_core::model::GATEWAY_JEV_ENDPOINT;
use xshield_edge::proxy::EdgeProxy;
use xshield_edge::server::build_server;
use xshield_edge::sink::DecisionSink;
use xshield_edge::sites::{EdgeSite, Opener, SiteTable};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::Judge;
use xshield_judge::jev::{JevFailure, JevPort};
use xshield_judge::state::{ACCESS_OPTIONS, ATTACK_OPTIONS};
use xshield_judge::takeover::{
    Engine, Keys, OriginKey, Outcome as Opening, PageKey, Request, SwapPair,
};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(10);
const OWN_MODEL: &str = "https://scripted.test/v1/systemone";

// ---- the model ----

/// Denies a `patient-...` value the session was never shown; counts and keeps every question.
#[derive(Clone)]
struct Model {
    endpoint: &'static str,
    calls: Arc<AtomicUsize>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Model {
    fn at(endpoint: &'static str) -> Self {
        Self {
            endpoint,
            calls: Arc::new(AtomicUsize::new(0)),
            asked: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn probabilities(options: [&str; 3], winner: &str) -> Value {
    let mut map = serde_json::Map::new();
    for option in options {
        let share = if option == winner { 0.9 } else { 0.05 };
        map.insert(option.to_owned(), json!(share));
    }
    Value::Object(map)
}

#[async_trait]
impl JevPort for Model {
    fn model(&self) -> String {
        "scripted".to_owned()
    }

    fn route(&self) -> String {
        "scripted".to_owned()
    }

    fn endpoint(&self) -> String {
        self.endpoint.to_owned()
    }

    fn endpoint_host(&self) -> String {
        "scripted.test".to_owned()
    }

    fn default_timeout(&self) -> Duration {
        Duration::from_secs(2)
    }

    async fn ask(&self, body: Vec<u8>, _timeout: Duration) -> Result<Vec<u8>, JevFailure> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.asked
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(&body).into_owned());
        let document: Value = serde_json::from_slice(&body).expect("request is JSON");
        let unseen = document["state"]["request"]["values"]
            .as_array()
            .is_some_and(|values| {
                values.iter().any(|value| {
                    value["value"]
                        .as_str()
                        .is_some_and(|text| text.starts_with("patient-"))
                        && value["seen_as"].as_array().is_some_and(Vec::is_empty)
                })
            });
        let access = if unseen { "DENY" } else { "ALLOW" };
        Ok(json!({"model": "scripted", "answers": {
            "access": {"type": "choice", "choice": access, "probabilities": probabilities(ACCESS_OPTIONS, access)},
            "attack": {"type": "choice", "choice": "BENIGN", "probabilities": probabilities(ATTACK_OPTIONS, "BENIGN")},
        }})
        .to_string()
        .into_bytes())
    }
}

// ---- the origin ----

/// A request as one end of a connection read it.
#[derive(Debug, Clone)]
struct Message {
    /// The request or status line.
    start: String,
    /// Names in lower case, in the order sent.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Message {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn status(&self) -> u16 {
        self.start
            .split(' ')
            .nth(1)
            .expect("status")
            .parse()
            .unwrap()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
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

fn read_message(stream: &mut TcpStream) -> Option<Message> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
    let start = lines.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(name, _)| name == "transfer-encoding");
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok());
    let mut body = Vec::new();
    if chunked {
        // Chunk by chunk: a request is not followed by the end of the connection.
        loop {
            let size = usize::from_str_radix(&read_line(stream)?, 16).ok()?;
            let mut chunk = vec![0; size + 2];
            stream.read_exact(&mut chunk).ok()?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    } else if let Some(length) = length {
        body = vec![0; length];
        stream.read_exact(&mut body).ok()?;
    } else if !start.starts_with("HTTP/") {
    } else {
        let _ = stream.read_to_end(&mut body);
    }
    Some(Message {
        start,
        headers,
        body,
    })
}

#[derive(Clone)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Answer {
    fn json(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.into(),
        }
    }

    fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

type Reply = dyn Fn(&Message) -> Answer + Send + Sync;

/// An origin with no authorization at all, which keeps what it received.
fn origin(reply: Arc<Reply>) -> (u16, mpsc::Receiver<Message>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (seen, received) = mpsc::channel();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (reply, seen) = (Arc::clone(&reply), seen.clone());
            std::thread::spawn(move || {
                let Some(message) = read_message(&mut stream) else {
                    return;
                };
                let answer = reply(&message);
                seen.send(message).unwrap();
                let mut head = format!("HTTP/1.1 {} X\r\n", answer.status);
                for (name, value) in &answer.headers {
                    write!(head, "{name}: {value}\r\n").unwrap();
                }
                let length = answer.body.len();
                write!(head, "Content-Length: {length}\r\n").unwrap();
                // A `stale` answer does not say that the origin closes, so the gateway keeps the
                // connection for the next request, which then finds it dead and is sent again.
                if !answer.headers.iter().any(|(name, _)| name == "x-stale") {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&answer.body);
            });
        }
    });
    (port, received)
}

// ---- the edge ----

struct Gateway {
    port: u16,
    records: mpsc::Receiver<DecisionRecord>,
    seen: mpsc::Receiver<Message>,
    model: Model,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// A gateway serving `sites`, each made for the port of an origin that answers with `reply`.
fn gateway(
    model: Model,
    reply: Arc<Reply>,
    sites: impl FnOnce(u16) -> Vec<Arc<EdgeSite>>,
) -> Gateway {
    gateway_with(model, reply, sites, None)
}

/// As [`gateway`], serving TLS with the certificate and key files of `tls`.
fn gateway_with(
    model: Model,
    reply: Arc<Reply>,
    sites: impl FnOnce(u16) -> Vec<Arc<EdgeSite>>,
    tls: Option<&(String, String)>,
) -> Gateway {
    let (origin_port, seen) = origin(reply);
    let table = Arc::new(SiteTable::new());
    table.replace(sites(origin_port));
    let (sink, mut rows) = DecisionSink::channel(4096);
    let (records_in, records) = mpsc::channel();
    std::thread::spawn(move || {
        while let Some(row) = rows.blocking_recv() {
            let _ = records_in.send(row);
        }
    });
    let judge = Arc::new(Judge::new(ContextKey::new(vec![9; 32]), model.clone()));
    let port = free_port();
    let server = build_server(
        EdgeProxy::new(table, judge, sink, "edge-test".to_owned()).expect("judge threads"),
        &[format!("127.0.0.1:{port}")],
        tls,
        Some(Opt::default()),
    )
    .expect("server");
    std::thread::spawn(move || server.run_forever());
    let started = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(started.elapsed() < TIMEOUT, "edge did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    Gateway {
        port,
        records,
        seen,
        model,
    }
}

/// What one request produced.
struct Exchange {
    reply: Message,
    record: DecisionRecord,
    /// What the origin received, when the request reached it.
    forwarded: Option<Message>,
}

impl Gateway {
    fn send(
        &self,
        host: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Exchange {
        self.exchange(host, method, target, headers, (body, false))
    }

    /// As [`Gateway::send`], with the body in chunks of no declared length when `chunked`.
    fn exchange(
        &self,
        host: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        (body, chunked): (&[u8], bool),
    ) -> Exchange {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
        let mut head =
            format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in headers {
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        if chunked {
            head.push_str("Transfer-Encoding: chunked\r\n");
        } else if method == "POST" || !body.is_empty() {
            write!(head, "Content-Length: {}\r\n", body.len()).unwrap();
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).expect("send head");
        // An over-limit body may be refused before all of it is taken.
        if chunked {
            for piece in body.chunks(64) {
                let _ = write!(stream, "{:x}\r\n", piece.len());
                let _ = stream.write_all(piece);
                let _ = stream.write_all(b"\r\n");
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        } else {
            let _ = stream.write_all(body);
        }
        let reply = read_message(&mut stream).expect("a reply");
        let id = reply
            .header("x-xshield-request-id")
            .expect("request id")
            .to_owned();
        let record = loop {
            let record = self.records.recv_timeout(TIMEOUT).expect("a record");
            if record.request_id == id {
                break record;
            }
        };
        let forwarded = self.seen.try_recv().ok();
        Exchange {
            reply,
            record,
            forwarded,
        }
    }
}

fn engine(spec: &SiteSpec, secrets: &[(&str, &str)]) -> Engine {
    let takeover = spec
        .takeover()
        .expect("a takeover section")
        .takeover()
        .clone();
    let secrets: BTreeMap<String, Zeroizing<String>> = secrets
        .iter()
        .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
        .collect();
    Engine::load(takeover, secrets).expect("the recipes load")
}

fn site(mut config: Value, origin_port: u16, secrets: &[(&str, &str)]) -> Arc<EdgeSite> {
    config["origin"] = json!(format!("http://127.0.0.1:{origin_port}"));
    let spec = SiteSpec::from_value(&config).expect("spec");
    let engine = spec.takeover().map(|_| engine(&spec, secrets));
    let site = EdgeSite::new(spec, 1, 1_700).expect("site");
    Arc::new(match engine {
        Some(engine) => site.with_takeover(Arc::new(Opener::new(engine))),
        None => site,
    })
}

// ---- the protocols made by real front-end libraries ----

fn vector(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../xshield-judge/tests/data/takeover")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).expect("test data")).expect("json")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn pairs(value: &Value) -> Vec<(&str, &str)> {
    value
        .as_array()
        .expect("a list")
        .iter()
        .map(|pair| (text(&pair[0]), text(&pair[1])))
        .collect()
}

/// The strings and numbers a JSON document holds, so that they can be looked for in a row.
fn leaves(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) if text.len() >= 2 && text.len() <= 64 => found.push(text.clone()),
        Value::Number(number) => found.push(number.to_string()),
        Value::Array(list) => list.iter().for_each(|item| leaves(item, found)),
        Value::Object(map) => map.values().for_each(|item| leaves(item, found)),
        _ => {}
    }
}

#[test]
fn real_clients_requests_are_judged_in_plain_and_forwarded_as_sent() {
    // b1 swaps the key in the page. Here the page is left alone and the gateway holds the private
    // key of the pair the page wraps with, as when an administrator gives the origin's own.
    for name in [
        "a1", "a2", "a3", "a4", "a5", "a6", "b1", "c1", "d2", "f1", "f3",
    ] {
        let data = vector(name);
        let mut takeover = data["takeover"].clone();
        let mut secrets: Vec<(String, String)> = data["keys"]["secrets"]
            .as_object()
            .expect("secrets")
            .iter()
            .map(|(name, value)| (name.clone(), text(value).to_owned()))
            .collect();
        if name == "b1" {
            let swapped = takeover.to_string().replace(" swap", " secret:origin_key");
            takeover = serde_json::from_str(&swapped).expect("json");
            // Its answer is wrapped for a key the page makes, which a later change opens.
            takeover["recipes"][0]
                .as_object_mut()
                .expect("a recipe")
                .remove("response");
            let private = text(&data["keys"]["swap"][0]["gateway"]);
            secrets.push(("origin_key".to_owned(), private.to_owned()));
        }
        let exchanges = data["exchanges"].as_array().expect("exchanges").clone();
        let answers: HashMap<String, Value> = exchanges
            .iter()
            .filter_map(|e| {
                let key = format!("{} {}", text(&e["request"]["method"]), e["request"]["body"]);
                e.get("answer").map(|answer| (key, answer.clone()))
            })
            .collect();
        let reply: Arc<Reply> = Arc::new(move |message: &Message| {
            let method = message.start.split(' ').next().unwrap();
            let sent = Value::String(message.text());
            let answer = &answers[&format!("{method} {sent}")];
            let headers = pairs(&answer["headers"])
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            Answer {
                status: u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
                headers,
                body: text(&answer["body"]).as_bytes().to_vec(),
            }
        });
        let host = format!("{name}.test");
        let entries = [format!("/{name}/*")];
        let borrowed: Vec<(&str, &str)> = secrets
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let gate = gateway(Model::at(OWN_MODEL), reply, |port| {
            let config = json!({
                "name": name, "hosts": [format!("{name}.test")], "mode": "enforce",
                "session": {"header": "x-session"}, "entries": entries, "takeover": takeover,
            });
            vec![site(config, port, &borrowed)]
        });
        for exchange in &exchanges {
            let request = &exchange["request"];
            let (method, path) = (text(&request["method"]), text(&request["path"]));
            let query = request["query"].as_str().unwrap_or("");
            let target = if query.is_empty() {
                path.to_owned()
            } else {
                format!("{path}?{query}")
            };
            let headers = pairs(&request["headers"]);
            let body = request["body"].as_str().unwrap_or("").as_bytes();
            let done = gate.send(&host, method, &target, &headers, body);
            let label = format!("{name} {}", exchange["name"]);
            assert_eq!(done.reply.status(), 200, "{label} {:?}", done.record);
            let forwarded = done.forwarded.expect("reached the origin");
            assert_eq!(
                forwarded.start,
                format!("{method} {target} HTTP/1.1"),
                "{label}"
            );
            assert_eq!(forwarded.body, body, "{label}");
            for (key, value) in &headers {
                assert_eq!(forwarded.header(key), Some(*value), "{label} {key}");
            }
            let taken = done.record.trace.takeover.as_ref().expect("a recipe");
            let opens = &exchange["opens"];
            let expected = if opens == "nothing" { "none" } else { "opened" };
            assert_eq!(taken.request, expected, "{label}");
            let row = serde_json::to_string(&done.record).unwrap();
            if let Some(plain) = opens["body"].as_str() {
                let mut expected = Vec::new();
                if let Ok(document) = serde_json::from_str::<Value>(plain) {
                    leaves(&document, &mut expected);
                }
                let values: Vec<&str> = done
                    .record
                    .trace
                    .values
                    .iter()
                    .map(|value| value.value.as_str())
                    .collect();
                assert!(
                    expected.is_empty()
                        || expected.iter().any(|leaf| values.contains(&leaf.as_str())),
                    "{label}: {expected:?} not in {values:?}"
                );
            }
            // A password inside the ciphertext is hidden like any other.
            assert!(!row.contains("New#"), "{label}: {row}");
            if let Some(answer) = exchange.get("answer") {
                assert_eq!(done.reply.text(), text(&answer["body"]), "{label}");
            }
        }
    }
}

// ---- an application that encrypts both directions, held to what it was shown ----

const KEY: &str = "0123456789abcdef";

fn seal(plain: &str) -> String {
    let bytes = encrypt(
        Cipher::aes_128_ecb(),
        KEY.as_bytes(),
        None,
        plain.as_bytes(),
    )
    .unwrap();
    openssl::base64::encode_block(&bytes)
}

fn unseal(sealed: &str) -> String {
    let bytes = openssl::base64::decode_block(sealed).unwrap();
    let plain = decrypt(Cipher::aes_128_ecb(), KEY.as_bytes(), None, &bytes).unwrap();
    String::from_utf8(plain).unwrap()
}

fn wrap(plain: &str) -> String {
    json!({"data": seal(plain)}).to_string()
}

fn recipes() -> Value {
    let pipeline = "json:data | base64 | aes-ecb secret:k";
    json!({"recipes": [{
        "name": "signed",
        "when": {"path": ["/api/patient/detail"]},
        "request": {
            "data": pipeline,
            "sign": {"at": "json:sign", "is": "= {json:uid}{json:data} | hmac-sha256 secret:k"}
        }
    }, {
        "name": "api",
        "when": {"path": ["/api/*"]},
        "request": {"data": pipeline, "beside": ["json:uid"]},
        "response": {"data": pipeline}
    }]})
}

/// The origin of the test application: a login, a list and any record, encrypted both ways.
fn application() -> Arc<Reply> {
    let issued = AtomicUsize::new(0);
    Arc::new(move |message: &Message| {
        let target = message.start.split(' ').nth(1).unwrap();
        match target {
            "/login" => {
                let session = format!("SID=s{}; Path=/", issued.fetch_add(1, Ordering::SeqCst));
                Answer::json(r#"{"ok":true}"#).with("set-cookie", &session)
            }
            "/home" => Answer {
                status: 200,
                headers: vec![("content-type".into(), "text/html; charset=utf-8".into())],
                body: b"<!doctype html><html><head></head><body>hi</body></html>".to_vec(),
            },
            "/api/list" => {
                // A request an observing gateway passed on may be any bytes.
                let next = serde_json::from_slice::<Value>(&message.body)
                    .ok()
                    .and_then(|asked| asked["data"].as_str().map(unseal))
                    .and_then(|plain| serde_json::from_str::<Value>(&plain).ok())
                    .and_then(|plain| plain["page"].as_u64())
                    .unwrap_or(1);
                Answer::json(wrap(&format!(
                    r#"{{"rows":[{{"patientId":"patient-{next}"}}]}}"#
                )))
            }
            "/api/broken" => Answer::json(r#"{"data":"bm90IGNpcGhlcnRleHQ="}"#),
            "/api/auth/refresh" => {
                Answer::json(wrap(r#"{"data":{"accessToken":"token-0000000000000002"}}"#))
            }
            _ => Answer::json(wrap(r#"{"ok":true}"#)),
        }
    })
}

/// A request that carries a number beside the ciphertext and signs both.
fn signed(uid: &str, plain: &str) -> String {
    let data = seal(plain);
    let key = PKey::hmac(KEY.as_bytes()).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    signer.update(format!("{uid}{data}").as_bytes()).unwrap();
    let tag = signer.sign_to_vec().unwrap();
    let mut sign = String::new();
    for byte in tag {
        write!(sign, "{byte:02x}").unwrap();
    }
    json!({"uid": uid, "data": data, "sign": sign}).to_string()
}

fn clinic(mode: &str, extra: &Value, port: u16, host: &str) -> Arc<EdgeSite> {
    let mut config = json!({
        "name": host.trim_end_matches(".test"), "hosts": [host], "mode": mode,
        "session": {"cookie": "SID"}, "entries": ["/login"], "takeover": recipes(),
    });
    if let (Some(config), Some(extra)) = (config.as_object_mut(), extra.as_object()) {
        config.extend(extra.clone());
    }
    site(config, port, &[("k", KEY)])
}

fn business(mode: &str, port: u16, host: &str) -> Arc<EdgeSite> {
    let entries = [
        "POST /login",
        "GET /home",
        "POST /api/list",
        "POST /api/open",
        "POST /api/patient/detail",
        "POST /api/broken",
    ];
    clinic(
        mode,
        &json!({"business_ai": {}, "entries": entries}),
        port,
        host,
    )
}

/// Logs in and returns the session cookie.
fn login(gate: &Gateway, host: &str) -> String {
    let done = gate.send(host, "POST", "/login", &[], b"");
    assert_eq!(done.reply.status(), 200);
    let cookie = done.reply.header("set-cookie").expect("a session");
    cookie.split(';').next().unwrap().to_owned()
}

fn post(gate: &Gateway, host: &str, path: &str, cookie: &str, body: &str) -> Exchange {
    let headers = [("Cookie", cookie), ("Content-Type", "application/json")];
    gate.send(host, "POST", path, &headers, body.as_bytes())
}

fn open(gate: &Gateway, host: &str, cookie: &str, patient: &str) -> Exchange {
    let body = wrap(&format!(r#"{{"patientId":"{patient}"}}"#));
    post(gate, host, "/api/open", cookie, &body)
}

fn list(gate: &Gateway, host: &str, cookie: &str, page: u64) -> Exchange {
    let done = post(
        gate,
        host,
        "/api/list",
        cookie,
        &wrap(&format!(r#"{{"page":{page}}}"#)),
    );
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    done
}

#[test]
fn an_encrypted_application_is_held_to_what_it_was_shown() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        vec![
            clinic("enforce", &json!({}), port, "clinic.test"),
            business("enforce", port, "business.test"),
        ]
    });
    for host in ["clinic.test", "business.test"] {
        let cookie = login(&gate, host);
        let listed = list(&gate, host, &cookie, 7);
        // The response teaches although it is encrypted, and says that the gateway opens it.
        let marker = listed
            .reply
            .headers
            .iter()
            .find(|(name, value)| value == "+" && name.starts_with("x-"))
            .unwrap_or_else(|| panic!("no marker: {:?}", listed.reply.headers));
        assert_eq!(marker.0.len(), 14);
        let shown = open(&gate, host, &cookie, "patient-7");
        assert_eq!(shown.reply.status(), 200, "{host} {:?}", shown.record);
        let refused = open(&gate, host, &cookie, "patient-99");
        assert_eq!(refused.reply.status(), 403, "{host} {:?}", refused.record);
        assert!(refused.forwarded.is_none(), "{host}");
        // A number written beside the ciphertext is judged too. A business site judges each
        // record once, so there the ciphertext names none.
        let inside = if host == "business.test" {
            r#"{"note":1}"#
        } else {
            r#"{"patientId":"patient-7"}"#
        };
        let mut beside: Value = serde_json::from_str(&wrap(inside)).unwrap();
        beside["uid"] = json!("patient-99");
        let done = post(&gate, host, "/api/open", &cookie, &beside.to_string());
        assert_eq!(done.reply.status(), 403, "{host} {:?}", done.record);
        beside["uid"] = json!("patient-7");
        let done = post(&gate, host, "/api/open", &cookie, &beside.to_string());
        assert_eq!(done.reply.status(), 200, "{host} {:?}", done.record);
        assert_eq!(done.forwarded.unwrap().body, beside.to_string().as_bytes());
        // So is one that the signature reads as it was sent.
        for (number, status) in [("patient-99", 403), ("patient-7", 200)] {
            let body = signed(number, inside);
            let done = post(&gate, host, "/api/patient/detail", &cookie, &body);
            assert_eq!(done.reply.status(), status, "{host} {:?}", done.record);
        }
    }
}

#[test]
fn a_token_renewed_in_an_encrypted_body_continues_the_login() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        vec![clinic(
            "enforce",
            &json!({"session": {"header": "authorization"}, "entries": ["/api/list"]}),
            port,
            "bearer.test",
        )]
    });
    let send = |path: &str, token: &str, plain: &str| {
        let token = format!("Bearer {token}");
        let headers = [
            ("Authorization", token.as_str()),
            ("Content-Type", "application/json"),
        ];
        gate.send(
            "bearer.test",
            "POST",
            path,
            &headers,
            wrap(plain).as_bytes(),
        )
    };
    let first = "token-0000000000000001";
    let listed = send("/api/list", first, r#"{"page":7}"#);
    assert_eq!(listed.reply.status(), 200, "{:?}", listed.record);
    let renewed = send("/api/auth/refresh", first, "{}");
    assert_eq!(renewed.reply.status(), 200, "{:?}", renewed.record);
    let shown = send(
        "/api/open",
        "token-0000000000000002",
        r#"{"patientId":"patient-7"}"#,
    );
    assert_eq!(shown.reply.status(), 200, "{:?}", shown.record);
    assert_eq!(shown.record.session, renewed.record.session);
}

#[test]
fn the_next_request_sees_what_an_encrypted_response_taught() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        vec![clinic("enforce", &json!({}), port, "clinic.test")]
    });
    let cookie = login(&gate, "clinic.test");
    for page in 100..300 {
        list(&gate, "clinic.test", &cookie, page);
        let done = open(&gate, "clinic.test", &cookie, &format!("patient-{page}"));
        assert_eq!(done.reply.status(), 200, "{page} {:?}", done.record);
    }
}

/// The reason a request does not open, its body and its extra headers.
type Unopenable = (&'static str, Vec<u8>, Vec<(&'static str, &'static str)>);

fn unopenable() -> Vec<Unopenable> {
    let good = wrap(r#"{"patientId":"patient-7"}"#);
    let sealed = seal(r#"{"patientId":"patient-7"}"#);
    let long = format!(r#"{{"patientId":"{}"}}"#, "x".repeat(1024 * 1024));
    vec![
        (
            "unknown_field",
            format!(r#"{{"data":"{sealed}","extra":1}}"#).into_bytes(),
            vec![],
        ),
        (
            "duplicate",
            format!(r#"{{"data":"{sealed}","data":"{sealed}"}}"#).into_bytes(),
            vec![],
        ),
        (
            "duplicate",
            wrap(r#"{"patientId":"patient-7","patientId":"patient-99"}"#).into_bytes(),
            vec![],
        ),
        (
            "not_json",
            wrap(r#"{"patientId":"patient-7"}{"patientId":"patient-99"}"#).into_bytes(),
            vec![],
        ),
        (
            "encoding",
            good.into_bytes(),
            vec![("Content-Encoding", "gzip")],
        ),
        ("too_large", wrap(&long).into_bytes(), vec![]),
    ]
}

#[test]
fn a_request_that_does_not_open_is_refused_like_any_other_or_observed_without_learning() {
    let model = Model::at(OWN_MODEL);
    let gate = gateway(model, application(), |port| {
        vec![
            clinic("enforce", &json!({}), port, "clinic.test"),
            clinic("observe", &json!({}), port, "watch.test"),
        ]
    });
    let cookie = login(&gate, "clinic.test");
    list(&gate, "clinic.test", &cookie, 7);
    let refused = open(&gate, "clinic.test", &cookie, "patient-99");
    assert_eq!(refused.reply.status(), 403);
    let plain_head = |reply: &Message| {
        let mut headers = reply.headers.clone();
        headers.retain(|(name, _)| name != "x-xshield-request-id" && name != "date");
        let body = reply.text();
        let id = reply.header("x-xshield-request-id").unwrap();
        (reply.start.clone(), headers, body.replace(id, ""))
    };
    // Ciphertext that an application puts in the query is not written down.
    let headers = [
        ("Cookie", cookie.as_str()),
        ("Content-Type", "application/json"),
    ];
    let done = gate.send(
        "clinic.test",
        "POST",
        "/api/list?d=c2VhbGVk",
        &headers,
        b"{\"data\":\"bm90IGNpcGhlcnRleHQ=\"}",
    );
    assert_eq!(done.record.decision_path, DecisionPath::BodyNotInspectable);
    assert_eq!(done.record.query, None);
    let watcher = login(&gate, "watch.test");
    let asked = gate.model.calls();
    for (reason, body, extra) in unopenable() {
        for (host, cookie) in [("clinic.test", &cookie), ("watch.test", &watcher)] {
            let mut headers = vec![
                ("Cookie", cookie.as_str()),
                ("Content-Type", "application/json"),
            ];
            headers.extend(extra.iter().copied());
            let done = gate.send(host, "POST", "/api/list", &headers, &body);
            let record = &done.record;
            assert_eq!(
                record.decision_path,
                DecisionPath::BodyNotInspectable,
                "{reason}"
            );
            let taken = record.trace.takeover.as_ref().expect("a recipe");
            assert_eq!(
                (taken.recipe.as_str(), taken.request.as_str()),
                ("api", reason)
            );
            assert_eq!(record.session.len(), 16, "{reason} {host}");
            assert!(
                record.jev.is_none() && record.trace.risk.is_none(),
                "{reason}"
            );
            if host == "clinic.test" {
                assert_eq!(record.outcome, Outcome::Blocked, "{reason}");
                assert_eq!(
                    plain_head(&done.reply),
                    plain_head(&refused.reply),
                    "{reason}"
                );
                assert!(done.forwarded.is_none(), "{reason}");
            } else {
                assert_eq!(record.outcome, Outcome::WouldBlock, "{reason}");
                assert_eq!(
                    done.forwarded.expect("reached the origin").body,
                    body,
                    "{reason}"
                );
                let learned = record.trace.response.as_ref().expect("observed");
                assert_eq!(learned.skip, Some(Skip::WouldBlock), "{reason}");
            }
        }
    }
    assert_eq!(
        gate.model.calls(),
        asked,
        "no model call for what did not open"
    );
}

#[test]
fn a_response_that_does_not_open_is_a_gap_in_the_evidence() {
    let model = Model::at(OWN_MODEL);
    let gate = gateway(model, application(), |port| {
        vec![business("enforce", port, "business.test")]
    });
    let cookie = login(&gate, "business.test");
    let body = wrap(r#"{"page":1}"#);
    let broken = post(&gate, "business.test", "/api/broken", &cookie, &body);
    assert_eq!(broken.reply.status(), 200, "{:?}", broken.record);
    // Released as the origin sent it, and marked as one the gateway tried to open.
    assert_eq!(broken.reply.text(), r#"{"data":"bm90IGNpcGhlcnRleHQ="}"#);
    let learned = broken.record.trace.response.as_ref().expect("observed");
    assert_eq!(learned.skip, Some(Skip::Sealed));
    let before = gate.model.asked.lock().unwrap().len();
    open(&gate, "business.test", &cookie, "patient-5");
    let asked = gate.model.asked.lock().unwrap();
    let question: Value = serde_json::from_str(&asked[before]).unwrap();
    assert_eq!(
        question["state"]["request"]["business_ai"]["incomplete"], true,
        "{question}"
    );
}

#[test]
fn nothing_of_a_takeover_site_reaches_a_hosted_model() {
    let model = Model::at(GATEWAY_JEV_ENDPOINT);
    let gate = gateway(model, application(), |port| {
        vec![
            clinic("enforce", &json!({}), port, "clinic.test"),
            clinic(
                "enforce",
                &json!({"on_jev_unavailable": "allow"}),
                port,
                "lenient.test",
            ),
            business("enforce", port, "business.test"),
        ]
    });
    // An id the session was never shown is a question for the model. It is answered as for a
    // model that is down: the site's setting decides.
    let refused = |done: &Exchange, status: u16| {
        assert_eq!(done.reply.status(), status, "{:?}", done.record);
        let row = serde_json::to_string(&done.record).unwrap();
        assert!(row.contains("JEV_EXTERNAL_REFUSED"), "{row}");
    };
    for (host, status) in [("clinic.test", 403), ("lenient.test", 200)] {
        let cookie = login(&gate, host);
        refused(&open(&gate, host, &cookie, "patient-99"), status);
    }
    // A business site asks the model already at the login, and queues what it refuses for a
    // later analysis, which must not ask either.
    refused(
        &gate.send("business.test", "POST", "/login", &[], b"{}"),
        403,
    );
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(gate.model.calls(), 0);
}

#[test]
fn a_paused_takeover_judges_like_none_and_marks_nothing() {
    let mut paused = recipes();
    paused["paused"] = json!(true);
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        vec![clinic(
            "enforce",
            &json!({"takeover": paused}),
            port,
            "clinic.test",
        )]
    });
    let cookie = login(&gate, "clinic.test");
    let listed = list(&gate, "clinic.test", &cookie, 7);
    assert!(listed.record.trace.takeover.is_none());
    assert!(!listed.reply.headers.iter().any(|(_, value)| value == "+"));
    let learned = listed.record.trace.response.as_ref().expect("observed");
    assert_ne!(learned.skip, Some(Skip::Sealed));
}

#[test]
fn a_rule_over_response_fields_does_not_release_what_it_cannot_read() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        let rule = json!({"rules": [{
            "key": "POST /api/list", "action": "read", "deny_response_fields": ["rows[].secret"]
        }]});
        let entries = json!({"entries": ["POST /login"], "authorization": rule});
        vec![clinic("enforce", &entries, port, "clinic.test")]
    });
    let cookie = login(&gate, "clinic.test");
    let done = post(
        &gate,
        "clinic.test",
        "/api/list",
        &cookie,
        &wrap(r#"{"page":7}"#),
    );
    assert_eq!(done.reply.status(), 403, "{:?}", done.record);
    assert!(!done.reply.text().contains("data"));
}

#[test]
fn the_business_script_is_told_which_header_marks_what_is_opened() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        let plain = json!({
            "name": "plain", "hosts": ["plain.test"], "mode": "enforce", "business_ai": {},
            "session": {"cookie": "SID"}, "entries": ["POST /login", "GET /home"],
        });
        vec![
            business("enforce", port, "business.test"),
            site(plain, port, &[]),
        ]
    });
    let page = |host: &str| gate.send(host, "GET", "/home", &[], b"").reply.text();
    let marked = page("business.test");
    let at = marked.find("data-sealed=\"x-").expect("the attribute");
    let name = marked[at + 13..].split('"').next().unwrap();
    assert_eq!(name.len(), 14, "{marked}");
    // It names the header that marks a response the gateway opens.
    let cookie = login(&gate, "business.test");
    let listed = list(&gate, "business.test", &cookie, 7);
    assert_eq!(listed.reply.header(name), Some("+"), "{:?}", listed.reply);
    assert!(!page("plain.test").contains("data-sealed"));
}

// ---- keys the gateway swaps for the origin's ----

/// A protocol of the test data as a site that swaps its keys configures it: the gateway holds
/// its own private key, and the origin only opens what is wrapped for the origin's.
struct Swapping {
    data: Value,
    /// The takeover section, with the keys to swap and the pages' own.
    takeover: Value,
    secrets: Vec<(String, String)>,
    /// The recipes as the origin would run them on what it receives.
    origin: Engine,
}

fn swapping(name: &str) -> Swapping {
    let data = vector(name);
    let mut takeover = data["takeover"].clone();
    let mut secrets: Vec<(String, String)> = data["keys"]["secrets"]
        .as_object()
        .expect("secrets")
        .iter()
        .map(|(name, value)| (name.clone(), text(value).to_owned()))
        .collect();
    let mut origin = takeover.clone();
    for recipe in origin["recipes"].as_array_mut().expect("recipes") {
        let request = &mut recipe["request"];
        *request = serde_json::from_str(
            &request
                .to_string()
                .replace(" swap", " secret:xs_origin_key"),
        )
        .expect("json");
        recipe.as_object_mut().expect("a recipe").remove("response");
    }
    let mut known: BTreeMap<String, Zeroizing<String>> = secrets
        .iter()
        .map(|(name, value)| (name.clone(), Zeroizing::new(value.clone())))
        .collect();
    let private = text(&data["keys"]["swap"][0]["originPrivate"]);
    known.insert(
        "xs_origin_key".to_owned(),
        Zeroizing::new(private.to_owned()),
    );
    let origin: xshield_core::context::takeover::Takeover =
        xshield_core::context::takeover::Takeover::from_json(&origin.to_string()).expect("recipes");
    let origin = Engine::load(origin, known).expect("the origin's recipes");
    takeover["swap"] = data["keys"]["swap"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|pair| json!({"in": "html", "key": pair["origin"]}))
        .collect();
    if let Some(page) = data["keys"]["page"].as_array() {
        takeover["page"] = json!([{"in": "html", "key": "pagekey"}]);
        secrets.push(("pagekey".to_owned(), text(&page[0]).to_owned()));
    }
    Swapping {
        data,
        takeover,
        secrets,
        origin,
    }
}

impl Swapping {
    fn opener(&self, spec: &SiteSpec) -> Opener {
        let borrowed: Vec<(&str, &str)> = self
            .secrets
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let swap = self.data["keys"]["swap"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|pair| {
                let written = match text(&pair["kind"]) {
                    "rsa" => PublicKey::Rsa(text(&pair["origin"]).to_owned()),
                    _ => PublicKey::Sm2(text(&pair["origin"]).to_owned()),
                };
                let origin = OriginKey::parse(&written).expect("a public key");
                SwapPair::from_text(origin, text(&pair["gateway"]), "html".to_owned())
                    .and_then(|pair| pair.key())
                    .expect("a pair")
            })
            .collect();
        let page = self
            .secrets
            .iter()
            .filter(|(name, _)| name == "pagekey")
            .map(|(_, key)| PageKey::from_text(key).expect("a page key"))
            .collect();
        Opener::with_keys(engine(spec, &borrowed), swap, page)
    }

    /// A site with these recipes, configured further by `extra`.
    fn site(&self, name: &str, mode: &str, extra: &Value, port: u16) -> Arc<EdgeSite> {
        let mut config = json!({
            "name": name, "hosts": [format!("{name}.test")], "mode": mode,
            "origin": format!("http://127.0.0.1:{port}"),
            "session": {"header": "x-session"}, "entries": ["/b1/*", "/b2/*", "/b3/*", "/b4/*",
            "/d1/*", "/f2/*", "/f4/*", "/account"], "takeover": self.takeover,
        });
        for (key, value) in extra.as_object().expect("extra") {
            if key == "paused" {
                config["takeover"]["paused"] = value.clone();
            } else {
                config[key] = value.clone();
            }
        }
        let spec = SiteSpec::from_value(&config).expect("spec");
        let opener = self.opener(&spec);
        let site = EdgeSite::new(spec, 1, 1_700).expect("site");
        Arc::new(site.with_takeover(Arc::new(opener)))
    }

    fn exchange(&self, name: &str) -> &Value {
        self.data["exchanges"]
            .as_array()
            .expect("exchanges")
            .iter()
            .find(|exchange| exchange["name"] == name)
            .expect("an exchange")
    }

    /// Whether the origin, with its own private key, opens `forwarded` to `expected`.
    fn assert_origin_opens(&self, forwarded: &Message, expected: &Value, at: &str) {
        let target = forwarded.start.split(' ').nth(1).expect("target");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let headers: Vec<(&str, &[u8])> = forwarded
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect();
        let chosen = self
            .origin
            .recipe_for(&Request {
                path,
                query,
                headers: &headers,
                body: &forwarded.body,
            })
            .unwrap_or_else(|| panic!("{at}: no recipe"));
        match self.origin.open_request(chosen, &Keys::default()).outcome {
            Opening::Nothing => assert_eq!(expected, "nothing", "{at}"),
            Opening::Failed(reason) => panic!("{at}: {}", reason.code()),
            Opening::Opened(judged) => {
                if let Some(plain) = expected["body"].as_str() {
                    let body = judged.body.expect("a body");
                    assert_eq!(String::from_utf8_lossy(&body), plain, "{at}");
                }
            }
        }
    }
}

/// What a client sends for one exchange: method, target, headers and body.
fn request_of(exchange: &Value) -> (&str, String, Vec<(&str, &str)>, &[u8]) {
    let request = &exchange["request"];
    let (path, query) = (
        text(&request["path"]),
        request["query"].as_str().unwrap_or(""),
    );
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    (
        text(&request["method"]),
        target,
        pairs(&request["headers"]),
        request["body"].as_str().unwrap_or("").as_bytes(),
    )
}

/// An origin that answers each exchange of a protocol with its recorded answer.
fn recorded(data: &Value) -> Arc<Reply> {
    let exchanges = data["exchanges"].as_array().expect("exchanges").clone();
    let answers: HashMap<String, Value> = exchanges
        .iter()
        .filter_map(|e| {
            let path = text(&e["request"]["path"]).to_owned();
            e.get("answer").map(|answer| (path, answer.clone()))
        })
        .collect();
    Arc::new(move |message: &Message| {
        let target = message.start.split(' ').nth(1).unwrap();
        let path = target.split('?').next().unwrap();
        match answers.get(path) {
            Some(answer) if !answer.is_null() => Answer {
                status: u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
                headers: pairs(&answer["headers"])
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .collect(),
                body: text(&answer["body"]).as_bytes().to_vec(),
            },
            _ => Answer::json(r#"{"ok":true}"#),
        }
    })
}

#[test]
fn a_key_wrapped_for_the_gateway_reaches_the_origin_wrapped_for_the_origin() {
    for name in ["b1", "b2", "b3", "b4", "d1", "f2", "f4"] {
        let swapping = swapping(name);
        let host = format!("{name}.test");
        let gate = gateway(Model::at(OWN_MODEL), recorded(&swapping.data), |port| {
            vec![swapping.site(name, "enforce", &json!({}), port)]
        });
        for exchange in swapping.data["exchanges"].as_array().expect("exchanges") {
            let label = format!("{name} {}", exchange["name"]);
            let (method, target, headers, body) = request_of(exchange);
            for chunked in [false, true] {
                if chunked && body.is_empty() {
                    continue;
                }
                let done = gate.exchange(&host, method, &target, &headers, (body, chunked));
                assert_eq!(done.reply.status(), 200, "{label} {:?}", done.record);
                let forwarded = done.forwarded.expect("reached the origin");
                swapping.assert_origin_opens(&forwarded, &exchange["opens"], &label);
                let taken = done.record.trace.takeover.as_ref().expect("a recipe");
                let opens = exchange["opens"] != "nothing";
                assert_eq!(
                    taken.request,
                    if opens { "opened" } else { "none" },
                    "{label}"
                );
                assert_eq!(taken.rewrapped, opens, "{label}");
                // Every header but those the recipe reads a key from goes on as it came.
                for (key, value) in &headers {
                    if !["encrypt-key", "x-api-encrypt"].contains(key) {
                        assert_eq!(forwarded.header(key), Some(*value), "{label} {key}");
                    }
                }
                if let Some(answer) = exchange.get("answer").filter(|a| !a.is_null()) {
                    assert_eq!(done.reply.text(), text(&answer["body"]), "{label}");
                }
                let row = serde_json::to_string(&done.record).unwrap();
                for pair in swapping.data["keys"]["swap"].as_array().expect("keys") {
                    assert!(!row.contains(text(&pair["gateway"])), "{label}: {row}");
                }
            }
        }
    }
}

#[test]
fn a_retry_sends_the_same_wrapped_bytes_again() {
    let swapping = swapping("b1");
    let reply: Arc<Reply> = Arc::new(|_: &Message| Answer::json("{}").with("x-stale", "1"));
    let gate = gateway(Model::at(OWN_MODEL), reply, |port| {
        vec![swapping.site("b1", "enforce", &json!({}), port)]
    });
    let exchange = swapping.exchange("list");
    let (method, target, headers, body) = request_of(exchange);
    // The first leaves a connection the origin has closed; the second finds it dead and is sent
    // on a new one.
    for _ in 0..3 {
        let done = gate.send("b1.test", method, &target, &headers, body);
        assert_eq!(done.reply.status(), 200, "{:?}", done.record);
        let forwarded = done.forwarded.expect("reached the origin");
        swapping.assert_origin_opens(&forwarded, &exchange["opens"], "retry");
    }
}

#[test]
fn a_request_that_does_not_open_still_has_its_key_wrapped_for_the_origin() {
    let swapping = swapping("b1");
    let gate = gateway(Model::at(OWN_MODEL), recorded(&swapping.data), |port| {
        vec![
            swapping.site("b1", "observe", &json!({}), port),
            swapping.site("b1strict", "enforce", &json!({}), port),
        ]
    });
    let exchange = swapping.exchange("list");
    let (method, target, headers, _) = request_of(exchange);
    let tampered = openssl::base64::encode_block(&[0x5a; 32]);
    let observed = gate.send("b1.test", method, &target, &headers, tampered.as_bytes());
    assert_eq!(observed.reply.status(), 200, "{:?}", observed.record);
    assert_eq!(observed.record.outcome, Outcome::WouldBlock);
    let forwarded = observed.forwarded.expect("reached the origin");
    assert_eq!(forwarded.body, tampered.as_bytes());
    assert_ne!(forwarded.header("encrypt-key"), Some(headers[0].1));
    let taken = observed.record.trace.takeover.expect("a recipe");
    assert!(taken.rewrapped, "{taken:?}");

    let refused = gate.send(
        "b1strict.test",
        method,
        &target,
        &headers,
        tampered.as_bytes(),
    );
    assert_eq!(refused.reply.status(), 403);
    assert!(refused.forwarded.is_none());
    assert!(!refused.record.trace.takeover.expect("a recipe").rewrapped);

    // A page that was loaded before the key was swapped wraps for the origin, as it did.
    let mut old = headers.clone();
    let stale = openssl::base64::encode_block(&[0x11; 128]);
    old[0].1 = &stale;
    let observed = gate.send("b1.test", method, &target, &old, b"x");
    let forwarded = observed.forwarded.expect("reached the origin");
    assert_eq!(forwarded.header("encrypt-key"), Some(stale.as_str()));
    assert!(!observed.record.trace.takeover.expect("a recipe").rewrapped);
    let refused = gate.send("b1strict.test", method, &target, &old, b"x");
    assert_eq!(refused.reply.status(), 403);
}

#[test]
fn a_body_over_the_limit_goes_on_whole_with_the_keys_beside_it_wrapped_again() {
    let swapping = swapping("b1");
    let gate = gateway(Model::at(OWN_MODEL), recorded(&swapping.data), |port| {
        vec![swapping.site("b1", "observe", &json!({}), port)]
    });
    let exchange = swapping.exchange("list");
    let (method, target, headers, _) = request_of(exchange);
    let large = vec![b'A'; 2 * 1024 * 1024];
    let done = gate.send("b1.test", method, &target, &headers, &large);
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    let forwarded = done.forwarded.expect("reached the origin");
    assert_eq!(forwarded.body.len(), large.len());
    assert_ne!(forwarded.header("encrypt-key"), Some(headers[0].1));
    let taken = done.record.trace.takeover.expect("a recipe");
    assert_eq!(
        (taken.request.as_str(), taken.rewrapped),
        ("too_large", true)
    );
}

#[test]
fn a_bypassed_path_and_a_paused_takeover_only_have_their_keys_wrapped_again() {
    let swapping = swapping("d1");
    let path = text(&swapping.exchange("reset")["request"]["path"]).to_owned();
    let named = json!({
        "routes": [{"path": path, "name_from": [["header.x-name"]]}],
        "bypass": [format!("{path}/ping")],
    });
    let gate = gateway(Model::at(OWN_MODEL), recorded(&swapping.data), |port| {
        vec![
            swapping.site("d1", "enforce", &json!({"bypass": ["/d1/*"]}), port),
            swapping.site("d1paused", "enforce", &json!({"paused": true}), port),
            swapping.site("d1named", "enforce", &named, port),
        ]
    });
    let exchange = swapping.exchange("reset");
    let (method, target, headers, body) = request_of(exchange);
    for host in ["d1.test", "d1paused.test"] {
        let done = gate.send(host, method, &target, &headers, body);
        assert_eq!(done.reply.status(), 200, "{host} {:?}", done.record);
        let bypassed = done.record.decision_path == DecisionPath::Bypass;
        assert_eq!(bypassed, host == "d1.test", "{host}");
        let forwarded = done.forwarded.expect("reached the origin");
        swapping.assert_origin_opens(&forwarded, &exchange["opens"], host);
        let taken = done.record.trace.takeover.expect("a recipe");
        assert_eq!(
            (taken.request.as_str(), taken.rewrapped),
            ("not_judged", true)
        );
    }
    // A name the request states is bypassed only once the recipe has opened the request, and the
    // origin still gets the key wrapped for it.
    let mut named = headers.clone();
    named.push(("x-name", "ping"));
    let done = gate.send("d1named.test", method, &target, &named, body);
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert_eq!(done.record.decision_path, DecisionPath::Bypass);
    let forwarded = done.forwarded.expect("reached the origin");
    swapping.assert_origin_opens(&forwarded, &exchange["opens"], "d1named.test");
    let taken = done.record.trace.takeover.expect("a recipe");
    assert_eq!((taken.request.as_str(), taken.rewrapped), ("opened", true));
    // A bypassed path no recipe swaps on is still forwarded as it arrives, whatever its size.
    let large = vec![b'A'; 100 * 1024 * 1024];
    let done = gate.send("d1.test", "POST", "/d1/nothing-here", &[], &large);
    assert_eq!(done.reply.status(), 200);
    assert_eq!(done.forwarded.expect("forwarded").body.len(), large.len());
}

#[test]
fn a_rule_over_response_fields_forwards_the_wrapped_key_too() {
    let swapping = swapping("d1");
    let reply: Arc<Reply> = Arc::new(|message: &Message| {
        let answer = Answer::json(r#"{"rows":[{"a":1}]}"#);
        if message.start.contains(" /login ") {
            answer.with("set-cookie", "SID=s1; Path=/")
        } else {
            answer
        }
    });
    let gate = gateway(Model::at(OWN_MODEL), reply, |port| {
        let rule = json!({"rules": [{
            "key": "POST /d1/reset", "action": "read", "deny_response_fields": ["rows[].secret"]
        }]});
        let extra = json!({
            "authorization": rule, "entries": ["POST /login"], "session": {"cookie": "SID"},
        });
        vec![swapping.site("d1", "enforce", &extra, port)]
    });
    // The rule needs a user, so the session is a logged-in one.
    let cookie = login(&gate, "d1.test");
    let exchange = swapping.exchange("reset");
    let (method, target, mut headers, body) = request_of(exchange);
    headers.push(("cookie", &cookie));
    for chunked in [false, true] {
        let done = gate.exchange("d1.test", method, &target, &headers, (body, chunked));
        assert_eq!(done.reply.status(), 200, "{:?}", done.record);
        let forwarded = done.forwarded.expect("reached the origin");
        swapping.assert_origin_opens(&forwarded, &exchange["opens"], "protected");
    }
}

/// A self-signed certificate and its key, written to files.
fn self_signed() -> (String, String) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("takeover_h2");
    std::fs::create_dir_all(&dir).expect("dir");
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).expect("rsa")).expect("key");
    let mut name = openssl::x509::X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "d1.test").expect("cn");
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().expect("cert");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name).expect("subject");
    cert.set_issuer_name(&name).expect("issuer");
    cert.set_pubkey(&key).expect("public key");
    let now = openssl::asn1::Asn1Time::days_from_now(0).expect("now");
    cert.set_not_before(&now).expect("start");
    let later = openssl::asn1::Asn1Time::days_from_now(2).expect("later");
    cert.set_not_after(&later).expect("end");
    cert.sign(&key, MessageDigest::sha256()).expect("sign");
    let (cert_file, key_file) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_file, cert.build().to_pem().expect("pem")).expect("write");
    std::fs::write(&key_file, key.private_key_to_pem_pkcs8().expect("pem")).expect("write");
    (
        cert_file.to_str().expect("path").to_owned(),
        key_file.to_str().expect("path").to_owned(),
    )
}

/// `curl` speaks HTTP/2; a machine without it cannot run this test (CI has it).
#[test]
fn a_body_with_a_wrapped_key_goes_on_over_http2() {
    if std::process::Command::new("curl")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIPPED: curl is not installed");
        return;
    }
    let swapping = swapping("d1");
    let tls = self_signed();
    let gate = gateway_with(
        Model::at(OWN_MODEL),
        recorded(&swapping.data),
        |port| vec![swapping.site("d1", "enforce", &json!({}), port)],
        Some(&tls),
    );
    let exchange = swapping.exchange("reset");
    let (method, target, headers, body) = request_of(exchange);
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("takeover_h2/body");
    std::fs::write(&file, body).expect("body");
    let url = format!("https://d1.test:{}{target}", gate.port);
    let resolve = format!("d1.test:{}:127.0.0.1", gate.port);
    let data = format!("@{}", file.to_str().expect("path"));
    for sized in [true, false] {
        let mut curl = std::process::Command::new("curl");
        curl.args(["--silent", "--http2", "--insecure", "--resolve", &resolve])
            .args([
                "--noproxy",
                "d1.test",
                "--max-time",
                "20",
                "--request",
                method,
            ])
            .args(["--write-out", "\n%{http_version} %{http_code}"]);
        for (name, value) in &headers {
            curl.arg("--header").arg(format!("{name}: {value}"));
        }
        if !sized {
            // No length on the wire, as a browser sends a streamed body.
            curl.args(["--header", "Content-Length:"]);
        }
        let out = curl
            .args(["--data-binary", &data, &url])
            .output()
            .expect("curl");
        let printed = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(printed.ends_with("\n2 200"), "{sized} {printed}");
        let forwarded = gate.seen.recv_timeout(TIMEOUT).expect("reached the origin");
        swapping.assert_origin_opens(&forwarded, &exchange["opens"], "h2");
        let record = gate.records.recv_timeout(TIMEOUT).expect("a record");
        assert!(
            record.trace.takeover.expect("a recipe").rewrapped,
            "{sized}"
        );
    }
    // A value no recipe reads is wrapped back over HTTP/2 as well.
    let pair = &swapping.data["keys"]["swap"][0];
    let public = PKey::private_key_from_der(
        &openssl::base64::decode_block(text(&pair["gateway"])).expect("base64"),
    )
    .expect("gateway key")
    .rsa()
    .expect("rsa");
    let mut sealed = vec![0; public.size() as usize];
    public
        .public_encrypt(b"correct horse", &mut sealed, openssl::rsa::Padding::PKCS1)
        .expect("wraps");
    let body = json!({"password": openssl::base64::encode_block(&sealed)}).to_string();
    let url = format!("https://d1.test:{}/account", gate.port);
    let out = std::process::Command::new("curl")
        .args(["--silent", "--http2", "--insecure", "--resolve", &resolve])
        .args(["--noproxy", "d1.test", "--max-time", "20"])
        .args(["--header", "content-type: application/json"])
        .args([
            "--write-out",
            "\n%{http_version} %{http_code}",
            "--data",
            &body,
            &url,
        ])
        .output()
        .expect("curl");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(printed.ends_with("\n2 200"), "{printed}");
    let forwarded = gate.seen.recv_timeout(TIMEOUT).expect("reached the origin");
    let sent: Value = serde_json::from_slice(&forwarded.body).expect("json");
    let private = PKey::private_key_from_der(
        &openssl::base64::decode_block(text(&pair["originPrivate"])).expect("base64"),
    )
    .expect("origin key")
    .rsa()
    .expect("rsa");
    let mut plain = vec![0; private.size() as usize];
    let sealed = openssl::base64::decode_block(text(&sent["password"])).expect("base64");
    let length = private
        .private_decrypt(&sealed, &mut plain, openssl::rsa::Padding::PKCS1)
        .expect("the origin opens it");
    assert_eq!(&plain[..length], b"correct horse");
}

#[test]
fn an_origin_key_of_512_bits_is_answered_with_a_longer_one_of_the_gateways() {
    let origin_key =
        PKey::from_rsa(openssl::rsa::Rsa::generate(512).expect("rsa")).expect("origin key");
    let written = openssl::base64::encode_block(&origin_key.public_key_to_der().expect("der"));
    let origin = OriginKey::parse(&PublicKey::Rsa(written.clone())).expect("a public key");
    let pair = SwapPair::generate(origin, "html".to_owned()).expect("a pair");
    let gateway_key = PKey::public_key_from_der(pair.public()).expect("public");
    assert_eq!(gateway_key.bits(), 1024);
    let reply: Arc<Reply> = Arc::new(|_: &Message| Answer::json("{}"));
    let gate = gateway(Model::at(OWN_MODEL), reply, |port| {
        let config = json!({
            "name": "short", "hosts": ["short.test"], "mode": "enforce",
            "origin": format!("http://127.0.0.1:{port}"),
            "session": {"header": "x-session"}, "entries": ["/login"],
            "takeover": {
                "recipes": [{"name": "login", "when": {"path": ["/login"]},
                    "request": {"fields": {"json:password": "base64 | rsa-pkcs1 swap"}}}],
                "swap": [{"in": "html", "key": written}],
            },
        });
        let spec = SiteSpec::from_value(&config).expect("spec");
        let opener = Opener::with_keys(
            engine(&spec, &[]),
            vec![pair.key().expect("key")],
            Vec::new(),
        );
        let site = EdgeSite::new(spec, 1, 1_700).expect("site");
        vec![Arc::new(site.with_takeover(Arc::new(opener)))]
    });
    // The page wraps with the gateway's key.
    let mut sealed = vec![0; 128];
    let wrapped = openssl::rsa::Padding::PKCS1;
    gateway_key
        .rsa()
        .expect("rsa")
        .public_encrypt(b"correct horse", &mut sealed, wrapped)
        .expect("wrapped");
    let body = json!({"password": openssl::base64::encode_block(&sealed)}).to_string();
    let done = gate.send("short.test", "POST", "/login", &[], body.as_bytes());
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    let forwarded: Value = serde_json::from_slice(&done.forwarded.expect("origin").body).unwrap();
    let sent = openssl::base64::decode_block(text(&forwarded["password"])).expect("base64");
    let mut plain = vec![0; 64];
    let length = origin_key
        .rsa()
        .expect("rsa")
        .private_decrypt(&sent, &mut plain, wrapped)
        .expect("the origin opens it");
    assert_eq!(&plain[..length], b"correct horse");
}

/// `/rpc` names its interface in the body and `/side` in the query; `ping` is bypassed on both.
fn routed(port: u16) -> Arc<EdgeSite> {
    let opens = "json:data | base64 | aes-ecb secret:k";
    let config = json!({
        "name": "routed", "hosts": ["routed.test"], "mode": "enforce",
        "session": {"cookie": "SID"}, "entries": ["/login"],
        "routes": [
            {"path": "/rpc", "name_from": [["body.method"]]},
            {"path": "/side/call", "name_from": [["query.method"]]},
        ],
        "bypass": ["/rpc/ping", "/side/call/ping"],
        "takeover": {"recipes": [
            {"name": "rpc", "when": {"path": ["/rpc"], "has": ["json:data"]},
             "request": {"data": opens, "beside": ["json:method"]}},
            {"name": "side", "when": {"path": ["/side/call"], "has": ["json:data"]},
             "request": {"data": opens, "beside": ["json:method"]}},
        ]},
    });
    site(config, port, &[("k", KEY)])
}

#[test]
fn a_bypassed_name_beside_the_ciphertext_releases_nothing() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        vec![routed(port)]
    });
    let cookie = login(&gate, "routed.test");
    let secret = seal(r#"{"patientId":"patient-99"}"#);
    let headers = [
        ("cookie", cookie.as_str()),
        ("content-type", "application/json"),
    ];
    let send = |target: &str, body: Value| {
        gate.send(
            "routed.test",
            "POST",
            target,
            &headers,
            body.to_string().as_bytes(),
        )
    };

    // The name in the body or in the address says "bypassed", and a recipe is for the request:
    // it is opened and judged by what it opened.
    for done in [
        send("/rpc", json!({"method": "ping", "data": secret})),
        send(
            "/side/call?method=ping",
            json!({"method": "remove", "data": secret}),
        ),
    ] {
        assert_eq!(done.reply.status(), 403, "{:?}", done.record);
        assert!(done.forwarded.is_none());
        let taken = done.record.trace.takeover.as_ref().expect("a recipe");
        assert_eq!(taken.request, "opened");
        assert_ne!(done.record.decision_path, DecisionPath::Bypass);
    }
    // One that does not open is treated as any other that does not.
    let done = send(
        "/rpc",
        json!({"method": "ping", "data": "bm90IGNpcGhlcnRleHQ="}),
    );
    assert_eq!(done.reply.status(), 403);
    assert_eq!(done.record.decision_path, DecisionPath::BodyNotInspectable);

    // A name that really is bypassed, inside the ciphertext, still is.
    let inside = seal(r#"{"method":"ping","patientId":"patient-99"}"#);
    let done = send("/rpc", json!({"data": inside}));
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert_eq!(done.record.decision_path, DecisionPath::Bypass);

    // A name the address alone states stays the request's name once it is opened.
    let done = send("/side/call?method=ping", json!({"data": secret}));
    assert_eq!(done.record.decision_path, DecisionPath::Bypass);

    // Without a recipe for it the bypass stands, as the request came.
    let done = send("/rpc", json!({"method": "ping"}));
    assert_eq!(done.record.decision_path, DecisionPath::Bypass);
    assert_eq!(done.reply.status(), 200);
    let done = send("/side/call?method=ping", json!({"other": 1}));
    assert_eq!(done.record.decision_path, DecisionPath::Bypass);
    assert!(done.record.trace.takeover.is_none());
    assert_eq!(done.forwarded.expect("forwarded").body, br#"{"other":1}"#);
}

#[test]
fn a_path_written_another_way_is_opened_by_the_recipe_that_has_something_to_open() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        let sealed = |at: &str| json!({"data": format!("{at} | base64 | aes-ecb secret:k")});
        let config = json!({
            "name": "spelled", "hosts": ["spelled.test"], "mode": "enforce",
            "session": {"cookie": "SID"}, "entries": ["/login"],
            "takeover": {"recipes": [
                {"name": "posted", "when": {"path": ["/query/detail"]},
                 "request": sealed("json:data")},
                {"name": "asked", "when": {"path": ["/query/detail"]},
                 "request": sealed("query:d")},
            ]},
        });
        vec![site(config, port, &[("k", KEY)])]
    });
    let cookie = login(&gate, "spelled.test");
    let unseen = seal(r#"{"patientId":"patient-9"}"#)
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    for path in ["/query/detail", "//query/detail", "/query/detail;x=1"] {
        let done = gate.send(
            "spelled.test",
            "GET",
            &format!("{path}?d={unseen}"),
            &[("cookie", cookie.as_str())],
            b"",
        );
        assert_eq!(done.reply.status(), 403, "{path} {:?}", done.record);
        assert!(done.forwarded.is_none(), "{path}");
        let taken = done.record.trace.takeover.as_ref().expect("a recipe");
        assert_eq!(
            (taken.recipe.as_str(), taken.request.as_str()),
            ("asked", "opened")
        );
    }
    // Where both have something to open, such a path does not tell which one is meant.
    let done = gate.send(
        "spelled.test",
        "POST",
        &format!("//query/detail?d={unseen}"),
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/json"),
        ],
        wrap(r#"{"note":1}"#).as_bytes(),
    );
    assert_eq!(done.reply.status(), 403, "{:?}", done.record);
    let taken = done.record.trace.takeover.as_ref().expect("a recipe");
    assert_eq!(taken.request, "ambiguous");
}

/// A body larger than the gateway reads may hold what a recipe looks for anywhere in it.
#[test]
fn a_value_beyond_the_part_that_is_read_releases_nothing() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        let config = json!({
            "name": "forms", "hosts": ["forms.test"], "mode": "enforce",
            "session": {"cookie": "SID"}, "entries": ["/login"],
            "routes": [{"path": "/form/call", "name_from": [["query.method"]]}],
            "bypass": ["/form/call/ping"],
            "takeover": {"recipes": [
                {"name": "form", "when": {"path": ["/form/call"], "has": ["form:data"]},
                 "request": {"data": "form:data | base64 | aes-ecb secret:k"}},
            ]},
        });
        vec![site(config, port, &[("k", KEY)])]
    });
    let cookie = login(&gate, "forms.test");
    let unseen = seal(r#"{"patientId":"patient-99"}"#)
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let pad = "x".repeat(1100 * 1024);
    let form = format!("pad={pad}&data={unseen}");
    let multipart = format!(
        "--b\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{pad}\r\n\
         --b\r\nContent-Disposition: form-data; name=\"data\"\r\n\r\n{unseen}\r\n--b--\r\n"
    );
    for (kind, body) in [
        ("application/x-www-form-urlencoded", &form),
        ("multipart/form-data; boundary=b", &multipart),
    ] {
        for target in ["/form/call", "/form/call?method=ping"] {
            let done = gate.send(
                "forms.test",
                "POST",
                target,
                &[("cookie", cookie.as_str()), ("content-type", kind)],
                body.as_bytes(),
            );
            let label = format!("{kind} {target}");
            assert_eq!(done.reply.status(), 403, "{label}");
            assert!(done.forwarded.is_none(), "{label}");
            let taken = done.record.trace.takeover.as_ref().expect("a recipe");
            assert_eq!(taken.request, "too_large", "{label}");
        }
    }
}

/// A header the recipe opens holds ciphertext, so its value is not part of what is judged.
#[test]
fn a_header_the_recipe_opens_is_not_judged() {
    let model = Model::at(OWN_MODEL);
    let asked = Arc::clone(&model.asked);
    let gate = gateway(model, application(), |port| {
        let config = json!({
            "name": "headed", "hosts": ["headed.test"], "mode": "enforce",
            "session": {"cookie": "SID"}, "entries": ["/login"],
            "takeover": {"recipes": [
                {"name": "headed", "when": {"path": ["/api/open"]},
                 "request": {
                     "let": {"key": "header:x-sealed | drop '<k>' | base64 | aes-ecb secret:k"},
                     "data": "json:data | base64 | aes-ecb key",
                 }},
            ]},
        });
        vec![site(config, port, &[("k", KEY)])]
    });
    let cookie = login(&gate, "headed.test");
    // A header is judged only when it holds a special character, as the angle brackets do.
    let sealed = format!("<k>{}", seal(KEY));
    let done = gate.send(
        "headed.test",
        "POST",
        "/api/open",
        &[
            ("cookie", cookie.as_str()),
            ("content-type", "application/json"),
            ("x-sealed", sealed.as_str()),
            ("x-plain", "<shown-as-sent>"),
        ],
        wrap(r#"{"note":1}"#).as_bytes(),
    );
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    let taken = done.record.trace.takeover.as_ref().expect("a recipe");
    assert_eq!(taken.request, "opened");
    let asked = asked.lock().unwrap().join("\n");
    assert!(asked.contains("header.x-plain"), "{asked}");
    assert!(!asked.contains("header.x-sealed"), "{asked}");
    assert!(!asked.contains(sealed.as_str()), "{asked}");
}

/// A recipe over a broad path is for what it can find: an upload in parts holds no JSON, and a
/// body that only says it is in parts may be read as a form.
#[test]
fn a_broad_recipe_lets_an_upload_through_and_still_reads_a_form() {
    let gate = gateway(Model::at(OWN_MODEL), application(), |port| {
        let recipe = |name: &str, path: &str, at: &str| {
            json!({"name": name, "when": {"path": [path], "has": [at]},
                   "request": {"data": format!("{at} | base64 | aes-ecb secret:k")}})
        };
        let config = json!({
            "name": "files", "hosts": ["files.test"], "mode": "enforce",
            "session": {"cookie": "SID"}, "entries": ["/login", "/files/*", "/form/*"],
            "routes": [{"path": "/form/call", "name_from": [["query.method"]]}],
            "bypass": ["/form/call/ping"],
            "takeover": {"recipes": [
                recipe("files", "/files/*", "json:data"),
                recipe("form", "/form/*", "form:data"),
            ]},
        });
        vec![site(config, port, &[("k", KEY)])]
    });
    let cookie = login(&gate, "files.test");
    let send = |target: &str, body: &[u8]| {
        gate.send(
            "files.test",
            "POST",
            target,
            &[
                ("cookie", cookie.as_str()),
                ("content-type", "multipart/form-data; boundary=b"),
            ],
            body,
        )
    };
    let upload = format!(
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n{}\r\n--b--\r\n",
        "x".repeat(3 * 1024 * 1024)
    );
    let done = send("/files/put", upload.as_bytes());
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert!(done.record.trace.takeover.is_none());
    let forwarded = done.forwarded.expect("forwarded").body == upload.as_bytes();
    assert!(forwarded, "the upload changed");

    let unseen = seal(r#"{"patientId":"patient-99"}"#)
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let in_a_file = format!(
        "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n\
         &data={unseen}&\r\n--b--\r\n"
    );
    for body in [
        format!("data={unseen}"),
        format!("--=1&data={unseen}"),
        format!("--&data={unseen}"),
        in_a_file,
    ] {
        for target in ["/form/put", "/form/call?method=ping"] {
            let done = send(target, body.as_bytes());
            assert_eq!(done.reply.status(), 403, "{target} {:?}", done.record);
            assert!(done.forwarded.is_none(), "{target}");
            let taken = done.record.trace.takeover.as_ref().expect("a recipe");
            assert_eq!(taken.recipe, "form");
        }
    }
    let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\n\r\n\
                  \u{89}PNG =&=&\r\n--b--\r\n";
    let done = send("/form/put", upload.as_bytes());
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
}

// ---- values wrapped with the gateway's key where no recipe says so ----

/// A page that holds the gateway's public key, and the origin that holds its own private one.
struct Wrapping {
    written: String,
    origin: PKey<openssl::pkey::Private>,
    pair: SwapPair,
}

impl Wrapping {
    fn new() -> Self {
        let origin =
            PKey::from_rsa(openssl::rsa::Rsa::generate(2048).expect("rsa")).expect("origin key");
        let written = openssl::base64::encode_block(&origin.public_key_to_der().expect("der"));
        let parsed = OriginKey::parse(&PublicKey::Rsa(written.clone())).expect("a public key");
        Self {
            pair: SwapPair::generate(parsed, "html".to_owned()).expect("a pair"),
            written,
            origin,
        }
    }

    /// A value as the page wraps it.
    fn wrap(&self, plain: &str) -> String {
        let public = PKey::public_key_from_der(self.pair.public())
            .expect("public")
            .rsa()
            .expect("rsa");
        let mut sealed = vec![0; public.size() as usize];
        public
            .public_encrypt(plain.as_bytes(), &mut sealed, openssl::rsa::Padding::PKCS1)
            .expect("wraps");
        openssl::base64::encode_block(&sealed)
    }

    /// What the origin reads of a value that reached it.
    fn read(&self, sealed: &str) -> String {
        let sealed = openssl::base64::decode_block(sealed).expect("base64");
        let key = self.origin.rsa().expect("rsa");
        let mut plain = vec![0; key.size() as usize];
        let length = key
            .private_decrypt(&sealed, &mut plain, openssl::rsa::Padding::PKCS1)
            .expect("the origin opens it");
        String::from_utf8(plain[..length].to_vec()).expect("text")
    }

    /// A site whose only recipe is for a path nothing here uses.
    fn site(&self, host: &str, extra: &Value, port: u16) -> Arc<EdgeSite> {
        let mut config = json!({
            "name": host.trim_end_matches(".test"), "hosts": [host], "mode": "enforce",
            "origin": format!("http://127.0.0.1:{port}"),
            "session": {"cookie": "SID"}, "entries": ["/login", "/auth/login"],
            "bypass": ["/auth/*", "/upload"],
            "takeover": {
                "recipes": [{"name": "unused", "when": {"path": ["/never"]},
                    "request": {"fields": {"json:p": "base64 | rsa-pkcs1 swap"}}}],
                "swap": [{"in": "html", "key": self.written}],
            },
        });
        let mut paused = false;
        let mut removed = false;
        for (key, value) in extra.as_object().expect("extra") {
            match key.as_str() {
                "paused" => paused = value.as_bool().expect("a flag"),
                "removed" => removed = value.as_bool().expect("a flag"),
                _ => config[key] = value.clone(),
            }
        }
        if paused {
            config["takeover"]["paused"] = json!(true);
        }
        if removed {
            config.as_object_mut().expect("config").remove("takeover");
        }
        let spec = SiteSpec::from_value(&config).expect("spec");
        let keys = vec![self.pair.key().expect("key")];
        let opener = if removed {
            Opener::keys_only(keys)
        } else {
            Opener::with_keys(engine(&spec, &[]), keys, Vec::new())
        };
        let site = EdgeSite::new(spec, 1, 1_700).expect("site");
        Arc::new(site.with_takeover(Arc::new(opener)))
    }
}

/// Logs in on the application that is shown `patient-7` and nothing else.
fn shop() -> Arc<Reply> {
    Arc::new(|message: &Message| {
        let target = message.start.split(' ').nth(1).unwrap();
        match target {
            "/login" | "/auth/login" => {
                Answer::json(r#"{"ok":true}"#).with("set-cookie", "SID=s1; Path=/")
            }
            "/api/list" => Answer::json(r#"{"rows":[{"patientId":"patient-7"}]}"#),
            _ => Answer::json(r#"{"ok":true}"#),
        }
    })
}

/// The value of a member of the JSON body the origin received.
fn received(exchange: &Exchange, pointer: &str) -> String {
    let forwarded = exchange.forwarded.as_ref().expect("reached the origin");
    let body: Value = serde_json::from_slice(&forwarded.body).expect("json");
    text(body.pointer(pointer).expect("the member")).to_owned()
}

#[test]
fn a_value_wrapped_outside_every_recipe_is_read_and_reaches_the_origin_openable() {
    let page = Wrapping::new();
    let gate = gateway(Model::at(OWN_MODEL), shop(), |port| {
        vec![page.site("shop.test", &json!({}), port)]
    });
    // A login that wraps the password alone.
    let body = json!({"user": "ann", "password": page.wrap("correct horse")}).to_string();
    let done = post(&gate, "shop.test", "/login", "SID=none", &body);
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert_eq!(page.read(&received(&done, "/password")), "correct horse");
    let taken = done.record.trace.takeover.as_ref().expect("a row of it");
    assert_eq!(taken.unlisted, ["json:password"]);
    assert_eq!((taken.recipe.as_str(), taken.request.as_str()), ("", ""));
    assert!(taken.rewrapped);
    let row = serde_json::to_string(&done.record).expect("json");
    assert!(!row.contains("correct horse"), "{row}");

    // A page no recipe was written for, and numbers in a list.
    let cookie = login(&gate, "shop.test");
    list_plain(&gate, &cookie);
    let body = json!({
        "oldPassword": page.wrap("old-secret"), "newPassword": page.wrap("new-secret"),
    })
    .to_string();
    let done = post(&gate, "shop.test", "/account/password", &cookie, &body);
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert_eq!(page.read(&received(&done, "/oldPassword")), "old-secret");
    assert_eq!(page.read(&received(&done, "/newPassword")), "new-secret");

    // A wrapped number is judged by what it holds: the one shown passes, another does not.
    for (patient, status) in [("patient-7", 200), ("patient-99", 403)] {
        let body = json!({"patientId": page.wrap(patient)}).to_string();
        let done = post(&gate, "shop.test", "/api/open", &cookie, &body);
        assert_eq!(done.reply.status(), status, "{patient} {:?}", done.record);
        assert_eq!(done.forwarded.is_some(), status == 200);
        let row = serde_json::to_string(&done.record).expect("json");
        assert!(row.contains(patient), "{row}");
        if status == 200 {
            assert_eq!(page.read(&received(&done, "/patientId")), patient);
        }
    }
    let body = json!({"ids": [page.wrap("patient-7"), page.wrap("patient-99")]}).to_string();
    let done = post(&gate, "shop.test", "/api/open", &cookie, &body);
    assert_eq!(done.reply.status(), 403, "{:?}", done.record);

    // The same in chunks.
    let body = json!({"password": page.wrap("correct horse")}).to_string();
    let headers = [("content-type", "application/json")];
    let done = gate.exchange(
        "shop.test",
        "POST",
        "/login",
        &headers,
        (body.as_bytes(), true),
    );
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert_eq!(page.read(&received(&done, "/password")), "correct horse");
}

fn list_plain(gate: &Gateway, cookie: &str) {
    let done = post(gate, "shop.test", "/api/list", cookie, "{}");
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
}

#[test]
fn a_key_wrapped_for_the_gateway_is_wrapped_back_where_nothing_is_judged() {
    let page = Wrapping::new();
    let gate = gateway(Model::at(OWN_MODEL), shop(), |port| {
        vec![
            page.site("shop.test", &json!({}), port),
            page.site("paused.test", &json!({"paused": true}), port),
            page.site("removed.test", &json!({"removed": true}), port),
        ]
    });
    let body = json!({"password": page.wrap("correct horse")}).to_string();
    // A bypassed login, a paused takeover and one that was taken out.
    for (host, path) in [
        ("shop.test", "/auth/login"),
        ("paused.test", "/login"),
        ("removed.test", "/login"),
    ] {
        let done = post(&gate, host, path, "SID=none", &body);
        assert_eq!(done.reply.status(), 200, "{host} {:?}", done.record);
        assert_eq!(page.read(&received(&done, "/password")), "correct horse");
        let bypassed = done.record.decision_path == DecisionPath::Bypass;
        assert_eq!(bypassed, path.starts_with("/auth/"), "{host}");
        let taken = done.record.trace.takeover.expect("a row of it");
        assert_eq!(taken.unlisted, ["json:password"], "{host}");
        assert!(taken.rewrapped, "{host}");
    }

    // An upload of another kind on a bypassed path goes on as it arrives, whatever its size.
    let large = vec![b'A'; 100 * 1024 * 1024];
    let headers = [("content-type", "application/octet-stream")];
    let done = gate.send("shop.test", "POST", "/upload", &headers, &large);
    assert_eq!(done.reply.status(), 200);
    let unchanged = done.forwarded.expect("forwarded").body == large;
    assert!(unchanged, "the upload changed");
    assert!(done.record.trace.takeover.is_none());

    // A body over the read limit keeps its bytes; the key in a header is still wrapped back.
    let large = format!(r#"{{"note":"{}"}}"#, "a".repeat(2 * 1024 * 1024));
    let key = page.wrap("0123456789abcdef");
    let headers = [("content-type", "application/json"), ("encrypt-key", &key)];
    let done = gate.send(
        "shop.test",
        "POST",
        "/auth/login",
        &headers,
        large.as_bytes(),
    );
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    let forwarded = done.forwarded.expect("reached the origin");
    let unchanged = forwarded.body == large.as_bytes();
    assert!(unchanged, "the body changed");
    let sent = forwarded.header("encrypt-key").expect("the header");
    assert_eq!(page.read(sent), "0123456789abcdef");
}

#[test]
fn a_retry_and_a_flood_of_values_cost_no_more_than_a_request_may() {
    let page = Wrapping::new();
    let reply: Arc<Reply> = Arc::new(|_: &Message| Answer::json("{}").with("x-stale", "1"));
    let gate = gateway(Model::at(OWN_MODEL), reply, |port| {
        vec![page.site("shop.test", &json!({}), port)]
    });
    let body = json!({"password": page.wrap("correct horse")}).to_string();
    // The first leaves a connection the origin has closed; the next is sent again on a new one.
    for _ in 0..3 {
        let done = post(&gate, "shop.test", "/auth/login", "SID=none", &body);
        assert_eq!(done.reply.status(), 200, "{:?}", done.record);
        assert_eq!(page.read(&received(&done, "/password")), "correct horse");
    }

    // A body full of values of a ciphertext's length, none of which opens: only so many are
    // tried, and it still goes on as it came.
    let fake = openssl::base64::encode_block(&[7; 256]);
    let body = format!("[{}]", vec![format!(r#""{fake}""#); 2000].join(","));
    let started = Instant::now();
    let done = post(&gate, "shop.test", "/auth/login", "SID=none", &body);
    assert_eq!(done.reply.status(), 200, "{:?}", done.record);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let unchanged = done.forwarded.expect("forwarded").body == body.as_bytes();
    assert!(unchanged, "the body changed");
}
