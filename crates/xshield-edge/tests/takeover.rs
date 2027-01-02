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
use xshield_core::context::{DecisionPath, DecisionRecord, Outcome, SiteSpec, Skip};
use xshield_core::model::GATEWAY_JEV_ENDPOINT;
use xshield_edge::proxy::EdgeProxy;
use xshield_edge::server::build_server;
use xshield_edge::sink::DecisionSink;
use xshield_edge::sites::{EdgeSite, SiteTable};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::Judge;
use xshield_judge::jev::{JevFailure, JevPort};
use xshield_judge::state::{ACCESS_OPTIONS, ATTACK_OPTIONS};
use xshield_judge::takeover::Engine;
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
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        let mut rest = rest.as_slice();
        while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..end]).ok()?, 16).ok()?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&rest[end + 2..end + 2 + size]);
            rest = &rest[end + 4 + size..];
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
                write!(
                    head,
                    "Content-Length: {length}\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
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
        None,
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
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream.set_read_timeout(Some(TIMEOUT)).expect("timeout");
        let mut head =
            format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in headers {
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        if method == "POST" || !body.is_empty() {
            write!(head, "Content-Length: {}\r\n", body.len()).unwrap();
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).expect("send head");
        // An over-limit body may be refused before all of it is taken.
        let _ = stream.write_all(body);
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

fn engine(spec: &SiteSpec, secrets: &[(&str, &str)]) -> Arc<Engine> {
    let takeover = spec
        .takeover()
        .expect("a takeover section")
        .takeover()
        .clone();
    let secrets: BTreeMap<String, Zeroizing<String>> = secrets
        .iter()
        .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
        .collect();
    Arc::new(Engine::load(takeover, secrets).expect("the recipes load"))
}

fn site(mut config: Value, origin_port: u16, secrets: &[(&str, &str)]) -> Arc<EdgeSite> {
    config["origin"] = json!(format!("http://127.0.0.1:{origin_port}"));
    let spec = SiteSpec::from_value(&config).expect("spec");
    let engine = spec.takeover().map(|_| engine(&spec, secrets));
    let site = EdgeSite::new(spec, 1, 1_700).expect("site");
    Arc::new(match engine {
        Some(engine) => site.with_takeover(engine),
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
