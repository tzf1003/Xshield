//! docs/04 section 4.3 end to end: a real Pingora edge, a plain-socket origin
//! that has no authorization at all, and a scripted Jev.
//!
//! Every test uses its own session cookie and paths, so they share one edge.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::prelude::Opt;
use serde_json::{Value, json};
use xshield_core::context::risk::RiskKind;
use xshield_core::context::trace::{TRACE_BYTES_MAX, TRACE_NAME_BYTES_MAX, TRACE_PATH_BYTES_MAX};
use xshield_core::context::{Attempt, DecisionPath, DecisionRecord, Outcome, SiteSpec, Skip};
use xshield_edge::proxy::EdgeProxy;
use xshield_edge::server::build_server;
use xshield_edge::sink::DecisionSink;
use xshield_edge::sites::{EdgeSite, SiteTable};
use xshield_judge::context::ContextKey;
use xshield_judge::engine::Judge;
use xshield_judge::jev::{JevFailure, JevPort};
use xshield_judge::state::{ACCESS_OPTIONS, ATTACK_OPTIONS};

/// Answers like a sensible model: an object value named `patient-...` that was
/// never shown to the session is denied, `union select` is an attack, and the
/// word `jevfail` makes the provider time out.
struct ScriptedJev;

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
        Duration::from_secs(2)
    }

    async fn ask(&self, body: Vec<u8>, _timeout: Duration) -> Result<Vec<u8>, JevFailure> {
        let document: Value = serde_json::from_slice(&body).expect("request is JSON");
        let request = &document["state"]["request"];
        let text = request.to_string().to_ascii_lowercase();
        if text.contains("reload-339") {
            // Publish a new release while this call is still in Jev.
            let mut sites = harness().sites.clone();
            let name = if text.contains("reload-339-observe") {
                "chat-observe"
            } else {
                "chat"
            };
            let chat = sites.iter_mut().find(|s| s.spec().name() == name).unwrap();
            *chat = Arc::new(EdgeSite::new(chat.spec().clone(), 2, 1_701).unwrap());
            harness().table.replace(sites);
        }
        if text.contains("jevfail") {
            return Err(JevFailure::Timeout);
        }
        let unseen_patient = request["values"].as_array().is_some_and(|values| {
            values.iter().any(|value| {
                value["value"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("patient-"))
                    && value["seen_as"].as_array().is_some_and(Vec::is_empty)
            })
        });
        // An attempt on an administrator-only function is refused whatever else the request says (docs/02 2.2).
        let attempt = request["function"]["attempt"].as_str() == Some("over_privilege");
        let access = if unseen_patient || attempt {
            "DENY"
        } else {
            "ALLOW"
        };
        let attack = if text.contains("union select") {
            "ATTACK"
        } else {
            "BENIGN"
        };
        Ok(json!({"model":"scripted","answers":{
            "access":{"type":"choice","choice":access,"probabilities":probabilities(ACCESS_OPTIONS, access)},
            "attack":{"type":"choice","choice":attack,"probabilities":probabilities(ATTACK_OPTIONS, attack)},
        }})
        .to_string()
        .into_bytes())
    }
}

struct Harness {
    table: Arc<SiteTable>,
    sites: Vec<Arc<EdgeSite>>,
    edge_port: u16,
    origin_hits: Arc<Mutex<Vec<(String, usize)>>>,
    records: Arc<Mutex<Vec<DecisionRecord>>>,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

fn read_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        buffer.push(byte[0]);
    }
    Some((String::from_utf8_lossy(&buffer).into_owned(), buffer))
}

fn header_of<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

const CHAT_PAGE: &str = "<html><body><script src=\"/bundle.js\"></script></body></html>";
const CHAT_BUNDLE_SIZE: usize = 1_207_722;

fn page_resource(path: &str, head: &str) -> (u16, String, &'static str, Vec<u8>) {
    if path == "/"
        && matches!(
            header_of(head, "host"),
            Some("chat.test" | "chat-observe.test")
        )
    {
        let (extra, html) = match header_of(head, "x-page") {
            Some("changed") => ("", CHAT_PAGE.replace("body", "main")),
            Some("original") => ("Cache-Control: public, no-transform\r\n", CHAT_PAGE.into()),
            Some("large") => ("", "a".repeat(1024 * 1024 + 1)),
            _ => ("ETag: \"original\"\r\n", CHAT_PAGE.into()),
        };
        return (200, extra.to_owned(), "text/html", html.into_bytes());
    }
    let (mime, body) = match path {
        "/bundle.js" => ("application/javascript", " ".repeat(CHAT_BUNDLE_SIZE)),
        "/" => (
            "text/html",
            concat!(
                r#"<script src="scripts.js"></script><script src="/static/main.js"></script>"#,
                r#"<link rel="stylesheet" href="/static/app.css"><a href="private.js">other</a>"#,
            )
            .to_owned(),
        ),
        "/share/home" | "/share/other" | "/news/home" => (
            "text/html",
            format!(
                r#"<script src="/scripts.js"></script>{}done"#,
                " ".repeat(32 * 1024)
            ),
        ),
        "/static/main.js" => (
            "application/javascript",
            "import {x} from '/static-chunk.js'; import(`/lazy.js`)".to_owned(),
        ),
        "/static/app.css" => {
            let mut sheet = "url(/font.woff2)".to_owned();
            for i in 0..600 {
                write!(sheet, "url(/img-{i}.png)").unwrap();
            }
            ("text/css", sheet)
        }
        "/scripts.js" | "/static-chunk.js" | "/lazy.js" | "/font.woff2" => (
            "application/javascript",
            header_of(head, "cookie").unwrap_or_default().to_owned(),
        ),
        p if p.starts_with("/static/") => ("application/javascript", "console.log(1)".to_owned()),
        _ => return (404, String::new(), "text/plain", b"nope".to_vec()),
    };
    (200, String::new(), mime, body.into_bytes())
}

fn origin_http_version(head: &str) -> &'static str {
    if header_of(head, "host") == Some("chat.test") {
        "1.0"
    } else {
        "1.1"
    }
}

fn write_payload(stream: &mut TcpStream, path: &str, payload: &[u8]) {
    if path == "/news/home" {
        // A browser can parse the script as soon as the first segment arrives.
        let (script, tail) = payload.split_at(payload.len() - 4);
        stream.write_all(script).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        stream.write_all(tail).unwrap();
    } else {
        let _ = stream.write_all(payload);
    }
}

/// An application that keeps its token in a header and renews it in a body.
fn bearer_reply(path: &str, head: &str) -> (u16, String, &'static str, Vec<u8>) {
    let status = match path {
        "/api/patients" if header_of(head, "if-none-match").is_some() => 304,
        // An old framework would run the address in here.
        "/api/patients" if header_of(head, "x-original-url").is_some() => 500,
        _ => 200,
    };
    let body = json!({"data": {"accessToken": "bearer-token-0002"}}).to_string();
    let body = match path {
        "/api/auth/refresh" => body.as_str(),
        _ if status == 304 => "",
        _ => r#"{"ok":true}"#,
    };
    (status, String::new(), "application/json", body.into())
}

/// A tiny origin with no authorization: anyone may read any patient.
fn origin(hits: Arc<Mutex<Vec<(String, usize)>>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let hits = Arc::clone(&hits);
            std::thread::spawn(move || {
                let Some((head, _)) = read_head(&mut stream) else {
                    return;
                };
                let length: usize = header_of(&head, "content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; length];
                if stream.read_exact(&mut body).is_err() {
                    return;
                }
                let mut parts = head.lines().next().unwrap_or("").split(' ');
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();
                hits.lock().unwrap().push((target.clone(), body.len()));
                let path = target.split('?').next().unwrap_or("");
                let (status, extra, content_type, payload): (u16, String, &str, Vec<u8>) =
                    match (method.as_str(), path) {
                        _ if head.contains("bearer.test") => bearer_reply(path, &head),
                        ("POST", "/login") => {
                            let form = String::from_utf8_lossy(&body).into_owned();
                            let user = form
                                .split('&')
                                .find_map(|pair| pair.strip_prefix("user="))
                                .unwrap_or("nobody")
                                .to_owned();
                            (
                                302,
                                format!(
                                    "Set-Cookie: SID=sess-{user}; Path=/\r\nLocation: /api/home\r\n"
                                ),
                                "text/plain",
                                Vec::new(),
                            )
                        }
                        // `/api/ping?next=X` is an ordinary response that sets the session cookie again.
                        ("GET", "/api/home" | "/api/ping") => {
                            let extra = target
                                .split("next=")
                                .nth(1)
                                .map_or_else(String::new, |next| {
                                    format!("Set-Cookie: SID={next}; Path=/\r\n")
                                });
                            (200, extra, "application/json", br#"{"ok":true}"#.to_vec())
                        }
                        ("GET", "/api/patients") => {
                            let who = target.split("who=").nth(1).unwrap_or("x");
                            let list = json!({"patients":[
                                {"id": format!("patient-B-{who}")},
                                {"id": format!("patient-C-{who}")}]});
                            (
                                200,
                                String::new(),
                                "application/json",
                                list.to_string().into_bytes(),
                            )
                        }
                        ("POST", "/rest/chat") => {
                            (200, String::new(), "text/plain", b"reply".to_vec())
                        }
                        ("POST", "/share/redeem") => (
                            200,
                            String::new(),
                            "application/json",
                            br#"{"patient":{"id":"patient-S-shared"}}"#.to_vec(),
                        ),
                        ("POST", p)
                            if p.starts_with("/api/notes") || p.starts_with("/static/upload") =>
                        {
                            (200, String::new(), "text/plain", body.clone())
                        }
                        ("GET", p) if p.starts_with("/api/patients/") => {
                            let id = p.trim_start_matches("/api/patients/");
                            (
                                200,
                                String::new(),
                                "application/json",
                                json!({"id": id, "name": "n"}).to_string().into_bytes(),
                            )
                        }
                        ("GET", p) => page_resource(p, &head),
                        _ => (404, String::new(), "text/plain", b"nope".to_vec()),
                    };
                let version = origin_http_version(&head);
                let response = format!(
                    "HTTP/{version} {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                write_payload(&mut stream, path, &payload);
            });
        }
    });
    port
}

/// An origin with Windows sign-in: whoever signs in on a connection is the one
/// it answers from then on. Every answer names that person.
fn signing_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("origin bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut person: Option<String> = None;
                while let Some((head, _)) = read_head(&mut stream) {
                    if let Some(token) = header_of(&head, "authorization")
                        .and_then(|value| value.strip_prefix("NTLM ").map(str::to_owned))
                    {
                        person = Some(token);
                    }
                    let (status, body) = person
                        .as_deref()
                        .map_or(("401 X\r\nWWW-Authenticate: NTLM", "nobody"), |p| {
                            ("200 X", p)
                        });
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(reply.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn site(name: &str, host: &str, origin_port: u16, extra: &str) -> Arc<EdgeSite> {
    let json = format!(
        r#"{{"name":"{name}","hosts":["{host}"],"origin":"http://127.0.0.1:{origin_port}",
           "session":{{"cookie":"SID"}},
           "entries":["/","/login","/api/home","/api/patients","/share/*","/share/home","/news/home","/news/*"],
           "bypass":["/static/*"]{extra}}}"#
    );
    Arc::new(EdgeSite::new(SiteSpec::from_json(&json).expect("spec"), 1, 1_700).expect("site"))
}

fn chat_site(port: u16, name: &str, mode: &str) -> Arc<EdgeSite> {
    use pingora::tls::hash::{MessageDigest, hash};
    let digest = |body: &[u8]| {
        hash(MessageDigest::sha256(), body)
            .unwrap()
            .iter()
            .fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").unwrap();
                hex
            })
    };
    let config = json!({
        "name":name, "hosts":[format!("{name}.test")], "origin": format!("http://127.0.0.1:{port}"),
        "mode":mode, "entries":["/"], "session":{"cookie":"sid"},
        "visitor_actions":{"diagnostics":true,"mode":"active","rules":[{
            "key":"POST /rest/chat",
            "from":{"entry":"/", "html_sha256":digest(CHAT_PAGE.as_bytes()),
                "scripts":[{"path":"/bundle.js","sha256":digest(&vec![b' '; CHAT_BUNDLE_SIZE])}]},
            "json":{"messages":[{"role":["user","assistant"], "content":"string"}]}
        }]}
    });
    Arc::new(EdgeSite::new(SiteSpec::from_json(&config.to_string()).unwrap(), 1, 1_700).unwrap())
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let origin_hits = Arc::new(Mutex::new(Vec::new()));
        let origin_port = origin(Arc::clone(&origin_hits));
        let table = Arc::new(SiteTable::new());
        // A port with nothing listening: the origin refuses the connection.
        let closed_port = free_port();
        let sites = vec![
            chat_site(origin_port, "chat", "enforce"),
            chat_site(origin_port, "chat-observe", "observe"),
            site(
                "enforce",
                "enforce.test",
                origin_port,
                r#","mode":"enforce""#,
            ),
            Arc::new(
                EdgeSite::new(
                    SiteSpec::from_value(&json!({
                        "name":"pages", "hosts":["pages.test"], "mode":"enforce",
                        "origin":format!("http://127.0.0.1:{origin_port}"),
                        "session":{"cookie":"SID"}, "business_ai":{},
                        "entries":["GET /", "GET /api/home", "POST /login"]
                    }))
                    .expect("site"),
                    1,
                    1_700,
                )
                .expect("edge site"),
            ),
            Arc::new(
                EdgeSite::new(
                    SiteSpec::from_value(&json!({
                        "name":"bearer", "hosts":["bearer.test"], "mode":"enforce",
                        "origin":format!("http://127.0.0.1:{origin_port}"),
                        "session":{"header":"Authorization"}, "business_ai":{},
                        "entries":["GET /api/home"]
                    }))
                    .expect("site"),
                    1,
                    1_700,
                )
                .expect("edge site"),
            ),
            site("observe", "observe.test", origin_port, ""),
            site("down", "down.test", closed_port, ""),
            site("windows", "windows.test", signing_origin(), ""),
            site(
                "lenient",
                "lenient.test",
                origin_port,
                r#","mode":"enforce","on_jev_unavailable":"allow""#,
            ),
            site(
                "functions",
                "functions.test",
                origin_port,
                r#","mode":"enforce","objects":{"functions":[{"key":"DELETE /api/patients","source":"rule","tier":"admin","reliability":"high"}]}"#,
            ),
        ];
        table.replace(sites.clone());
        let (sink, mut rx) = DecisionSink::channel(1000);
        let records = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&records);
        std::thread::spawn(move || {
            while let Some(record) = rx.blocking_recv() {
                collected.lock().unwrap().push(record);
            }
        });
        let judge = Arc::new(Judge::new(ContextKey::new(vec![9; 32]), ScriptedJev));
        let edge_port = free_port();
        let server = build_server(
            EdgeProxy::new(Arc::clone(&table), judge, sink, "edge-test".to_owned()).expect("judge threads"),
            &[format!("127.0.0.1:{edge_port}")],
            None,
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
        Harness {
            table,
            sites,
            edge_port,
            origin_hits,
            records,
        }
    })
}

struct Reply {
    head: String,
    status: u16,
    request_id: String,
    body: Vec<u8>,
}

impl Reply {
    fn visitor(&self) -> &str {
        header_of(&self.head, "set-cookie")
            .expect("visitor cookie")
            .split_once(';')
            .unwrap()
            .0
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn call(host: &str, method: &str, target: &str, cookie: Option<&str>, body: &[u8]) -> Reply {
    call_with(host, method, target, cookie, &[], body)
}

/// [`call`] with more request headers, each a name and a value, sent in the order given.
fn call_with(
    host: &str,
    method: &str,
    target: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", harness().edge_port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut request =
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(cookie) = cookie {
        write!(request, "Cookie: SID={cookie}\r\n").unwrap();
    }
    for (name, value) in extra {
        write!(request, "{name}: {value}\r\n").unwrap();
    }
    if method == "POST" {
        write!(
            request,
            "Content-Type: application/json
Content-Length: {}
",
            body.len()
        )
        .unwrap();
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response head")
        + 4;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("status");
    Reply {
        status,
        request_id: header_of(&head, "x-xshield-request-id")
            .unwrap_or("")
            .to_owned(),
        head,
        body: raw[split..].to_vec(),
    }
}

fn get(host: &str, target: &str, cookie: Option<&str>) -> Reply {
    call(host, "GET", target, cookie, b"")
}

/// The origin answers an entry for the credential, which starts its session (docs/01 section 1.2).
/// `/api/home` shows no patient, so the session has seen no value when the test's request comes.
fn confirm(host: &str, cookie: &str) {
    assert_eq!(get(host, "/api/home", Some(cookie)).status, 200);
}

fn origin_saw(prefix: &str) -> usize {
    harness()
        .origin_hits
        .lock()
        .unwrap()
        .iter()
        .filter(|(target, _)| target.starts_with(prefix))
        .count()
}

fn record(reply: &Reply) -> DecisionRecord {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found = harness()
            .records
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.request_id == reply.request_id)
            .cloned();
        if let Some(found) = found {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "no decision row for {}",
            reply.request_id
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a1_a_patient_from_the_list_is_opened_without_asking_jev() {
    let listed = get("enforce.test", "/api/patients?who=a1", Some("s-a1"));
    assert_eq!(listed.status, 200);
    let opened = get("enforce.test", "/api/patients/patient-B-a1", Some("s-a1"));
    assert_eq!(opened.status, 200);
    assert!(opened.text().contains("patient-B-a1"));
    let row = record(&opened);
    assert_eq!(row.decision_path, DecisionPath::FastAllow);
    assert_eq!(row.outcome, Outcome::Allowed);
    assert_eq!(row.status, Some(200));
    assert!(row.jev.is_none());
    // The id was shown by the list, so its source is that list request.
    let id = row
        .trace
        .values
        .iter()
        .find(|value| value.at == "path[2]")
        .expect("the patient id");
    assert_eq!(
        id.sources[0].request_id.as_deref(),
        Some(listed.request_id.as_str())
    );
    assert_eq!(row.site_version, Some(1));
    assert_eq!(row.edge, "edge-test");
    assert_eq!(row.host, "enforce.test");
}

#[test]
fn a_credential_the_origin_reissues_continues_the_session() {
    let old = "s-rot-aaaaaaaaaaaaaaaa";
    let new = "s-rot-bbbbbbbbbbbbbbbb";
    let listed = get("enforce.test", "/api/patients?who=rot", Some(old));
    assert_eq!(listed.status, 200);
    let rotated = get("enforce.test", &format!("/api/ping?next={new}"), Some(old));
    assert_eq!(rotated.status, 200);
    let opened = get("enforce.test", "/api/patients/patient-B-rot", Some(new));
    assert_eq!(opened.status, 200);
    let row = record(&opened);
    assert_eq!(row.decision_path, DecisionPath::FastAllow);
    assert!(row.jev.is_none());
    let id = row
        .trace
        .values
        .iter()
        .find(|value| value.at == "path[2]")
        .expect("the patient id");
    assert_eq!(
        id.sources[0].request_id.as_deref(),
        Some(listed.request_id.as_str()),
        "the list the old credential made is what the new one is judged by"
    );
    // The credential itself is in no record.
    let written = serde_json::to_string(&row).expect("the record serializes");
    assert!(!written.contains(old) && !written.contains(new));
}

#[test]
fn a2_a_patient_the_session_never_saw_is_refused_before_the_origin() {
    get("enforce.test", "/api/patients?who=a2", Some("s-a2"));
    let refused = get("enforce.test", "/api/patients/patient-D-a2", Some("s-a2"));
    assert_eq!(refused.status, 403);
    assert!(refused.text().contains("forbidden"));
    assert_eq!(origin_saw("/api/patients/patient-D-a2"), 0);
    let row = record(&refused);
    assert_eq!(row.decision_path, DecisionPath::JevDeny);
    assert_eq!(row.outcome, Outcome::Blocked);
    assert_eq!(row.status, Some(403));
}

#[test]
fn a3_a_session_that_never_listed_anything_is_refused() {
    confirm("enforce.test", "s-a3-fresh");
    let refused = get(
        "enforce.test",
        "/api/patients/patient-B-a3",
        Some("s-a3-fresh"),
    );
    assert_eq!(refused.status, 403);
    assert_eq!(origin_saw("/api/patients/patient-B-a3"), 0);
    let anonymous = get("enforce.test", "/api/patients/patient-B-a3", None);
    assert_eq!(anonymous.status, 401);
    let row = record(&anonymous);
    assert_eq!(row.decision_path, DecisionPath::NoSession);
    let response = row.trace.response.expect("a refused request says so");
    assert_eq!(response.skip, Some(Skip::NotForwarded));
}

#[test]
fn a6_a7_a_redeemed_share_opens_and_an_unredeemed_one_does_not() {
    confirm("enforce.test", "s-a7");
    let blocked = get(
        "enforce.test",
        "/api/patients/patient-S-shared",
        Some("s-a7"),
    );
    assert_eq!(blocked.status, 403);
    let redeemed = call(
        "enforce.test",
        "POST",
        "/share/redeem",
        Some("s-a6"),
        br#"{"code":"abc123xyz"}"#,
    );
    assert_eq!(redeemed.status, 200);
    let opened = get(
        "enforce.test",
        "/api/patients/patient-S-shared",
        Some("s-a6"),
    );
    assert_eq!(opened.status, 200);
    let still_blocked = get(
        "enforce.test",
        "/api/patients/patient-S-shared",
        Some("s-a7"),
    );
    assert_eq!(still_blocked.status, 403);
}

#[test]
fn b2_injection_in_an_allowed_place_is_refused() {
    get("enforce.test", "/api/patients?who=b2", Some("s-b2"));
    // A page script's request, as a browser marks it.
    let attack = call_with(
        "enforce.test",
        "GET",
        "/api/patients/patient-B-b2?q=1%27%20UNION%20SELECT%20password%20FROM%20users",
        Some("s-b2"),
        &[
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Dest", "empty"),
        ],
        b"",
    );
    assert_eq!(attack.status, 403);
    assert_eq!(origin_saw("/api/patients/patient-B-b2?q="), 0);
    // The refusal is scored on the row; nothing is banned (docs/01 section 1.9).
    let risk = record(&attack).trace.risk.expect("a scored refusal");
    assert!(risk.kinds.contains(&RiskKind::Attack), "{risk:?}");
    assert!(risk.points >= 35, "{risk:?}");
}

#[test]
fn b17_an_injected_header_or_cookie_is_refused_and_a_browser_header_is_not_judged() {
    confirm("enforce.test", "s-b17");
    assert_eq!(
        get("enforce.test", "/api/patients?who=b17", Some("s-b17")).status,
        200
    );
    // An ordinary browser request carries no special character, so no header joins the request: it
    // is the request already allowed above, and the cache answers it.
    let browser = call_with(
        "enforce.test",
        "GET",
        "/api/patients?who=b17",
        Some("s-b17"),
        &[
            (
                "User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            ),
            ("Accept-Language", "zh-CN,zh;q=0.9"),
            ("If-None-Match", "W/\"abc\""),
        ],
        b"",
    );
    assert_eq!(browser.status, 200);
    assert_eq!(record(&browser).decision_path, DecisionPath::CachedAllow);
    // The same request with an injection in `User-Agent` is refused before the origin sees it.
    let attack = call_with(
        "enforce.test",
        "GET",
        "/api/patients?who=b17-agent",
        Some("s-b17"),
        &[("User-Agent", "x' UNION SELECT password FROM users--")],
        b"",
    );
    assert_eq!(attack.status, 403);
    assert_eq!(record(&attack).decision_path, DecisionPath::JevDeny);
    assert_eq!(origin_saw("/api/patients?who=b17-agent"), 0);
    // An injection in a cookie other than the session cookie is refused the same way.
    let cookie = call_with(
        "enforce.test",
        "GET",
        "/api/patients?who=b17-cookie",
        Some("s-b17"),
        &[("Cookie", "theme=' union select 1")],
        b"",
    );
    assert_eq!(cookie.status, 403);
    assert_eq!(origin_saw("/api/patients?who=b17-cookie"), 0);
}

#[test]
fn c1_c2_when_jev_is_down_the_site_policy_decides() {
    confirm("enforce.test", "s-c1");
    let denied = get("enforce.test", "/api/patients/jevfail-c1", Some("s-c1"));
    assert_eq!(denied.status, 403);
    assert_eq!(record(&denied).decision_path, DecisionPath::JevUnavailable);
    assert_eq!(origin_saw("/api/patients/jevfail-c1"), 0);

    confirm("lenient.test", "s-c2");
    let allowed = get("lenient.test", "/api/patients/jevfail-c2", Some("s-c2"));
    assert_eq!(allowed.status, 200);
    let row = record(&allowed);
    assert_eq!(row.outcome, Outcome::Unjudged);
    assert_eq!(row.status, Some(200));
}

#[test]
fn c5_a_spent_call_limit_is_refused_with_429_even_where_the_site_allows() {
    // The lenient site lets a request through when Jev fails, but not once the session has used
    // its calls for the minute: the origin's session starts with the entry, then 60 judged calls.
    let started = get("lenient.test", "/api/home", Some("s-c5"));
    assert_eq!(started.status, 200);
    for index in 0..60 {
        let target = format!("/api/patients/limit{index}x");
        let reply = get("lenient.test", &target, Some("s-c5"));
        assert_eq!(reply.status, 200, "call {index} is within the limit");
    }
    let over = get("lenient.test", "/api/patients/limit60x", Some("s-c5"));
    assert_eq!(over.status, 429);
    let body: Value = serde_json::from_slice(&over.body).expect("a JSON refusal");
    assert_eq!(body["error"], "rate_limited");
    assert_eq!(body["request_id"], over.request_id.as_str());
    assert_eq!(origin_saw("/api/patients/limit60x"), 0);
    let row = record(&over);
    assert_eq!(row.decision_path, DecisionPath::JevUnavailable);
    assert_eq!(row.outcome, Outcome::Blocked);
    assert_eq!(row.status, Some(429));
    assert_eq!(row.trace.refused.as_deref(), Some("rate_limited"));
    assert_eq!(
        row.jev.as_ref().and_then(|jev| jev.failure.as_deref()),
        Some("JEV_CALL_LIMIT")
    );
}

#[test]
fn c3_observe_mode_forwards_and_logs_would_block() {
    get("observe.test", "/api/patients?who=c3", Some("s-c3"));
    let reply = get("observe.test", "/api/patients/patient-D-c3", Some("s-c3"));
    assert_eq!(reply.status, 200);
    assert_eq!(origin_saw("/api/patients/patient-D-c3"), 1);
    let row = record(&reply);
    assert_eq!(row.outcome, Outcome::WouldBlock);
    let response = row.trace.response.expect("the response was observed");
    assert!(response.after_would_block);
}

#[test]
fn c3_observe_mode_does_not_learn_from_a_response_it_would_refuse() {
    // The list names a patient nobody showed the session, so observe mode forwards it as refused.
    // The ids it shows are not learned from that response.
    let refused = get(
        "observe.test",
        "/api/patients?pid=patient-Q-c3n&who=c3n",
        Some("s-c3n"),
    );
    assert_eq!(refused.status, 200);
    let row = record(&refused);
    assert_eq!(row.outcome, Outcome::WouldBlock);
    let response = row.trace.response.expect("the response was observed");
    assert_eq!(response.skip, Some(Skip::WouldBlock));
    assert_eq!(response.new_values, 0);
    let shown = get("observe.test", "/api/patients/patient-B-c3n", Some("s-c3n"));
    assert_eq!(shown.status, 200);
    assert_ne!(record(&shown).decision_path, DecisionPath::FastAllow);
}

#[test]
fn a_login_redirect_creates_the_session_the_next_requests_use() {
    let login = call(
        "enforce.test",
        "POST",
        "/login",
        None,
        b"user=nurse1&password=hunter2hunter2",
    );
    assert_eq!(login.status, 302);
    get(
        "enforce.test",
        "/api/patients?who=nurse1",
        Some("sess-nurse1"),
    );
    let opened = get(
        "enforce.test",
        "/api/patients/patient-B-nurse1",
        Some("sess-nurse1"),
    );
    assert_eq!(opened.status, 200);
    let next = record(&opened);
    assert_eq!(next.decision_path, DecisionPath::FastAllow);
    // The session the login issued is the one the later requests carry.
    let issued = record(&login)
        .trace
        .response
        .and_then(|response| response.issued_session);
    assert_eq!(issued.as_deref(), Some(next.session.as_str()));
}

#[test]
fn request_bodies_up_to_the_read_limit_reach_the_origin_intact() {
    get("enforce.test", "/api/patients?who=body", Some("s-body"));
    let body = br#"{"title":"visit notes 2024","text":"all good"}"#;
    let echoed = call("enforce.test", "POST", "/api/notes", Some("s-body"), body);
    assert_eq!(echoed.status, 200);
    assert_eq!(echoed.body, body);

    // 60 000 bytes used to be refused with 413 (the old 48 KiB limit); the edge now reads up to 1 MiB.
    let big = vec![b'a'; 60_000];
    let forwarded = call(
        "enforce.test",
        "POST",
        "/api/notes-big",
        Some("s-body"),
        &big,
    );
    assert_eq!(forwarded.status, 200);
    assert_eq!(forwarded.body, big);
    assert_eq!(origin_saw("/api/notes-big"), 1);
    let row = record(&forwarded);
    assert_ne!(row.decision_path, DecisionPath::BodyNotInspectable);
    assert_eq!(row.status, Some(200));
    assert_eq!(row.site.as_deref(), Some("enforce"));
    assert_eq!(row.site_version, Some(1));
    assert_eq!(row.trace.refused, None);
    assert!(!row.trace.body_over_limit);
    assert_eq!(row.trace.body_bytes, 60_000);

    // Bypass paths are not judged, so large uploads stream through untouched.
    let upload = call(
        "enforce.test",
        "POST",
        "/static/upload",
        Some("s-body"),
        &big,
    );
    assert_eq!(upload.status, 200);
    assert_eq!(upload.body.len(), 60_000);
    assert_eq!(record(&upload).decision_path, DecisionPath::Bypass);
}

#[test]
fn static_paths_are_forwarded_and_logged_as_bypass() {
    let asset = get("enforce.test", "/static/app.js", None);
    assert_eq!(asset.status, 200);
    assert_eq!(asset.text(), "console.log(1)");
    let row = record(&asset);
    assert_eq!(row.decision_path, DecisionPath::Bypass);
    assert_eq!(row.outcome, Outcome::Allowed);
    assert_eq!(row.trace.bypass.as_deref(), Some("/static/*"));
    assert_eq!(row.status, Some(200));
    let response = row.trace.response.expect("the response summary");
    assert_eq!(response.skip, Some(Skip::Bypass));
}

#[test]
fn d1_a_request_with_many_long_values_is_written_within_the_trace_limit() {
    // Sixty values of 256 characters put the trace well over 16 KiB. The gateway
    // trims it before it writes the row, and the rest of the row is untouched.
    confirm("observe.test", "s-d1");
    let values: Vec<String> = (0..60)
        .map(|index| format!("{index:03}{}", "x".repeat(253)))
        .collect();
    let body = json!({ "items": values }).to_string();
    let reply = call(
        "observe.test",
        "POST",
        "/api/notes?who=d1",
        Some("s-d1"),
        body.as_bytes(),
    );
    assert_eq!(reply.status, 200);
    let row = record(&reply);
    assert!(row.trace.trimmed, "an oversized trace says it was trimmed");
    let encoded = serde_json::to_vec(&row.trace).expect("the trace encodes");
    assert!(
        encoded.len() <= TRACE_BYTES_MAX,
        "the written trace is {} bytes",
        encoded.len()
    );
    assert!(row.trace.timing.total_ms.is_some(), "timing is set by then");
    assert!(row.trace.response.is_some(), "the response was recorded");
}

#[test]
fn d2_long_request_paths_stay_out_of_the_rows_that_follow() {
    // Ten requests with 3 KB paths enter the session's recent list. The next
    // judged request is still written within the limit, with each path cut.
    confirm("observe.test", "s-d2");
    let long = "p".repeat(3000);
    for _ in 0..10 {
        let listed = get(
            "observe.test",
            &format!("/api/patients/{long}"),
            Some("s-d2"),
        );
        assert_eq!(listed.status, 200);
    }
    let values: Vec<String> = (0..60)
        .map(|index| format!("d2{index:03}{}", "y".repeat(253)))
        .collect();
    let body = json!({ "items": values }).to_string();
    let reply = call(
        "observe.test",
        "POST",
        "/api/notes?who=d2",
        Some("s-d2"),
        body.as_bytes(),
    );
    let row = record(&reply);
    let encoded = serde_json::to_vec(&row.trace).expect("the trace encodes");
    assert!(
        encoded.len() <= TRACE_BYTES_MAX,
        "the written trace is {} bytes",
        encoded.len()
    );
    let recent = row
        .trace
        .session
        .as_ref()
        .and_then(|session| session.recent.as_ref())
        .expect("a judged row lists the recent requests");
    assert!(!recent.is_empty(), "the session has recent requests");
    assert!(
        recent
            .iter()
            .all(|request| request.path.len() <= TRACE_PATH_BYTES_MAX),
        "every recent path is cut"
    );
}

#[test]
fn d3_a_long_key_keeps_the_values_of_its_request() {
    // One key of 40 KB sits among a few ordinary values. Cut to its bound, the key
    // and its location leave the values in the row.
    confirm("observe.test", "s-d3");
    let long = "k".repeat(40 * 1024);
    let body = format!(r#"{{"{long}": "d3-value", "items": ["d3-a", "d3-b"]}}"#);
    let reply = call(
        "observe.test",
        "POST",
        "/api/notes?who=d3",
        Some("s-d3"),
        body.as_bytes(),
    );
    let row = record(&reply);
    assert!(!row.trace.values_truncated, "the values are kept");
    assert!(
        !row.trace.values.is_empty(),
        "the request's values are in the row"
    );
    assert!(
        row.trace.values.iter().all(|value| {
            value.at.len() <= TRACE_NAME_BYTES_MAX
                && value
                    .key
                    .as_deref()
                    .is_none_or(|key| key.len() <= TRACE_NAME_BYTES_MAX)
        }),
        "every location and key is cut"
    );
    assert!(
        row.trace
            .values
            .iter()
            .any(|value| value.at_len.is_some_and(|len| len > TRACE_NAME_BYTES_MAX)),
        "the cut location keeps the length it had"
    );
    let encoded = serde_json::to_vec(&row.trace).expect("the trace encodes");
    assert!(
        encoded.len() <= TRACE_BYTES_MAX,
        "the written trace is {} bytes",
        encoded.len()
    );
}

#[test]
fn unknown_hosts_are_refused_with_a_simple_row() {
    let unknown = get("nobody.test", "/", None);
    assert_eq!(unknown.status, 404);
    let row = record(&unknown);
    assert_eq!(row.decision_path, DecisionPath::UnknownSite);
    assert_eq!(row.outcome, Outcome::Blocked);
    assert_eq!(row.site, None);
    assert_eq!(row.status, Some(404));
    assert_eq!(row.host, "nobody.test");
    assert_eq!(row.trace.refused.as_deref(), Some("unknown_site"));
}

#[test]
fn an_unreachable_origin_is_a_502_with_its_cause() {
    let reply = get("down.test", "/api/home", None);
    assert_eq!(reply.status, 502);
    let row = record(&reply);
    assert_eq!(row.status, Some(502));
    assert_eq!(row.trace.upstream_error.as_deref(), Some("connect_refused"));
    assert_eq!(row.outcome, Outcome::Allowed);
}

#[test]
fn f1_a_method_named_in_a_header_is_judged_by_the_stricter_method() {
    // A doctor's session names DELETE, which the site's function table makes administrator-only, in each
    // header the origin may read a method from, and twice in one header. Each POST is refused at the edge.
    get("functions.test", "/api/patients?who=f1", Some("s-f1"));
    let named: [(&str, &[(&str, &str)]); 4] = [
        (
            "/api/patients?who=f1-a",
            &[("X-HTTP-Method-Override", "DELETE")],
        ),
        ("/api/patients?who=f1-b", &[("X-HTTP-Method", "DELETE")]),
        ("/api/patients?who=f1-c", &[("X-Method-Override", "DELETE")]),
        (
            "/api/patients?who=f1-d",
            &[
                ("X-HTTP-Method-Override", "GET"),
                ("X-HTTP-Method-Override", "DELETE"),
            ],
        ),
    ];
    for (target, headers) in named {
        let reply = call_with(
            "functions.test",
            "POST",
            target,
            Some("s-f1"),
            headers,
            b"{}",
        );
        assert_eq!(reply.status, 403, "{target}");
        assert_eq!(origin_saw(target), 0, "{target} reached the origin");
        let row = record(&reply);
        assert_eq!(row.decision_path, DecisionPath::JevDeny, "{target}");
        let function = row.trace.function.expect("the trace names the function");
        assert_eq!(function.key, "POST /api/patients", "{target}");
        assert_eq!(
            function.entry.as_deref(),
            Some("DELETE /api/patients"),
            "{target}"
        );
        assert_eq!(function.attempt, Some(Attempt::OverPrivilege), "{target}");
    }
    // Without a method named in a header, the same POST is not an attempt and reaches the origin.
    let plain = call_with(
        "functions.test",
        "POST",
        "/api/patients?who=f1-e",
        Some("s-f1"),
        &[],
        b"{}",
    );
    assert_eq!(plain.status, 404);
    assert_eq!(origin_saw("/api/patients?who=f1-e"), 1);
    let row = record(&plain);
    assert!(row.trace.function.is_none());
}

fn visitor_get(path: &str, cookie: &str) -> Reply {
    call_with(
        "enforce.test",
        "GET",
        path,
        None,
        &[("Cookie", cookie)],
        b"",
    )
}

#[test]
fn anonymous_page_and_its_bundle_belong_to_one_browser() {
    let home = get("enforce.test", "/", None);
    let cookie = home.visitor();
    assert!(home.head.contains("HttpOnly; SameSite=Lax"));
    assert!(home.head.contains("private, no-store"));
    let row = record(&home);
    assert!(row.session.is_empty());
    assert!(row.trace.visitor.is_some());
    let script = visitor_get("/scripts.js", &format!("theme=light; {cookie}"));
    assert_eq!(script.status, 200);
    assert_eq!(script.text(), "theme=light");
    let script_row = record(&script);
    assert_eq!(script_row.trace.visitor, row.trace.visitor);
    assert_eq!(
        script_row.trace.asset_source.as_ref(),
        Some(&home.request_id)
    );
    assert!(
        !serde_json::to_string(&script_row)
            .unwrap()
            .contains(cookie.split_once('=').unwrap().1)
    );

    let other = get("enforce.test", "/", None);
    assert_ne!(other.visitor(), cookie);
    assert_eq!(visitor_get("/static/app.css", cookie).status, 200);
    let app = visitor_get("/static/main.js", cookie);
    assert_eq!(app.status, 200);
    for path in ["/static-chunk.js", "/lazy.js"] {
        let chunk = visitor_get(path, cookie);
        assert_eq!(chunk.status, 200);
        assert_eq!(
            record(&chunk).trace.asset_source.as_ref(),
            Some(&app.request_id)
        );
        assert_eq!(visitor_get(path, other.visitor()).status, 401);
    }
    assert_eq!(visitor_get("/font.woff2", cookie).status, 200);
    for path in [
        "/private.js",
        "/scripts.js?v=1",
        "/api/patients/patient-B-other",
    ] {
        let reply = visitor_get(path, cookie);
        assert_eq!(reply.status, 401);
        assert_eq!(record(&reply).decision_path, DecisionPath::NoSession);
    }
    assert_eq!(get("enforce.test", "/scripts.js", None).status, 401);
    assert_eq!(
        call_with(
            "enforce.test",
            "POST",
            "/scripts.js",
            None,
            &[("Cookie", cookie)],
            b""
        )
        .status,
        401
    );
    let unknown = visitor_get("/scripts.js", &format!("{cookie}; SID=unknown-visitor"));
    assert_eq!(unknown.status, 401);
    assert!(record(&unknown).trace.unrecognized_credential);
}

#[test]
fn a_login_loads_exactly_the_files_its_pages_name() {
    let read = |path: &str| get("pages.test", path, Some("sess-pages"));
    assert_eq!(read("/api/home").status, 200);
    let named = |path: &str| record(&read(path)).decision_path == DecisionPath::Bypass;
    assert!(!named("/scripts.js"));
    let page = read("/");
    assert_eq!(page.status, 200);
    assert!(!named("/lazy.js"));

    let script = read("/static/main.js");
    assert_eq!(script.status, 200);
    assert!(script.head.contains("private, no-cache"), "{}", script.head);
    let row = record(&script);
    assert_eq!(row.decision_path, DecisionPath::Bypass);
    assert!(row.jev.is_none());
    assert_eq!(row.trace.asset_source.as_ref(), Some(&page.request_id));
    for path in ["/scripts.js", "/static-chunk.js", "/lazy.js"] {
        assert!(named(path), "{path}");
    }
    for path in ["/scripts.js?id=9", "/font.woff2", "/static/other.js"] {
        assert!(!named(path), "{path}");
    }

    // A login page and its scripts are open to everyone, before a login too.
    let home = get("pages.test", "/", None);
    let load = |path: &str| {
        call_with(
            "pages.test",
            "GET",
            path,
            None,
            &[("Cookie", home.visitor())],
            b"",
        )
    };
    assert_eq!(load("/static/main.js").status, 200);
    let late = |path: &str| get("pages.test", path, Some("sess-late"));
    assert_eq!(late("/api/home").status, 200);
    let lazy = record(&late("/lazy.js"));
    assert_eq!(lazy.decision_path, DecisionPath::Bypass);
}

#[test]
fn a_token_renewed_in_a_body_continues_the_login_that_asked_for_it() {
    let send = |method: &str, path: &str, token: &str| {
        let token = format!("Bearer {token}");
        let extra = [
            ("Authorization", token.as_str()),
            ("If-None-Match", "\"v1\""),
            ("X-Original-URL", "/api/patients/9/delete"),
        ];
        call_with("bearer.test", method, path, None, &extra, b"{}")
    };
    let first = send("GET", "/api/home", "bearer-token-0001");
    assert_eq!(first.status, 200);
    // The browser has the list already, but this login has not shown it.
    let shown = send("GET", "/api/patients", "bearer-token-0001");
    assert_eq!(shown.status, 200);
    assert_eq!(
        send("GET", "/api/patients", "bearer-token-0002").status,
        401
    );
    let renewed = send("POST", "/api/auth/refresh", "bearer-token-0001");
    assert_eq!(renewed.status, 200, "{}", renewed.text());
    let list = send("GET", "/api/patients", "bearer-token-0002");
    assert_eq!(list.status, 200);
    assert_eq!(record(&list).session, record(&shown).session);
}

#[test]
fn login_retires_the_visitor_and_keeps_the_business_cookie() {
    let home = get("enforce.test", "/", None);
    let cookie = home.visitor();
    let login = call_with(
        "enforce.test",
        "POST",
        "/login",
        None,
        &[("Cookie", cookie)],
        br#"{"password":"synthetic"}"#,
    );
    assert_eq!(login.status, 302);
    assert!(login.head.contains("SID=sess-nobody; Path=/"));
    assert!(login.head.contains("xshield-visitor=; Path=/; Max-Age=0"));
    assert_eq!(visitor_get("/scripts.js", cookie).status, 401);
    let signed_in = get("enforce.test", "/api/home", Some("sess-nobody"));
    let row = record(&signed_in);
    assert!(row.trace.visitor.is_none());
    assert!(!row.session.is_empty());
    assert!(
        !get("enforce.test", "/share/missing", None)
            .head
            .contains("xshield-visitor=")
    );
    assert!(
        !get("observe.test", "/scripts.js", None)
            .head
            .contains("xshield-visitor=")
    );
}

#[test]
fn a_rewritten_http_10_page_finishes_before_the_next_keep_alive_request() {
    let mut socket = TcpStream::connect(("127.0.0.1", harness().edge_port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: chat.test\r\nConnection: keep-alive\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut socket).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert_eq!(header_of(&head, "transfer-encoding"), Some("chunked"));
    assert_eq!(header_of(&head, "cache-control"), Some("private, no-store"));
    assert!(header_of(&head, "content-length").is_none());
    assert!(header_of(&head, "etag").is_none());
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n0\r\n\r\n") {
        let mut chunk = [0; 1024];
        let n = socket.read(&mut chunk).unwrap();
        assert!(n > 0 && data.len() < 4096);
        data.extend_from_slice(&chunk[..n]);
    }
    assert!(
        String::from_utf8(data)
            .unwrap()
            .contains(header_of(&head, "x-xshield-request-id").unwrap())
    );
    socket
        .write_all(
            b"GET /_xshield/visitor-v1.js HTTP/1.1\r\nHost: chat.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let (head, _) = read_head(&mut socket).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert_eq!(
        header_of(&head, "cross-origin-resource-policy"),
        Some("same-origin")
    );
    assert_eq!(origin_saw("/_xshield/visitor-v1.js"), 0);
}

#[test]
fn diagnostics_preserve_changed_protected_and_large_documents() {
    for (variant, expected) in [
        ("original", CHAT_PAGE.to_owned()),
        ("changed", CHAT_PAGE.replace("body", "main")),
        ("large", "a".repeat(1024 * 1024 + 1)),
    ] {
        let reply = call_with("chat.test", "GET", "/", None, &[("X-Page", variant)], b"");
        let body = if variant == "changed" {
            let length = format!("{:X}\r\n", expected.len());
            let raw = reply.body.strip_suffix(b"\r\n0\r\n\r\n").unwrap();
            assert!(raw[..length.len()].eq_ignore_ascii_case(length.as_bytes()));
            &raw[length.len()..]
        } else {
            &reply.body[..]
        };
        assert_eq!(body.len(), expected.len());
        assert_eq!(body, expected.as_bytes());
    }
}

#[test]
fn reloading_during_jev_respects_the_site_mode_when_the_origin_is_unchanged() {
    for (host, status, outcome, hits) in [
        ("chat.test", 401, Outcome::Blocked, 0),
        ("chat-observe.test", 200, Outcome::WouldBlock, 1),
    ] {
        let page = get(host, "/", None);
        assert_eq!(
            record(&page).trace.response.unwrap().bytes,
            CHAT_PAGE.len() as u64
        );
        let cookie = page.visitor();
        let script = call_with(host, "GET", "/bundle.js", None, &[("Cookie", cookie)], b"");
        assert_eq!(script.body.len(), CHAT_BUNDLE_SIZE);
        let report = format!("v1;{};1;click;1", page.request_id);
        let reply = call_with(
            host,
            "POST",
            "/rest/chat",
            None,
            &[("Cookie", cookie), ("X-Xshield-Action", &report)],
            if host == "chat.test" {
                br#"{"messages":[{"role":"user","content":"reload-339"}]}"#
            } else {
                br#"{"messages":[{"role":"user","content":"reload-339-observe"}]}"#
            },
        );
        let row = record(&reply);
        assert_eq!(reply.status, status);
        assert_eq!(row.outcome, outcome);
        assert_eq!(row.trace.refused.is_some(), outcome == Outcome::Blocked);
        assert_eq!(row.decision_path, DecisionPath::NoSession);
        assert!(row.jev.is_some());
        let action = row.trace.action.unwrap();
        assert_eq!(action.page_source, Some(page.request_id));
        assert_eq!(action.report.as_deref(), Some("matched"));
        assert_eq!(action.reason, "release_changed");
        assert_eq!(origin_saw("/rest/chat"), hits);
    }
}

#[test]
fn a_browser_can_load_the_first_script_as_soon_as_it_parses_it() {
    let mut page = TcpStream::connect(("127.0.0.1", harness().edge_port)).unwrap();
    page.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    page.write_all(b"GET /news/home HTTP/1.1\r\nHost: enforce.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let (head, _) = read_head(&mut page).unwrap();
    let cookie = header_of(&head, "set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let script = br#"<script src="/scripts.js"></script>"#;
    let mut first = vec![0; script.len()];
    page.read_exact(&mut first).unwrap();
    assert_eq!(&first, script);
    assert_eq!(visitor_get("/scripts.js", cookie).status, 200);
    let mut tail = String::new();
    page.read_to_string(&mut tail).unwrap();
    assert_eq!(tail, format!("{}done", " ".repeat(32 * 1024)));
}

#[test]
fn a_prefix_before_an_exact_entry_does_not_hide_its_dependencies() {
    for (path, expected) in [("/share/home", 200), ("/share/other", 401)] {
        let page = get("enforce.test", path, None);
        assert_eq!(page.status, 200);
        assert_eq!(visitor_get("/scripts.js", page.visitor()).status, expected);
    }
}

#[test]
fn jev_receives_only_this_visitors_entry_history() {
    for path in ["/", "/share/home"] {
        let page = get("enforce.test", path, None);
        let next = visitor_get("/api/home?who=visitor-724", page.visitor());
        let row = record(&next);
        assert!(row.session.is_empty());
        let state: Value =
            serde_json::from_str(row.jev.unwrap().state.as_deref().unwrap()).unwrap();
        assert_eq!(state["session"]["entries_passed"], json!([path]));
        assert_eq!(state["recent"][0]["path"], path);
    }
}

/// One request on a connection that stays open.
fn on(stream: &mut TcpStream, authorization: &str) -> String {
    let request = format!(
        "GET /api/home HTTP/1.1\r\nHost: windows.test\r\n{authorization}Content-Length: 0\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).expect("send");
    let (head, _) = read_head(stream).expect("reply head");
    let length = header_of(&head, "content-length").expect("length");
    let mut body = vec![0; length.parse().expect("length")];
    stream.read_exact(&mut body).expect("reply body");
    String::from_utf8(body).expect("text")
}

#[test]
fn a_connection_that_somebody_signed_in_on_serves_nobody_else() {
    let connect = || TcpStream::connect(("127.0.0.1", harness().edge_port)).expect("connect");
    let mut wang = connect();
    // The very first request signs in, before the origin ever asked for it.
    assert_eq!(on(&mut wang, "Authorization: NTLM wang\r\n"), "wang");
    let mut li = connect();
    assert_eq!(on(&mut li, ""), "nobody");
    // The sign-in lasts for the connection of the person who made it.
    assert_eq!(on(&mut wang, ""), "wang");
    assert_eq!(on(&mut li, ""), "nobody");
    drop(wang);
    assert_eq!(on(&mut li, ""), "nobody");
    assert_eq!(on(&mut connect(), ""), "nobody");
}
