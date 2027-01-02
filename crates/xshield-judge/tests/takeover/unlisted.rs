//! Values wrapped with a key of the gateway where no recipe says so
//! (`tests/data/unlisted.json`, made the way `JSEncrypt`, sm-crypto and `WebCrypto` write them):
//! what opens, what reaches the origin, and what the judge reads.

use std::collections::BTreeMap;
use std::path::PathBuf;

use openssl::encrypt::Decrypter;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;
use serde_json::Value;
use xshield_core::context::takeover::Takeover;
use xshield_judge::takeover::{Engine, Forward, Keys, Outcome, Request, SwapKey, open_unlisted};

use super::{hex, text};

fn cases() -> (Vec<Value>, Vec<Value>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/unlisted.json");
    let data: Value = serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json");
    let list = |name: &str| data[name].as_array().expect(name).clone();
    (list("keys"), list("cases"))
}

fn swap_keys(keys: &Value) -> Vec<SwapKey> {
    keys.as_array()
        .expect("keys")
        .iter()
        .map(|pair| match text(&pair["kind"]) {
            "rsa" => SwapKey::rsa(
                &super::base64(&pair["gateway"]),
                &super::base64(&pair["origin"]),
            ),
            _ => SwapKey::sm2(&hex(&pair["gateway"]), &hex(&pair["origin"])),
        })
        .map(|key| key.expect("a key"))
        .collect()
}

/// A request as the test data writes it.
struct Message {
    query: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Message {
    fn of(value: &Value) -> Self {
        Self {
            query: text(&value["query"]).to_owned(),
            headers: value["headers"]
                .as_array()
                .expect("headers")
                .iter()
                .map(|pair| (text(&pair[0]).to_owned(), text(&pair[1]).into()))
                .collect(),
            body: text(&value["body"]).into(),
        }
    }

    fn forwarded(&self, forward: &Forward) -> Self {
        let mut headers = self.headers.clone();
        for (name, value) in &forward.headers {
            let found = headers
                .iter_mut()
                .find(|(header, _)| header.eq_ignore_ascii_case(name))
                .expect("a header that was sent");
            found.1.clone_from(value);
        }
        Self {
            query: forward.query.clone().unwrap_or_else(|| self.query.clone()),
            headers,
            body: forward.body.clone().unwrap_or_else(|| self.body.clone()),
        }
    }
}

/// The values at the `⟦n⟧` of `template`, which `actual` must otherwise equal.
fn values<'a>(template: &str, actual: &'a str, at: &str) -> Vec<(usize, &'a str)> {
    let mut parts = template.split('⟦');
    let head = parts.next().expect("a text");
    let mut rest = actual
        .strip_prefix(head)
        .unwrap_or_else(|| panic!("{at}: {actual} is not {template}"));
    let mut found = Vec::new();
    for part in parts {
        let (index, after) = part.split_once('⟧').expect("a placeholder");
        let end = if after.is_empty() {
            rest.len()
        } else {
            rest.find(after)
                .unwrap_or_else(|| panic!("{at}: {actual} is not {template}"))
        };
        found.push((index.parse().expect("a number"), &rest[..end]));
        rest = rest[end..]
            .strip_prefix(after)
            .unwrap_or_else(|| panic!("{at}: {actual} is not {template}"));
    }
    assert!(rest.is_empty(), "{at}: {actual} is not {template}");
    found
}

fn percent_decoded(value: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next().expect("hex"), bytes.next().expect("hex")];
            let digits = std::str::from_utf8(&digits).expect("ascii");
            out.push(u8::from_str_radix(digits, 16).expect("hex"));
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).expect("utf-8")
}

/// What the origin reads of `sealed` with its private key.
fn origin_opens(pair: &Value, way: &str, sealed: &[u8]) -> Vec<u8> {
    if pair["kind"] == "sm2" {
        return sm2_opens(&hex(&pair["originPrivate"]), way, sealed);
    }
    let key = PKey::private_key_from_der(&super::base64(&pair["originPrivate"])).expect("rsa");
    let size = key.size();
    let mut out = Vec::new();
    for block in sealed.chunks(size) {
        let mut decrypter = Decrypter::new(&key).expect("decrypter");
        if way == "pkcs1" {
            decrypter.set_rsa_padding(Padding::PKCS1).expect("padding");
        } else {
            let digest = if way == "oaep" {
                MessageDigest::sha1()
            } else {
                MessageDigest::sha256()
            };
            decrypter
                .set_rsa_padding(Padding::PKCS1_OAEP)
                .expect("padding");
            decrypter.set_rsa_oaep_md(digest).expect("digest");
            decrypter.set_rsa_mgf1_md(digest).expect("digest");
        }
        let mut plain = vec![0; decrypter.decrypt_len(block).expect("length")];
        let length = decrypter.decrypt(block, &mut plain).expect("opens");
        out.extend_from_slice(&plain[..length]);
    }
    out
}

/// The DER of one non-negative integer of an SM2 ciphertext.
fn integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&byte| byte != 0).unwrap_or(31);
    let mut out = value[start..].to_vec();
    if out[0] > 127 {
        out.insert(0, 0);
    }
    element(2, &out)
}

fn element(tag: u8, value: &[u8]) -> Vec<u8> {
    let length = u8::try_from(value.len()).expect("a short element");
    let head: &[u8] = if length < 128 { &[tag] } else { &[tag, 0x81] };
    [head, &[length], value].concat()
}

fn sm2_opens(private: &[u8], order: &str, raw: &[u8]) -> Vec<u8> {
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey, EcPoint};
    use openssl::nid::Nid;

    let group = EcGroup::from_curve_name(Nid::SM2).expect("sm2");
    let mut context = BigNumContext::new().expect("context");
    let scalar = BigNum::from_slice(private).expect("scalar");
    let mut point = EcPoint::new(&group).expect("point");
    point
        .mul_generator2(&group, &scalar, &mut context)
        .expect("public");
    let key = EcKey::from_private_components(&group, &scalar, &point).expect("key");
    let key = PKey::from_ec_key(key).expect("pkey");
    let (digest, body) = if order == "c1c3c2" {
        (&raw[64..96], &raw[96..])
    } else {
        (&raw[raw.len() - 32..], &raw[64..raw.len() - 32])
    };
    let sequence = [
        integer(&raw[..32]),
        integer(&raw[32..64]),
        element(4, digest),
        element(4, body),
    ]
    .concat();
    let mut context = PkeyCtx::new(&key).expect("context");
    context.decrypt_init().expect("init");
    let mut out = Vec::new();
    context
        .decrypt_to_vec(&element(0x30, &sequence), &mut out)
        .expect("opens");
    out
}

/// Checks one value the gateway wrapped again against what the test data says it holds.
fn check_wrapped(keys: &Value, wrapped: &Value, value: &str, at: &str) {
    let mut value = value.to_owned();
    for _ in 0..wrapped["percent"].as_u64().expect("layers") {
        value = percent_decoded(&value);
    }
    let how = text(&wrapped["how"]);
    let raw = match how.trim_start_matches("04 ") {
        "hex" => xshield_core::hex::decode_hex(&value).expect("hex"),
        written => {
            let raw = openssl::base64::decode_block(&value).expect("base64");
            if written == "base64 hex" {
                xshield_core::hex::decode_hex(std::str::from_utf8(&raw).expect("ascii"))
                    .expect("hex")
            } else {
                raw
            }
        }
    };
    let raw = if how.starts_with("04 ") {
        raw.strip_prefix(&[4])
            .unwrap_or_else(|| panic!("{at}: no 04"))
    } else {
        &raw
    };
    let pair = &keys[usize::try_from(wrapped["key"].as_u64().expect("key")).expect("key")];
    let plain = origin_opens(pair, text(&wrapped["way"]), raw);
    let expected = wrapped["plain"].as_str().map_or_else(
        || hex(&wrapped["plainHex"]),
        |plain| plain.as_bytes().to_vec(),
    );
    assert_eq!(plain, expected, "{at}");
}

/// Checks the request the origin gets against the template, and each value wrapped again in it.
fn check_forwarded(keys: &Value, case: &Value, forward: &Message, at: &str) {
    let template = &case["forward"];
    let mut found = values(text(&template["query"]), &forward.query, at);
    let body = String::from_utf8_lossy(&forward.body).into_owned();
    found.extend(values(text(&template["body"]), &body, at));
    let headers = template["headers"].as_array().expect("headers");
    assert_eq!(headers.len(), forward.headers.len(), "{at}");
    for (expected, (name, value)) in headers.iter().zip(&forward.headers) {
        assert_eq!(text(&expected[0]), name, "{at}");
        let value = std::str::from_utf8(value).expect("a header value");
        found.extend(values(text(&expected[1]), value, at));
    }
    let wrapped = case["wrapped"].as_array().expect("wrapped");
    assert_eq!(found.len(), wrapped.len(), "{at}");
    for (index, value) in found {
        check_wrapped(keys, &wrapped[index], value, at);
    }
}

#[test]
fn every_wrapped_value_opens_for_the_judge_and_reaches_the_origin_openable() {
    let (keysets, cases) = cases();
    for case in &cases {
        let at = text(&case["name"]);
        let keyset = &keysets[usize::try_from(case["keys"].as_u64().expect("keys")).expect("keys")];
        let swap = swap_keys(keyset);
        let keys = Keys {
            swap: &swap,
            page: &[],
        };
        let sent = Message::of(&case["request"]);
        let headers: Vec<(&str, &[u8])> = sent
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        let request = Request {
            path: text(&case["request"]["path"]),
            query: &sent.query,
            headers: &headers,
            body: &sent.body,
        };

        let mut judged = Judged {
            query: sent.query.clone(),
            body: sent.body.clone(),
            content_type: None,
        };
        let (forward, places, failed) = if let Some(recipes) = case.get("recipes") {
            let takeover =
                Takeover::from_json(&serde_json::json!({ "recipes": recipes }).to_string())
                    .expect("recipes");
            let engine = Engine::load(takeover, BTreeMap::new()).expect("engine");
            let chosen = engine.recipe_for(&request).expect("a recipe");
            let opened = engine.open_request(chosen, &keys);
            let outcome = match &opened.outcome {
                Outcome::Opened(view) => {
                    judged.apply(view);
                    "opened"
                }
                Outcome::Nothing => "nothing",
                Outcome::Failed(reason) => reason.code(),
            };
            assert_eq!(outcome, text(&case["recipe"][1]), "{at}");
            let unlisted = opened.unlisted();
            if let Some(unlisted) = unlisted {
                judged.apply(&unlisted.judged);
            }
            (
                sent.forwarded(opened.forward()),
                unlisted.map(|unlisted| unlisted.places.clone()),
                matches!(opened.outcome, Outcome::Failed(_)),
            )
        } else {
            let (forward, unlisted) = open_unlisted(&request, &keys);
            if let Some(unlisted) = &unlisted {
                judged.apply(&unlisted.judged);
            }
            (
                sent.forwarded(&forward),
                unlisted.map(|unlisted| unlisted.places),
                false,
            )
        };

        let places = places.unwrap_or_default();
        let expected: Vec<&str> = case["places"]
            .as_array()
            .expect("places")
            .iter()
            .map(text)
            .collect();
        assert_eq!(places, expected, "{at}");

        check_forwarded(keyset, case, &forward, at);

        let expected = &case["judged"];
        if failed {
            assert!(expected.is_null(), "{at}");
            continue;
        }
        assert_eq!(judged.query, text(&expected["query"]), "{at}");
        assert_eq!(
            String::from_utf8_lossy(&judged.body),
            text(&expected["body"]),
            "{at}"
        );
        assert_eq!(
            judged.content_type,
            expected.get("contentType").map(text),
            "{at}"
        );
    }
}

/// What the gateway's judge reads of a request.
struct Judged<'a> {
    query: String,
    body: Vec<u8>,
    content_type: Option<&'a str>,
}

impl Judged<'_> {
    fn apply(&mut self, view: &xshield_judge::takeover::Judged) {
        if let Some(query) = &view.query {
            self.query.clone_from(query);
        }
        if let Some(body) = &view.body {
            self.body = body.to_vec();
        }
        if let Some(content_type) = view.content_type {
            self.content_type = Some(content_type);
        }
    }
}

#[test]
fn a_wrapped_header_is_read_unless_it_looks_like_a_key_beside_a_ciphertext() {
    let (keysets, cases) = cases();
    // The first key set holds one RSA pair.
    let swap = swap_keys(&keysets[0]);
    let keys = Keys {
        swap: &swap,
        page: &[],
    };
    let case = cases
        .iter()
        .find(|case| case["name"] == "a key in a header, the body stays closed")
        .expect("case");
    let sent = Message::of(&case["request"]);
    let headers: Vec<(&str, &[u8])> = sent
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect();
    let read = |body: &[u8]| {
        let request = Request {
            path: "/x",
            query: "",
            headers: &headers,
            body,
        };
        let (_, unlisted) = open_unlisted(&request, &keys);
        unlisted.expect("opened").headers
    };
    // The key in the header opens to 24 letters: it is not shown while the body is closed.
    assert!(read(&sent.body).is_empty());
    let shown = read(br#"{"id":7}"#);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].0, "encrypt-key");
    assert_eq!(shown[0].1.as_str(), text(&case["wrapped"][0]["plain"]));
    assert!(
        open_unlisted(
            &Request {
                path: "/x",
                query: "",
                headers: &[("cookie", headers[1].1)],
                body: b"",
            },
            &keys
        )
        .1
        .is_none()
    );
}

/// `plain` as a page wraps it with the gateway's public key.
fn wrapped_for_gateway(keys: &Value, plain: &[u8]) -> String {
    let gateway = PKey::private_key_from_der(&super::base64(&keys[0]["gateway"])).expect("rsa");
    let mut encrypter = openssl::encrypt::Encrypter::new(&gateway).expect("encrypter");
    encrypter.set_rsa_padding(Padding::PKCS1).expect("padding");
    let mut out = vec![0; encrypter.encrypt_len(plain).expect("length")];
    let length = encrypter.encrypt(plain, &mut out).expect("wrapped");
    openssl::base64::encode_block(&out[..length])
}

/// A recipe and a value it does not name in one request: the recipe's key stays closed to the
/// judge although the fields it opens are open, and a header beside opened content is read.
#[test]
fn a_recipe_and_an_unlisted_value_in_one_request() {
    let (keysets, _) = cases();
    let swap = swap_keys(&keysets[0]);
    let keys = Keys {
        swap: &swap,
        page: &[],
    };
    let session = "0123456789abcdef";
    let sealed = |plain: &[u8]| {
        let cipher = openssl::symm::Cipher::aes_128_ecb();
        let out = openssl::symm::encrypt(cipher, session.as_bytes(), None, plain);
        openssl::base64::encode_block(&out.expect("encrypted"))
    };
    let body = serde_json::json!({
        "encryptKey": wrapped_for_gateway(&keysets[0], session.as_bytes()),
        "content": sealed(br#"{"patient":7}"#),
        "note": wrapped_for_gateway(&keysets[0], b"hello there"),
    })
    .to_string();
    let header = wrapped_for_gateway(&keysets[0], b"secret words");
    let run = |half: Value| {
        let recipes = serde_json::json!({ "recipes": [
            { "name": "r", "when": { "path": ["/*"] }, "request": half },
        ] });
        let takeover = Takeover::from_json(&recipes.to_string()).expect("recipes");
        let engine = Engine::load(takeover, BTreeMap::new()).expect("engine");
        let request = Request {
            path: "/x",
            query: "",
            headers: &[
                ("content-type", b"application/json"),
                ("x-password", header.as_bytes()),
            ],
            body: body.as_bytes(),
        };
        let chosen = engine.recipe_for(&request).expect("a recipe");
        engine.open_request(chosen, &keys)
    };
    let lets = serde_json::json!({ "k": "json:encryptKey | base64 | rsa-pkcs1 swap" });

    let fields = run(serde_json::json!({
        "let": lets, "fields": { "json:content": "base64 | aes-ecb k" },
    }));
    let found = fields.unlisted().expect("unlisted values");
    let judged = found.judged.body.as_deref().expect("a body");
    let judged = std::str::from_utf8(judged).expect("utf-8");
    assert!(judged.contains("hello there"), "{judged}");
    assert!(judged.contains("patient"), "{judged}");
    assert!(!judged.contains(session), "the key is shown");

    let data = run(serde_json::json!({
        "let": lets, "data": "json:content | base64 | aes-ecb k", "beside": ["json:note"],
    }));
    assert!(
        matches!(data.outcome, Outcome::Opened(_)),
        "{:?}",
        data.outcome
    );
    let found = data.unlisted().expect("unlisted values");
    assert!(
        found
            .headers
            .iter()
            .any(|(name, value)| name == "x-password" && value.as_str() == "secret words")
    );
}

/// A name is kept only as far as a row needs it; what hangs below a long one still opens.
#[test]
fn a_long_field_name_is_cut_in_the_position() {
    let (keysets, _) = cases();
    let swap = swap_keys(&keysets[0]);
    let keys = Keys {
        swap: &swap,
        page: &[],
    };
    let name = "n".repeat(4000);
    let wrapped = wrapped_for_gateway(&keysets[0], b"secret words");
    let json = serde_json::json!({ name.as_str(): { "p": wrapped } }).to_string();
    let form = format!(
        "{name}=%5B%22{}%22%5D",
        wrapped
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    for (kind, body) in [
        ("application/json", json),
        ("application/x-www-form-urlencoded", form),
    ] {
        let request = Request {
            path: "/x",
            query: "",
            headers: &[("content-type", kind.as_bytes())],
            body: body.as_bytes(),
        };
        let (forward, unlisted) = open_unlisted(&request, &keys);
        let places = unlisted.expect("opened").places;
        assert_eq!(places.len(), 1, "{kind}");
        // The 128 bytes kept of the names, and the marks between them.
        assert!(places[0].len() <= 136, "{kind}: {}", places[0].len());

        let sent = String::from_utf8(forward.body.expect("a body")).expect("utf-8");
        let sent = percent_decoded(&sent);
        let sent = sent.split('"').nth_back(1).expect("the value");
        let sealed = openssl::base64::decode_block(sent).expect("base64");
        let read = origin_opens(&keysets[0][0], "pkcs1", &sealed);
        assert_eq!(read, b"secret words", "{kind}");
    }
}
