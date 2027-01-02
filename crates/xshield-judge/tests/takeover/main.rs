//! The takeover engine against traffic made by real front-end libraries
//! (`tests/data/takeover/`: `CryptoJS`, `JSEncrypt`, sm-crypto and `WebCrypto` requests, responses from
//! Node), used from outside the crate as the gateway will use it. All keys were made for testing.

mod clients;
mod steps;
mod strict;
mod unlisted;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;
use xshield_core::context::takeover::Takeover;
use xshield_judge::takeover::{
    Answer, Engine, Forward, Keys, Outcome, PageKey, Request, Response, SwapKey,
};
use zeroize::Zeroizing;

/// The protocols whose pages wrap keys with a key the gateway swapped in.
const SWAPPING: [&str; 7] = ["b1", "b2", "b3", "b4", "d1", "f2", "f4"];

pub(crate) struct Vector {
    pub(crate) name: String,
    pub(crate) data: Value,
}

pub(crate) fn vectors() -> Vec<Vector> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/takeover");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("test data")
        .map(|entry| entry.expect("entry").path())
        // `steps.json` is a list of single steps, not a protocol.
        .filter(|path| !path.ends_with("steps.json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|path| Vector {
            name: path
                .file_stem()
                .expect("name")
                .to_string_lossy()
                .into_owned(),
            data: serde_json::from_slice(&std::fs::read(path).expect("read")).expect("json"),
        })
        .collect()
}

pub(crate) fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

pub(crate) fn base64(value: &Value) -> Vec<u8> {
    openssl::base64::decode_block(text(value)).expect("base64")
}

pub(crate) fn hex(value: &Value) -> Vec<u8> {
    xshield_core::hex::decode_hex(text(value)).expect("hex")
}

pub(crate) fn secrets(data: &Value) -> BTreeMap<String, Zeroizing<String>> {
    data["keys"]["secrets"]
        .as_object()
        .expect("secrets")
        .iter()
        .map(|(name, value)| (name.clone(), Zeroizing::new(text(value).to_owned())))
        .collect()
}

pub(crate) fn swap_keys(data: &Value) -> Vec<SwapKey> {
    let Some(list) = data["keys"]["swap"].as_array() else {
        return Vec::new();
    };
    list.iter()
        .map(|pair| match text(&pair["kind"]) {
            "rsa" => SwapKey::rsa(&base64(&pair["gateway"]), &base64(&pair["origin"])),
            "sm2" => SwapKey::sm2(&hex(&pair["gateway"]), &hex(&pair["origin"])),
            other => panic!("unknown key kind {other}"),
        })
        .map(|key| key.expect("a key"))
        .collect()
}

pub(crate) fn page_keys(data: &Value) -> Vec<PageKey> {
    let Some(list) = data["keys"]["page"].as_array() else {
        return Vec::new();
    };
    list.iter()
        .map(|key| PageKey::rsa(&base64(key)).expect("a key"))
        .collect()
}

pub(crate) fn engine(takeover: &Value, secrets: BTreeMap<String, Zeroizing<String>>) -> Engine {
    let takeover = Takeover::from_json(&takeover.to_string()).expect("recipes");
    Engine::load(takeover, secrets).expect("keys")
}

/// An owned request, so that a forwarded one can be built from it.
#[derive(Clone)]
pub(crate) struct Sent {
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    pub(crate) body: Vec<u8>,
}

impl Sent {
    pub(crate) fn from(value: &Value) -> Self {
        Self {
            path: text(&value["path"]).to_owned(),
            query: value["query"].as_str().unwrap_or_default().to_owned(),
            headers: headers(value),
            body: value["body"].as_str().unwrap_or_default().into(),
        }
    }

    pub(crate) fn forwarded(&self, forward: &Forward) -> Self {
        let mut out = self.clone();
        for (name, value) in &forward.headers {
            let header = out
                .headers
                .iter_mut()
                .find(|(header, _)| header == name)
                .expect("a header that was there");
            header.1.clone_from(value);
        }
        if let Some(query) = &forward.query {
            out.query.clone_from(query);
        }
        if let Some(body) = &forward.body {
            out.body.clone_from(body);
        }
        out
    }

    pub(crate) fn header(&self, name: &str) -> &[u8] {
        let found = self.headers.iter().find(|(header, _)| header == name);
        &found.expect("the header").1
    }

    pub(crate) fn set_header(&mut self, name: &str, value: &str) {
        let found = self.headers.iter_mut().find(|(header, _)| header == name);
        value
            .as_bytes()
            .clone_into(&mut found.expect("the header").1);
    }

    /// Sets a text member of a JSON body, leaving every other byte as it was.
    pub(crate) fn set_member(&mut self, name: &str, value: &str) {
        let body: serde_json::Map<String, Value> =
            serde_json::from_slice(&self.body).expect("an object");
        let text = String::from_utf8(self.body.clone()).expect("text");
        let literal = Value::from(value).to_string();
        self.body = match body.get(name) {
            Some(old) => {
                let old = format!("\"{name}\":{old}");
                assert!(text.contains(&old), "{name} in {text}");
                text.replacen(&old, &format!("\"{name}\":{literal}"), 1)
            }
            None => format!("{},\"{name}\":{literal}}}", &text[..text.len() - 1]),
        }
        .into();
    }

    pub(crate) fn with<T>(&self, call: impl FnOnce(&Request<'_>) -> T) -> T {
        let headers: Vec<(&str, &[u8])> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        call(&Request {
            path: &self.path,
            query: &self.query,
            headers: &headers,
            body: &self.body,
        })
    }
}

fn headers(value: &Value) -> Vec<(String, Vec<u8>)> {
    value["headers"]
        .as_array()
        .expect("headers")
        .iter()
        .map(|pair| {
            (
                text(&pair[0]).to_owned(),
                text(&pair[1]).as_bytes().to_vec(),
            )
        })
        .collect()
}

pub(crate) fn params(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            let decode = |text| xshield_judge::values::percent_decode(text, true);
            (decode(name), decode(value))
        })
        .collect()
}

/// Whether the outcome is what the vector says is to be judged. A part it does not name is
/// judged as received.
pub(crate) fn check_opened(outcome: &Outcome, expected: &Value, at: &str) {
    match outcome {
        Outcome::Nothing => assert_eq!(expected, "nothing", "{at}"),
        Outcome::Failed(reason) => panic!("{at}: {}", reason.code()),
        Outcome::Opened(judged) => {
            let body = judged
                .body
                .as_ref()
                .map(|body| String::from_utf8_lossy(body).into_owned());
            assert_eq!(body.as_deref(), expected["body"].as_str(), "{at}");
            let query = expected["query"].as_array().map(|list| {
                list.iter()
                    .map(|pair| (text(&pair[0]).to_owned(), text(&pair[1]).to_owned()))
                    .collect::<Vec<_>>()
            });
            assert_eq!(judged.query.as_deref().map(params), query, "{at}");
        }
    }
}

#[test]
fn every_protocol_opens_as_the_origin_reads_it() {
    let all = vectors();
    assert_eq!(all.len(), 17);
    for Vector { name, data } in all {
        let engine = engine(&data["takeover"], secrets(&data));
        let (swap, page) = (swap_keys(&data), page_keys(&data));
        let keys = Keys {
            swap: &swap,
            page: &page,
        };
        // The same recipes as the origin would run them: its own private key in place of the
        // swapped one.
        let origin = swap.first().map(|_| {
            let mut takeover = data["takeover"].clone();
            let request = &mut takeover["recipes"][0]["request"];
            *request = serde_json::from_str(
                &request
                    .to_string()
                    .replace(" swap", " secret:xs_origin_key"),
            )
            .expect("json");
            let mut all = secrets(&data);
            let private = text(&data["keys"]["swap"][0]["originPrivate"]);
            all.insert(
                "xs_origin_key".to_owned(),
                Zeroizing::new(private.to_owned()),
            );
            self::engine(&takeover, all)
        });
        assert_eq!(
            origin.is_some(),
            SWAPPING.contains(&name.as_str()),
            "{name}"
        );
        for exchange in data["exchanges"].as_array().expect("exchanges") {
            let at = format!("{name} {}", text(&exchange["name"]));
            let sent = Sent::from(&exchange["request"]);
            let opened = sent.with(|request| {
                let chosen = engine
                    .recipe_for(request)
                    .unwrap_or_else(|| panic!("{at}: no recipe"));
                assert_eq!(
                    engine.recipe_name(&chosen),
                    exchange["recipe"].as_str(),
                    "{at}"
                );
                engine.open_request(chosen, &keys)
            });
            check_opened(&opened.outcome, &exchange["opens"], &at);

            let forward = opened.forward();
            match &origin {
                None => assert!(forward.is_unchanged(), "{at}: forwarded changed"),
                Some(origin) => {
                    let forwarded = sent.forwarded(forward);
                    // Only wrapped keys and the signature over them change.
                    if exchange["opens"] != "nothing" {
                        assert!(!forward.is_unchanged(), "{at}: nothing was wrapped back");
                    }
                    let again = forwarded.with(|request| {
                        let recipe = origin.recipe_for(request).expect("recipe");
                        origin.open_request(recipe, &Keys::default())
                    });
                    check_opened(
                        &again.outcome,
                        &exchange["opens"],
                        &format!("{at} forwarded"),
                    );
                    assert!(again.forward().is_unchanged(), "{at}");
                }
            }

            let Some(answer) = exchange.get("answer").filter(|answer| !answer.is_null()) else {
                continue;
            };
            let answer_headers = headers(answer);
            let borrowed: Vec<(&str, &[u8])> = answer_headers
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_slice()))
                .collect();
            let response = Response {
                headers: &borrowed,
                body: answer["body"].as_str().unwrap_or_default().as_bytes(),
            };
            match (
                engine.open_response(&opened, &response, &keys),
                exchange["answerOpens"].as_str(),
            ) {
                (Answer::Opened(content), Some(expected)) => {
                    assert_eq!(String::from_utf8_lossy(&content), expected, "{at} answer");
                }
                (Answer::NotEncrypted, None) => {}
                (answer, expected) => panic!("{at} answer: {answer:?}, expected {expected:?}"),
            }
        }
    }
}
