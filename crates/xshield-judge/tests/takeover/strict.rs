//! What must not open, and what must still reach its recipe.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use serde_json::{Value, json};
use xshield_core::context::takeover::Takeover;
use xshield_judge::takeover::{
    Answer, Engine, Keys, LoadReason, Outcome, PageKey, Reason, Response, SwapKey,
};
use zeroize::Zeroizing;

use super::clients::{b64, des_zero, encrypt, f1_body, f3_body, rsa_seal, seal, url};
use super::{Sent, Vector, engine, page_keys, params, secrets, swap_keys, vectors};

/// One protocol, loaded.
struct Site {
    vector: Vector,
    engine: Engine,
    swap: Vec<SwapKey>,
    page: Vec<PageKey>,
}

impl Site {
    fn new(name: &str) -> Self {
        let vector = vectors()
            .into_iter()
            .find(|vector| vector.name == name)
            .expect("a vector");
        Self {
            engine: engine(&vector.data["takeover"], secrets(&vector.data)),
            swap: swap_keys(&vector.data),
            page: page_keys(&vector.data),
            vector,
        }
    }

    fn keys(&self) -> Keys<'_> {
        Keys {
            swap: &self.swap,
            page: &self.page,
        }
    }

    fn seal(&self, plain: &str) -> Sent {
        seal(&self.vector, plain)
    }

    fn outcome(&self, sent: &Sent) -> Outcome {
        outcome(&self.engine, &self.keys(), sent)
    }

    #[track_caller]
    fn fails(&self, sent: &Sent, reason: Reason) {
        match self.outcome(sent) {
            Outcome::Failed(found) => assert_eq!(found, reason, "{}", self.vector.name),
            other => panic!("{}: expected {reason:?}, got {other:?}", self.vector.name),
        }
    }

    /// The body judged, as text.
    #[track_caller]
    fn body(&self, sent: &Sent) -> String {
        judged_body(&self.outcome(sent))
    }
}

fn outcome(engine: &Engine, keys: &Keys<'_>, sent: &Sent) -> Outcome {
    sent.with(|request| {
        let recipe = engine.recipe_for(request).expect("a recipe");
        engine.open_request(recipe, keys).outcome
    })
}

#[track_caller]
fn judged_body(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Opened(judged) => String::from_utf8_lossy(
            judged
                .body
                .as_deref()
                .map_or(b"", |body: &Vec<u8>| body.as_slice()),
        )
        .into_owned(),
        other => panic!("did not open: {other:?}"),
    }
}

const PLAIN: &str = r#"{"page":7,"kw":"王"}"#;
const DOCUMENTS: [&str; 15] = [
    "a1", "a2", "a3", "a4", "a5", "a6", "b1", "b2", "b3", "b4", "c1", "f1", "f2", "f3", "f4",
];

#[test]
fn the_clients_of_the_tests_speak_each_protocol() {
    for name in DOCUMENTS {
        let site = Site::new(name);
        let sent = site.seal(PLAIN);
        match site.outcome(&sent) {
            Outcome::Opened(judged) => {
                if name == "f2" {
                    let query = judged.query.expect("a query");
                    assert!(query.contains("page=7"), "{query}");
                } else {
                    assert_eq!(judged_body(&Outcome::Opened(judged)), PLAIN, "{name}");
                }
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    for name in ["d1", "d2"] {
        let site = Site::new(name);
        let body = site.body(&site.seal("New#pass"));
        assert!(body.contains(r#""password":"New#pass""#), "{name}: {body}");
    }
}

#[test]
fn a_repeated_field_or_a_second_document_inside_the_ciphertext_does_not_open() {
    for name in DOCUMENTS {
        let site = Site::new(name);
        for (plain, reason) in [
            (r#"{"page":1,"page":2}"#, Reason::Duplicate),
            (r#"{"a":[{"b":1,"b":1}]}"#, Reason::Duplicate),
            (r#"{"a":{"b":1,"b":2}}"#, Reason::Duplicate),
            (r#"{"page":1}{"page":2}"#, Reason::NotJson),
            (r#"{"page":1} x"#, Reason::NotJson),
            ("\u{feff}{\"page\":1}", Reason::NotJson),
            ("not json", Reason::NotJson),
            // A lone surrogate is no text, and every reader does its own thing with it.
            (r#"{"a":"\ud800"}"#, Reason::NotJson),
        ] {
            site.fails(&site.seal(plain), reason);
        }
    }
}

/// The ciphertext travels twice: a field, a parameter, a header or the whole body.
#[test]
fn the_ciphertext_sent_twice_does_not_open() {
    for name in ["a2", "a3", "a4", "a5", "a6", "b3", "b4", "d1", "d2", "f3"] {
        let site = Site::new(name);
        let mut sent = site.seal(PLAIN);
        let member = match name {
            "a2" | "a3" => "encryptData",
            "a4" | "a5" => "encryption",
            "a6" => "p",
            "b3" => "data",
            "b4" => "d",
            "f3" => "payload",
            _ => "password",
        };
        let body: Value = serde_json::from_slice(&sent.body).expect("json");
        let twice = format!(r#""{member}":{}"#, body[member]);
        // The second copy is spelled with an escape, which every reader takes for the same name.
        let escaped = format!(
            r#""\u{:04x}{}":{}"#,
            u32::from(member.as_bytes()[0]),
            &member[1..],
            body[member]
        );
        for copy in [twice, escaped] {
            let text = String::from_utf8(sent.body.clone()).expect("text");
            sent.body = format!("{},{copy}}}", &text[..text.len() - 1]).into();
            site.fails(&sent, Reason::Duplicate);
            sent = site.seal(PLAIN);
        }
    }
    let form = Site::new("f1");
    let mut sent = form.seal(PLAIN);
    sent.body.extend(b"&%64ata=x");
    form.fails(&sent, Reason::Duplicate);

    let query = Site::new("f2");
    for name in ["d", "k", "%64", "_t"] {
        let mut sent = query.seal(PLAIN);
        let _ = write!(sent.query, "&{name}=1");
        query.fails(&sent, Reason::Duplicate);
    }

    let header = Site::new("b1");
    for name in ["encrypt-key", "Encrypt_Key", "ENCRYPT-KEY"] {
        let mut sent = header.seal(PLAIN);
        let value = sent.header("encrypt-key").to_vec();
        sent.headers.push((name.to_owned(), value));
        header.fails(&sent, Reason::Duplicate);
    }
    let stamp = Site::new("c1");
    let mut sent = stamp.seal(PLAIN);
    sent.headers.push(("X_TS".to_owned(), b"1".to_vec()));
    stamp.fails(&sent, Reason::Duplicate);

    // A body that is the ciphertext cannot be sent twice under one name.
    for name in ["a1", "b1", "b2", "c1", "f4"] {
        let site = Site::new(name);
        let mut sent = site.seal(PLAIN);
        sent.body = [sent.body.clone(), sent.body].concat();
        site.fails(&sent, Reason::Encoding);
    }
}

#[test]
fn a_field_next_to_the_ciphertext_does_not_open() {
    for name in ["a2", "a3", "a4", "a5", "a6", "b3", "b4", "f3"] {
        let site = Site::new(name);
        for extra in [r#""userId":2"#, r#""x":{}"#, r#""x":[]"#, r#""x":null"#] {
            let mut sent = site.seal(PLAIN);
            let text = String::from_utf8(sent.body).expect("text");
            sent.body = format!("{},{extra}}}", &text[..text.len() - 1]).into();
            site.fails(&sent, Reason::UnknownField);
        }
    }
    let form = Site::new("f1");
    let mut sent = form.seal(PLAIN);
    sent.body.extend(b"&userId=2");
    form.fails(&sent, Reason::UnknownField);

    let query = Site::new("f2");
    let mut sent = query.seal(PLAIN);
    sent.query.push_str("&userId=2");
    query.fails(&sent, Reason::UnknownField);

    // A fourth part is a field the recipe does not name.
    let parts = Site::new("f4");
    let mut sent = parts.seal(PLAIN);
    sent.body.extend(b".dXNlcklkPTI=");
    parts.fails(&sent, Reason::Encoding);

    // A member of the envelope of `f3` that the recipe does not name.
    let envelope = Site::new("f3");
    let mut sent = envelope.seal(PLAIN);
    sent.body = f3_body(&envelope.vector, PLAIN.as_bytes(), |payload| {
        let mut payload = payload.clone();
        payload["tag"] = json!("x");
        payload.to_string()
    });
    envelope.fails(&sent, Reason::UnknownField);
    sent.body = f3_body(&envelope.vector, PLAIN.as_bytes(), |payload| {
        let text = payload.to_string();
        format!(r#"{},"iv":{}}}"#, &text[..text.len() - 1], payload["iv"])
    });
    envelope.fails(&sent, Reason::Duplicate);

    // For a `fields` recipe the other fields are the content, and are judged.
    let fields = Site::new("d2");
    let mut sent = fields.seal("x");
    sent.set_member("userId", "2");
    assert!(fields.body(&sent).contains(r#""userId":"2""#));
}

/// An origin may read a decrypted field from another place than the recipe does.
#[test]
fn a_decrypted_field_written_anywhere_else_does_not_open() {
    let member = Site::new("a2");
    for query in [
        "encryptData=x",
        "encrypt_data=x",
        "ENCRYPT.DATA=x",
        "encryptData%20=x",
    ] {
        let mut sent = member.seal(PLAIN);
        query.clone_into(&mut sent.query);
        member.fails(&sent, Reason::Duplicate);
    }
    // Only another name, even one that starts the same, is another field.
    let mut sent = member.seal(PLAIN);
    "encryptData.x=1&encryptData2=1".clone_into(&mut sent.query);
    assert_eq!(member.body(&sent), PLAIN);

    let form = Site::new("f1");
    let mut sent = form.seal(PLAIN);
    "Data=x".clone_into(&mut sent.query);
    form.fails(&sent, Reason::Duplicate);

    // A body of another type that the origin reads as a form all the same.
    let mut sent = member.seal(PLAIN);
    sent.set_header("content-type", "application/x-www-form-urlencoded");
    let text = String::from_utf8(sent.body).expect("text");
    sent.body = format!(r#"{{"x":"&encryptData=abc&y=",{}"#, &text[1..]).into();
    member.fails(&sent, Reason::Duplicate);

    let fields = Site::new("d2");
    let mut sent = fields.seal("x");
    "Pass_Word=x".clone_into(&mut sent.query);
    fields.fails(&sent, Reason::Duplicate);
}

/// An application that gains a field must not stop working while the gateway only observes: the
/// keys are wrapped for the origin whatever made the request fail.
#[test]
fn a_request_that_does_not_open_still_reaches_the_origin_with_its_keys() {
    // What is done to a good request, why it then fails, and what the origin makes of what is
    // forwarded once the damage is taken off again.
    for (name, damage, reason, origin_says) in [
        ("b1", "body", Reason::Encoding, None),
        ("b2", "content", Reason::NotJson, Some(Reason::NotJson)),
        ("b3", r#","userId":2}"#, Reason::UnknownField, None),
        ("b4", r#","userId":2}"#, Reason::UnknownField, None),
        // With a second `ts` the signature cannot be told, so it is not made again.
        (
            "b4",
            r#","ts":"1"}"#,
            Reason::Duplicate,
            Some(Reason::Signature),
        ),
        // Broken before any key is read: only wrapping the keys back anyway reaches them.
        ("d1", " x", Reason::NotJson, None),
        ("f2", "&userId=2", Reason::UnknownField, None),
        ("f4", "!", Reason::Encoding, None),
    ] {
        let site = Site::new(name);
        let good = site.seal(if name == "b2" { "not json" } else { PLAIN });
        let mut sent = good.clone();
        let text = String::from_utf8(sent.body.clone()).expect("text");
        match damage {
            "body" => sent.body = b"!".to_vec(),
            "content" => {}
            member if member.ends_with('}') => {
                sent.body = format!("{}{member}", &text[..text.len() - 1]).into();
            }
            parameter if parameter.starts_with('&') => sent.query.push_str(parameter),
            tail => sent.body = format!("{text}{tail}").into(),
        }
        site.fails(&sent, reason);
        let mut forwarded = sent.with(|request| {
            let chosen = site.engine.recipe_for(request).expect("recipe");
            let opened = site.engine.open_request(chosen, &site.keys());
            sent.forwarded(opened.forward())
        });

        let text = String::from_utf8(forwarded.body.clone()).expect("text");
        match damage {
            "body" => forwarded.body.clone_from(&good.body),
            "content" => {}
            member if member.ends_with('}') => {
                forwarded.body = text
                    .replace(&format!("{}}}", &member[..member.len() - 1]), "}")
                    .into();
            }
            parameter if parameter.starts_with('&') => {
                forwarded.query = forwarded.query.replace(parameter, "");
            }
            tail => forwarded.body = text.strip_suffix(tail).expect("the tail").into(),
        }
        let found = outcome(&origin_of(&site), &Keys::default(), &forwarded);
        match (found, origin_says) {
            (Outcome::Opened(_), None) => {}
            (Outcome::Failed(found), Some(expected)) => assert_eq!(found, expected, "{name}"),
            (other, expected) => panic!("{name} {damage}: {other:?}, expected {expected:?}"),
        }
    }
}

/// The recipes of a swapping protocol as its origin would run them: with its own private key.
fn origin_of(site: &Site) -> Engine {
    let mut takeover = site.vector.data["takeover"].clone();
    let request = &mut takeover["recipes"][0]["request"];
    *request = serde_json::from_str(
        &request
            .to_string()
            .replace(" swap", " secret:xs_origin_key"),
    )
    .expect("json");
    let mut all = secrets(&site.vector.data);
    let private = site.vector.data["keys"]["swap"][0]["originPrivate"]
        .as_str()
        .expect("text");
    all.insert(
        "xs_origin_key".to_owned(),
        Zeroizing::new(private.to_owned()),
    );
    engine(&takeover, all)
}

#[test]
fn a_bare_request_with_a_wrapped_key_has_nothing_to_open() {
    let site = Site::new("b1");
    let mut sent = site.seal(PLAIN);
    sent.body = Vec::new();
    assert!(matches!(site.outcome(&sent), Outcome::Nothing));
}

#[test]
fn nothing_may_follow_or_precede_the_outer_document() {
    for name in ["a2", "a3", "a4", "a5", "a6", "b3", "b4", "d1", "d2", "f3"] {
        let site = Site::new(name);
        for (front, back) in [("", "{}"), ("", " x"), ("\u{feff}", "")] {
            let mut sent = site.seal(PLAIN);
            sent.body = [front.as_bytes(), &sent.body, back.as_bytes()].concat();
            site.fails(&sent, Reason::NotJson);
        }
        let mut sent = site.seal(PLAIN);
        sent.body.insert(sent.body.len() - 1, 0xff);
        site.fails(&sent, Reason::NotJson);
    }
    for name in ["a1", "b1", "b2", "c1", "f4"] {
        let site = Site::new(name);
        let mut sent = site.seal(PLAIN);
        sent.body.extend(b"{}");
        site.fails(&sent, Reason::Encoding);
    }
    let query = Site::new("f2");
    let mut sent = query.seal(PLAIN);
    sent.body = b"{}".to_vec();
    query.fails(&sent, Reason::Conflict);
}

#[test]
fn only_the_exact_encoding_opens() {
    let site = Site::new("a1");
    // A content long enough for its last base64 group to be padded.
    let good = site.seal(PLAIN).body;
    let text = String::from_utf8(good).expect("text");
    assert!(text.ends_with('='), "{text}");
    let trailing = {
        // The character before the padding with an unused bit set.
        const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let last = text.trim_end_matches('=').len() - 1;
        let index = ALPHABET.find(&text[last..=last]).expect("a digit");
        let mut changed = text.clone();
        changed.replace_range(last..=last, &ALPHABET[index + 1..index + 2]);
        changed
    };
    for bad in [
        text.trim_end_matches('=').to_owned(),
        format!("{text}\n"),
        format!(" {text}"),
        text.replacen(&text[4..5], "-", 1),
        trailing,
    ] {
        let mut sent = site.seal(PLAIN);
        sent.body = bad.clone().into();
        match site.outcome(&sent) {
            Outcome::Failed(Reason::Encoding) => {}
            other => panic!("{bad}: {other:?}"),
        }
    }

    let hexed = Site::new("a5");
    let mut sent = hexed.seal(PLAIN);
    let body: Value = serde_json::from_slice(&sent.body).expect("json");
    let odd = format!("{}a", body["encryption"].as_str().expect("text"));
    sent.set_member("encryption", &odd);
    hexed.fails(&sent, Reason::Encoding);

    // `a4` decodes each parameter once more: a bare `+` or a broken `%` there is not a reading.
    let twice = Site::new("a4");
    let list = &twice.vector.data["exchanges"][0]["request"];
    for bad in ["%2B", "%252", "%25zz"] {
        let mut sent = Sent::from(list);
        sent.query.push_str(bad);
        twice.fails(&sent, Reason::Encoding);
    }
}

#[test]
fn zero_padding_takes_off_less_than_a_block() {
    let site = Site::new("f1");
    let key = site.vector.data["keys"]["secrets"]["f1key"]
        .as_str()
        .expect("key")
        .as_bytes()
        .to_vec();
    let mut sent = site.seal(PLAIN);
    sent.body = f1_body(&site.vector, &des_zero(&key, br#"{"a":1}"#, 0));
    assert_eq!(site.body(&sent), r#"{"a":1}"#);
    sent.body = f1_body(&site.vector, &des_zero(&key, br#"{"a":1}"#, 1));
    site.fails(&sent, Reason::NotJson);
    // Eight bytes and a block of zeros: one of the eight zeros is not padding.
    sent.body = f1_body(&site.vector, &des_zero(&key, br#"{"a":12}"#, 1));
    site.fails(&sent, Reason::NotJson);
    sent.body = f1_body(&site.vector, &des_zero(&key, br#"{"a":12}"#, 0));
    assert_eq!(site.body(&sent), r#"{"a":12}"#);
}

#[test]
fn a_signature_that_was_wrong_stays_wrong() {
    for name in ["b3", "b4", "f1", "f3"] {
        let site = Site::new(name);
        let mut sent = site.seal(PLAIN);
        let (before, after) = match name {
            "f1" => {
                let text = String::from_utf8(sent.body.clone()).expect("text");
                let (rest, sign) = text.split_once("&sign=").expect("signed");
                let wrong = url(&b64(&[0; 32]));
                assert_ne!(sign, wrong);
                sent.body = format!("{rest}&sign={wrong}").into();
                (format!("&sign={wrong}"), String::new())
            }
            "f3" => {
                sent.body = f3_body(&site.vector, PLAIN.as_bytes(), |payload| {
                    let mut payload = payload.clone();
                    payload["mac"] = json!("00");
                    payload.to_string()
                });
                (String::new(), String::new())
            }
            _ => {
                sent.set_member("sign", "00");
                (r#""sign":"00""#.to_owned(), String::new())
            }
        };
        site.fails(&sent, Reason::Signature);
        let forwarded = sent.with(|request| {
            let recipe = site.engine.recipe_for(request).expect("recipe");
            let opened = site.engine.open_request(recipe, &site.keys());
            sent.forwarded(opened.forward())
        });
        let text = String::from_utf8(forwarded.body.clone()).expect("text");
        assert!(
            text.contains(&before) && text.contains(&after),
            "{name}: {text}"
        );
        // Keys that were unwrapped are wrapped for the origin all the same.
        assert_eq!(
            forwarded.body != sent.body,
            matches!(name, "b3" | "b4"),
            "{name}"
        );
        if name == "f3" {
            assert_eq!(forwarded.body, sent.body);
        }
    }
}

#[test]
fn a_key_that_was_not_wrapped_for_the_gateway_never_opens() {
    let stranger = Rsa::generate(2048).expect("key");
    for name in ["d1", "b1"] {
        let site = Site::new(name);
        let origin = super::base64(&site.vector.data["keys"]["swap"][0]["origin"]);
        let private = PKey::from_rsa(stranger.clone())
            .expect("key")
            .private_key_to_der()
            .expect("der");
        let other = [SwapKey::rsa(&private, &origin).expect("key")];
        let keys = Keys {
            swap: &other,
            page: &[],
        };
        let one = site.seal(r#"{"a":1}"#);
        for round in 0..1000 {
            // Sealing draws fresh random padding each time.
            let sent = if round % 2 == 0 {
                site.seal(r#"{"a":1}"#)
            } else {
                let mut sent = one.clone();
                let sealed = b64(&rsa_seal(
                    &swap_private(&site.vector),
                    format!("p{round}").as_bytes(),
                ));
                if name == "d1" {
                    sent.set_member("password", &sealed);
                } else {
                    sent.set_header("encrypt-key", &sealed);
                }
                sent
            };
            match outcome(&site.engine, &keys, &sent) {
                Outcome::Failed(Reason::NotGatewayKey) => {}
                other => panic!("{name} round {round}: {other:?}"),
            }
        }
    }
    // Nothing of what stands in for such a key reaches the origin.
    for name in ["d1", "b1", "b3"] {
        let site = Site::new(name);
        let private = PKey::from_rsa(stranger.clone())
            .expect("key")
            .private_key_to_der()
            .expect("der");
        let mut other = swap_keys(&site.vector.data);
        if name != "b3" {
            let origin = super::base64(&site.vector.data["keys"]["swap"][0]["origin"]);
            other = vec![SwapKey::rsa(&private, &origin).expect("key")];
        }
        let mut sent = site.seal(r#"{"a":1}"#);
        if name == "b3" {
            // An SM2 ciphertext that was damaged on the way.
            let body: Value = serde_json::from_slice(&sent.body).expect("json");
            let key = body["key"].as_str().expect("text");
            let last = if key.ends_with('0') { "1" } else { "0" };
            sent.set_member("key", &format!("{}{last}", &key[..key.len() - 1]));
        }
        let keys = Keys {
            swap: &other,
            page: &[],
        };
        sent.with(|request| {
            let chosen = site.engine.recipe_for(request).expect("recipe");
            let opened = site.engine.open_request(chosen, &keys);
            assert!(
                matches!(opened.outcome, Outcome::Failed(Reason::NotGatewayKey)),
                "{name}: {opened:?}"
            );
            assert!(opened.forward().is_unchanged(), "{name}");
        });
    }
    // Two gateway keys that both open it say nothing about which origin key to wrap for.
    let site = Site::new("d1");
    let mut both = swap_keys(&site.vector.data);
    both.extend(swap_keys(&site.vector.data));
    let keys = Keys {
        swap: &both,
        page: &[],
    };
    let sent = site.seal("x");
    assert!(matches!(
        outcome(&site.engine, &keys, &sent),
        Outcome::Failed(Reason::NotGatewayKey)
    ));
}

fn swap_private(vector: &Vector) -> Rsa<openssl::pkey::Private> {
    let der = super::base64(&vector.data["keys"]["swap"][0]["gateway"]);
    PKey::private_key_from_der(&der)
        .expect("key")
        .rsa()
        .expect("rsa")
}

#[test]
fn one_message_may_not_keep_the_gateway_decrypting() {
    let site = Site::new("b2");
    // 245 bytes fit in one block of a 2048 bit key.
    let content = |blocks: usize| format!(r#"{{"a":"{}"}}"#, "x".repeat(blocks * 245 - 8));
    assert!(matches!(
        site.outcome(&site.seal(&content(128))),
        Outcome::Opened(_)
    ));
    site.fails(&site.seal(&content(129)), Reason::TooLarge);

    // A key takes one block, so `let`s get eight.
    let site = Site::new("b1");
    for (blocks, fits) in [(1, true), (9, false)] {
        let mut sent = site.seal(PLAIN);
        let block = super::base64(&json!(b64(&rsa_seal(
            &swap_private(&site.vector),
            b64(b"0123456789abcdef").as_bytes()
        ))));
        sent.set_header("encrypt-key", &b64(&block.repeat(blocks)));
        match site.outcome(&sent) {
            Outcome::Opened(_) if fits => {}
            Outcome::Failed(Reason::TooLarge) if !fits => {}
            other => panic!("{blocks} blocks: {other:?}"),
        }
    }
}

#[test]
fn a_recipe_is_chosen_leniently_and_then_read_exactly() {
    let site = Site::new("b4");
    let sent = site.seal(PLAIN);
    let chosen = |sent: &Sent| sent.with(|request| site.engine.recipe_for(request).is_some());
    assert!(chosen(&sent));
    for path in [
        "/b4//list",
        "/b4;x/list",
        "/b4%2Flist",
        "/x/%2e%2e/b4/list",
        "/B4/List",
        "/%62%34/list",
    ] {
        let mut sent = sent.clone();
        path.clone_into(&mut sent.path);
        assert!(chosen(&sent), "{path}");
    }
    let mut elsewhere = sent.clone();
    "/other/list".clone_into(&mut elsewhere.path);
    assert!(!chosen(&elsewhere));

    let with = |content_type: &str, query: &str, body: &[u8]| {
        let mut sent = sent.clone();
        sent.headers.retain(|(name, _)| name != "content-type");
        if !content_type.is_empty() {
            sent.headers
                .push(("content-type".to_owned(), content_type.into()));
        }
        query.clone_into(&mut sent.query);
        sent.body = body.to_vec();
        sent
    };
    for (content_type, query, body) in [
        ("application/json", "", &br#"{"K":1}"#[..]),
        ("application/json", "", br#"{"k":1,"k":2}"#),
        ("application/json", "", br#"{"x":1,"\u006b":2}"#),
        ("application/json", "", br#"[{"k":{"deep":1}}]"#),
        // A body that is a form to the origin, whatever it looks like.
        (
            "application/x-www-form-urlencoded",
            "",
            br#"{"x":"&k=1&y="}"#,
        ),
        ("", "K=1", b""),
        ("application/x-www-form-urlencoded", "", b"%6B=1"),
        (
            "multipart/form-data; boundary=b",
            "",
            b"--b\r\nContent-Disposition: form-data; name=\"K\"\r\n\r\n1\r\n--b--",
        ),
        ("text/plain", "", br#"{"k":1}"#),
        // Bodies that cannot be read may hold anything.
        ("application/json", "", b"{x"),
        ("text/plain", "", b"\xef\xbb\xbf [1] [2]"),
        ("application/json", "", b"\xff\xfe{\x00}\x00"),
        ("", "", b"\xff\xfe{\x00}\x00"),
        // A text that the judge reads as one value, not into its fields.
        ("text/plain", "", b"x=1"),
    ] {
        assert!(
            chosen(&with(content_type, query, body)),
            "{content_type} {query} {}",
            String::from_utf8_lossy(body)
        );
    }
    // Two content types: an origin may take either, so the names of both readings count.
    for types in [
        ["application/json", "application/x-www-form-urlencoded"],
        ["application/x-www-form-urlencoded", "application/json"],
    ] {
        let mut sent = with(types[0], "", br#"{"x":"&k=1&y="}"#);
        sent.headers
            .push(("content-type".to_owned(), types[1].into()));
        assert!(chosen(&sent), "{types:?}");
    }
    let mut zipped = with("application/json", "", b"\x1f\x8b\x08\x00");
    zipped
        .headers
        .push(("Content-Encoding".to_owned(), b"gzip".to_vec()));
    assert!(chosen(&zipped));
    site.fails(&zipped, Reason::Encoding);
    for (content_type, query, body) in [
        ("application/json", "", &br#"{"other":{"k":1}}"#[..]),
        // The judge reads no value here.
        ("application/json", "", br#"{"k":""}"#),
        ("application/json", "", br#"{"k":null}"#),
        ("application/json", "x=k", b""),
    ] {
        assert!(!chosen(&with(content_type, query, body)), "{query}");
    }

    let header = Site::new("b1");
    let sent = header.seal(PLAIN);
    for name in ["Encrypt-Key", "ENCRYPT_KEY"] {
        let mut sent = sent.clone();
        for header in &mut sent.headers {
            if header.0 == "encrypt-key" {
                name.clone_into(&mut header.0);
            }
        }
        // A header name in another case or with `_` is the same header to origins.
        assert_eq!(header.body(&sent), PLAIN, "{name}");
    }
}

#[test]
fn a_position_spelled_another_way_does_not_open() {
    let member = Site::new("a2");
    let sealed: Value = serde_json::from_slice(&member.seal(PLAIN).body).expect("json");
    let value = sealed["encryptData"].as_str().expect("text");
    let mut sent = member.seal(PLAIN);
    sent.body = json!({ "ENCRYPTDATA": value }).to_string().into();
    member.fails(&sent, Reason::Missing);
    sent.body = Vec::new();
    sent.query = format!("encryptData={}", url(value));
    member.fails(&sent, Reason::Missing);

    let fields = Site::new("d2");
    let mut sent = fields.seal("x");
    let text = String::from_utf8(sent.body).expect("text");
    sent.body = text.replace("\"password\"", "\"Password\"").into();
    fields.fails(&sent, Reason::Missing);
    // Sent as a form, which an origin may read just the same.
    let mut sent = fields.seal("x");
    sent.set_header("content-type", "application/x-www-form-urlencoded");
    sent.body = b"password=abc".to_vec();
    fields.fails(&sent, Reason::Missing);

    // None of the fields at all: a plain request.
    let mut sent = fields.seal("x");
    sent.body = br#"{"page":1}"#.to_vec();
    assert!(matches!(fields.outcome(&sent), Outcome::Nothing));
    for empty in [r#"{"password":null}"#, r#"{"password":"","phone":""}"#] {
        sent.body = empty.into();
        assert!(matches!(fields.outcome(&sent), Outcome::Nothing), "{empty}");
    }
    // Compressed or unreadable, the fields cannot be told.
    let mut sent = fields.seal("x");
    sent.headers
        .push(("content-encoding".to_owned(), b"br".to_vec()));
    fields.fails(&sent, Reason::Encoding);
    sent.headers.pop();
    sent.body = b"\xff\xfe{\x00}\x00".to_vec();
    fields.fails(&sent, Reason::NotJson);
}

/// The query judged, as decoded pairs.
#[track_caller]
fn judged_query(outcome: &Outcome) -> Vec<(String, String)> {
    match outcome {
        Outcome::Opened(judged) => params(judged.query.as_deref().expect("a query")),
        other => panic!("did not open: {other:?}"),
    }
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn listed_neighbours_are_judged_as_parameters() {
    let recipes = json!({"recipes": [{
        "name": "beside",
        "when": {"path": ["/a2/*"]},
        "request": {
            "data": "json:encryptData | base64 | aes-ecb secret:a2",
            "beside": ["json:kid", "json:meta", "json:items[].id"]
        }
    }]});
    let site = Site::new("a2");
    let engine = engine(&recipes, secrets(&site.vector.data));
    let body = |plain: &str, extra: &str, query: &str| {
        let mut sent = site.seal(plain);
        let text = String::from_utf8(sent.body).expect("text");
        sent.body = format!("{},{extra}}}", &text[..text.len() - 1]).into();
        query.clone_into(&mut sent.query);
        outcome(&engine, &Keys::default(), &sent)
    };
    let found = body(
        r#"{"kid":"inside"}"#,
        r#""kid":12345678901234567890,"meta":{"app":"x","no":[]},"items":[{"id":1.50},{"id":"王&=+% "}]"#,
        "a=1",
    );
    // The content is not added to; the same name inside and outside is judged twice.
    assert_eq!(judged_body(&found), r#"{"kid":"inside"}"#);
    assert_eq!(
        judged_query(&found),
        [
            pair("a", "1"),
            pair("kid", "12345678901234567890"),
            // A listed object stands for all that is in it, one parameter for each value.
            pair("meta.app", "x"),
            pair("meta.no", ""),
            pair("items[].id", "1.50"),
            pair("items[].id", "王&=+% "),
        ]
    );
    // A list can be the content.
    let found = body("[1]", r#""kid":null"#, "");
    assert_eq!(judged_body(&found), "[1]");
    assert_eq!(judged_query(&found), [pair("kid", "")]);
    let found = body(
        "{}",
        r#""meta":{"ids":[101,102],"who":null,"none":{},"m":[[true]]}"#,
        "",
    );
    assert_eq!(
        judged_query(&found),
        [
            pair("meta.ids[]", "101"),
            pair("meta.ids[]", "102"),
            pair("meta.who", ""),
            pair("meta.none", ""),
            pair("meta.m[][]", "true"),
        ]
    );
    // A long name over many values is made into parameters only as far as the limit.
    let long = "n".repeat(100_000);
    let many = vec!["1"; 100].join(",");
    assert!(matches!(
        body("{}", &format!(r#""meta":{{"{long}":[{many}]}}"#), ""),
        Outcome::Failed(Reason::TooLarge)
    ));
    for extra in [r#""other":1"#, r#""items":[{"x":1}]"#, r#""items":{}"#] {
        assert!(
            matches!(body("{}", extra, ""), Outcome::Failed(Reason::UnknownField)),
            "{extra}"
        );
    }
}

/// A name from the network may be long and have very many parts, and costs one pass.
#[test]
fn a_name_with_very_many_parts_does_not_slow_the_choice_of_a_recipe() {
    let site = Site::new("a2");
    let mut sent = site.seal(PLAIN);
    sent.body = format!(r#"{{"{}":1}}"#, "a.".repeat(300_000)).into();
    let started = std::time::Instant::now();
    assert!(sent.with(|request| site.engine.recipe_for(request).is_none()));
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
}

/// What the recipe reads as it is reaches the judge, whatever is put there.
#[test]
fn what_the_recipe_reads_as_it_is_is_judged() {
    let site = Site::new("f2");
    let mut sent = site.seal(PLAIN);
    sent.query = sent.query.replace("_t=1798772230018", "_t=1%20or%201%3D1");
    assert!(
        judged_query(&site.outcome(&sent)).contains(&pair("_t", "1 or 1=1")),
        "{:?}",
        site.outcome(&sent)
    );

    let signed = Site::new("b4");
    let recipes = json!({"recipes": [{
        "name": "unsigned",
        "when": {"path": ["/b4/*"]},
        "request": {
            "let": {"key": "json:k | base64 | rsa-oaep-sha256 swap", "iv": "json:iv | base64"},
            "data": "json:d | base64 | aes-gcm key iv=iv",
            "beside": ["json:ts", "json:sign"]
        }
    }]});
    let engine = engine(&recipes, secrets(&signed.vector.data));
    let mut sent = signed.seal(PLAIN);
    sent.set_member("ts", "王护士' or 1=1");
    sent.set_member("sign", "9001");
    let found = outcome(&engine, &signed.keys(), &sent);
    let query = judged_query(&found);
    assert!(query.contains(&pair("ts", "王护士' or 1=1")), "{query:?}");
    assert!(query.contains(&pair("sign", "9001")), "{query:?}");
}

#[test]
fn a_fields_recipe_over_a_form_reads_only_its_fields() {
    let recipes = json!({"recipes": [{
        "name": "form",
        "when": {"path": ["/d2/*"]},
        "request": {"fields": {"form:password": "base64 | aes-ecb secret:a2"}}
    }]});
    let site = Site::new("d2");
    let engine = engine(&recipes, secrets(&site.vector.data));
    let key = site.vector.data["keys"]["secrets"]["a2"]
        .as_str()
        .expect("key")
        .as_bytes()
        .to_vec();
    let sealed = url(&b64(&encrypt(
        openssl::symm::Cipher::aes_128_ecb(),
        &key,
        None,
        b"p w",
    )));
    let form = |body: String| {
        let mut sent = site.seal("x");
        sent.set_header("content-type", "application/x-www-form-urlencoded");
        sent.body = body.into();
        outcome(&engine, &Keys::default(), &sent)
    };
    // Repeated plain parameters are common; only the fields the recipe reads may not repeat.
    assert_eq!(
        judged_body(&form(format!("ids=1&password={sealed}&ids=2"))),
        "ids=1&password=p%20w&ids=2"
    );
    assert!(matches!(
        form(format!("password={sealed}&password={sealed}")),
        Outcome::Failed(Reason::Duplicate)
    ));
    assert!(matches!(
        form("Password=abc".to_owned()),
        Outcome::Failed(Reason::Missing)
    ));
}

#[test]
fn a_response_is_encrypted_when_its_condition_says_so() {
    for (name, headers, body, expected) in [
        ("a2", vec![], r#"{"dataType":"11","data":"x"}"#, "plain"),
        ("a2", vec![], r#"{"data":"x"}"#, "plain"),
        ("a2", vec![], r#"{"dataType":10,"data":"x"}"#, "failed"),
        ("b1", vec![], "plain words", "plain"),
        ("b1", vec![("encrypt-key", "")], "plain words", "plain"),
        ("b1", vec![("encrypt-key", "x")], "abc", "failed"),
        ("b1", vec![("content-encoding", "gzip")], "abc", "plain"),
        (
            "b1",
            vec![("encrypt-key", "x"), ("content-encoding", "gzip")],
            "abc",
            "failed",
        ),
        (
            "a2",
            vec![("content-encoding", "gzip")],
            r#"{"dataType":10,"data":"x"}"#,
            "failed",
        ),
        // An application that fails answers in the clear.
        ("a1", vec![], "", "plain"),
        ("a1", vec![], r#"{"code":401,"msg":"expired"}"#, "plain"),
        ("a1", vec![], "[]", "plain"),
        ("a1", vec![], r#"{"code":401} x"#, "failed"),
        ("a1", vec![], "Internal Server Error", "failed"),
        ("a3", vec![], r#"{"code":500}"#, "plain"),
        ("a3", vec![], r#"{"data":null}"#, "plain"),
        ("a3", vec![], r#"{"data":""}"#, "plain"),
        ("a3", vec![], r#"{"data":{"rows":[]}}"#, "plain"),
        ("a3", vec![], r#"{"data":[]}"#, "plain"),
        ("a3", vec![], r#"{"data":12}"#, "failed"),
        ("a3", vec![], r#"{"data":"x""#, "failed"),
        // What is not a document holds no ciphertext at a position in one.
        ("a3", vec![], "true", "plain"),
        ("a3", vec![], "oops", "plain"),
        ("a3", vec![], "\u{feff} success", "plain"),
    ] {
        let site = Site::new(name);
        let sent = site.seal(PLAIN);
        let headers: Vec<(&str, &[u8])> = headers
            .iter()
            .map(|&(name, value): &(&str, &str)| (name, value.as_bytes()))
            .collect();
        let answer = sent.with(|request| {
            let recipe = site.engine.recipe_for(request).expect("recipe");
            let opened = site.engine.open_request(recipe, &site.keys());
            let response = Response {
                headers: &headers,
                body: body.as_bytes(),
            };
            site.engine.open_response(&opened, &response, &site.keys())
        });
        let found = match answer {
            Answer::NotEncrypted => "plain",
            Answer::Opened(_) => "opened",
            Answer::Failed(_) => "failed",
        };
        assert_eq!(found, expected, "{name} {body}");
    }
}

#[test]
fn keys_that_cannot_work_are_refused_at_load_and_debug_shows_no_content() {
    let load = |recipes: &Value, secrets: &[(&str, &str)]| {
        let takeover = Takeover::from_json(&recipes.to_string()).expect("recipes");
        let secrets: BTreeMap<String, Zeroizing<String>> = secrets
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
            .collect();
        Engine::load(takeover, secrets)
    };
    let one = |data: &str| json!({"recipes": [{"name": "r", "when": {"path": ["/x"]}, "request": {"data": data}}]});
    for (data, secret, reason) in [
        (
            "body | base64 | aes-ecb secret:k",
            "",
            LoadReason::MissingSecret,
        ),
        (
            "body | base64 | aes-ecb secret:k",
            "k=short",
            LoadReason::InvalidKey,
        ),
        (
            "body | base64 | rsa-pkcs1 secret:k",
            "k=nonsense",
            LoadReason::InvalidKey,
        ),
        (
            "body | base64 | sm2 secret:k",
            "k=abcd",
            LoadReason::InvalidKey,
        ),
        (
            "body | base64 | aes-cbc secret:k iv=secret:k",
            "k=0123456789abcdef01234567",
            LoadReason::InvalidKey,
        ),
    ] {
        let secrets: Vec<(&str, &str)> = secret.split_once('=').into_iter().collect();
        let error = load(&one(data), &secrets).expect_err(data);
        assert_eq!(error.reason, reason, "{data}");
        assert!(error.to_string().contains("recipes[0] k "), "{error}");
        assert!(!error.to_string().contains("nonsense"), "{error}");
    }

    let site = Site::new("b1");
    let sent = site.seal(r#"{"secretword":1}"#);
    let shown = sent.with(|request| {
        let recipe = site.engine.recipe_for(request).expect("recipe");
        let opened = site.engine.open_request(recipe, &site.keys());
        format!(
            "{:?} {opened:?} {:?} {:?} {:?}",
            site.engine,
            opened.forward(),
            site.swap,
            site.page
        )
    });
    assert!(shown.len() < 600, "{shown}");
    assert!(!shown.contains("secretword"), "{shown}");
}

/// Bytes from the network, whatever they are, are refused or opened and never stop the gateway.
#[test]
fn damaged_messages_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % limit.max(1) as u64).expect("small")
    };
    let snippets: [&[u8]; 12] = [
        b"{", b"}", b"\"", b".", b"&", b"=", b"%", b"+", b"\xff", b"\\u0000", b"[[[[", b"\x00",
    ];
    for name in DOCUMENTS.into_iter().chain(["d1", "d2"]) {
        let site = Site::new(name);
        let exchanges = site.vector.data["exchanges"].as_array().expect("exchanges");
        let good = site.seal(PLAIN);
        for round in 0..200 {
            let mut sent = good.clone();
            for _ in 0..=next(3) {
                // The body twice as often as a header.
                let target = if next(3) == 0 {
                    let index = next(sent.headers.len());
                    &mut sent.headers[index].1
                } else {
                    &mut sent.body
                };
                let at = next(target.len() + 1);
                match next(4) {
                    0 => target.truncate(at),
                    1 if at < target.len() => target[at] ^= 1 << next(8),
                    2 => {
                        let piece = snippets[next(snippets.len())];
                        target.splice(at..at, piece.iter().copied());
                    }
                    _ if at < target.len() => {
                        target.remove(at);
                    }
                    _ => {}
                }
            }
            if round % 4 == 0 {
                let at = next(sent.query.len() + 1);
                let piece = ["%", "&", "=", "%ff", "d="][next(5)];
                if sent.query.is_char_boundary(at) {
                    sent.query.insert_str(at, piece);
                }
            }
            sent.with(|request| {
                let Some(recipe) = site.engine.recipe_for(request) else {
                    return;
                };
                let opened = site.engine.open_request(recipe, &site.keys());
                for exchange in exchanges {
                    let answer = exchange["answer"]["body"].as_str().unwrap_or_default();
                    let mut body = answer.as_bytes().to_vec();
                    body.truncate(next(body.len() + 1));
                    let response = Response {
                        headers: &[("encrypt-key", b"abc")],
                        body: &body,
                    };
                    let _ = site.engine.open_response(&opened, &response, &site.keys());
                }
            });
        }
    }
}

/// A part the recipe neither decrypts nor lists does not open.
#[test]
fn a_part_the_recipe_does_not_name_does_not_open() {
    let site = Site::new("f4");
    let recipes = |beside: &[&str]| {
        json!({"recipes": [{
            "name": "parts",
            "when": {"path": ["/f4/*"]},
            "request": {
                "let": {"iv": "body | part 1/3 '.' | hex"},
                "data": "body | part 2/3 '.' | base64 | aes-cbc secret:k iv=iv",
                "beside": beside
            }
        }]})
    };
    let secrets = BTreeMap::from([(
        "k".to_owned(),
        Zeroizing::new("0123456789abcdef".to_owned()),
    )]);
    let sent = site.seal(PLAIN);
    let unnamed = engine(&recipes(&[]), secrets.clone());
    assert!(matches!(
        outcome(&unnamed, &Keys::default(), &sent),
        Outcome::Failed(Reason::UnknownField)
    ));
    let listed = engine(&recipes(&["body | part 0/3 '.'"]), secrets);
    let found = outcome(&listed, &Keys::default(), &sent);
    assert_eq!(judged_body(&found), PLAIN);
    assert_eq!(judged_query(&found)[0].0, "part0");
}

/// A request position that the response half reads is judged, however the response is written.
#[test]
fn what_the_response_reads_of_the_request_is_judged() {
    let site = Site::new("a2");
    let key = site.vector.data["keys"]["secrets"]["a2"]
        .as_str()
        .expect("key")
        .as_bytes()
        .to_vec();
    let iv = "fedcba9876543210";
    let step = "base64 | aes-cbc secret:a2 iv=request.json:ts";
    let answer = json!({"r": b64(&encrypt(
        openssl::symm::Cipher::aes_128_cbc(),
        &key,
        Some(iv.as_bytes()),
        br#"{"ok":1}"#,
    ))})
    .to_string();
    for (response, expected) in [
        (json!({"data": format!("json:r | {step}")}), r#"{"ok":1}"#),
        // Field by field, the text takes the place of its ciphertext.
        (json!({"fields": {"json:r": step}}), r#"{"r":"{\"ok\":1}"}"#),
    ] {
        let recipes = json!({"recipes": [{
            "name": "reads",
            "when": {"path": ["/a2/*"]},
            "request": {"data": "json:encryptData | base64 | aes-ecb secret:a2"},
            "response": response
        }]});
        let engine = engine(&recipes, secrets(&site.vector.data));
        let mut sent = site.seal(PLAIN);
        let text = String::from_utf8(sent.body).expect("text");
        sent.body = format!(r#"{},"ts":"{iv}"}}"#, &text[..text.len() - 1]).into();
        sent.with(|request| {
            let chosen = engine.recipe_for(request).expect("recipe");
            let opened = engine.open_request(chosen, &Keys::default());
            assert_eq!(
                judged_query(&opened.outcome),
                [pair("ts", iv)],
                "{response}"
            );
            let answered = Response {
                headers: &[],
                body: answer.as_bytes(),
            };
            match engine.open_response(&opened, &answered, &Keys::default()) {
                Answer::Opened(content) => {
                    assert_eq!(String::from_utf8_lossy(&content), expected);
                }
                other => panic!("{response}: {other:?}"),
            }
        });
    }
}

/// PKCS#1 v1.5 has at least eight bytes of padding; fewer is not what any page writes.
#[test]
fn padding_shorter_than_eight_bytes_does_not_open() {
    let site = Site::new("d1");
    let gateway = swap_private(&site.vector);
    let width = gateway.size() as usize;
    for (padding, opens) in [(8, true), (7, false)] {
        let content = vec![b'p'; width - 3 - padding];
        let mut block = vec![0, 2];
        block.resize(2 + padding, 0xaa);
        block.push(0);
        block.extend(&content);
        let mut sealed = vec![0; width];
        gateway
            .public_encrypt(&block, &mut sealed, openssl::rsa::Padding::NONE)
            .expect("encrypt");
        let mut sent = site.seal("x");
        sent.set_member("password", &b64(&sealed));
        match site.outcome(&sent) {
            Outcome::Opened(_) if opens => {}
            Outcome::Failed(Reason::NotGatewayKey) if !opens => {}
            other => panic!("{padding} bytes of padding: {other:?}"),
        }
    }
}

#[test]
fn content_nests_only_so_deep() {
    let site = Site::new("a1");
    let nested =
        |arrays: usize| format!(r#"{{"a":{}1{}}}"#, "[".repeat(arrays), "]".repeat(arrays));
    // The object, the lists and the number in them: 32 levels below the top open, 33 do not.
    assert_eq!(site.body(&site.seal(&nested(31))), nested(31));
    site.fails(&site.seal(&nested(32)), Reason::NotJson);
}
