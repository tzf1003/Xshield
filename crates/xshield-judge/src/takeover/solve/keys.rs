//! What could be a key, and how a recipe gets it.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use openssl::hash::{Hasher, MessageDigest};
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use serde_json::{Map, Value, json};
use xshield_core::context::takeover::{Digest, RsaPadding, Sm2Order};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::super::crypto::{
    self, RSA_BLOCKS_MAX, Swapped, base64_decode, block_size, cryptojs, hex_encode, key_sizes,
    message_digest, rsa_blocks, rsa_decrypt, sm2_open,
};
use super::cipher::{
    ALGORITHMS, Candidate, Constants, Contexts, FRONT_IV, IvHow, KEY_IV, Opening, PREFIX_IV,
    cipher_name, opens, texts_out, zero_iv,
};
use super::eval::Bench;
use super::text::{Blob, ENOUGH, decode, places, proven};

/// A body or field longer than this takes no part in a signature.
const SIGNED_MAX: usize = 1 << 20;

/// A key: `name` is what a step writes (a name of `let`, `secret:`, `request.` something), and
/// `lets` are the `let` values it needs.
pub(super) struct Key {
    pub raw: Zeroizing<Vec<u8>>,
    pub name: String,
    pub lets: BTreeMap<String, String>,
}

/// A value as a key of 8, 16, 24 or 32 bytes: (steps, bytes). Many DES libraries use the first 8
/// bytes of a longer key.
pub(super) fn readings(raw: &[u8]) -> Vec<(&'static str, Zeroizing<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut push = |steps: &'static str, bytes: Vec<u8>| out.push((steps, Zeroizing::new(bytes)));
    let size = |length: usize| matches!(length, 8 | 16 | 24 | 32);
    if size(raw.len()) {
        push("", raw.to_vec());
    }
    if raw.is_ascii() {
        let hex = |text: &[u8]| {
            std::str::from_utf8(text)
                .ok()
                .filter(|text| text.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(decode_hex)
        };
        if matches!(raw.len(), 16 | 32 | 48 | 64)
            && let Some(bytes) = hex(raw)
        {
            push(" | hex", bytes);
        }
        if matches!(raw.len(), 12 | 24 | 32 | 44 | 64 | 88)
            && let Ok(bytes) = base64_decode(raw)
        {
            if size(bytes.len()) {
                push(" | base64", bytes);
            } else if matches!(bytes.len(), 32 | 48 | 64)
                && let Some(bytes) = hex(&bytes)
            {
                push(" | base64 | hex", bytes);
            }
        }
        if raw.len() > 8 {
            push(" | slice 0 8", raw[..8].to_vec());
        }
    }
    out
}

/// A key that a script text is, once it is used.
struct Literal {
    text: usize,
    steps: &'static str,
    raw: Zeroizing<Vec<u8>>,
}

/// Which gateway keys an unwrapped value may have been made for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mine {
    Swap,
    Page,
}

impl Mine {
    fn word(self) -> &'static str {
        match self {
            Self::Swap => "swap",
            Self::Page => "page",
        }
    }
}

/// The digests that give so many bytes.
pub(super) fn digests(length: usize) -> &'static [(&'static str, Digest)] {
    match length {
        16 => &[("md5", Digest::Md5)],
        20 => &[("sha1", Digest::Sha1)],
        32 => &[("sha256", Digest::Sha256), ("sm3", Digest::Sm3)],
        64 => &[("sha512", Digest::Sha512)],
        _ => &[],
    }
}

/// The digests that a key is derived with, in the order tried.
const DERIVING: [(&str, Digest); 4] = [
    ("md5", Digest::Md5),
    ("sha256", Digest::Sha256),
    ("sm3", Digest::Sm3),
    ("sha1", Digest::Sha1),
];

fn hasher(digest: Digest) -> Option<Hasher> {
    Hasher::new(message_digest(digest).ok()?).ok()
}

/// The digest of the pieces one after the other, added to what `before` holds already.
fn digest_of(before: &Hasher, pieces: &[&[u8]]) -> Option<Zeroizing<Vec<u8>>> {
    let mut hasher = before.clone();
    for piece in pieces {
        hasher.update(piece).ok()?;
    }
    Some(Zeroizing::new(hasher.finish().ok()?.to_vec()))
}

fn hmac(digest: MessageDigest, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let key = PKey::hmac(key).ok()?;
    let mut signer = Signer::new(digest, &key).ok()?;
    signer.update(data).ok()?;
    signer.sign_to_vec().ok()
}

/// A text that a script has between quotes and could be a salt.
fn salty(text: &str) -> bool {
    (4..=64).contains(&text.chars().count())
        && !text
            .chars()
            .any(|c| c.is_whitespace() || "<>{}();".contains(c))
}

fn lets_json(lets: &BTreeMap<String, String>) -> Value {
    Value::Object(
        lets.iter()
            .map(|(name, pipe)| (name.clone(), Value::String(pipe.clone())))
            .collect::<Map<_, _>>(),
    )
}

/// A half with the `let` values it needs.
pub(super) fn half(lets: &BTreeMap<String, String>, data: &str) -> Value {
    let mut half = json!({ "data": data });
    if !lets.is_empty() {
        half["let"] = lets_json(lets);
    }
    half
}

/// A private key among the secrets of the site: its name, and the key read as SM2 and as RSA.
type SecretKeys = (String, Option<PKey<Private>>, Option<PKey<Private>>);

/// A value that may be the IV of samples, and how a recipe names it.
type NearIv = (IvHow, Vec<u8>);

/// A value opened with a private key.
pub(super) struct Unwrapped {
    /// The step that opens it.
    pub step: String,
    pub out: Zeroizing<Vec<u8>>,
    /// The gateway key that did, when it was one of a swapped pair.
    pub pair: Option<usize>,
}

/// Looks for the half of a recipe that opens one message.
pub(super) struct Search {
    deadline: Instant,
    pub tries: Cell<u64>,
    /// The texts of the scripts, those that mention encryption first.
    pub texts: Vec<String>,
    pub hot: BTreeSet<String>,
    constants: Constants,
    contexts: RefCell<Contexts>,
    literal: Vec<Literal>,
    /// The private keys among the secrets of the site.
    private: Vec<SecretKeys>,
}

/// The steps that write a digest as this field has it.
fn written_as(blob: &Blob) -> &'static str {
    let encoding = blob
        .place
        .steps
        .iter()
        .map(String::as_str)
        .rfind(|step| matches!(*step, "base64" | "hex" | "url"));
    let shown = blob.place.text.as_str().unwrap_or_default();
    if encoding == Some("base64") {
        " | hex | to base64"
    } else if shown != shown.to_lowercase() {
        " | upper"
    } else {
        ""
    }
}

/// The parts of a message that the digest in `blob` may be made of, each with its text.
fn signable(message: &super::super::message::Message, blob: &Blob) -> Vec<(String, String)> {
    let mut parts: Vec<(String, String)> = places(message, true)
        .into_iter()
        .filter(|place| place.head != blob.place.head)
        .filter_map(|place| {
            let text = place.text.as_str()?;
            (text.len() < SIGNED_MAX).then(|| (place.head.clone(), text.to_owned()))
        })
        .collect();
    if blob.place.head.starts_with("header:")
        && !message.body.is_empty()
        && !parts.iter().any(|(head, _)| head == "body")
    {
        parts.insert(
            0,
            (
                "body".to_owned(),
                String::from_utf8_lossy(&message.body).into_owned(),
            ),
        );
    }
    parts
}

impl Search {
    pub fn new(
        scripts: &[(bool, Vec<String>)],
        secrets: &BTreeMap<String, super::Secret>,
        deadline: Instant,
    ) -> Self {
        let trimmed = |text: &&String| text.trim() == text.as_str();
        let hot: BTreeSet<String> = scripts
            .iter()
            .filter(|(hot, _)| *hot)
            .flat_map(|(_, texts)| texts.iter().filter(trimmed).cloned())
            .collect();
        let rest: BTreeSet<String> = scripts
            .iter()
            .flat_map(|(_, texts)| texts.iter().filter(trimmed).cloned())
            .filter(|text| !hot.contains(text))
            .collect();
        let texts: Vec<String> = hot.iter().cloned().chain(rest).collect();
        let literal = texts
            .iter()
            .enumerate()
            .flat_map(|(index, text)| {
                readings(text.as_bytes())
                    .into_iter()
                    .map(move |(steps, raw)| Literal {
                        text: index,
                        steps,
                        raw,
                    })
            })
            .collect();
        let private = secrets
            .iter()
            .filter_map(|(name, secret)| {
                let text: &str = &secret.0;
                let sm2 = (text.len() == 64)
                    .then(|| decode_hex(text))
                    .flatten()
                    .and_then(|bytes| crypto::sm2_private(&bytes).ok());
                let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                let looks = text.contains("PRIVATE KEY")
                    || sm2.is_some()
                    || decode(&compact).is_some_and(|(_, bytes)| bytes.first() == Some(&0x30));
                looks.then(|| (name.clone(), crypto::rsa_private(text).ok(), sm2))
            })
            .collect();
        Self {
            deadline,
            tries: Cell::new(0),
            constants: Constants::new(&texts, &hot),
            contexts: RefCell::default(),
            texts,
            hot,
            literal,
            private,
        }
    }

    pub fn late(&self) -> bool {
        Instant::now() > self.deadline
    }

    fn literal_key(&self, bench: &Bench, literal: &Literal) -> Key {
        let name = bench.secrets.borrow_mut().name(&self.texts[literal.text]);
        if literal.steps.is_empty() {
            Key {
                raw: literal.raw.clone(),
                name: format!("secret:{name}"),
                lets: BTreeMap::new(),
            }
        } else {
            Key {
                raw: literal.raw.clone(),
                name: "key".to_owned(),
                lets: BTreeMap::from([(
                    "key".to_owned(),
                    format!("= {{secret:{name}}}{}", literal.steps),
                )]),
            }
        }
    }

    /// The step with which the gateway's keys (`swap`), a private key of the page (`page`) or one
    /// that the administrator gave opens a value, and what comes out.
    pub fn unwrap(&self, bench: &Bench, data: &[u8], mine: Mine) -> Option<Unwrapped> {
        let mut who: Vec<(String, Option<&SecretKeys>)> = vec![(mine.word().to_owned(), None)];
        if mine == Mine::Swap {
            who.extend(
                self.private
                    .iter()
                    .map(|entry| (format!("secret:{}", entry.0), Some(entry))),
            );
        }
        for (who, secret) in who {
            if data.len() >= 64 {
                for (word, padding) in [
                    ("oaep-sha256", RsaPadding::OaepSha256),
                    ("oaep", RsaPadding::Oaep),
                    ("pkcs1", RsaPadding::Pkcs1),
                ] {
                    let keys: Vec<(Option<usize>, &PKey<Private>)> = match secret {
                        Some((_, rsa, _)) => rsa.iter().map(|key| (None, key)).collect(),
                        None => match mine {
                            Mine::Swap => bench
                                .swap
                                .iter()
                                .enumerate()
                                .filter_map(|(index, pair)| match &pair.0 {
                                    Swapped::Rsa { gateway, .. } => Some((Some(index), gateway)),
                                    Swapped::Sm2 { .. } => None,
                                })
                                .collect(),
                            Mine::Page => bench.page.iter().map(|key| (None, &key.0)).collect(),
                        },
                    };
                    if let Some((pair, out)) = rsa_open(&keys, data, padding)
                        && !out.is_empty()
                    {
                        return Some(Unwrapped {
                            step: format!("rsa-{word} {who}"),
                            out,
                            pair,
                        });
                    }
                }
            }
            if mine != Mine::Page && data.len() > 96 {
                for (suffix, order) in [("", Sm2Order::C1C3C2), (" c1c2c3", Sm2Order::C1C2C3)] {
                    let keys: Vec<(Option<usize>, &PKey<Private>)> = match secret {
                        Some((_, _, sm2)) => sm2.iter().map(|key| (None, key)).collect(),
                        None => bench
                            .swap
                            .iter()
                            .enumerate()
                            .filter_map(|(index, pair)| match &pair.0 {
                                Swapped::Sm2 { gateway, .. } => Some((Some(index), gateway)),
                                Swapped::Rsa { .. } => None,
                            })
                            .collect(),
                    };
                    let mut hits = keys.iter().filter_map(|(pair, key)| {
                        sm2_open(key, data, order).map(|(out, _)| (*pair, out))
                    });
                    if let (Some((pair, out)), None) = (hits.next(), hits.next())
                        && !out.is_empty()
                    {
                        return Some(Unwrapped {
                            step: format!("sm2 {who}{suffix}"),
                            out,
                            pair,
                        });
                    }
                }
            }
        }
        None
    }

    /// Halves that may open a message, given to `sink` until it takes one. `given` are keys from
    /// elsewhere; `ivs` are values of the request that an answer may use again.
    pub fn halves(
        &self,
        bench: &Bench,
        blobs: &[Blob],
        mine: Mine,
        given: &[Key],
        ivs: &[(IvHow, Vec<u8>)],
        sink: &mut dyn FnMut(Value) -> bool,
    ) -> bool {
        let mut opened: Vec<(String, String, Zeroizing<Vec<u8>>)> = Vec::new();
        for blob in blobs {
            if self.late() {
                return false;
            }
            let Some(Unwrapped { step, out, .. }) = self.unwrap(bench, &blob.data, mine) else {
                continue;
            };
            let pipe = blob.place.pipe();
            // The whole content may have gone through RSA or SM2.
            if proven(&out, 0) && sink(json!({ "data": format!("{pipe} | {step}") })) {
                return true;
            }
            opened.retain(|(seen, ..)| *seen != pipe);
            opened.push((pipe, step, out));
        }
        let wrapped: Vec<Key> = opened
            .iter()
            .flat_map(|(pipe, step, out)| {
                readings(out).into_iter().map(move |(more, raw)| Key {
                    raw,
                    name: "key".to_owned(),
                    lets: BTreeMap::from([("key".to_owned(), format!("{pipe} | {step}{more}"))]),
                })
            })
            .collect();
        let mut rest: Vec<&Blob> = blobs
            .iter()
            .filter(|blob| !opened.iter().any(|(pipe, ..)| *pipe == blob.place.pipe()))
            .collect();
        rest.sort_by_key(|blob| std::cmp::Reverse(blob.data.len()));
        for &blob in &rest {
            let beside: Vec<Key> = rest
                .iter()
                .filter(|other| {
                    other.place.head != blob.place.head || other.place.steps != blob.place.steps
                })
                .map(|other| Key {
                    raw: Zeroizing::new(other.data.clone()),
                    name: "key".to_owned(),
                    lets: BTreeMap::from([("key".to_owned(), other.place.pipe())]),
                })
                .collect();
            let keys = wrapped.iter().chain(given).chain(&beside);
            if self.opened_by(bench, blob, blobs, keys, ivs, sink) {
                return true;
            }
        }
        for &blob in &rest {
            if blob.data.starts_with(b"Salted__") {
                if self.opened_by_passphrase(bench, blob, sink) {
                    return true;
                }
                continue;
            }
            for literal in &self.literal {
                if self.late() {
                    return false;
                }
                // The secret is named only when a key of that size is tried.
                if !ALGORITHMS
                    .iter()
                    .any(|&cipher| key_sizes(cipher).contains(&literal.raw.len()))
                {
                    continue;
                }
                let near = near(blob, blobs);
                if let Some(found) = self.try_key(blob, &literal.raw, ivs, &near) {
                    let key = self.literal_key(bench, literal);
                    if sink(finish(blob, &key, found)) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn opened_by_passphrase(
        &self,
        bench: &Bench,
        blob: &Blob,
        sink: &mut dyn FnMut(Value) -> bool,
    ) -> bool {
        for text in &self.texts {
            if self.late() {
                return false;
            }
            if cryptojs(text.as_bytes(), &blob.data).is_ok_and(|out| proven(&out, 1)) {
                let name = bench.secrets.borrow_mut().name(text);
                let half =
                    json!({ "data": format!("{} | cryptojs secret:{name}", blob.place.pipe()) });
                if sink(half) {
                    return true;
                }
            }
        }
        false
    }

    /// The halves that keys from elsewhere give for one ciphertext.
    pub fn opened_by<'a>(
        &self,
        bench: &Bench,
        blob: &Blob,
        blobs: &[Blob],
        keys: impl Iterator<Item = &'a Key>,
        ivs: &[(IvHow, Vec<u8>)],
        sink: &mut dyn FnMut(Value) -> bool,
    ) -> bool {
        if blob.data.starts_with(b"Salted__") {
            return self.opened_by_passphrase(bench, blob, sink);
        }
        let near = near(blob, blobs);
        for key in keys {
            if self.late() {
                return false;
            }
            if let Some(found) = self.try_key(blob, &key.raw, ivs, &near)
                && sink(finish(blob, key, found))
            {
                return true;
            }
        }
        false
    }

    /// One key against one ciphertext, with every cipher of its size.
    fn try_key(
        &self,
        blob: &Blob,
        raw: &[u8],
        ivs: &[(IvHow, Vec<u8>)],
        near: &[(IvHow, Vec<u8>)],
    ) -> Option<Opening> {
        let mut all: Vec<Candidate<'_>> = Vec::with_capacity(ivs.len() + near.len() + 2);
        for cipher in ALGORITHMS {
            if !key_sizes(cipher).contains(&raw.len()) {
                continue;
            }
            self.tries.set(self.tries.get() + 1);
            let n = block_size(cipher);
            all.clear();
            all.push(own_iv(raw, n));
            all.push(zero_iv(n));
            all.extend(ivs.iter().chain(near).map(|(how, iv)| (how, iv.as_slice())));
            let found = opens(
                &mut self.contexts.borrow_mut(),
                cipher,
                raw,
                &blob.data,
                &all,
                &self.constants,
                &|| self.late(),
            );
            if found.is_some() {
                return found;
            }
        }
        None
    }

    /// Opens `blob` with keys that are a digest, or a piece of one, over the login, other fields
    /// and at most one constant, until `sink` takes a half.
    pub fn derived(
        &self,
        bench: &Bench,
        parts: &[(String, String, BTreeMap<String, String>)],
        blob: &Blob,
        blobs: &[Blob],
        sink: &mut dyn FnMut(Value) -> bool,
    ) -> bool {
        let salts: Vec<Option<&str>> = std::iter::once(None)
            .chain(
                self.hot
                    .iter()
                    .filter(|text| salty(text))
                    .map(|text| Some(text.as_str())),
            )
            .collect();
        let hashers: Vec<(&str, Hasher)> = DERIVING
            .iter()
            .filter_map(|&(name, digest)| Some((name, hasher(digest)?)))
            .collect();
        let near = near(blob, blobs);
        for count in 0..=parts.len().min(3) {
            for order in permutations(parts.len(), count) {
                let picked: Vec<&(String, String, BTreeMap<String, String>)> =
                    order.iter().filter_map(|&i| parts.get(i)).collect();
                let places = std::iter::once((0, None)).chain(
                    salts
                        .iter()
                        .skip(1)
                        .flat_map(|salt| (0..=count).map(move |at| (at, *salt))),
                );
                for (at, salt) in places {
                    if self.late() {
                        return false;
                    }
                    if count == 0 && salt.is_none() {
                        continue;
                    }
                    let mut text: Vec<&[u8]> =
                        picked.iter().map(|part| part.1.as_bytes()).collect();
                    if let Some(salt) = salt {
                        text.insert(at, salt.as_bytes());
                    }
                    for (name, hasher) in &hashers {
                        let Some(bytes) = digest_of(hasher, &text) else {
                            continue;
                        };
                        let whole = Zeroizing::new(hex_encode(&bytes).into_bytes());
                        let pieces = [(0, 16), (8, 24), (16, 32), (0, 32)]
                            .into_iter()
                            .filter_map(|(a, z)| Some((Some((a, z)), whole.get(a..z)?)));
                        for (slice, raw) in std::iter::once((None, bytes.as_slice())).chain(pieces)
                        {
                            if !matches!(raw.len(), 16 | 24 | 32) {
                                continue;
                            }
                            let Some(found) = self.try_key(blob, raw, &[], &near) else {
                                continue;
                            };
                            // The key is written out, and its constant named, only now.
                            let mut spec: Vec<String> = picked
                                .iter()
                                .map(|part| format!("{{{}}}", part.0))
                                .collect();
                            if let Some(salt) = salt {
                                let secret = bench.secrets.borrow_mut().name(salt);
                                spec.insert(at, format!("{{secret:{secret}}}"));
                            }
                            let steps = match slice {
                                None => "hex".to_owned(),
                                Some((a, z)) => format!("slice {a} {z}"),
                            };
                            let mut lets = BTreeMap::new();
                            for part in &picked {
                                lets.extend(part.2.clone());
                            }
                            lets.insert(
                                "key".to_owned(),
                                format!("= {} | {name} | {steps}", spec.concat()),
                            );
                            let key = Key {
                                raw: Zeroizing::new(raw.to_vec()),
                                name: "key".to_owned(),
                                lets,
                            };
                            if sink(finish(blob, &key, found)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// How a digest field is made. First the usual way: names and values in alphabetical order,
    /// `a=1&b=2&key=salt`. Then the fields in any order, joined by nothing or one character, with
    /// at most one constant at either end or as the key of an HMAC.
    pub fn signature(
        &self,
        bench: &Bench,
        message: &super::super::message::Message,
        blob: &Blob,
    ) -> Option<String> {
        let want = &blob.data;
        let hashers: Vec<(&str, MessageDigest, Hasher)> = digests(want.len())
            .iter()
            .filter_map(|&(name, digest)| {
                Some((name, message_digest(digest).ok()?, hasher(digest)?))
            })
            .collect();
        let tail = written_as(blob);
        let parts = signable(message, blob);
        let salts: Vec<&str> = self
            .hot
            .iter()
            .map(String::as_str)
            .filter(|text| salty(text))
            .collect();
        let signed = Signed {
            search: self,
            bench,
            want,
            salts: &salts,
        };
        let after = |head: &str| head.split_once(':').map_or("", |(_, name)| name).to_owned();
        let mut named: Vec<&(String, String)> = parts
            .iter()
            .filter(|(head, _)| !head.starts_with("header:"))
            .collect();
        named.sort_by_key(|(head, _)| after(head));
        if !named.is_empty() {
            let spec = || {
                named
                    .iter()
                    .map(|(head, _)| format!("{}={{{head}}}", after(head)))
                    .collect::<Vec<_>>()
                    .join("&")
            };
            let text = named
                .iter()
                .map(|(head, value)| format!("{}={value}", after(head)))
                .collect::<Vec<_>>()
                .join("&");
            for mid in ["", "&key=", "&secret=", "&appSecret=", "&"] {
                for hash in &hashers {
                    if let Some(found) = signed.formula(hash, &spec, &text, mid) {
                        return Some(format!("{found}{tail}"));
                    }
                }
            }
        }
        for join in ["", "|", "&", ",", "-", "_", "."] {
            for count in (1..=parts.len().min(5)).rev() {
                if !join.is_empty() && count < 2 {
                    continue;
                }
                for order in permutations(parts.len(), count) {
                    if self.late() {
                        return None;
                    }
                    let picked: Vec<&(String, String)> =
                        order.iter().filter_map(|&i| parts.get(i)).collect();
                    let spec = || {
                        picked
                            .iter()
                            .map(|(head, _)| format!("{{{head}}}"))
                            .collect::<Vec<_>>()
                            .join(join)
                    };
                    let text = picked
                        .iter()
                        .map(|(_, value)| value.as_str())
                        .collect::<Vec<_>>()
                        .join(join);
                    for hash in &hashers {
                        if let Some(found) = signed.formula(hash, &spec, &text, join) {
                            return Some(format!("{found}{tail}"));
                        }
                    }
                }
            }
        }
        None
    }

    /// Keeps the best way in which all samples open under one key.
    fn consider<'a>(
        &self,
        raw: &[u8],
        from: Origin<'a>,
        enough: f64,
        (samples, near): (&[Vec<u8>], &[&NearIv]),
        best: &mut Best<'a>,
    ) {
        for cipher in ALGORITHMS {
            if !key_sizes(cipher).contains(&raw.len()) {
                continue;
            }
            self.tries.set(self.tries.get() + 1);
            let n = block_size(cipher);
            let mut ivs = vec![own_iv(raw, n), zero_iv(n)];
            ivs.extend(
                near.iter()
                    .filter(|(_, iv)| iv.len() == n)
                    .map(|(how, iv)| (how, iv.as_slice())),
            );
            ivs.push((&PREFIX_IV, &[]));
            let ways = texts_out(&mut self.contexts.borrow_mut(), cipher, raw, samples, &ivs);
            for (mode, how, total) in ways {
                if total >= enough && best.as_ref().is_none_or(|(most, ..)| total > *most) {
                    let step = format!("{}-{mode}", cipher_name(cipher));
                    *best = Some((total, from, step, how.clone()));
                }
            }
        }
    }

    /// The step that opens every sample to text. A password is no JSON that would show the key is
    /// right, but padding, and being text at all, do: 40 bits cannot be chance among all the texts
    /// tried. With a key that is known to be right a few bits do.
    pub fn single(
        &self,
        bench: &Bench,
        samples: &[Vec<u8>],
        proven_keys: &[Key],
    ) -> Option<(String, BTreeMap<String, String>)> {
        let mut unique: Vec<Vec<u8>> = Vec::new();
        for sample in samples {
            // The same value again proves nothing.
            if !unique.contains(sample) {
                unique.push(sample.clone());
            }
        }
        let near: Vec<&(IvHow, Vec<u8>)> = [16, 8]
            .iter()
            .flat_map(|size| self.constants.by_size.get(size).into_iter().flatten())
            .filter(|(how, _)| {
                matches!(how, IvHow::Spec(how)
                    if how.starts_with("hex") || self.hot.contains(how.trim_matches('\'')))
            })
            .take(200)
            .collect();
        let mut best: Best<'_> = None;
        for key in proven_keys {
            if self.late() {
                return None;
            }
            self.consider(
                &key.raw,
                Origin::Proven(key),
                12.0,
                (&unique, &near),
                &mut best,
            );
        }
        if best.is_none() {
            for literal in &self.literal {
                if self.late() {
                    return None;
                }
                let from = Origin::Literal(literal);
                self.consider(&literal.raw, from, ENOUGH, (&unique, &near), &mut best);
            }
        }
        let (_, from, step, how) = best?;
        // A text of a script gets its name only when it is used.
        let named;
        let key = match from {
            Origin::Proven(key) => key,
            Origin::Literal(literal) => {
                named = self.literal_key(bench, literal);
                &named
            }
        };
        let iv = match how {
            IvHow::Spec(spec) if spec == "key" => Some(key.name.clone()),
            IvHow::Spec(spec) => Some(spec.into_owned()),
            IvHow::None | IvHow::Near(_) => None,
        };
        let mut lets = key.lets.clone();
        let mut step = format!("{step} {}", key.name);
        match iv.as_deref() {
            Some("front") => {
                let n = if step.starts_with("des") { 8 } else { 16 };
                lets.insert("iv".to_owned(), format!("= {{{}}} | slice 0 {n}", key.name));
                step.push_str(" iv=iv");
            }
            Some(iv) => {
                step.push_str(" iv=");
                step.push_str(iv);
            }
            None => {}
        }
        Some((step, lets))
    }
}

/// A digest to be explained, and the constants that may be in its formula.
struct Signed<'a> {
    search: &'a Search,
    bench: &'a Bench,
    want: &'a [u8],
    salts: &'a [&'a str],
}

impl Signed<'_> {
    /// The formula that gives the digest from `text`, which `spec` writes as a template: alone,
    /// with a constant behind or in front of it, or as the key of an HMAC.
    fn formula(
        &self,
        (name, digest, empty): &(&str, MessageDigest, Hasher),
        spec: &dyn Fn() -> String,
        text: &str,
        mid: &str,
    ) -> Option<String> {
        let gives = |found: Option<Zeroizing<Vec<u8>>>| {
            found.is_some_and(|found| found.as_slice() == self.want)
        };
        let mut started = empty.clone();
        started.update(text.as_bytes()).ok()?;
        if gives(digest_of(&started, &[])) {
            return Some(format!("= {} | {name}", spec()));
        }
        let secret = |salt: &str| self.bench.secrets.borrow_mut().name(salt);
        for (index, salt) in self.salts.iter().enumerate() {
            if index % 256 == 255 && self.search.late() {
                return None;
            }
            if gives(digest_of(&started, &[mid.as_bytes(), salt.as_bytes()])) {
                return Some(format!(
                    "= {}{mid}{{secret:{}}} | {name}",
                    spec(),
                    secret(salt)
                ));
            }
            if gives(digest_of(
                empty,
                &[salt.as_bytes(), mid.as_bytes(), text.as_bytes()],
            )) {
                return Some(format!(
                    "= {{secret:{}}}{mid}{} | {name}",
                    secret(salt),
                    spec()
                ));
            }
            if hmac(*digest, salt.as_bytes(), text.as_bytes()).as_deref() == Some(self.want) {
                return Some(format!(
                    "= {} | hmac-{name} secret:{}",
                    spec(),
                    secret(salt)
                ));
            }
        }
        None
    }
}

/// The best way yet to open a field: the bits for it, the key, the cipher and mode, and the IV.
type Best<'a> = Option<(f64, Origin<'a>, String, IvHow)>;

/// Where the key that opens a field came from.
#[derive(Clone, Copy)]
enum Origin<'a> {
    Proven(&'a Key),
    Literal(&'a Literal),
}

fn rsa_open(
    keys: &[(Option<usize>, &PKey<Private>)],
    data: &[u8],
    padding: RsaPadding,
) -> Option<(Option<usize>, Zeroizing<Vec<u8>>)> {
    let mut hit = None;
    let mut hits = 0;
    for (pair, key) in keys {
        if !rsa_blocks(key, data).is_ok_and(|count| count <= RSA_BLOCKS_MAX) {
            continue;
        }
        if let Some(out) = rsa_decrypt(key, data, padding) {
            hits += 1;
            hit = Some((*pair, out));
        }
    }
    (hits == 1).then_some(hit).flatten()
}

/// The IV that a key is used as, whole or its front.
fn own_iv(key: &[u8], block: usize) -> Candidate<'_> {
    if key.len() == block {
        (&KEY_IV, key)
    } else {
        (&FRONT_IV, key.get(..block).unwrap_or(key))
    }
}

/// Other values of the message that could be an IV.
fn near(blob: &Blob, blobs: &[Blob]) -> Vec<(IvHow, Vec<u8>)> {
    blobs
        .iter()
        .filter(|other| {
            other.place.head != blob.place.head || other.place.steps != blob.place.steps
        })
        .filter(|other| matches!(other.data.len(), 8 | 12 | 16))
        .map(|other| (IvHow::Near(other.place.pipe()), other.data.clone()))
        .collect()
}

/// The half that a key and the way it opened give.
fn finish(blob: &Blob, key: &Key, found: Opening) -> Value {
    let mut lets = key.lets.clone();
    let n = if found.step.starts_with("des") { 8 } else { 16 };
    let iv = match found.iv {
        IvHow::None => String::new(),
        IvHow::Spec(spec) if spec == "key" => key.name.clone(),
        IvHow::Spec(spec) if spec == "front" => {
            lets.insert("iv".to_owned(), format!("= {{{}}} | slice 0 {n}", key.name));
            "iv".to_owned()
        }
        IvHow::Spec(spec) => spec.into_owned(),
        IvHow::Near(pipe) => {
            lets.insert("iv".to_owned(), pipe);
            "iv".to_owned()
        }
    };
    let mut data = format!("{} | {} {}", blob.place.pipe(), found.step, key.name);
    if !iv.is_empty() {
        data.push_str(" iv=");
        data.push_str(&iv);
    }
    if found.zero_pad {
        data.push_str(" pad=zero");
    }
    half(&lets, &data)
}

/// Every order of `count` of the numbers below `length`, as `itertools.permutations` gives them.
fn permutations(length: usize, count: usize) -> impl Iterator<Item = Vec<usize>> {
    let mut next: Option<Vec<usize>> = (count <= length).then(|| (0..count).collect());
    std::iter::from_fn(move || {
        let current = next.take()?;
        let mut following = current.clone();
        // Advance the last position that can take a larger unused number.
        let mut position = count;
        while position > 0 {
            position -= 1;
            let used = &following[..position];
            let above = (following[position] + 1..length).find(|value| !used.contains(value));
            if let Some(value) = above {
                following[position] = value;
                for later in position + 1..count {
                    let used = &following[..later];
                    following[later] = (0..length).find(|value| !used.contains(value)).unwrap_or(0);
                }
                next = Some(following);
                break;
            }
        }
        Some(current)
    })
}

/// A key that a step of an opened half already proved.
pub(super) fn secret_key(bench: &Bench, name: &str) -> Option<Key> {
    let raw = bench
        .secrets
        .borrow()
        .texts
        .get(name)
        .map(|text| Zeroizing::new(text.as_bytes().to_vec()))?;
    Some(Key {
        raw,
        name: format!("secret:{name}"),
        lets: BTreeMap::new(),
    })
}
