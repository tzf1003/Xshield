//! What of a message could be a ciphertext, a wrapped key, an IV or a signature, and what speaks
//! for a key when a text comes out.

use std::collections::{BTreeMap, HashSet};

use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcPoint};
use openssl::nid::Nid;

use super::super::crypto::base64_decode;
use super::super::message::{Kind, Message, Node, Reading, parse_json};

/// The text at a place: a string, or the raw bytes of a body that is none.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Text {
    Str(String),
    Raw(Vec<u8>),
}

impl Text {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Str(text) => text.as_bytes(),
            Self::Raw(bytes) => bytes,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            Self::Raw(_) => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// Where a text stands, as a recipe writes it, and the text.
#[derive(Clone)]
pub(super) struct Place {
    pub head: String,
    pub steps: Vec<String>,
    pub text: Text,
}

impl Place {
    fn at(head: String, text: Text) -> Self {
        Self {
            head,
            steps: Vec::new(),
            text,
        }
    }

    fn cut(&self, extra: &[&str], step: String, text: String) -> Self {
        let mut steps = self.steps.clone();
        steps.extend(extra.iter().map(|step| (*step).to_owned()));
        steps.push(step);
        Self {
            head: self.head.clone(),
            steps,
            text: Text::Str(text),
        }
    }

    pub fn pipe(&self) -> String {
        std::iter::once(self.head.as_str())
            .chain(self.steps.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

/// A place whose text stands for bytes that say nothing by themselves.
#[derive(Clone)]
pub(super) struct Blob {
    pub place: Place,
    pub data: Vec<u8>,
}

const COMMON_HEADERS: &[&str] = &[
    "host",
    "connection",
    "user-agent",
    "origin",
    "referer",
    "cookie",
    "set-cookie",
    "cache-control",
    "pragma",
    "date",
    "server",
    "vary",
    "etag",
    "last-modified",
    "expires",
    "keep-alive",
    "transfer-encoding",
    "x-powered-by",
    "clear-site-data",
    "priority",
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "referrer-policy",
    "permissions-policy",
    "x-requested-with",
];

const COMMON_HEADER_PREFIXES: &[&str] = &[
    "accept",
    "content-",
    "sec-",
    "access-control",
    "strict-",
    "upgrade",
    "if-",
];

/// Headers that every browser or server sends, and those that carry a login.
pub(super) fn is_common(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    COMMON_HEADERS.contains(&name.as_str())
        || COMMON_HEADER_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// What the format can name.
fn nameable(name: &str, dots: bool) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || "{}|'".contains(c) || (!dots && "[].".contains(c)))
}

/// The text members of a document by their names; arrays are left out.
pub(super) fn strings(node: &Node<'_>, path: &str, out: &mut Vec<(String, String)>) {
    match &node.kind {
        Kind::Object(members) => {
            for (name, member) in members {
                if nameable(name, false) {
                    let path = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    strings(member, &path, out);
                }
            }
        }
        Kind::Array(_) => {}
        Kind::Scalar => {
            if matches!(node.raw.bytes().next(), Some(b'"' | b'-' | b'0'..=b'9'))
                && let Some(text) = node.text()
            {
                out.push((path.to_owned(), text));
            }
        }
    }
}

/// Parameters whose name is written once. A value that cannot be read takes them all out.
fn once(pairs: &[super::super::message::Pair], kind: &str, out: &mut Vec<Place>) {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for pair in pairs {
        *count.entry(pair.name.as_str()).or_default() += 1;
    }
    let mut found = Vec::new();
    for pair in pairs {
        let Some(Ok(value)) = pair.value.clone().map(String::from_utf8) else {
            return;
        };
        if count.get(pair.name.as_str()) == Some(&1) && nameable(&pair.name, true) {
            found.push(Place::at(format!("{kind}:{}", pair.name), Text::Str(value)));
        }
    }
    out.extend(found);
}

/// Every named text of a message; with `plain` also short values and numbers, which may be part of
/// a signature.
pub(super) fn places(message: &Message, plain: bool) -> Vec<Place> {
    let reading = Reading::new(message);
    let mut out = Vec::new();
    if reading.is_form() {
        if let Ok(pairs) = reading.form() {
            once(pairs, "form", &mut out);
        }
    } else if !message.body.is_empty() {
        if let Ok(node) = parse_json(&message.body) {
            match &node.kind {
                Kind::Scalar if node.is_string() => {
                    if let Some(text) = node.text() {
                        out.push(Place::at("body".to_owned(), Text::Str(text)));
                    }
                }
                Kind::Object(_) => {
                    let mut found = Vec::new();
                    strings(&node, "", &mut found);
                    out.extend(
                        found
                            .into_iter()
                            .map(|(path, text)| Place::at(format!("json:{path}"), Text::Str(text))),
                    );
                }
                _ => {}
            }
        } else {
            let text = match std::str::from_utf8(&message.body) {
                Ok(text) => Text::Str(text.trim_matches([' ', '\t', '\r', '\n']).to_owned()),
                Err(_) => Text::Raw(message.body.clone()),
            };
            out.push(Place::at("body".to_owned(), text));
        }
    }
    if let Ok(pairs) = reading.query() {
        once(pairs, "query", &mut out);
    }
    for (name, value) in &message.headers {
        if !is_common(name) {
            out.push(Place::at(
                format!("header:{}", name.to_ascii_lowercase()),
                Text::Str(String::from_utf8_lossy(value).trim().to_owned()),
            ));
        }
    }
    if plain {
        out.retain(|place| !place.text.is_empty());
        out
    } else {
        out.iter().flat_map(cuts).collect()
    }
}

fn is_token(text: &str) -> bool {
    text.len() >= 8
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

/// Ciphertext, key and IV are often one text: joined by a character, or as an object in base64. Or
/// they follow a fixed mark.
fn cuts(place: &Place) -> Vec<Place> {
    let mut out = vec![place.clone()];
    let Some(text) = place.text.as_str() else {
        return out;
    };
    if text.chars().count() < 24 {
        return out;
    }
    for separator in ".:|,;$#".chars() {
        let bits: Vec<&str> = text.split(separator).collect();
        // One beginning so is a login token.
        if (2..=5).contains(&bits.len())
            && bits.iter().all(|bit| is_token(bit))
            && !bits.first().is_some_and(|bit| bit.starts_with("eyJ"))
        {
            for (index, bit) in bits.iter().enumerate() {
                out.push(place.cut(
                    &[],
                    format!("part {index}/{} '{separator}'", bits.len()),
                    (*bit).to_owned(),
                ));
            }
        }
    }
    let decoded = (text.chars().count() >= 40).then(|| decode(text)).flatten();
    if let Some((steps, bytes)) = &decoded
        && bytes.first() == Some(&b'{')
        && let Ok(node) = parse_json(bytes)
        && let Kind::Object(members) = &node.kind
    {
        for (name, member) in members {
            if member.is_string()
                && (1..=64).contains(&name.chars().count())
                && name
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
                && let Some(value) = member.text()
            {
                out.push(place.cut(steps, format!("field {name}"), value));
            }
        }
    }
    if let Some((mark, rest)) = marked(text)
        && decoded.is_none()
        && decode(rest).is_some()
    {
        out.push(place.cut(&[], format!("drop '{mark}'"), rest.to_owned()));
    }
    out
}

/// A text that is a short fixed mark and then base64.
fn marked(text: &str) -> Option<(&str, &str)> {
    let padding = text.len() - text.trim_end_matches('=').len();
    if padding > 2 {
        return None;
    }
    let stripped = &text[..text.len() - padding];
    let run = stripped
        .bytes()
        .rev()
        .take_while(|b| b.is_ascii_alphanumeric() || b"+/".contains(b))
        .count();
    if run < 22 {
        return None;
    }
    let (mark, rest) = text.split_at_checked(stripped.len() - run)?;
    let length = mark.chars().count();
    let last = mark.chars().next_back()?;
    let fits = (1..=16).contains(&length)
        && !mark
            .chars()
            .any(|c| c.is_whitespace() || "'|{}".contains(c))
        && !(last.is_ascii_alphanumeric() || "+/=%".contains(last));
    fits.then_some((mark, rest))
}

fn is_hex_text(text: &[u8]) -> bool {
    !text.is_empty()
        && (text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || text.iter().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')))
}

fn hex_bytes(text: &[u8]) -> Option<Vec<u8>> {
    xshield_core::hex::decode_hex(std::str::from_utf8(text).ok()?)
}

/// `%XX` decoded where it is written right; what is not stays as it is.
pub(super) fn unquote(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%'
            && let Some(high) = bytes
                .get(index + 1)
                .and_then(|&b| xshield_core::hex::hex_digit(b))
            && let Some(low) = bytes
                .get(index + 2)
                .and_then(|&b| xshield_core::hex::hex_digit(b))
        {
            out.push(high * 16 + low);
            index += 3;
            continue;
        }
        out.push(byte);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `(steps, bytes)` for a text that is base64, hex, hex in base64, or one of these
/// percent-encoded.
pub(super) fn decode(text: &str) -> Option<(Vec<&'static str>, Vec<u8>)> {
    decode_at(text, 0)
}

fn decode_at(text: &str, depth: usize) -> Option<(Vec<&'static str>, Vec<u8>)> {
    let bytes = text.as_bytes();
    let length = text.chars().count();
    if length >= 16 && length.is_multiple_of(2) && is_hex_text(bytes) {
        return Some((vec!["hex"], hex_bytes(bytes)?));
    }
    if length >= 8
        && length.is_multiple_of(4)
        && let Ok(decoded) = base64_decode(bytes)
    {
        if decoded.len() >= 32 && decoded.len() % 2 == 0 && is_hex_text(&decoded) {
            return Some((vec!["base64", "hex"], hex_bytes(&decoded)?));
        }
        return Some((vec!["base64"], decoded));
    }
    if depth < 4 && text.contains('%') && !text.contains('+') {
        let plain = unquote(text);
        if plain != text {
            let (mut steps, bytes) = decode_at(&plain, depth + 1)?;
            steps.insert(0, "url");
            return Some((steps, bytes));
        }
    }
    None
}

/// The text a value is as a place gives it.
pub(super) fn decode_text(text: &Text) -> Option<(Vec<&'static str>, Vec<u8>)> {
    match text {
        Text::Str(text) => decode(text),
        Text::Raw(bytes) => Some((Vec::new(), bytes.clone())),
    }
}

pub(super) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Random bytes in base64 have small and capital letters in them and digits or signs; words and
/// paths do not.
fn random_looking(text: &str) -> bool {
    if (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())) || is_uuid(text) {
        return false;
    }
    let has = |test: fn(u8) -> bool| text.bytes().any(test);
    let third = if text.chars().count() >= 22 {
        has(|b| b.is_ascii_digit())
    } else {
        has(|b| b.is_ascii_digit() || b"+/=".contains(&b))
    };
    is_hex_text(text.as_bytes())
        || (has(|b| b.is_ascii_lowercase()) && has(|b| b.is_ascii_uppercase()) && third)
}

pub(super) fn is_text(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| {
        text.chars()
            .all(|c| u32::from(c) >= 32 || matches!(c, '\t' | '\r' | '\n'))
    })
}

/// Pictures, documents and archives in base64, and DER: no cipher begins like this.
const KNOWN: &[&[u8]] = &[
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"RIFF",
    b"%PDF",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"\x00\x00\x01\x00",
    b"wOF",
];

pub(super) fn is_public_key(bytes: &[u8]) -> bool {
    let head = bytes.get(..32).unwrap_or(bytes);
    (bytes.first() == Some(&0x30) && head.windows(3).any(|w| w == [0x2a, 0x86, 0x48]))
        || bytes.starts_with(b"\x30\x82\x01")
        || bytes.starts_with(b"\x30\x81")
}

/// A point of the SM2 curve, 64 bytes without the leading byte.
pub(super) fn on_sm2_curve(point: &[u8]) -> bool {
    let check = || {
        let group = EcGroup::from_curve_name(Nid::SM2).ok()?;
        let mut context = BigNumContext::new().ok()?;
        let mut encoded = vec![4];
        encoded.extend_from_slice(point);
        EcPoint::from_bytes(&group, &encoded, &mut context).ok()
    };
    point.len() == 64 && check().is_some()
}

/// What a message hides. A text that a script or an earlier answer already had is a number or a
/// token, not something the page encrypted. Neither is the login.
pub(super) fn hidden(message: &Message, known: &HashSet<String>, login: &str) -> Vec<Blob> {
    let mut out = Vec::new();
    for place in places(message, false) {
        if let Some(text) = place.text.as_str()
            && (known.contains(text)
                || (!login.is_empty() && login.contains(text))
                || !random_looking(&unquote(text)))
        {
            continue;
        }
        let Some((steps, data)) = decode_text(&place.text) else {
            continue;
        };
        if data.len() >= 8
            && !is_text(&data)
            && !KNOWN.iter().any(|mark| data.starts_with(mark))
            && !is_public_key(&data)
        {
            let mut place = place;
            place
                .steps
                .extend(steps.iter().map(|step| (*step).to_owned()));
            out.push(Blob { place, data });
        }
    }
    out
}

/// How sure an opened text makes of its key: what must be reached. Millions of keys and ways are
/// tried, so what comes out must be worth 40 bits: that it is so by chance is then unthinkable.
pub(super) const ENOUGH: f64 = 40.0;

/// What speaks for the key when `text` and so many bytes of padding came out; 0 when it is no
/// text. A random byte is part of a text in 3 of 8 cases (1.4 bits). In JSON the signs must be
/// where they are (8 bits), and digits are one of ten (4.6).
pub(super) fn bits(text: &[u8], padding: usize, json: bool) -> f64 {
    if text.is_empty() || !is_text(text) {
        return 0.0;
    }
    let padding = f64::from(u32::try_from(padding).unwrap_or(u32::MAX));
    8.0 * padding
        + text
            .iter()
            .take(100)
            .map(|c| {
                if json && b"{}[]\":,".contains(c) {
                    8.0
                } else if json && c.is_ascii_digit() {
                    4.6
                } else {
                    1.4
                }
            })
            .sum::<f64>()
}

/// Content is JSON: an object, a list or a text.
pub(super) fn proven(text: &[u8], padding: usize) -> bool {
    if !matches!(text.first(), Some(b'{' | b'[' | b'"' | b' ' | b'\n')) {
        return false;
    }
    let Ok(node) = parse_json(text) else {
        return false;
    };
    match &node.kind {
        Kind::Scalar if node.is_string() => node
            .text()
            .is_some_and(|value| 16.0 + bits(value.as_bytes(), padding, false) >= ENOUGH),
        Kind::Scalar => false,
        Kind::Object(_) | Kind::Array(_) => bits(text, padding, true) >= ENOUGH,
    }
}
