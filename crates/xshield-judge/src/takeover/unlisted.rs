//! Values a page wrapped with a public key of the gateway where no recipe says so: a login that
//! encrypts the password alone, a page the trial run never opened. Each is opened, shown to the
//! judge and wrapped again for the origin, which could not open it otherwise.
//!
//! Every text of the message is looked at: header values (not a name written twice, nor the
//! cookie), query and form values, every string of a JSON body and a body that is neither. What
//! does not open goes on as it came.

use std::collections::{HashMap, HashSet};

use xshield_core::context::takeover::{RsaPadding, Sm2Order};
use xshield_core::hex::decode_hex;
use zeroize::Zeroizing;

use super::Judged;
use super::content::{content_encoded, spliced};
use super::crypto::{
    self, Bytes, SwapKey, Swapped, base64_decode, base64_encode, hex_encode, rsa_raw, rsa_unpad,
    sm2_decrypt, sm2_point,
};
use super::message::{
    Kind, Message, Node, Reading, header_name, parse_json, percent_encode, percent_strict, range_in,
};
use crate::values::media_kind;

/// Private key operations one request may cost: one per RSA block and key, one per SM2 order.
const BUDGET: usize = 64;
/// The RSA blocks one value may be.
const BLOCKS_MAX: usize = 16;
/// A text inside a text inside a text.
const DEPTH_MAX: usize = 3;
/// What splits a value into the pieces a protocol joins: a wrapped key, an IV, the content.
const SEPARATORS: [char; 7] = ['.', ':', '|', ',', ';', '$', '#'];
/// The lengths of a key in raw bytes, which is the only thing that is not text and still opens.
const RAW_KEY: [usize; 5] = [16, 24, 32, 48, 64];
/// The bytes of a position that are kept, more than a row shows.
const PLACE_MAX: usize = 128;
/// The lengths a key may be written with, as letters and digits.
const KEY_TEXT: [usize; 6] = [16, 24, 32, 44, 48, 64];

/// What was opened where no recipe says so.
#[derive(Default)]
pub struct Unlisted {
    /// The positions opened, headers first, then the query, then the body: names only.
    pub places: Vec<String>,
    /// The header values to judge instead of those sent, by name as received.
    pub headers: Vec<(String, Zeroizing<String>)>,
    /// What to judge instead of the body and query; `None` keeps what was there.
    pub judged: Judged,
}

impl std::fmt::Debug for Unlisted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Unlisted")
            .field("places", &self.places.len())
            .field("judged", &self.judged)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum How {
    Hex,
    Base64,
    /// Hex written again in base64.
    Base64Hex,
}

/// How a value was wrapped, with the index of the key that opened it.
#[derive(Clone, Copy)]
enum Seal {
    Rsa(usize, RsaPadding),
    Sm2(usize, Sm2Order, bool),
}

/// A value that opened: what goes to the origin, and its text when it is one.
#[derive(Clone)]
struct Opened {
    sealed: String,
    plain: Option<Zeroizing<String>>,
}

/// A text with its value opened: for the origin, and for the judge.
struct Found {
    forward: String,
    judged: Zeroizing<String>,
}

/// One walk over a message. The opened values are kept, so that a second walk over the same
/// text costs no more of the budget.
pub(super) struct Look<'k> {
    keys: &'k [SwapKey],
    /// What the recipe unwrapped to read the request by: never shown to the judge, wherever else
    /// it opens.
    used: &'k [Bytes],
    left: usize,
    seen: HashMap<String, Option<Opened>>,
    /// An opened value that looks like a key is not shown: something else looks encrypted.
    hide_keys: bool,
    key_like: bool,
    closed: bool,
    places: Vec<String>,
}

impl<'k> Look<'k> {
    pub(super) fn new(keys: &'k [SwapKey], used: &'k [Bytes]) -> Self {
        Self {
            keys,
            used,
            left: BUDGET,
            seen: HashMap::new(),
            hide_keys: false,
            key_like: false,
            closed: false,
            places: Vec::new(),
        }
    }

    /// The message as the origin gets it, and what opened: the positions, and the message as
    /// the judge reads it. With `opened_body`, the body is the content a recipe opened, which
    /// is not looked at again.
    pub(super) fn walk(&mut self, message: &Message, opened_body: bool) -> Walked {
        self.hide_keys = false;
        let mut walked = self.once(message, opened_body);
        // A key that is shown next to a ciphertext would let a record be read.
        if self.key_like && self.closed {
            self.hide_keys = true;
            walked = self.once(message, opened_body);
        }
        walked
    }

    fn once(&mut self, message: &Message, opened_body: bool) -> Walked {
        (self.key_like, self.closed, self.places) = (false, false, Vec::new());
        let mut forward = message.clone();
        let mut judged = message.clone();
        let mut headers = Vec::new();
        self.headers(message, &mut forward, &mut headers);
        if let Some((sent, read)) = self.params(&message.query, "query") {
            (forward.query, judged.query) = (sent, read);
        }
        let mut content_type = None;
        if !opened_body && let Some((sent, read)) = self.body(message) {
            forward.body = sent;
            content_type = turned_json(&message.body, &read).then_some("application/json");
            judged.body = read;
        }
        Walked {
            forward,
            judged,
            headers,
            content_type,
            places: std::mem::take(&mut self.places),
        }
    }

    fn headers(
        &mut self,
        message: &Message,
        forward: &mut Message,
        judged: &mut Vec<(String, Zeroizing<String>)>,
    ) {
        let names: Vec<String> = message
            .headers
            .iter()
            .map(|(name, _)| header_name(name))
            .collect();
        let mut once = HashSet::new();
        let repeated: HashSet<&String> = names.iter().filter(|name| !once.insert(*name)).collect();
        for (index, (name, value)) in message.headers.iter().enumerate() {
            let normal = &names[index];
            if normal == "cookie" || repeated.contains(normal) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(value) else {
                continue;
            };
            // A header says nothing about the body: tokens and signatures are everywhere.
            let closed = self.closed;
            let found = self.text(text, &format!("header:{normal}"), 0);
            self.closed = closed;
            if let Some(found) = found {
                forward.headers[index].1 = found.forward.into_bytes();
                if found.judged.as_str() != text {
                    judged.push((name.clone(), found.judged));
                }
            }
        }
    }

    /// `a=1&b=2`: every value by itself, also under a name written twice.
    fn params(&mut self, text: &str, kind: &str) -> Option<(String, String)> {
        let items: Vec<&str> = text.split('&').collect();
        let mut sent: Vec<String> = items.iter().map(|item| (*item).to_owned()).collect();
        let mut read = sent.clone();
        let mut any = false;
        for (index, item) in items.iter().enumerate() {
            let Some((name, value)) = item.split_once('=') else {
                continue;
            };
            let (Some(value), Some(decoded)) = (decoded(value), decoded(name)) else {
                continue;
            };
            let value = Zeroizing::new(value);
            if let Some(found) = self.text(&value, &format!("{kind}:{decoded}"), 0) {
                sent[index] = format!("{name}={}", percent_encode(found.forward.as_bytes()));
                read[index] = format!("{name}={}", percent_encode(found.judged.as_bytes()));
                any = true;
            }
        }
        any.then(|| (sent.join("&"), read.join("&")))
    }

    /// The body as the origin gets it and as the judge reads it, when something opened. A body
    /// that is compressed or multipart is left alone.
    fn body(&mut self, message: &Message) -> Option<(Vec<u8>, Vec<u8>)> {
        let kind = message
            .headers
            .iter()
            .find(|(name, _)| header_name(name) == "content-type")
            .map_or_else(String::new, |(_, value)| {
                media_kind(&String::from_utf8_lossy(value))
            });
        let text = std::str::from_utf8(&message.body).ok()?;
        if text.is_empty()
            || kind.starts_with("multipart/")
            || content_encoded(&Reading::new(message))
        {
            return None;
        }
        let (sent, read) = if kind == "application/x-www-form-urlencoded" {
            self.params(text, "form")?
        } else if starts_with(text, &['{', '[']) {
            let found = self.document(text, "json:", 0)?;
            (found.forward, found.judged.as_str().to_owned())
        } else if starts_with(text, &['"']) {
            let inner = Zeroizing::new(serde_json::from_str::<String>(text).ok()?);
            let found = self.text(&inner, "body", 0)?;
            let read = if found.judged.as_str() == inner.as_str() {
                text.to_owned()
            } else {
                found.judged.as_str().to_owned()
            };
            (serde_json::to_string(&found.forward).ok()?, read)
        } else {
            let found = self.text(text, "body", 0)?;
            (found.forward, found.judged.as_str().to_owned())
        };
        Some((sent.into_bytes(), read.into_bytes()))
    }

    /// `text` with what is wrapped in it opened: a value, percent-encoded, a JSON document or
    /// pieces joined by a separator.
    fn text(&mut self, text: &str, place: &str, depth: usize) -> Option<Found> {
        if depth < DEPTH_MAX && text.contains('%') && !text.contains('+') {
            let inner = percent_strict(text, false).and_then(|bytes| String::from_utf8(bytes).ok());
            if let Some(inner) = inner
                && inner != text
            {
                let found = self.text(&inner, place, depth + 1)?;
                return Some(Found {
                    forward: percent_encode(found.forward.as_bytes()),
                    judged: Zeroizing::new(percent_encode(found.judged.as_bytes())),
                });
            }
        }
        if depth < DEPTH_MAX && starts_with(text, &['{', '[']) {
            return self.document(text, place, depth + 1);
        }
        if let Some(opened) = self.leaf(text, place) {
            return Some(Found {
                judged: self.show(text, opened.plain.as_deref().map(String::as_str)),
                forward: opened.sealed,
            });
        }
        SEPARATORS.iter().find_map(|&separator| {
            let pieces: Vec<&str> = text.split(separator).collect();
            if !(2..=5).contains(&pieces.len()) {
                return None;
            }
            let before = self.places.len();
            let opened: Vec<Option<Opened>> = pieces
                .iter()
                .enumerate()
                .map(|(index, piece)| self.leaf(piece, &format!("{place}/{index}")))
                .collect();
            if self.places.len() == before {
                return None;
            }
            let mut sent = Vec::new();
            let mut read = Vec::new();
            for (piece, opened) in pieces.iter().zip(opened) {
                if let Some(opened) = opened {
                    read.push(self.show(piece, opened.plain.as_deref().map(String::as_str)));
                    sent.push(opened.sealed);
                } else {
                    read.push(Zeroizing::new((*piece).to_owned()));
                    sent.push((*piece).to_owned());
                }
            }
            let joined = read
                .iter()
                .map(|piece| piece.as_str())
                .collect::<Vec<_>>()
                .join(&separator.to_string());
            Some(Found {
                forward: sent.join(&separator.to_string()),
                judged: Zeroizing::new(joined),
            })
        })
    }

    /// Every string of a JSON document, which is read strictly: a name twice or too deep leaves
    /// the text as it is.
    fn document(&mut self, text: &str, place: &str, depth: usize) -> Option<Found> {
        let root = parse_json(text.as_bytes()).ok()?;
        let mut strings = Vec::new();
        let mut path = place[..place.floor_char_boundary(PLACE_MAX)].to_owned();
        strings_of(&root, &mut path, &mut strings);
        let mut sent = Vec::new();
        let mut read = Vec::new();
        for (path, raw) in strings {
            let value = Zeroizing::new(serde_json::from_str::<String>(raw).ok()?);
            if let Some(found) = self.text(&value, &path, depth) {
                let at = range_in(text.as_bytes(), raw);
                sent.push((at.clone(), serde_json::to_vec(&found.forward).ok()?));
                read.push((at, serde_json::to_vec(found.judged.as_str()).ok()?));
            }
        }
        if sent.is_empty() {
            return None;
        }
        let sent = String::from_utf8(spliced(text.as_bytes(), sent).ok()?).ok()?;
        let read = String::from_utf8(spliced(text.as_bytes(), read).ok()?).ok()?;
        Some(Found {
            forward: sent,
            judged: Zeroizing::new(read),
        })
    }

    /// `text` opened, when it is one value wrapped with a key of the gateway.
    fn leaf(&mut self, text: &str, place: &str) -> Option<Opened> {
        let encodings = encodings(text);
        let opened = if let Some(opened) = self.seen.get(text) {
            opened.clone()
        } else {
            let opened = self.open(&encodings);
            self.seen.insert(text.to_owned(), opened.clone());
            opened
        };
        if opened.is_some() {
            self.places.push(place.to_owned());
        } else if encodings
            .iter()
            .any(|(_, raw)| raw.len() >= 16 && text_of(raw).is_none())
        {
            self.closed = true;
        }
        opened
    }

    /// The first way of writing the value under which exactly one key and padding open it to a
    /// text or to a key.
    fn open(&mut self, encodings: &[(How, Vec<u8>)]) -> Option<Opened> {
        encodings.iter().find_map(|(how, raw)| {
            let mut hits: Vec<(Bytes, Seal)> = self.unwrap(raw);
            hits.retain(|(plain, _)| text_of(plain).is_some() || RAW_KEY.contains(&plain.len()));
            if hits.len() != 1 {
                return None;
            }
            let (plain, seal) = hits.pop()?;
            let sealed = self.seal(seal, &plain)?;
            let read = text_of(&plain).filter(|_| !self.used.iter().any(|key| **key == *plain));
            Some(Opened {
                sealed: write(*how, &sealed),
                plain: read.map(|text| Zeroizing::new(text.to_owned())),
            })
        })
    }

    /// Every key and padding that opens `raw`.
    fn unwrap(&mut self, raw: &[u8]) -> Vec<(Bytes, Seal)> {
        let mut hits = Vec::new();
        for (index, pair) in self.keys.iter().enumerate() {
            match &pair.0 {
                Swapped::Rsa { gateway, .. } => {
                    let size = gateway.size();
                    if size == 0 || !raw.len().is_multiple_of(size) {
                        continue;
                    }
                    let count = raw.len() / size;
                    if !(1..=BLOCKS_MAX).contains(&count) || self.left < count {
                        continue;
                    }
                    self.left -= count;
                    let Some(blocks) = raw
                        .chunks(size)
                        .map(|block| rsa_raw(gateway, block))
                        .collect::<Option<Vec<Bytes>>>()
                    else {
                        continue;
                    };
                    for padding in [RsaPadding::Pkcs1, RsaPadding::Oaep, RsaPadding::OaepSha256] {
                        let plain =
                            blocks
                                .iter()
                                .try_fold(Zeroizing::new(Vec::new()), |mut out, block| {
                                    out.extend_from_slice(&rsa_unpad(block, padding)?);
                                    Some(out)
                                });
                        if let Some(plain) = plain {
                            hits.push((plain, Seal::Rsa(index, padding)));
                        }
                    }
                }
                Swapped::Sm2 { gateway, .. } => {
                    for head in [0, 1] {
                        let Some(rest) = raw.get(head..) else {
                            continue;
                        };
                        if (head == 1 && raw[0] != 4) || rest.len() < 97 || !sm2_point(&rest[..64])
                        {
                            continue;
                        }
                        for order in [Sm2Order::C1C3C2, Sm2Order::C1C2C3] {
                            if self.left == 0 {
                                continue;
                            }
                            self.left -= 1;
                            if let Some(plain) = sm2_decrypt(gateway, rest, order) {
                                hits.push((plain, Seal::Sm2(index, order, head == 1)));
                            }
                        }
                    }
                }
            }
        }
        hits
    }

    /// `plain` wrapped for the origin the way it came wrapped for the gateway.
    fn seal(&self, seal: Seal, plain: &[u8]) -> Option<Vec<u8>> {
        match seal {
            Seal::Rsa(index, padding) => match &self.keys.get(index)?.0 {
                Swapped::Rsa { origin, .. } => crypto::rsa_encrypt(origin, plain, padding).ok(),
                Swapped::Sm2 { .. } => None,
            },
            Seal::Sm2(index, order, headed) => match &self.keys.get(index)?.0 {
                Swapped::Sm2 { origin, .. } => {
                    let head: &[u8] = if headed { &[4] } else { &[] };
                    let sealed = crypto::sm2_encrypt(origin, plain, order).ok()?;
                    Some([head, &sealed].concat())
                }
                Swapped::Rsa { .. } => None,
            },
        }
    }

    /// What the judge reads of an opened value: its text, or what came when it is not text, or
    /// looks like a key beside a ciphertext.
    fn show(&mut self, came: &str, plain: Option<&str>) -> Zeroizing<String> {
        let Some(plain) = plain else {
            return Zeroizing::new(came.to_owned());
        };
        if like_key(plain) {
            self.key_like = true;
            if self.hide_keys {
                return Zeroizing::new(came.to_owned());
            }
        }
        Zeroizing::new(plain.to_owned())
    }
}

/// What one walk made of a message.
pub(super) struct Walked {
    pub forward: Message,
    pub judged: Message,
    pub headers: Vec<(String, Zeroizing<String>)>,
    /// `application/json` when a body that was no JSON is one once opened.
    pub content_type: Option<&'static str>,
    pub places: Vec<String>,
}

fn starts_with(text: &str, first: &[char]) -> bool {
    text.trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with(first)
}

/// Whether a body that was no JSON document is one as judged.
fn turned_json(came: &[u8], read: &[u8]) -> bool {
    let json =
        |body: &[u8]| std::str::from_utf8(body).is_ok_and(|text| starts_with(text, &['{', '[']));
    came != read
        && !json(came)
        && json(read)
        && parse_json(read).is_ok_and(|node| !matches!(node.kind, Kind::Scalar))
}

/// A parameter name or value, decoded as a form is.
fn decoded(text: &str) -> Option<String> {
    String::from_utf8(percent_strict(text, true)?).ok()
}

/// The ways a value may be written.
fn encodings(text: &str) -> Vec<(How, Vec<u8>)> {
    let mut out = Vec::new();
    if let Some(raw) = decode_hex(text) {
        out.push((How::Hex, raw));
    }
    if let Ok(raw) = base64_decode(text.as_bytes())
        && !raw.is_empty()
    {
        let inner = std::str::from_utf8(&raw)
            .ok()
            .filter(|text| text.len().is_multiple_of(2))
            .and_then(decode_hex);
        out.push((How::Base64, raw));
        if let Some(inner) = inner {
            out.push((How::Base64Hex, inner));
        }
    }
    out
}

fn write(how: How, raw: &[u8]) -> String {
    match how {
        How::Hex => hex_encode(raw),
        How::Base64 => base64_encode(raw),
        How::Base64Hex => base64_encode(hex_encode(raw).as_bytes()),
    }
}

/// `raw` as a text: UTF-8 with no control character but the white space.
fn text_of(raw: &[u8]) -> Option<&str> {
    std::str::from_utf8(raw).ok().filter(|text| {
        !text
            .chars()
            .any(|c| c.is_ascii_control() && !matches!(c, '\t' | '\r' | '\n'))
    })
}

/// Whether a text holds a run of letters and digits with the length of a key, written raw, in
/// hex or in base64.
fn like_key(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=".contains(c)))
        .any(|run| KEY_TEXT.contains(&run.len()) && !run.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The strings of a document with their paths, in the order written.
fn strings_of<'a>(node: &Node<'a>, path: &mut String, out: &mut Vec<(String, &'a str)>) {
    let length = path.len();
    match &node.kind {
        Kind::Object(members) => {
            for (name, value) in members {
                if !path.ends_with(':') {
                    path.push('.');
                }
                // Only a name for the row: a long one would be held once for every string below.
                let room = PLACE_MAX.saturating_sub(path.len());
                path.push_str(&name[..name.floor_char_boundary(room)]);
                strings_of(value, path, out);
                path.truncate(length);
            }
        }
        Kind::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                path.push('[');
                path.push_str(&index.to_string());
                path.push(']');
                strings_of(value, path, out);
                path.truncate(length);
            }
        }
        Kind::Scalar => {
            if node.is_string() {
                out.push((path.clone(), node.raw));
            }
        }
    }
}
