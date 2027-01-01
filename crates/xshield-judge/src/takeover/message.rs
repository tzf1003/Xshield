//! Reading positions of a message the way an origin reads them, and writing them back without
//! touching any other byte. Anything two readers could take two ways does not open.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::ops::Range;

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use xshield_core::context::takeover::{Location, Segment};

use super::Reason;
use crate::values::{ExtractedRequest, extract_request, media_kind};

/// Deeper than this, a document does not open.
const DEPTH_MAX: usize = 32;

/// Longer than any name a recipe can write.
const LEADING_MAX: usize = 1024;

/// A message as the gateway holds it, owned so that it can be rewritten.
#[derive(Clone, Default)]
pub(super) struct Message {
    /// Names as received; values as bytes.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The query string without `?`.
    pub query: String,
    pub body: Vec<u8>,
}

/// A header name as origins compare them: no case, `_` the same as `-`.
pub(super) fn header_name(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// A parsed JSON value that remembers where it sits.
pub(super) struct Node<'a> {
    pub raw: &'a str,
    pub kind: Kind<'a>,
}

pub(super) enum Kind<'a> {
    Object(Vec<(String, Node<'a>)>),
    Array(Vec<Node<'a>>),
    Scalar,
}

impl<'a> Node<'a> {
    pub fn member(&self, name: &str) -> Option<&Node<'a>> {
        match &self.kind {
            Kind::Object(members) => members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, node)| node),
            _ => None,
        }
    }

    pub fn at(&self, path: &[Segment]) -> Option<&Node<'a>> {
        path.iter().try_fold(self, |node, segment| match segment {
            Segment::Key(name) => node.member(name),
            Segment::Each => None,
        })
    }

    /// The text a string holds, or a number or boolean as it is written.
    pub fn text(&self) -> Option<String> {
        match self.raw.as_bytes().first() {
            Some(b'"') => serde_json::from_str(self.raw).ok(),
            Some(b't' | b'f' | b'-' | b'0'..=b'9') => Some(self.raw.to_owned()),
            _ => None,
        }
    }

    pub fn is_string(&self) -> bool {
        self.raw.starts_with('"')
    }
}

/// The members of an object in order, repeated names and all.
pub(super) struct Members<'a>(pub Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Members<'de> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Members<'de>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut members = Vec::new();
                while let Some(entry) = map.next_entry::<String, &RawValue>()? {
                    members.push(entry);
                }
                Ok(Members(members))
            }
        }
        decoder.deserialize_map(Reader)
    }
}

struct Items<'a>(Vec<&'a RawValue>);

impl<'de> Deserialize<'de> for Items<'de> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> Visitor<'de> for Reader {
            type Value = Items<'de>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an array")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<&RawValue>()? {
                    items.push(item);
                }
                Ok(Items(items))
            }
        }
        decoder.deserialize_seq(Reader)
    }
}

/// One whole JSON document: valid UTF-8, nothing after it, no byte order mark, and no name
/// twice in one object after unescaping.
pub(super) fn parse_json(bytes: &[u8]) -> Result<Node<'_>, Reason> {
    let text = std::str::from_utf8(bytes).map_err(|_| Reason::NotJson)?;
    // `from_str` takes one value and rejects anything after it.
    let whole: &RawValue = serde_json::from_str(text).map_err(|_| Reason::NotJson)?;
    node(whole.get(), 0)
}

fn node(raw: &str, depth: usize) -> Result<Node<'_>, Reason> {
    if depth > DEPTH_MAX {
        return Err(Reason::NotJson);
    }
    let kind = match raw.as_bytes().first() {
        Some(b'{') => {
            let Members(members) = serde_json::from_str(raw).map_err(|_| Reason::NotJson)?;
            let mut seen = BTreeSet::new();
            let mut out = Vec::with_capacity(members.len());
            for (name, value) in members {
                if !seen.insert(name.clone()) {
                    return Err(Reason::Duplicate);
                }
                out.push((name, node(value.get(), depth + 1)?));
            }
            Kind::Object(out)
        }
        Some(b'[') => {
            let Items(items) = serde_json::from_str(raw).map_err(|_| Reason::NotJson)?;
            Kind::Array(
                items
                    .into_iter()
                    .map(|item| node(item.get(), depth + 1))
                    .collect::<Result<_, _>>()?,
            )
        }
        Some(b'"') => {
            // A lone surrogate is not a string any reader agrees on.
            serde_json::from_str::<String>(raw).map_err(|_| Reason::NotJson)?;
            Kind::Scalar
        }
        _ => Kind::Scalar,
    };
    Ok(Node { raw, kind })
}

/// Whether a body starts like a JSON object or array, byte order mark and white space aside.
pub(super) fn looks_like_json(body: &[u8]) -> bool {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    matches!(
        body.iter().find(|byte| !byte.is_ascii_whitespace()),
        Some(b'{' | b'[')
    )
}

/// Where `part` of `whole` starts and ends.
pub(super) fn range_in(whole: &[u8], part: &str) -> Range<usize> {
    let start = part.as_ptr() as usize - whole.as_ptr() as usize;
    start..start + part.len()
}

/// One `name=value` of a query or form, decoded, and where the value is written.
pub(super) struct Pair {
    pub name: String,
    /// `None` when the percent-encoding of the value is broken.
    pub value: Option<Vec<u8>>,
    pub at: Range<usize>,
}

/// The pairs of `a=1&b=2`. Names are compared decoded.
pub(super) fn pairs(text: &str) -> Result<Vec<Pair>, Reason> {
    let mut out = Vec::new();
    let mut start = 0;
    for piece in text.split('&') {
        let end = start + piece.len();
        if !piece.is_empty() {
            let (name, value, at) = match piece.split_once('=') {
                Some((name, value)) => (name, value, end - value.len()..end),
                None => (piece, "", end..end),
            };
            let name = percent_strict(name, true).ok_or(Reason::Encoding)?;
            out.push(Pair {
                name: String::from_utf8(name).map_err(|_| Reason::Encoding)?,
                value: percent_strict(value, true),
                at,
            });
        }
        start = end + 1;
    }
    Ok(out)
}

/// The one value written under `name`.
pub(super) fn only<'a>(pairs: &'a [Pair], name: &str) -> Result<&'a Pair, Reason> {
    let mut found = pairs.iter().filter(|pair| pair.name == name);
    let first = found.next().ok_or(Reason::Missing)?;
    match found.next() {
        None => Ok(first),
        Some(_) => Err(Reason::Duplicate),
    }
}

/// Percent-decoding that fails on a `%` without two hex digits. With `plus`, `+` is a space.
pub(super) fn percent_strict(text: &str, plus: bool) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'%' => {
                let high = xshield_core::hex::hex_digit(*bytes.get(index + 1)?)?;
                let low = xshield_core::hex::hex_digit(*bytes.get(index + 2)?)?;
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
            b'+' if plus => out.push(b' '),
            byte => out.push(byte),
        }
        index += 1;
    }
    Some(out)
}

/// Encodes all but the unreserved characters.
pub(super) fn percent_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &byte in data {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push('%');
            for digit in [byte >> 4, byte & 15] {
                out.push(char::from(b"0123456789ABCDEF"[usize::from(digit)]));
            }
        }
    }
    out
}

/// A name as loosely as an origin might compare it: letters and digits without case. A name with
/// neither stays as it is.
pub(super) fn fold(name: &str) -> String {
    let folded: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    if folded.is_empty() {
        name.to_owned()
    } else {
        folded
    }
}

/// The names the judge reads in the query and body of a request.
#[derive(Default)]
pub(super) struct Written {
    /// How often each whole name is written, folded.
    pub counts: HashMap<String, usize>,
    /// The folded names and their leading parts (`meta` of `meta.app`).
    pub leading: HashSet<String>,
    /// The body was not read into all its fields.
    pub unread: bool,
}

impl Written {
    /// Notes a name and its leading parts, in one pass over it. A position is at most
    /// [`LEADING_MAX`] long, so nothing longer is kept: a name from the message may be long and
    /// have very many parts.
    fn lead(&mut self, name: &str) {
        let mut folded = String::new();
        let mut noted = None;
        for (at, c) in name.char_indices() {
            if matches!(c, '.' | '[') && noted != Some(folded.len()) {
                if folded.is_empty() && at <= LEADING_MAX {
                    self.leading.insert(name[..at].to_owned());
                } else if !folded.is_empty() {
                    self.leading.insert(folded.clone());
                    noted = Some(folded.len());
                }
            }
            if c.is_alphanumeric() {
                folded.extend(c.to_lowercase());
                if folded.len() > LEADING_MAX {
                    return;
                }
            }
        }
        if !folded.is_empty() {
            self.leading.insert(folded);
        } else if name.len() <= LEADING_MAX {
            self.leading.insert(name.to_owned());
        }
    }

    /// Adds one reading of the request. A name counts as often as the reading that finds it most.
    fn add(&mut self, extracted: &ExtractedRequest) {
        let mut counts: HashMap<String, usize> = HashMap::new();
        for value in &extracted.values {
            let Some(mut name) = value
                .at
                .strip_prefix("query.")
                .or_else(|| value.at.strip_prefix("body"))
            else {
                continue;
            };
            // `body.a`, and `body[].a` for a document that is a list.
            while let Some(rest) = name.strip_prefix("[]").or_else(|| name.strip_prefix('.')) {
                name = rest;
            }
            // `#name` repeats a name that carries syntax, as a value of its own.
            if name.ends_with("#name") {
                continue;
            }
            let name = name.strip_suffix("#filename").unwrap_or(name);
            if name.is_empty() {
                continue;
            }
            self.lead(name);
            *counts.entry(fold(name)).or_insert(0) += 1;
        }
        for (name, count) in counts {
            let most = self.counts.entry(name).or_insert(0);
            *most = count.max(*most);
        }
    }
}

/// A message being read, with its JSON and form parsed once.
pub(super) struct Reading<'a> {
    pub message: &'a Message,
    json: OnceCell<Result<Node<'a>, Reason>>,
    body_text: OnceCell<Option<String>>,
    form: OnceCell<Result<Vec<Pair>, Reason>>,
    query: OnceCell<Result<Vec<Pair>, Reason>>,
    written: OnceCell<Written>,
}

impl<'a> Reading<'a> {
    pub fn new(message: &'a Message) -> Self {
        Self {
            message,
            json: OnceCell::new(),
            body_text: OnceCell::new(),
            form: OnceCell::new(),
            query: OnceCell::new(),
            written: OnceCell::new(),
        }
    }

    /// The headers of this name.
    pub fn headers<'b>(&'b self, name: &str) -> impl Iterator<Item = &'b [u8]> + use<'b> {
        let name = header_name(name);
        self.message
            .headers
            .iter()
            .filter(move |(header, _)| header_name(header) == name)
            .map(|(_, value)| value.as_slice())
    }

    pub fn content_type(&self) -> String {
        self.headers("content-type")
            .map(|value| String::from_utf8_lossy(value).to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn is_form(&self) -> bool {
        self.content_type()
            .contains("application/x-www-form-urlencoded")
    }

    /// The text a body that is one JSON string holds, as `axios` sends a ciphertext.
    pub fn body_string(&self) -> Option<&str> {
        self.body_text
            .get_or_init(|| {
                (self.message.body.first() == Some(&b'"'))
                    .then(|| serde_json::from_slice(&self.message.body).ok())
                    .flatten()
            })
            .as_deref()
    }

    /// The business content of the body.
    pub fn body(&self) -> &[u8] {
        self.body_string().map_or(&self.message.body, str::as_bytes)
    }

    /// The body as JSON. A body that does not start like an object or array holds no member.
    pub fn json(&self) -> Result<&Node<'a>, Reason> {
        let message: &'a Message = self.message;
        match self.json.get_or_init(|| {
            if looks_like_json(&message.body) {
                parse_json(&message.body)
            } else {
                Err(Reason::Missing)
            }
        }) {
            Ok(node) => Ok(node),
            Err(reason) => Err(*reason),
        }
    }

    pub fn form(&self) -> Result<&[Pair], Reason> {
        match self.form.get_or_init(|| {
            if !self.is_form() {
                return Ok(Vec::new());
            }
            let text = std::str::from_utf8(&self.message.body).map_err(|_| Reason::Encoding)?;
            pairs(text)
        }) {
            Ok(pairs) => Ok(pairs),
            Err(reason) => Err(*reason),
        }
    }

    pub fn query(&self) -> Result<&[Pair], Reason> {
        match self.query.get_or_init(|| pairs(&self.message.query)) {
            Ok(pairs) => Ok(pairs),
            Err(reason) => Err(*reason),
        }
    }

    /// The names written in the message, read as the judge reads them.
    pub fn written(&self) -> &Written {
        self.written.get_or_init(|| {
            let query = Some(self.message.query.as_str()).filter(|query| !query.is_empty());
            let types: Vec<String> = self
                .headers("content-type")
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .collect();
            let read = |content_type: Option<&String>| {
                let content_type = content_type.map(String::as_str);
                extract_request("", query, content_type, &self.message.body)
            };
            let first = read(types.first());
            let mut out = Written {
                unread: first.truncated
                    && !types
                        .first()
                        .is_some_and(|value| media_kind(value).starts_with("multipart/")),
                ..Written::default()
            };
            out.add(&first);
            // Origins differ on which of two content types they take.
            if types.len() > 1 && types.last() != types.first() {
                out.add(&read(types.last()));
            }
            out
        })
    }

    /// The value at a position.
    pub fn read(&self, location: &Location) -> Result<Vec<u8>, Reason> {
        match location {
            Location::Body => {
                let body = self.body();
                if body.is_empty() {
                    return Err(Reason::Missing);
                }
                Ok(body.to_vec())
            }
            Location::Header(name) => {
                let mut values = self.headers(name);
                let first = values.next().ok_or(Reason::Missing)?;
                match values.next() {
                    None => Ok(first.to_vec()),
                    Some(_) => Err(Reason::Duplicate),
                }
            }
            Location::Json(path) => self
                .json()?
                .at(path)
                .and_then(Node::text)
                .map(String::into_bytes)
                .ok_or(Reason::Missing),
            Location::Form(name) => only(self.form()?, name)?
                .value
                .clone()
                .ok_or(Reason::Encoding),
            Location::Query(name) => only(self.query()?, name)?
                .value
                .clone()
                .ok_or(Reason::Encoding),
            Location::EveryQuery => Err(Reason::Missing),
        }
    }

    /// Whether something is written at a position at all, whatever it holds.
    pub fn present(&self, location: &Location) -> bool {
        match location {
            Location::Body => !self.message.body.is_empty(),
            Location::Header(name) => self.headers(name).next().is_some(),
            Location::Json(path) => {
                looks_like_json(&self.message.body)
                    && self.json().map_or(true, |node| node.at(path).is_some())
            }
            Location::Form(name) => self
                .form()
                .map_or(true, |pairs| pairs.iter().any(|pair| &pair.name == name)),
            Location::Query(name) => self
                .query()
                .map_or(true, |pairs| pairs.iter().any(|pair| &pair.name == name)),
            Location::EveryQuery => !self.message.query.is_empty(),
        }
    }
}

/// Where the value at `path` is written, when the names along the way are written once. Unlike
/// [`parse_json`] it does not mind what is wrong elsewhere: a repeated name, or more after the
/// document.
pub(super) fn locate(body: &[u8], path: &[Segment]) -> Option<Range<usize>> {
    let start = if body.starts_with(b"\xef\xbb\xbf") {
        3
    } else {
        0
    };
    let text = std::str::from_utf8(body.get(start..)?).ok()?;
    let mut raw = serde_json::Deserializer::from_str(text)
        .into_iter::<&RawValue>()
        .next()?
        .ok()?
        .get();
    for segment in path {
        let Segment::Key(name) = segment else {
            return None;
        };
        let Members(members) = serde_json::from_str(raw).ok()?;
        let mut found = members.into_iter().filter(|(member, _)| member == name);
        let (_, value) = found.next()?;
        if found.next().is_some() {
            return None;
        }
        raw = value.get();
    }
    Some(range_in(body, raw))
}

/// Replaces the value at a position and nothing else.
pub(super) fn write(
    message: &mut Message,
    location: &Location,
    value: &[u8],
) -> Result<(), Reason> {
    match location {
        Location::Body => {
            let view = Reading::new(message);
            if view.body_string().is_some() {
                // It came as a JSON string, so it goes back as one.
                let text = std::str::from_utf8(value).map_err(|_| Reason::NotText)?;
                message.body = serde_json::to_vec(text).map_err(|_| Reason::NotText)?;
            } else {
                message.body = value.to_vec();
            }
        }
        Location::Header(name) => {
            let name = header_name(name);
            let mut found = message
                .headers
                .iter_mut()
                .filter(|(header, _)| header_name(header) == name);
            let header = found.next().ok_or(Reason::Missing)?;
            header.1 = value.to_vec();
        }
        Location::Json(path) => {
            let text = std::str::from_utf8(value).map_err(|_| Reason::NotText)?;
            let literal = serde_json::to_string(text).map_err(|_| Reason::NotText)?;
            let at = locate(&message.body, path).ok_or(Reason::Missing)?;
            message.body.splice(at, literal.into_bytes());
        }
        Location::Form(name) => {
            let at = {
                let view = Reading::new(message);
                only(view.form()?, name)?.at.clone()
            };
            message.body.splice(at, percent_encode(value).into_bytes());
        }
        Location::Query(name) => {
            let at = {
                let view = Reading::new(message);
                only(view.query()?, name)?.at.clone()
            };
            message.query.replace_range(at, &percent_encode(value));
        }
        Location::EveryQuery => return Err(Reason::Missing),
    }
    Ok(())
}
