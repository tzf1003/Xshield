//! Rows that somebody wrote: a table in a rich text, JSON in a note, a page
//! that was uploaded. The origin shows them later as they are, and they say
//! nothing about what it would show by itself. A row counts as the same one if
//! its number and the texts beside it are the same. The number alone would let
//! anybody hide the real record from others.
use std::borrow::Cow;

use serde_json::{Map, Value};

use super::origin::{OriginEvidence, Reader};
use super::{formats, html};
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::values::percent_decode;
use xshield_core::context::SiteSpec;

/// Bounds the texts read from one request, and their length together.
const TEXTS: usize = 512;
const BYTES: usize = 1024 * 1024;
/// Bounds the rows of one request.
const ROWS: usize = 4096;
/// Bounds how much of a row of a page is compared.
const ROW: usize = 8192;
const PIECES: usize = 16;

/// What tells a row from another one with the same number.
#[derive(Debug, Clone, Default)]
pub(super) struct Context {
    /// The whole row comes first, then how it starts. Somebody may leave the
    /// end of a row out, and the page around it follows.
    pub marks: Vec<Digest16>,
    whole: bool,
}

/// How a row got into a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// It is a link.
    Link,
    /// A row, and whether its end was found.
    Row { whole: bool },
}

impl Context {
    /// A row of a page, which begins after its own tag.
    pub(super) fn element(key: &ContextKey, name: &str, after: &str, id: &str) -> Self {
        let mut end = after.len().min(ROW);
        while !after.is_char_boundary(end) {
            end -= 1;
        }
        let mut text = String::new();
        let mut starts = Vec::new();
        let mut closed = false;
        let mut depth = 0;
        for (index, piece) in after[..end].split('<').enumerate() {
            let (tag, words) = if index == 0 {
                ("", piece)
            } else {
                piece.split_once('>').unwrap_or((piece, ""))
            };
            let (ends, word) = tag
                .strip_prefix('/')
                .map_or((false, tag), |tag| (true, tag));
            let word = word.split([' ', '\t', '\r', '\n', '/']).next();
            if index > 0 && word.is_some_and(|word| word.eq_ignore_ascii_case(name)) {
                if ends && depth == 0 {
                    closed = true;
                    break;
                }
                depth = if ends { depth - 1 } else { depth + 1 };
            }
            let before = text.len();
            plain(words, &mut text);
            if text.len() > before && starts.len() < PIECES {
                starts.push(digest(key, "start", &text, id));
            }
        }
        if starts.is_empty() {
            starts.push(digest(key, "start", "", id));
        }
        let whole = closed.then(|| digest(key, "whole", &text, id));
        Self {
            whole: whole.is_some(),
            marks: whole.into_iter().chain(starts).collect(),
        }
    }

    pub(super) fn shape(&self) -> Shape {
        Shape::Row { whole: self.whole }
    }

    /// A control outside of a row.
    pub(super) fn control(key: &ContextKey, caption: &str, id: &str) -> Self {
        let mut text = String::new();
        plain(caption, &mut text);
        Self {
            whole: true,
            marks: vec![digest(key, "control", &text, id)],
        }
    }

    /// A row of JSON, without the rows in it.
    pub(super) fn object(key: &ContextKey, row: &Map<String, Value>, id: &str) -> Self {
        let mut fields: Vec<_> = row
            .iter()
            .filter(|(_, value)| !(value.is_object() || value.is_array()))
            .map(|(name, value)| format!("{name}\0{value}"))
            .collect();
        fields.sort_unstable();
        Self {
            whole: true,
            marks: vec![digest(key, "object", &fields.join("\0"), id)],
        }
    }
}

fn digest(key: &ContextKey, part: &str, text: &str, id: &str) -> Digest16 {
    key.mac(
        "business.authored",
        format!("{part}\0{id}\0{text}").as_bytes(),
    )
}

/// Letters and digits only. What cleans a text up changes the rest.
fn plain(text: &str, out: &mut String) {
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once('&') {
        out.extend(before.chars().filter(|c| c.is_alphanumeric()));
        let entity = tail
            .split_once(';')
            .filter(|(name, _)| name.len() < 12 && !name.contains(char::is_whitespace));
        rest = entity.map_or(tail, |(_, after)| after);
    }
    out.extend(rest.chars().filter(|c| c.is_alphanumeric()));
}

/// The rows in the texts of a request, each with its number.
pub(super) fn read(
    key: &ContextKey,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
) -> Vec<(Digest16, Digest16)> {
    let mut texts = Texts::default();
    texts.request(req);
    let mut found = Vec::new();
    for text in &texts.found {
        if found.len() >= ROWS {
            break;
        }
        let mut data = OriginEvidence::blank();
        let mut reader = Reader::over(key, site, req.path, &mut data);
        if let Some(root) = formats::document(Some("text/plain"), text) {
            reader.read_rows(&root);
        }
        if text.contains('<') {
            html::read(&mut reader, text, req.path);
        }
        for row in &data.rows {
            for own in &row.links {
                // Without its end, the page may go on with other words.
                let mark = match own.shape {
                    Shape::Link => None,
                    Shape::Row { whole: true } => own.marks.first(),
                    Shape::Row { whole: false } => own.marks.last(),
                };
                found.extend(mark.map(|mark| (*mark, row.target.id)));
            }
        }
    }
    found
}

#[derive(Default)]
struct Texts<'a> {
    found: Vec<Cow<'a, str>>,
    bytes: usize,
}

impl<'a> Texts<'a> {
    fn request(&mut self, req: &RequestFacts<'a>) {
        for pair in req.query.unwrap_or_default().split('&') {
            self.pair(pair);
        }
        if let Ok(document) = serde_json::from_slice::<Value>(req.body) {
            self.document(&document);
            return;
        }
        let Ok(body) = std::str::from_utf8(req.body) else {
            return;
        };
        if html::is_form(req) && !body.contains('\n') {
            body.split('&').for_each(|pair| self.pair(pair));
            return;
        }
        // The parts of a form with files, or one file by itself.
        let parts = body.strip_prefix("--").and_then(|rest| {
            let boundary = rest.split(['\r', '\n']).next()?;
            (!boundary.is_empty()).then(|| format!("--{boundary}"))
        });
        let Some(boundary) = parts else {
            self.add(Cow::Borrowed(body));
            return;
        };
        for part in body.split(boundary.as_str()) {
            if let Some((_, content)) = part.split_once("\r\n\r\n") {
                self.add(Cow::Borrowed(content));
            }
        }
    }

    fn pair(&mut self, pair: &str) {
        let value = pair.split_once('=').map_or(pair, |(_, value)| value);
        self.add(Cow::Owned(percent_decode(value, true)));
    }

    fn document(&mut self, value: &Value) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| self.document(item)),
            Value::Object(map) => map.values().for_each(|item| self.document(item)),
            Value::String(text) => self.add(Cow::Owned(text.clone())),
            _ => {}
        }
    }

    fn add(&mut self, text: Cow<'a, str>) {
        let rows = text.contains('<') || text.contains(['{', '[']);
        if rows
            && text.bytes().any(|b| b.is_ascii_digit())
            && self.found.len() < TEXTS
            && self.bytes + text.len() <= BYTES
        {
            self.bytes += text.len();
            self.found.push(text);
        }
    }
}
