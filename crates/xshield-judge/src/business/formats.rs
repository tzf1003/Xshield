//! What older applications answer with instead of JSON or a page in UTF-8:
//! GBK, a byte order mark, JSON under another name, JSONP, object literals
//! for `eval`, XML, and data in the scripts of a page. All of them are read
//! into the same tree as JSON. A text that is not exactly one such document
//! gives nothing.
use std::borrow::Cow;

use serde_json::{Map, Value};

use crate::values::{is_json_media, media_kind, parameters, readable_document};

/// Bounds the nesting of literals and of XML, as for JSON.
const DEPTH: usize = 32;
/// How far into a page browsers look for its encoding.
const HEAD: usize = 1024;

/// Decode a body. `None` when its encoding is not known.
pub(super) fn decode<'a>(content_type: Option<&str>, body: &'a [u8]) -> Option<Cow<'a, str>> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    if let Ok(text) = std::str::from_utf8(body) {
        return Some(Cow::Borrowed(text));
    }
    let declared = content_type.and_then(|ty| {
        let mut all = parameters(ty).into_iter();
        all.find_map(|(name, value)| (name == "charset").then_some(value))
    });
    let charset = declared.or_else(|| {
        let head = String::from_utf8_lossy(&body[..body.len().min(HEAD)]).to_ascii_lowercase();
        let (_, tail) = head.split_once("charset=")?;
        let name = tail.trim_start_matches(['"', '\'']);
        let end = name.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))?;
        Some(name[..end].to_owned())
    })?;
    ["gbk", "gb2312", "gb18030"]
        .iter()
        .any(|known| charset.eq_ignore_ascii_case(known))
        .then(|| Cow::Owned(chinese(body)))
}

/// Read GBK without its table: every character that is not ASCII becomes a
/// private one of its own. Numbers, names of fields and addresses stay.
fn chinese(body: &[u8]) -> String {
    let private = |at: u32| char::from_u32(0xF_0000 + at).unwrap_or(char::REPLACEMENT_CHARACTER);
    let mut text = String::with_capacity(body.len());
    let mut rest = body;
    while let Some((&lead, tail)) = rest.split_first() {
        rest = tail;
        if lead.is_ascii() {
            text.push(char::from(lead));
            continue;
        }
        let at = u32::from(lead & 0x7f) * 256;
        match *tail {
            // Four bytes, for what GBK itself does not have.
            [b, c @ 0x81..=0xff, d, ..] if b.is_ascii_digit() && d.is_ascii_digit() => {
                text.push(private(at + u32::from(b)));
                text.push(private(u32::from(c & 0x7f) * 256 + u32::from(d)));
                rest = &tail[3..];
            }
            [trail @ 0x40..=0xff, ..] if trail != 0x7f => {
                text.push(private(at + u32::from(trail)));
                rest = &tail[1..];
            }
            _ => text.push(char::REPLACEMENT_CHARACTER),
        }
    }
    text
}

/// The one document that a text consists of.
pub(super) fn document(content_type: Option<&str>, text: &str) -> Option<Value> {
    let media = content_type.map(media_kind).unwrap_or_default();
    let text = text.trim();
    let root = if is_json_media(&media) {
        readable_document(text.as_bytes())?
    } else if text.starts_with(['{', '[']) {
        readable_document(text.as_bytes()).or_else(|| whole(text))?
    } else if text.starts_with('<') {
        // Everything else in angle brackets is a page.
        let page = matches!(media.as_str(), "text/html" | "application/xhtml+xml");
        xml_document(text).filter(|_| !page)?
    } else {
        padded(text)?
    };
    Some(unwrap(root))
}

/// ASP.NET puts the answer of a page method into `d`, often as text.
fn unwrap(root: Value) -> Value {
    let inner = root
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get("d")?.as_str())
        .map(str::trim)
        .filter(|text| text.starts_with(['{', '[']))
        .and_then(|text| readable_document(text.as_bytes()));
    inner.unwrap_or(root)
}

fn whole(text: &str) -> Option<Value> {
    let mut literal = Literal { rest: text };
    let value = literal.value(0)?;
    literal.space();
    literal.rest.is_empty().then_some(value)
}

/// `callback({..})`, perhaps behind an empty comment.
fn padded(text: &str) -> Option<Value> {
    let mut literal = Literal { rest: text };
    literal.space();
    literal.path()?;
    literal.take('(')?;
    let value = literal.value(0)?;
    literal.take(')')?;
    literal.take(';');
    literal.space();
    (literal.rest.is_empty() && (value.is_object() || value.is_array())).then_some(value)
}

/// The numbers that stand alone in a page: in a cell, or in the name of a row
/// such as `row_101`. What a user wrote into a sentence is not among them.
pub(super) fn cells(html: &str) -> impl Iterator<Item = &str> {
    html.split('<').skip(1).flat_map(|piece| {
        let (tag, text) = piece.split_once('>').unwrap_or((piece, ""));
        let name = (tag.split_once(" id=")).and_then(|(_, rest)| {
            let name = rest.trim_start_matches(['"', '\'']);
            let end = name.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
            name[..end.unwrap_or(name.len())].rsplit(['_', '-']).next()
        });
        [Some(text.trim()), name].into_iter().flatten()
    })
}

/// The data that a script starts with: `var rows = [{id: 101}];`. Everything
/// from the first statement of another form on is left out, because a pattern
/// such as `/'/` would shift where the texts of users begin.
pub(super) fn assigned(script: &str) -> Vec<(String, Value)> {
    let mut found = Vec::new();
    let mut literal = Literal { rest: script };
    literal.space();
    if literal.rest.starts_with(['{', '[']) {
        // `<script type="application/json">`
        let value = readable_document(literal.rest.trim_end().as_bytes());
        return value.map(|v| (String::new(), v)).into_iter().collect();
    }
    let mut listed = false;
    loop {
        while literal.take(';').is_some() {
            listed = false;
        }
        if !listed && let Some(rest) = keyword(literal.rest) {
            literal.rest = rest;
            literal.space();
        }
        let Some(name) = literal.path() else { break };
        if literal.take('=').is_none() {
            // `var form;`
            if literal.rest.starts_with([';', ',']) {
                listed = literal.take(',').is_some();
                continue;
            }
            break;
        }
        let Some(value) = literal.value(0) else { break };
        let line = literal.rest;
        literal.space();
        let ended = line.len() - literal.rest.len();
        let newline = line[..ended].contains('\n');
        listed = literal.take(',').is_some();
        // `101 + offset` is not what it starts with.
        if !(listed
            || literal.rest.is_empty()
            || literal.rest.starts_with(';')
            || newline
                && literal
                    .rest
                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '$'))
        {
            break;
        }
        found.push((name, value));
    }
    found
}

fn keyword(text: &str) -> Option<&str> {
    ["var", "let", "const"].iter().find_map(|word| {
        let rest = text.strip_prefix(word)?;
        rest.starts_with(|c: char| c.is_whitespace())
            .then_some(rest)
    })
}

/// A literal of JavaScript without calls, operators or references.
struct Literal<'a> {
    rest: &'a str,
}

impl Literal<'_> {
    /// Skip blanks, comments and what hides a script from old browsers.
    fn space(&mut self) {
        loop {
            self.rest = self.rest.trim_start();
            let after = if let Some(comment) = self.rest.strip_prefix("/*") {
                comment.split_once("*/").map(|(_, after)| after)
            } else if self.rest.starts_with("//") || self.rest.starts_with("<!--") {
                Some(self.rest.split_once('\n').map_or("", |(_, after)| after))
            } else {
                None
            };
            let Some(after) = after else { return };
            self.rest = after;
        }
    }

    fn take(&mut self, c: char) -> Option<()> {
        self.space();
        self.rest = self.rest.strip_prefix(c)?;
        Some(())
    }

    fn word(&mut self) -> Option<String> {
        self.space();
        let name = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
        let end = self.rest.find(|c| !name(c)).unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at(end);
        if word.is_empty() || word.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        self.rest = rest;
        Some(word.to_owned())
    }

    /// The last name of `window.app.rows` or `window["rows"]`.
    fn path(&mut self) -> Option<String> {
        let mut last = self.word()?;
        loop {
            if self.rest.starts_with('.') {
                self.rest = &self.rest[1..];
                last = self.word()?;
            } else if self.rest.starts_with(['[']) {
                self.rest = &self.rest[1..];
                last = self.text()?;
                self.take(']')?;
            } else {
                self.space();
                return Some(last);
            }
        }
    }

    fn text(&mut self) -> Option<String> {
        self.space();
        let quote = self
            .rest
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\''))?;
        let mut text = String::new();
        let mut chars = self.rest[1..].char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                c if c == quote => {
                    self.rest = &self.rest[at + 2..];
                    return Some(text);
                }
                '\n' | '\r' => return None,
                '\\' => match chars.next()?.1 {
                    'n' => text.push('\n'),
                    'r' => text.push('\r'),
                    't' => text.push('\t'),
                    escape @ ('u' | 'x') => {
                        let mut code = 0;
                        for _ in 0..if escape == 'u' { 4 } else { 2 } {
                            code = code * 16 + chars.next()?.1.to_digit(16)?;
                        }
                        text.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                    }
                    'b' | 'f' | 'v' | '0'..='9' | '\n' | '\r' => return None,
                    other => text.push(other),
                },
                c => text.push(c),
            }
        }
        None
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.space();
        if depth > DEPTH {
            return None;
        }
        match self.rest.chars().next()? {
            '{' => {
                self.take('{')?;
                let mut map = Map::new();
                while self.take('}').is_none() {
                    let name = self.text().or_else(|| self.word()).or_else(|| {
                        let number = self.number()?;
                        Some(number.to_string())
                    })?;
                    self.take(':')?;
                    // Which of two would count is not worth a guess.
                    if map.insert(name, self.value(depth + 1)?).is_some() {
                        return None;
                    }
                    self.next('}')?;
                }
                Some(Value::Object(map))
            }
            '[' => {
                self.take('[')?;
                let mut items = Vec::new();
                while self.take(']').is_none() {
                    items.push(self.value(depth + 1)?);
                    self.next(']')?;
                }
                Some(Value::Array(items))
            }
            '"' | '\'' => self.text().map(Value::String),
            '-' | '0'..='9' => self.number(),
            _ => match self.word()?.as_str() {
                "true" => Some(Value::Bool(true)),
                "false" => Some(Value::Bool(false)),
                "null" | "undefined" => Some(Value::Null),
                _ => None,
            },
        }
    }

    /// A comma, or the end that comes next.
    fn next(&mut self, end: char) -> Option<()> {
        self.space();
        if self.rest.starts_with(end) {
            return Some(());
        }
        self.take(',')
    }

    fn number(&mut self) -> Option<Value> {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+');
        let end = self.rest.find(|c| !part(c)).unwrap_or(self.rest.len());
        let (number, rest) = self.rest.split_at(end);
        let value = serde_json::from_str::<serde_json::Number>(number).ok()?;
        self.rest = rest;
        Some(Value::Number(value))
    }
}

/// XML as JSON: attributes and children are members, and those that have
/// members themselves are in a list, however many there are.
fn xml_document(text: &str) -> Option<Value> {
    let mut rest = text;
    // The first one stands for the document around its only element.
    let mut open = vec![Element::default()];
    while let Some((before, tail)) = rest.split_once('<') {
        open.last_mut()?.text.push_str(before);
        if let Some(tail) = tail.strip_prefix('?') {
            rest = tail.split_once("?>")?.1;
        } else if let Some(tail) = tail.strip_prefix("!--") {
            rest = tail.split_once("-->")?.1;
        } else if let Some(tail) = tail.strip_prefix("![CDATA[") {
            let (inner, after) = tail.split_once("]]>")?;
            open.last_mut()?.text.push_str(inner);
            rest = after;
        } else if tail.starts_with('!') {
            // A document type can define texts of its own.
            return None;
        } else if let Some(tail) = tail.strip_prefix('/') {
            let (name, after) = tail.split_once('>')?;
            let element = open.pop().filter(|e| e.name == name.trim())?;
            open.last_mut()?.adopt(element);
            rest = after;
        } else {
            let (element, empty, after) = Element::open(tail)?;
            rest = after;
            if empty {
                open.last_mut()?.adopt(element);
            } else if open.len() <= DEPTH {
                open.push(element);
            } else {
                return None;
            }
        }
    }
    let root = open.pop().filter(|_| open.is_empty())?;
    let blank = root.text.trim().is_empty() && rest.trim().is_empty();
    (blank && root.members.len() == 1).then_some(Value::Object(root.members))
}

#[derive(Default)]
struct Element<'a> {
    name: &'a str,
    text: String,
    members: Map<String, Value>,
}

impl<'a> Element<'a> {
    /// Read a tag, whether it is closed already, and what follows it.
    fn open(tail: &'a str) -> Option<(Self, bool, &'a str)> {
        let ends = |c: char| c.is_whitespace() || matches!(c, '>' | '/' | '=');
        let (name, mut rest) = tail.split_at(tail.find(ends)?);
        let mut element = Self {
            name,
            ..Self::default()
        };
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix("/>") {
                return Some((element, true, after));
            }
            if let Some(after) = rest.strip_prefix('>') {
                return (!name.is_empty()).then_some((element, false, after));
            }
            let (field, value) = rest.split_once('=')?;
            let value = value.trim_start();
            let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            let (value, after) = value[1..].split_once(quote)?;
            element.add(field.trim(), Value::String(value.to_owned()));
            rest = after;
        }
    }

    fn adopt(&mut self, child: Element<'_>) {
        let value = if child.members.is_empty() {
            Value::String(child.text.trim().to_owned())
        } else {
            Value::Array(vec![Value::Object(child.members)])
        };
        self.add(child.name, value);
    }

    fn add(&mut self, name: &str, value: Value) {
        // `<soap:Body>` is a body.
        let name = name.rsplit(':').next().unwrap_or(name);
        let Some(known) = self.members.get_mut(name) else {
            self.members.insert(name.to_owned(), value);
            return;
        };
        if !known.is_array() {
            *known = Value::Array(vec![known.take()]);
        }
        if let Value::Array(items) = known {
            match value {
                Value::Array(more) => items.extend(more),
                one => items.push(one),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(media: &str, body: &str) -> Option<Value> {
        document(Some(media), body)
    }

    #[test]
    fn old_formats_are_read_like_json() {
        let rows = json!({"rows": [{"id": 101, "name": "a"}, {"id": 102, "name": "b"}]});
        let text = rows.to_string();
        for media in ["text/html", "text/plain", "text/javascript", "text/xml"] {
            assert_eq!(read(media, &text).as_ref(), Some(&rows), "{media}");
        }
        assert_eq!(document(None, &text).as_ref(), Some(&rows));
        let literal = "{rows:[{id:101,name:'a'},{'id':102,\"name\":\"b\",}]}";
        assert_eq!(read("text/html", literal).as_ref(), Some(&rows));
        assert_eq!(read("application/json", literal), None);
        let padded = format!("/**/ jQuery.cb_1({text});\n");
        assert_eq!(read("text/javascript", &padded).as_ref(), Some(&rows));
        let wrapped = json!({"d": text}).to_string();
        assert_eq!(read("application/json", &wrapped).as_ref(), Some(&rows));
    }

    #[test]
    fn a_text_that_is_not_one_document_gives_nothing() {
        for text in [
            "{id: 101, id: 102}",
            "{id: 101 + 1}",
            "{id: load()}",
            "{id: 101} {id: 102}",
            "cb({id: 101}); cb({id: 102})",
            "cb(101)",
            "101|a",
            "<p>{\"id\": 101}</p>",
        ] {
            assert_eq!(read("text/html", text), None, "{text}");
        }
        assert_eq!(whole(&"[".repeat(100_000)), None);
        let xml = "<!DOCTYPE a [<!ENTITY id '101'>]><a><id>&id;</id></a>";
        assert_eq!(read("text/xml", xml), None);
        for xml in ["<a><b></a></b>", "<a/><b/>", "<a id=1/>", "x<a/>", "<a>"] {
            assert_eq!(read("text/xml", xml), None, "{xml}");
        }
        assert_eq!(read("text/xml", &"<a>".repeat(100_000)), None);
    }

    #[test]
    fn xml_names_its_rows_in_attributes_or_elements() {
        let attributes = "<?xml version='1.0'?><!-- x --><rows><row id=\"101\"><cell>a</cell>\
            <cell>b</cell></row></rows>";
        assert_eq!(
            read("text/xml; charset=utf-8", attributes),
            Some(json!({"rows": [{"row": [{"id": "101", "cell": ["a", "b"]}]}]}))
        );
        let elements = "<s:list><patient><id> 101 </id><note><![CDATA[<id>9</id>]]></note>\
            </patient><patient><id>102</id><note/></patient></s:list>";
        assert_eq!(
            read("application/xml", elements),
            Some(json!({"list": [{"patient": [
                {"id": "101", "note": "<id>9</id>"}, {"id": "102", "note": ""}]}]}))
        );
        assert_eq!(read("text/html", elements), None);
    }

    #[test]
    fn only_data_at_the_start_of_a_script_is_read() {
        let script = "<!-- hide\n // rows\n var patientId = '101', page = 2, form;\n\
            window.app.rows = [{id: 101, name: 'O\\'Hara'}]\n let ok = true; start(1);\n\
            var late = [{id: 901}];";
        assert_eq!(
            assigned(script),
            [
                ("patientId".to_owned(), json!("101")),
                ("page".to_owned(), json!(2)),
                ("rows".to_owned(), json!([{"id": 101, "name": "O'Hara"}])),
                ("ok".to_owned(), json!(true)),
            ]
        );
        // The pattern would make the text of a user look like the script.
        let pattern = r"var quote = /'/; var note = 'x; rows = [{id: 901}]; y = ';";
        assert_eq!(assigned(pattern), []);
        let note = r#"var note = "; rows = [{id: 901}]; //"; var id = 5 + 901;"#;
        let read = assigned(note);
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].0, "note");
        assert_eq!(
            assigned(r#" {"id": 101} "#),
            [(String::new(), json!({"id": 101}))]
        );
    }

    #[test]
    fn gbk_keeps_numbers_and_tells_names_apart() {
        // The second byte of the last character is a backslash.
        let body = b"{\"id\":101,\"name\":\"\xd5\xc5\xc8\xfd\x95\x5c\"}";
        let kind = Some("application/json; charset=GBK");
        let text = decode(kind, body).expect("text");
        let row = document(kind, &text).expect("row");
        assert_eq!(row["id"], 101);
        assert_eq!(row["name"].as_str().map(|n| n.chars().count()), Some(3));
        assert_ne!(chinese(b"\xd5\xc5"), chinese(b"\xd5\xc6"));
        assert_ne!(chinese(b"\x81\x30\x81\x30"), chinese(b"\x81\x30\x81\x31"));
        assert_eq!(decode(Some("text/html"), b"\xd5\xc5"), None);
        let page = b"<meta charset=\"gb2312\">\xd5\xc5<p>101";
        assert!(decode(Some("text/html"), page).is_some_and(|text| text.ends_with("<p>101")));
        assert_eq!(decode(None, b"\xef\xbb\xbf{}").as_deref(), Some("{}"));
    }
}
