//! Links that a login wrote into its own content, such as a comment. Seeing
//! them on a page later says nothing about what the origin would show.
use std::collections::HashSet;

use serde_json::Value;

use super::html::{address, link};
use super::{Action, Target, route_kind};
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::values::percent_decode;

/// Bounds the links read from one request and remembered by one session.
const WRITTEN: usize = 4096;
const PLANTED: usize = 4096;
/// Bounds one address: its length and the ways it may be shortened.
const ADDRESS: usize = 1024;
const SEGMENTS: usize = 16;

/// What precedes an address in common markup, even a relative one.
const MARKS: [&str; 7] = ["](", "[[", "]:", "href=", "action=", "-url=", "link:"];

/// Read an address as a browser would: `/a/./b/%39` is `a/b/9`.
fn segments(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in path.split('/') {
        match percent_decode(part, false).as_str() {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            part => out.push(part.to_owned()),
        }
    }
    out
}

/// Links that name no object, such as `/patients/new`, are nobody's evidence.
fn names_object(path: &[String], id: Option<&str>) -> bool {
    id.is_some()
        || path
            .iter()
            .any(|part| part.bytes().any(|b| b.is_ascii_digit()))
}

/// What following one link would do. The path may be only the end of the
/// whole address, because a login can write a relative one.
fn mark(key: &ContextKey, path: &[String], action: Option<Action>, id: Option<&str>) -> Digest16 {
    let action = action
        .filter(|a| *a != Action::View)
        .map_or("", Action::name);
    let id = id
        .filter(|id| !path.iter().any(|part| part == id))
        .unwrap_or_default();
    let path = path.join("/");
    key.mac(
        "business.planted",
        format!("{path}\0{action}\0{id}").as_bytes(),
    )
}

/// Every way a login could have written a link that a page of the origin
/// shows. `None` for one that no request can follow.
pub(super) fn marks(key: &ContextKey, document: &str, url: &str) -> Option<Vec<Digest16>> {
    let url = url.trim();
    if url.starts_with("//") || url.contains([':', '\\']) {
        return None;
    }
    let path = url.split(['?', '#']).next()?;
    let full = if path.starts_with('/') {
        path.to_owned()
    } else if path.is_empty() {
        document.to_owned()
    } else {
        format!("{}/{path}", document.rsplit_once('/')?.0)
    };
    let (action, id) = link(url).unwrap_or_default();
    let segments = segments(&full);
    let starts = segments.len().saturating_sub(SEGMENTS)..=segments.len();
    Some(
        starts
            .filter_map(|at| segments.get(at..))
            .filter(|tail| names_object(tail, id.as_deref()))
            .map(|tail| mark(key, tail, action, id.as_deref()))
            .collect(),
    )
}

pub(super) struct Written {
    mark: Digest16,
    // The requests a link or a form at this whole address would send.
    addresses: [Option<Digest16>; 2],
    // The object, if the address does not name it by itself.
    selected: Option<Target>,
}

/// Every text that a request submits, as its author typed it.
pub(super) fn read(key: &ContextKey, request: &RequestFacts<'_>) -> Vec<Written> {
    let mut found = Found {
        key,
        seen: HashSet::new(),
        links: Vec::new(),
    };
    for pair in request.query.unwrap_or_default().split('&') {
        let value = pair.split_once('=').map_or(pair, |(_, value)| value);
        found.text(&percent_decode(value, true));
    }
    if let Ok(document) = serde_json::from_slice::<Value>(request.body) {
        found.document(&document);
    } else {
        let body = String::from_utf8_lossy(request.body);
        found.text(&body);
        if body.contains('%') {
            for pair in body.split('&') {
                found.text(&percent_decode(pair, true));
            }
        }
    }
    found.links
}

struct Found<'a> {
    key: &'a ContextKey,
    seen: HashSet<Digest16>,
    links: Vec<Written>,
}

impl Found<'_> {
    fn document(&mut self, value: &Value) {
        match value {
            Value::Array(rows) => rows.iter().for_each(|row| self.document(row)),
            Value::Object(row) => row.values().for_each(|value| self.document(value)),
            Value::String(text) => self.text(text),
            _ => {}
        }
    }

    fn text(&mut self, text: &str) {
        let text = unescape(text).replace("\\/", "/");
        let ends =
            |c: char| c.is_whitespace() || c.is_control() || "\"'<>()[]{}|`,\\\u{fffd}".contains(c);
        for part in text.split(ends).filter(|part| part.contains('/')) {
            let part = part.trim_end_matches(['.', ';', '!', '。', '，', '；', '、']);
            let rest = part.split_once("//").map(|(_, rest)| rest);
            let local = rest.unwrap_or(part);
            if let Some(at) = local.find('/') {
                self.link(&local[at..]);
            }
            if rest.is_none() {
                // `href=patients/9` is relative, `x:/patients/9` is not.
                self.link(part.rsplit(['=', ':']).next().unwrap_or_default());
            }
        }
        let lower = text.to_ascii_lowercase();
        for before in MARKS {
            for (at, _) in lower.match_indices(before) {
                let rest = text.get(at + before.len()..).unwrap_or_default();
                let rest = rest.trim_start_matches([' ', '"', '\'', '<']);
                self.link(rest.split(ends).next().unwrap_or_default());
            }
        }
    }

    fn link(&mut self, url: &str) {
        // No address that can be evidence contains a colon.
        let url = url.split(':').next().unwrap_or_default();
        self.address(url);
        if let Some((path, _)) = url.split_once(['?', '#']) {
            self.address(path);
        }
    }

    fn address(&mut self, url: &str) {
        let numbered = |text: &str| text.bytes().any(|b| b.is_ascii_digit() || b == b'%');
        if url.len() > ADDRESS || !numbered(url) || self.links.len() >= WRITTEN {
            return;
        }
        let path = url.split(['?', '#']).next().unwrap_or_default();
        let (action, id) = link(url).unwrap_or_default();
        let read = segments(path);
        if !names_object(&read, id.as_deref()) {
            return;
        }
        let mark = mark(self.key, &read, action, id.as_deref());
        if !self.seen.insert(mark) {
            return;
        }
        let whole = path.starts_with('/') && numbered(path);
        self.links.push(Written {
            mark,
            addresses: ["GET", "POST"]
                .map(|method| whole.then(|| address(self.key, method, path)).flatten()),
            selected: id
                .filter(|_| !numbered(path) && matches!(action, None | Some(Action::View)))
                .map(|id| Target {
                    id: self.key.mac("value", id.as_bytes()),
                    kind: route_kind(self.key, path),
                }),
        });
    }
}

/// Resolve the character references that can spell an address.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        let (before, tail) = rest.split_at(at);
        out.push_str(before);
        let end = tail.bytes().take(12).position(|b| b == b';');
        let name = end.and_then(|end| tail.get(1..end)).unwrap_or_default();
        let number = name.strip_prefix('#').and_then(|n| {
            n.strip_prefix(['x', 'X'])
                .map_or_else(|| n.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
        });
        let found = match name {
            "amp" => Some('&'),
            "sol" => Some('/'),
            "period" => Some('.'),
            "quest" => Some('?'),
            "equals" => Some('='),
            "quot" => Some('"'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            _ => number.and_then(char::from_u32),
        };
        out.push(found.unwrap_or('&'));
        let used = found.and(end).map_or(1, |end| end + 1);
        rest = tail.get(used..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Default)]
pub(super) struct Planted {
    links: HashSet<Digest16>,
    // Past the bound no link is above suspicion.
    full: bool,
}

impl Planted {
    /// Remember the links that this session had not been offered before.
    pub(super) fn record(
        &mut self,
        written: &[Written],
        offered: impl Fn(Digest16) -> bool,
        known: impl Fn(Target) -> bool,
    ) {
        self.full |= written.len() >= WRITTEN;
        for link in written {
            if link.addresses.into_iter().flatten().any(&offered)
                || link.selected.is_some_and(&known)
            {
                continue;
            }
            self.full |= self.links.len() >= PLANTED && !self.links.contains(&link.mark);
            if !self.full {
                self.links.insert(link.mark);
            }
        }
    }

    /// Whether this login wrote a link that a page shows.
    pub(super) fn contains(&self, marks: &[Digest16]) -> bool {
        self.full || marks.iter().any(|mark| self.links.contains(mark))
    }
}
