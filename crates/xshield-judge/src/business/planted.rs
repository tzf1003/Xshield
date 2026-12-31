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

/// Bounds the places in one request where markup may hold an address.
const PLACES: usize = 8192;

/// What precedes an address in common markup, even a relative one.
const MARKS: [&str; 4] = ["](", "[[", "]:", "link:"];

/// Whether markup goes on like this after an address without a slash. In
/// `[note]: 5 beds` the number is part of the text.
fn closes(before: &str, after: &str) -> bool {
    let next = after.trim_start_matches([' ', '\t']);
    match before {
        "[[" => next.starts_with(['|', ']']),
        // `[1]: 999 "Title"`
        "]:" => {
            let next = next.trim_start_matches(['>', ' ', '\t']);
            next.is_empty() || next.starts_with(['\r', '\n', '"', '\'', '('])
        }
        "link:" => next.starts_with('['),
        _ => true,
    }
}
const ATTRIBUTES: [&str; 3] = ["href", "action", "-url"];

fn ends(c: char) -> bool {
    c.is_whitespace() || c.is_control() || "\"'<>()[]{}|`,\\\u{fffd}".contains(c)
}

/// Whether a login wrote a complete path, or one that a browser resolves
/// against the page that shows it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Whole,
    Tail,
    /// A complete path whose query was too long to read.
    Cut,
}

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

/// What following one link would do.
fn mark(
    key: &ContextKey,
    reach: Reach,
    path: &[String],
    action: Option<Action>,
    id: Option<&str>,
) -> Digest16 {
    let action = action
        .filter(|a| *a != Action::View)
        .map_or("", Action::name);
    let id = id
        .filter(|id| !path.iter().any(|part| part == id))
        .unwrap_or_default();
    let start = match reach {
        Reach::Whole => "/",
        Reach::Tail => "",
        Reach::Cut => "?",
    };
    let path = path.join("/");
    key.mac(
        "business.planted",
        format!("{start}{path}\0{action}\0{id}").as_bytes(),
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
    let tails = starts
        .filter_map(|at| segments.get(at..))
        .map(|tail| (Reach::Tail, tail));
    Some(
        std::iter::once((Reach::Whole, segments.as_slice()))
            .chain(tails)
            .filter(|(_, path)| names_object(path, id.as_deref()))
            .map(|(reach, path)| mark(key, reach, path, action, id.as_deref()))
            .chain([mark(key, Reach::Cut, &segments, None, None)])
            .collect(),
    )
}

/// The links that one request submits.
#[derive(Default)]
pub(super) struct Links {
    found: Vec<Written>,
    /// There were too many to read.
    full: bool,
}

struct Written {
    mark: Digest16,
    // The requests a link or a form at this whole address would send.
    addresses: [Option<Digest16>; 2],
    // The object, if the address does not name it by itself.
    selected: Option<Target>,
}

/// Every text that a request submits, as its author typed it.
pub(super) fn read(key: &ContextKey, hosts: &[String], request: &RequestFacts<'_>) -> Links {
    let mut found = Found {
        key,
        hosts,
        seen: HashSet::new(),
        places: 0,
        links: Links::default(),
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
    hosts: &'a [String],
    seen: HashSet<Digest16>,
    places: usize,
    links: Links,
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
        for part in text.split(ends).filter(|part| part.contains('/')) {
            self.plain(part.trim_end_matches(['.', ';', '!', '。', '，', '；', '、']));
        }
        let lower = text.to_ascii_lowercase();
        for before in MARKS {
            for (at, _) in lower.match_indices(before) {
                let rest = text.get(at + before.len()..).unwrap_or_default();
                self.markup(before, rest);
            }
        }
        for before in ATTRIBUTES {
            for (at, _) in lower.match_indices(before) {
                let rest = text.get(at + before.len()..).unwrap_or_default();
                if let Some(rest) = prefix(rest).trim_start().strip_prefix('=') {
                    self.markup(before, rest);
                }
            }
        }
    }

    /// An address in running text.
    fn plain(&mut self, part: &str) {
        if let Some((_, rest)) = part.split_once("//") {
            // A link to another site leads to no record of this one.
            if let Some(at) = rest.find('/')
                && let Some(host) = rest[..at].rsplit('@').next()
                && let Some(host) = host.split(':').next()
                && let host = host.trim_end_matches('.')
                && self.hosts.iter().any(|own| own.eq_ignore_ascii_case(host))
            {
                self.link(&rest[at..]);
            }
            return;
        }
        // `x=/patients/9` holds a whole path, `patients/9` and `3/5` do not.
        let word = |c: char| c.is_ascii_alphanumeric() || "/._-%~".contains(c);
        let whole = part
            .match_indices('/')
            .find(|(at, _)| !part[..*at].ends_with(word));
        if let Some((at, _)) = whole {
            self.link(&part[at..]);
        }
        let part = part.rsplit(['=', ':']).next().unwrap_or_default();
        // A fraction or a date is no address.
        let folder = part.rsplit_once('/').map_or("", |(folder, _)| folder);
        if part.starts_with('.') || folder.contains(char::is_alphabetic) {
            self.link(part);
        }
    }

    /// An address where markup expects one, even without a slash.
    fn markup(&mut self, before: &str, rest: &str) {
        self.places += 1;
        if self.places > PLACES {
            self.links.full = true;
            return;
        }
        let rest = prefix(rest).trim_start_matches(|c: char| c.is_whitespace() || c == '<');
        let quoted = ['"', '\'']
            .into_iter()
            .find_map(|quote| rest.strip_prefix(quote)?.split(quote).next());
        if let Some(url) = quoted {
            // Browsers drop these characters inside an address.
            let url = url.replace(['\t', '\r', '\n'], "");
            self.link(url.trim());
        } else {
            let url = rest.split(ends).next().unwrap_or_default();
            if url.contains('/') || closes(before, &rest[url.len()..]) {
                self.link(url);
            }
        }
    }

    fn link(&mut self, url: &str) {
        let short = prefix(url);
        // The query decides what a link does. Without its end, the path counts
        // for whatever the query says.
        if short.len() < url.len()
            && let Some((path, _)) = short.split_once('?')
            && path.starts_with('/')
        {
            let mark = mark(self.key, Reach::Cut, &segments(path), None, None);
            self.push(mark, [None; 2], None);
        }
        // No address that can be evidence contains a colon.
        let url = short.split(':').next().unwrap_or_default();
        self.address(url);
        if let Some((path, _)) = url.split_once(['?', '#']) {
            self.address(path);
        }
    }

    fn address(&mut self, url: &str) {
        let numbered = |text: &str| text.bytes().any(|b| b.is_ascii_digit() || b == b'%');
        if !numbered(url) || self.links.full {
            return;
        }
        let path = url.split(['?', '#']).next().unwrap_or_default();
        let (action, id) = link(url).unwrap_or_default();
        let read = segments(path);
        if !names_object(&read, id.as_deref()) {
            return;
        }
        let reach = if path.starts_with('/') {
            Reach::Whole
        } else {
            Reach::Tail
        };
        let mark = mark(self.key, reach, &read, action, id.as_deref());
        let whole = reach == Reach::Whole && numbered(path);
        let addresses =
            ["GET", "POST"].map(|method| whole.then(|| address(self.key, method, path)).flatten());
        let selected = id
            .filter(|_| !numbered(path) && matches!(action, None | Some(Action::View)))
            .map(|id| Target {
                id: self.key.mac("value", id.as_bytes()),
                kind: route_kind(self.key, path),
            });
        self.push(mark, addresses, selected);
    }

    fn push(&mut self, mark: Digest16, addresses: [Option<Digest16>; 2], selected: Option<Target>) {
        if !self.seen.insert(mark) {
            return;
        }
        if self.links.found.len() >= WRITTEN {
            self.links.full = true;
            return;
        }
        self.links.found.push(Written {
            mark,
            addresses,
            selected,
        });
    }
}

/// As much of a text as one address may fill.
fn prefix(text: &str) -> &str {
    let end = (0..=ADDRESS.min(text.len()))
        .rev()
        .find(|end| text.is_char_boundary(*end));
    text.get(..end.unwrap_or_default()).unwrap_or_default()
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
        if let Some((c, used)) = numeric(tail) {
            // Browsers drop a tab or a line break inside an address.
            out.extend(Some(c).filter(|c| !matches!(c, '\t' | '\r' | '\n')));
            rest = tail.get(used..).unwrap_or_default();
            continue;
        }
        let found = match name {
            "amp" => Some('&'),
            "sol" => Some('/'),
            "period" => Some('.'),
            "quest" => Some('?'),
            "equals" => Some('='),
            "quot" => Some('"'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            _ => None,
        };
        out.push(found.unwrap_or('&'));
        let used = found.and(end).map_or(1, |end| end + 1);
        rest = tail.get(used..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// `&#47;`, `&#x2f;`, and both without the semicolon.
fn numeric(text: &str) -> Option<(char, usize)> {
    let digits = text.strip_prefix("&#")?;
    let (digits, radix) = digits
        .strip_prefix(['x', 'X'])
        .map_or((digits, 10), |hex| (hex, 16));
    let length = digits
        .bytes()
        .take(12)
        .take_while(|b| char::from(*b).is_digit(radix))
        .count();
    let c = char::from_u32(u32::from_str_radix(digits.get(..length)?, radix).ok()?)?;
    let end = text.len() - digits.len() + length;
    Some((
        c,
        end + usize::from(text.as_bytes().get(end) == Some(&b';')),
    ))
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
        written: &Links,
        offered: impl Fn(Digest16) -> bool,
        known: impl Fn(Target) -> bool,
    ) {
        self.full |= written.full;
        for link in &written.found {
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
