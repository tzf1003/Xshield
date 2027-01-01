//! Links that a login wrote into its own content, such as a comment. Seeing
//! them on a page later says nothing about what the origin would show.
use std::collections::HashSet;

use serde_json::Value;

use super::authored::Shape;
use super::html::{address, document_name, link};
use super::origin::Linked;
use super::reads::{Beyond, tell};
use super::served::Sent;
use super::{Action, Target, route_kind};
use crate::assets::is_document;
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::values::percent_decode;
use xshield_core::context::SiteSpec;

/// Bounds the links read from one request and remembered by one session.
const WRITTEN: usize = 4096;
const PLANTED: usize = 4096;
/// Bounds one address: its length and the ways it may be shortened.
const ADDRESS: usize = 1024;
const SEGMENTS: usize = 16;

/// Bounds the places in one request where markup may hold an address.
const PLACES: usize = 8192;

/// Bounds the values of one request, the cookies read, and how often a page
/// may decode a value before it shows it.
const WORDS: usize = 1024;
const COOKIES: usize = 64;
const DECODED: usize = 3;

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

fn numbered(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_digit())
}

/// Links that name no object, such as `/patients/new`, are nobody's evidence.
fn names_object(path: &[String], id: Option<&str>) -> bool {
    id.is_some()
        || path.last().is_some_and(|name| is_document(name))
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
pub(super) fn marks(
    key: &ContextKey,
    site: &SiteSpec,
    document: &str,
    url: &str,
) -> Option<Vec<Digest16>> {
    // Browsers drop these characters inside an address.
    let url = url.replace(['\t', '\r', '\n'], "");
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
    let (action, id) = link(site.below_home(url)).unwrap_or_default();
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

/// A number that an input of a form holds.
pub(super) fn value_mark(key: &ContextKey, value: &str) -> Digest16 {
    key.mac("business.planted", format!("\0value\0{value}").as_bytes())
}

/// The links that one request submits.
#[derive(Default)]
pub(super) struct Links {
    found: Vec<Address>,
    /// Rows in its texts, each with its number.
    rows: Vec<(Digest16, Digest16)>,
    /// There were too many to read.
    pub full: bool,
    pub echo: Echo,
}

#[derive(Debug)]
pub(super) struct Address {
    mark: Digest16,
    // The requests a link or a form at this whole address would send.
    addresses: [Option<Digest16>; 2],
    // The file at that address.
    file: Option<Digest16>,
    // The object, if the address does not name it by itself.
    selected: Option<Target>,
    // What a link with parameters sends, and whether they only select.
    query: Option<(Option<Sent>, bool)>,
}

impl Address {
    /// Whether following it sends a request to this address.
    pub(super) fn leads_to(&self, at: Option<Digest16>) -> bool {
        at.is_some() && self.query.is_none() && self.addresses.contains(&at)
    }

    /// Whether this session was led there before it wrote this.
    pub(super) fn given(
        &self,
        offered: impl Fn(Digest16) -> bool,
        served: impl Fn(&Sent) -> bool,
        loaded: impl Fn(Digest16) -> bool,
        known: impl Fn(Target) -> bool,
    ) -> bool {
        // Seeing `/patient.do?id=103` is no reason for `?act=void&id=103`.
        let loose = self.query.as_ref().is_none_or(|(_, plain)| *plain);
        let exact = self.query.as_ref().and_then(|(sent, _)| sent.as_ref());
        exact.is_some_and(served)
            || self.file.is_some_and(loaded)
            || loose
                && (self.addresses.into_iter().flatten().any(offered)
                    || self.selected.is_some_and(known))
    }
}

/// What a request said that may come back in its answer.
#[derive(Debug, Default)]
pub(super) struct Echo {
    /// Values as they were sent, and as words.
    words: Vec<(Digest16, Digest16)>,
    /// Addresses in a header.
    links: Vec<Address>,
}

impl Echo {
    /// Forget the values that the origin itself put into a link or a form.
    pub(super) fn except(&mut self, own: impl Fn(Digest16) -> bool) {
        self.words.retain(|(value, _)| !own(*value));
    }

    /// Forget the addresses that need no such proof.
    pub(super) fn settle(&mut self, given: impl Fn(&Address) -> bool) {
        self.links.retain(|link| !given(link));
    }

    /// Whether a link only says what the request said.
    pub(super) fn made(&self, marks: &[Digest16], follows: &Beyond) -> bool {
        self.links.iter().any(|link| marks.contains(&link.mark))
            || follows.repeats(|tell| self.words.iter().any(|(_, word)| word == tell))
    }
}

/// Every text that a request submits, as its author typed it.
pub(super) fn read(key: &ContextKey, site: &SiteSpec, request: &RequestFacts<'_>) -> Links {
    let mut found = Found {
        key,
        site,
        hosts: site.hosts(),
        seen: HashSet::new(),
        places: 0,
        links: Links::default(),
    };
    for pair in request.query.unwrap_or_default().split('&') {
        found.value(pair.split_once('=').map_or(pair, |(_, value)| value));
    }
    if let Ok(document) = serde_json::from_slice::<Value>(request.body) {
        found.document(&document);
    } else {
        let body = String::from_utf8_lossy(request.body);
        found.text(&body);
        if super::html::is_form(request) {
            for pair in body.split('&') {
                found.value(pair.split_once('=').map_or(pair, |(_, value)| value));
            }
        } else if body.contains('%') {
            for pair in body.split('&') {
                found.text(&percent_decode(pair, true));
            }
        }
    }
    let mut links = std::mem::take(&mut found.links);
    // The way back to a page, and what a cookie remembers.
    found.seen.clear();
    for (name, value) in request.headers {
        if ["referer", "cookie"]
            .iter()
            .any(|own| name.eq_ignore_ascii_case(own))
        {
            for part in value.split(';').take(COOKIES) {
                let part = part.trim();
                found.value(
                    part.split_once('=')
                        .filter(|_| !part.contains('/'))
                        .map_or(part, |(_, value)| value),
                );
            }
        }
    }
    links.echo.links = found.links.found;
    links.rows = super::authored::read(key, site, request);
    links
}

impl Links {
    pub(super) fn marks(&self) -> impl Iterator<Item = Digest16> {
        let rows = self.rows.iter().map(|row| row.0);
        self.found.iter().map(|link| link.mark).chain(rows)
    }
}

struct Found<'a> {
    key: &'a ContextKey,
    site: &'a SiteSpec,
    hosts: &'a [String],
    seen: HashSet<Digest16>,
    places: usize,
    links: Links,
}

impl Found<'_> {
    /// One value as it was sent, and as a page may show it after reading it
    /// more than once.
    fn value(&mut self, value: &str) {
        let mut value = percent_decode(value, true);
        for _ in 0..DECODED {
            self.text(&value);
            self.word(&value);
            let next = percent_decode(&value, false);
            if next == value {
                return;
            }
            value = next;
        }
    }

    fn word(&mut self, value: &str) {
        if value.len() <= ADDRESS
            && let Some(word) = tell(self.key, value)
        {
            if self.links.echo.words.len() >= WORDS {
                self.links.full = true;
                return;
            }
            let own = self.key.mac("value", value.as_bytes());
            self.links.echo.words.push((own, word));
        }
    }

    fn document(&mut self, value: &Value) {
        match value {
            Value::Array(rows) => rows.iter().for_each(|row| self.document(row)),
            Value::Object(row) => row.values().for_each(|value| self.document(value)),
            Value::String(text) => {
                self.text(text);
                self.word(text);
            }
            _ => {}
        }
    }

    fn text(&mut self, text: &str) {
        let text = unescape(text).replace("\\/", "/");
        // `delete.do?id=103` leads somewhere as well.
        let relative = |part: &&str| {
            (part.split_once('?')).is_some_and(|(page, query)| {
                page.contains('.') && !page.contains(['=', '&']) && query.contains('=')
            })
        };
        for part in text
            .split(ends)
            .filter(|part| !part.contains('/'))
            .filter(relative)
        {
            self.link(part);
        }
        for part in text.split(ends).filter(|part| part.contains('/')) {
            self.plain(part.trim_end_matches(['.', ';', '!', '。', '，', '；', '、']));
        }
        self.names(&text);
        let lower = text.to_ascii_lowercase();
        for before in MARKS {
            for (at, _) in lower.match_indices(before) {
                let rest = text.get(at + before.len()..).unwrap_or_default();
                self.markup(before, rest);
            }
        }
        // A form of one's own would send any number.
        if lower.contains("<input") || lower.contains("<button") {
            self.inputs(&text, &lower);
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

    fn inputs(&mut self, text: &str, lower: &str) {
        for (at, _) in lower.match_indices("value") {
            let rest = prefix(text.get(at + 5..).unwrap_or_default()).trim_start();
            let Some(rest) = rest.strip_prefix('=') else {
                continue;
            };
            let value = rest.trim_start().trim_start_matches(['"', '\'']);
            let value = value.split(ends).next().unwrap_or_default();
            if !numbered(value) {
                continue;
            }
            self.places += 1;
            if self.places > PLACES {
                self.links.full = true;
                return;
            }
            self.push(Address {
                mark: value_mark(self.key, value),
                addresses: [None, None],
                file: None,
                selected: Some(Target::untyped(self.key.mac("value", value.as_bytes()))),
                query: None,
            });
        }
    }

    /// The bare name of a stored document, unless it is a file being uploaded.
    fn names(&mut self, text: &str) {
        let mut at = 0;
        for part in text.split_inclusive(|c| ends(c) || matches!(c, '&' | '=')) {
            let uploaded = text[..at].ends_with("filename=\"");
            at += part.len();
            let name = part.trim_end_matches(|c| ends(c) || matches!(c, '&' | '='));
            if let Some(mark) = document_name(self.key, name).filter(|_| !uploaded) {
                self.push(Address {
                    mark,
                    addresses: [Some(mark), None],
                    file: None,
                    selected: None,
                    query: None,
                });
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
            self.push(Address {
                mark,
                addresses: [None; 2],
                file: None,
                selected: None,
                query: None,
            });
        }
        // No address that can be evidence contains a colon.
        let url = short.split(':').next().unwrap_or_default();
        self.address(url);
        if let Some((path, _)) = url.split_once(['?', '#']) {
            self.address(path);
        }
    }

    fn address(&mut self, url: &str) {
        let numbered =
            |text: &str| is_document(text) || text.bytes().any(|b| b.is_ascii_digit() || b == b'%');
        if !numbered(url) || self.links.full {
            return;
        }
        let path = url.split(['?', '#']).next().unwrap_or_default();
        let (action, id) = link(self.site.below_home(url)).unwrap_or_default();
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
        self.push(Address {
            mark,
            addresses,
            file: crate::assets::address(self.key, path, None),
            selected,
            query: url.split_once('?').map(|(path, query)| {
                let query = query.split('#').next().unwrap_or_default();
                let plain = Beyond::link(self.key, self.site, "GET", url).plain();
                (Sent::link(self.key, path, query), plain)
            }),
        });
    }

    fn push(&mut self, link: Address) {
        if !self.seen.insert(link.mark) {
            return;
        }
        if self.links.found.len() >= WRITTEN {
            self.links.full = true;
            return;
        }
        self.links.found.push(link);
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
pub(super) fn unescape(text: &str) -> String {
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
    // What this login added to the table of the site.
    shared: usize,
}

impl Planted {
    /// Whether this login may still add to the table of the site.
    pub(super) fn share(&mut self, count: usize) -> bool {
        self.shared = self.shared.saturating_add(count);
        self.shared <= PLANTED
    }

    /// Remember the links that this session had not been offered before, and
    /// return them.
    pub(super) fn record(
        &mut self,
        written: &Links,
        given: impl Fn(&Address) -> bool,
        known: impl Fn(Digest16) -> bool,
    ) -> Vec<Digest16> {
        let mut marks = Vec::new();
        self.full |= written.full;
        let links = written.found.iter().filter(|link| !given(link));
        let rows = written.rows.iter().filter(|row| !known(row.1));
        for mark in links.map(|link| link.mark).chain(rows.map(|row| row.0)) {
            marks.push(mark);
            self.full |= self.links.len() >= PLANTED && !self.links.contains(&mark);
            if !self.full {
                self.links.insert(mark);
            }
        }
        marks
    }

    /// Whether this login wrote a link that a page shows.
    pub(super) fn contains(&self, marks: &[Digest16]) -> bool {
        self.full || marks.iter().any(|mark| self.links.contains(mark))
    }

    /// Whether this login wrote a link or a row that a page shows, perhaps in
    /// the very request.
    pub(super) fn wrote(&self, link: &Linked, echo: Option<&Echo>) -> bool {
        let held = link.marks.iter().any(|mark| self.links.contains(mark));
        // Past the bound rows still count.
        held || link.shape == Shape::Link
            && (self.full || echo.is_some_and(|echo| echo.made(&link.marks, &link.follows)))
    }
}
