//! Applications that keep the address of the operation in a parameter:
//! `index.php?s=/patient/delete/id/901`, `?q=node/901/delete`,
//! `main.jsp?page=/patient/delete.do?id=901` and `/patient?901/delete`.
//!
//! Whatever a server may still read as an address is brought into one form
//! first. What only might be one is marked as such.
use super::{dated, identifier, leaf, plain_digits, words};
use crate::business::{id_field, kind_words, operation};
use crate::values::percent_decode;

/// Words in a name that say where to go afterwards.
const AFTERWARDS: [&str; 13] = [
    "back", "callback", "continue", "from", "goto", "next", "origin", "redirect", "refer",
    "referer", "referrer", "return", "success",
];
/// Names that hold a folder or a file. `?path=/reports/2024/` opens no record.
const FILES: [&str; 13] = [
    "path", "file", "filename", "filepath", "dir", "folder", "prefix", "src", "ref", "branch",
    "base", "head", "key",
];
/// The first part of a media type, as in `image/svg+xml`.
const MEDIA: [&str; 7] = [
    "application",
    "audio",
    "font",
    "image",
    "multipart",
    "text",
    "video",
];
/// How often a value may be encoded, and how deep addresses may be nested.
const DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::business) enum Sure {
    /// It is an address of this application.
    Yes,
    /// It may be one: the kind of its record tells.
    Perhaps,
    /// It may be where the browser goes next.
    Afterwards,
}

#[derive(Debug, Clone)]
pub(in crate::business) struct Address {
    /// The parameter, empty for one without a name.
    pub at: String,
    pub path: String,
    pub query: String,
    pub sure: Sure,
}

impl Address {
    /// The same path as a server would split it, without what only encloses it.
    pub(in crate::business) fn parts(&self) -> impl Iterator<Item = &str> {
        self.path.split('/').filter(|part| !part.is_empty())
    }

    /// What its parameters say, by their names.
    pub(in crate::business) fn parameters(&self) -> impl Iterator<Item = (&str, &str)> {
        let pairs = self
            .query
            .split('&')
            .filter_map(|pair| pair.split_once('='));
        pairs.map(|(name, value)| (leaf(name), value))
    }

    fn numbered(&self) -> bool {
        self.parts().any(number) || self.parameters().any(|(_, value)| number(value))
    }

    /// Whether one of its words does more than show something.
    pub(in crate::business) fn commands(&self) -> bool {
        self.sure != Sure::Afterwards && self.harms()
    }

    pub(in crate::business) fn harms(&self) -> bool {
        self.parts().any(|part| {
            let word = part.split('.').next().unwrap_or_default();
            words::commands(word)
        })
    }
}

/// The addresses that the parameters of a request or a link hold.
pub(in crate::business) fn addresses(query: &str) -> Vec<Address> {
    query.split('&').filter_map(address).collect()
}

/// The same with the addresses inside them, the outer one first.
pub(in crate::business) fn nested(query: &str) -> Vec<Address> {
    let mut found = addresses(query);
    let mut level = found.clone();
    for _ in 1..DEPTH {
        level = level.iter().flat_map(|own| addresses(&own.query)).collect();
        found.extend(level.iter().cloned());
    }
    found
}

fn address(pair: &str) -> Option<Address> {
    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
    let (name, value) = (percent_decode(name, true), percent_decode(value, true));
    // `/patient?delete/901=` and `/patient?901`
    if value.is_empty() {
        return read("", &name);
    }
    read(&name, &value)
}

/// The address in the value of a field called `name`.
pub(in crate::business) fn read(name: &str, value: &str) -> Option<Address> {
    let text = plain(value);
    let text = after_host(&text);
    let text = text.split('#').next().unwrap_or_default();
    // `/view.do;id=901` carries its parameters in the path.
    let (path, query) = text.split_once(['?', ';']).unwrap_or((text, ""));
    let field = leaf(name).to_ascii_lowercase();
    let asks = query.contains('=') || !path.is_empty() && query.contains('/');
    let whole = asks || path.starts_with('/') || page(path);
    // No sentence is an address, and neither is a JSON or a GraphQL document.
    let odd = |c: char| c.is_whitespace() || !whole && "\"'{}()$".contains(c);
    if text.len() > 2048 || text.contains(odd) || dated(path) {
        return None;
    }
    let mut parts: Vec<&str> = path
        .split('/')
        .map(bare)
        .filter(|p| !p.is_empty())
        .collect();
    let first = parts.first()?.to_ascii_lowercase();
    // `901/delete`, and no Base64.
    let digits = first.bytes().all(|b| b.is_ascii_digit());
    if !whole && parts.len() > 1 && !digits && (number(&first) || !words::readable(parts[0])) {
        return None;
    }
    let mut sure = if MEDIA.contains(&first.as_str()) && !whole {
        return None;
    } else if whole || parts.len() > 1 {
        Sure::Yes
    } else if name.is_empty() && identifier(path) && path.bytes().all(|b| b.is_ascii_digit()) {
        if timestamp(path) {
            return None;
        }
        Sure::Yes
    } else {
        // `patient-delete-id-901`, `patient.view.901`, `patient:view:901`
        parts = path
            .split(['-', '.', ':', ','])
            .filter(|p| !p.is_empty())
            .collect();
        // `?patientId=patient-7` is the code of a record, and the code is checked as
        // it stands. Nothing in it says what to do with a record.
        let tells = |part: &&str| operation(part).is_some() || words::commands(part);
        if id_field(leaf(name)) && !parts.iter().any(tells) {
            return None;
        }
        Sure::Perhaps
    };
    if parts.is_empty() || sure == Sure::Perhaps && (parts.len() < 2 || number(parts[0])) {
        return None;
    }
    if kind_words(&field)
        .iter()
        .any(|word| AFTERWARDS.contains(&word.as_str()))
    {
        sure = Sure::Afterwards;
    } else if FILES.contains(&field.as_str()) && !asks {
        // `/reports/2024/05`
        let year = |part: &&str| {
            part.len() == 4 && (part.starts_with("19") || part.starts_with("20")) && number(part)
        };
        if parts.iter().any(year) && !parts.iter().any(|part| words::commands(part)) {
            return None;
        }
        sure = Sure::Perhaps;
    }
    if sure == Sure::Perhaps && parts.iter().any(|part| operation(part).is_some()) {
        sure = Sure::Yes;
    }
    let found = Address {
        at: name.to_owned(),
        path: parts.join("/"),
        query: query.replace(';', "&"),
        sure,
    };
    (found.numbered() || found.commands() || !addresses(&found.query).is_empty()).then_some(found)
}

/// What is left when every server on the way has decoded it.
fn plain(value: &str) -> String {
    let mut text = value.to_owned();
    for _ in 0..DEPTH {
        let next = percent_decode(&text, false);
        if next == text {
            break;
        }
        text = next;
    }
    let text = text.replace(['\\', '|'], "/");
    // `/patient/view/id/ 901`
    let text = tight(&text);
    let text: String = text
        .split_inclusive(|c: char| !c.is_alphanumeric())
        .map(|word| plain_digits(word).into_owned())
        .collect();
    bare(&text).to_owned()
}

/// Without the spaces beside a separator.
fn tight(text: &str) -> String {
    let separates = |c: char| "/?&=;".contains(c);
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if separates(c) {
            out.truncate(out.trim_end().len());
        } else if c.is_whitespace() && out.ends_with(separates) {
            continue;
        }
        out.push(c);
    }
    out
}

fn bare(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c.is_control() || "\"'`(){}[]<>".contains(c))
}

/// `http://host/patient/901` may well be a page of this site.
fn after_host(text: &str) -> &str {
    let host = |rest: &str| rest.find(['/', '?']).unwrap_or(rest.len());
    match text.split_once("://") {
        Some((scheme, rest)) if scheme.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            rest.get(host(rest)..).unwrap_or_default()
        }
        _ => text,
    }
}

/// `view.do`, a page beside the one that includes it.
fn page(path: &str) -> bool {
    const SUFFIXES: [&str; 12] = [
        "do", "action", "jsp", "jspx", "jspa", "php", "asp", "aspx", "ashx", "cgi", "htm", "html",
    ];
    path.rsplit_once('.').is_some_and(|(name, suffix)| {
        !name.is_empty() && SUFFIXES.contains(&suffix.to_ascii_lowercase().as_str())
    })
}

fn number(part: &str) -> bool {
    part.bytes().any(|b| b.is_ascii_digit())
}

/// `/app.js?1700000000` keeps a browser from using its copy.
fn timestamp(text: &str) -> bool {
    matches!(text.len(), 10 | 13) && text.starts_with('1')
}

/// The address that a link leads to inside the application.
pub(in crate::business) fn unfold(query: &str) -> Option<(String, String)> {
    let own = |found: &Address| found.sure == Sure::Yes && found.numbered();
    let inner = nested(query).into_iter().rfind(own)?;
    let rest = query.split('&').filter(|pair| address(pair).is_none());
    let query = std::iter::once(inner.query.as_str())
        .filter(|own| !own.is_empty())
        .chain(rest)
        .collect::<Vec<_>>()
        .join("&");
    Some((inner.path, query))
}

/// Every number that the address in this parameter names.
pub(in crate::business) fn named(pair: &str) -> Vec<String> {
    let mut found = Vec::new();
    for own in nested(pair) {
        let values = own.parameters().map(|(_, value)| value);
        let values = own.parts().chain(values).flat_map(|part| part.split(','));
        found.extend(
            values
                .filter(|part| number(part))
                .map(stem)
                .map(str::to_owned),
        );
    }
    found
}

/// `901` for `901.html`, and for `901` in quotes.
pub(in crate::business) fn stem(part: &str) -> &str {
    let part = bare(part);
    match part.split_once('.') {
        Some((own, rest)) if number(own) && !number(rest) && !rest.is_empty() => own,
        _ => part,
    }
}
