//! Disambiguate operation words in a script or stylesheet name. No bypass:
//! the checked service must still decide this GET and inspect the full request.
use super::workflow::Link;
use super::{Reader, Tag, forms};
use crate::business::RequestEvidence;
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::trace::carries_credential;

#[derive(Debug, Copy, Clone)]
pub(in crate::business) struct Dependency {
    pub page: Digest16,
    pub link: Link,
}

fn file(key: &ContextKey, path: &str, query: Option<&str>, dest: &str) -> Option<Link> {
    let ext = match dest {
        "script" => ".js",
        "style" => ".css",
        _ => return None,
    };
    if !forms::path_ok(path) || !path.ends_with(ext) {
        return None;
    }
    let mut input = path.as_bytes().to_vec();
    if let Some(query) = query {
        let version = query.strip_prefix("v=")?;
        if version.is_empty()
            || version.len() > 64
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return None;
        }
        input.push(b'?');
        input.extend_from_slice(query.as_bytes());
    }
    Some(Link::Dependency(key.mac("business.dependency", &input)))
}

pub(super) fn linked(reader: &Reader<'_>, tag: &Tag<'_>) -> Option<Link> {
    if tag.get("crossorigin").is_some() {
        return None;
    }
    let (url, dest) = match tag.name.as_str() {
        "script"
            if matches!(
                tag.get("type"),
                None | Some("" | "text/javascript" | "application/javascript")
            ) =>
        {
            (tag.get("src")?, "script")
        }
        "link"
            if tag.get("rel") == Some("stylesheet")
                && matches!(tag.get("type"), None | Some("" | "text/css")) =>
        {
            (tag.get("href")?, "style")
        }
        _ => return None,
    };
    if reader.sensitive(url) {
        return None;
    }
    let (path, query) = url
        .split_once('?')
        .map_or((url, None), |(p, q)| (p, Some(q)));
    file(reader.key, path, query, dest)
}

// Keep the complete query in the digest. A bare cache stamp and v=... are
// distinct, and neither can become a query-free static exception.
pub(crate) fn style_digest(key: &ContextKey, path: &str, query: &str) -> Option<Digest16> {
    let version = query.strip_prefix("v=").unwrap_or(query);
    if version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || !forms::path_ok(path)
        || path
            .rsplit_once('.')
            .is_none_or(|(_, ext)| !ext.eq_ignore_ascii_case("css"))
    {
        return None;
    }
    Some(key.mac("visitor.style", format!("{path}?{query}").as_bytes()))
}

/// Keep the original order and a separate bound. Optional closing tags in
/// the body do not invalidate a complete head or relax the native form parser.
#[derive(Default, PartialEq, Eq)]
enum Position {
    #[default]
    Start,
    Html,
    Head,
    Title,
    Body,
}

#[derive(Default)]
pub(super) struct Styles {
    position: Position,
    files: Vec<Digest16>,
}

impl Styles {
    pub(super) fn end(&mut self, name: &str) -> bool {
        self.position = match self.position {
            Position::Title if name.eq_ignore_ascii_case("title") => Position::Head,
            Position::Head if name.eq_ignore_ascii_case("head") => Position::Body,
            Position::Body if !name.eq_ignore_ascii_case("head") => Position::Body,
            _ => return false,
        };
        true
    }

    pub(super) fn tag(&mut self, reader: &Reader<'_>, tag: &Tag<'_>) -> bool {
        match (&self.position, tag.name.as_str()) {
            (_, "base") | (Position::Body, "head") => return false,
            (Position::Start, "html") => self.position = Position::Html,
            (Position::Start | Position::Html, "head") => self.position = Position::Head,
            (Position::Head, "title") => self.position = Position::Title,
            (Position::Head, "meta" | "script" | "style") | (Position::Body, _) => {}
            (Position::Head, "link") => {
                if self.files.len() < 64
                    && let Some(file) = visitor_style(reader, tag)
                    && !self.files.contains(&file)
                {
                    self.files.push(file);
                }
            }
            _ => return false,
        }
        true
    }

    pub(super) fn finish(self, reader: &mut Reader<'_>) {
        if self.position == Position::Body {
            reader.record_styles(self.files);
        }
    }
}

fn visitor_style(reader: &Reader<'_>, tag: &Tag<'_>) -> Option<Digest16> {
    if !tag
        .get("rel")?
        .trim_ascii()
        .eq_ignore_ascii_case("stylesheet")
        || ["crossorigin", "disabled", "onload", "as"]
            .iter()
            .any(|k| tag.get(k).is_some())
        || tag.get("type").is_some_and(|v| {
            !(v.trim_ascii().is_empty() || v.trim_ascii().eq_ignore_ascii_case("text/css"))
        })
        || tag.get("media").is_some_and(|v| {
            !["", "all", "screen"]
                .iter()
                .any(|m| v.trim_ascii().eq_ignore_ascii_case(m))
        })
    {
        return None;
    }
    let url = tag.get("href")?;
    let (path, query) = url.split_once('?')?;
    if reader.sensitive(url) {
        return None;
    }
    style_digest(reader.key, path, query)
}

pub(super) fn single<'a>(req: &'a RequestFacts<'_>, name: &str) -> Option<&'a str> {
    let mut matching = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let value = matching.next()?.1.as_str();
    matching.next().is_none().then_some(value)
}

impl RequestEvidence<'_> {
    // Called only for an inspected, authenticated, non-entry business read.
    pub(crate) fn check_dependency(&mut self, req: &RequestFacts<'_>) {
        if req.method == "GET"
            && req.body.is_empty()
            && !req.body_over_limit
            && req.method_overrides.is_empty()
            && !self.input.incomplete
            && !self.background
            && !self.prefetch
            && self.report.is_none()
            && self.targets.is_empty()
            && self.candidate.is_none()
            && matches!(self.input.action.as_str(), "edit" | "view" | "list")
            && req
                .route
                .is_none_or(|r| r.entry_path() == Some(req.path) && r.api().is_none())
        {
            self.dependency = Dependency::read(self.key, req);
        }
    }
}

impl Dependency {
    fn read(key: &ContextKey, req: &RequestFacts<'_>) -> Option<Self> {
        if single(req, "sec-fetch-site")? != "same-origin"
            || single(req, "sec-fetch-mode")? != "no-cors"
        {
            return None;
        }
        let link = file(key, req.path, req.query, single(req, "sec-fetch-dest")?)?;
        let path = referring_path(req)?;
        Some(Self {
            page: key.mac("business.document", path.as_bytes()),
            link,
        })
    }
}

pub(super) fn referring_path<'a>(req: &'a RequestFacts<'_>) -> Option<&'a str> {
    let raw = single(req, "referer")?;
    let origin = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let host = single(req, "host")?;
    let path = origin.strip_prefix(host)?;
    if host.is_empty()
        || host.contains(['/', '@', '?', '#'])
        || !forms::path_ok(path)
        || carries_credential(raw, req.credential)
        || carries_credential(req.path, req.credential)
        || req
            .query
            .is_some_and(|q| carries_credential(q, req.credential))
    {
        return None;
    }
    Some(path)
}
