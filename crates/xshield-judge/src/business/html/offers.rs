//! Complete same-site addresses that a page offers through its own links,
//! forms and buttons. A request for exactly such an address needs no guess
//! about which path segment names the object or what its last word means.
use std::borrow::Cow;

use super::super::reads::Beyond;
use super::super::served::{self, Served};
use super::super::{Target, kind, names, planted};
use super::{Reader, Tag, forms, id_field, navigation};
use crate::assets::is_document;
use crate::context::{ContextKey, Digest16};

const OFFERS: usize = 512;
const FIELDS: usize = 128;
const SEGMENTS: usize = 16;
/// Bounds what the links and forms of one page send.
const SERVED: usize = 16_384;

#[derive(Debug, Clone)]
pub(in crate::business) struct Segment {
    pub id: Digest16,
    /// The request that fetched the page already sent this value.
    pub echoed: bool,
    pub numbered: bool,
}

pub(in crate::business) struct Offer {
    pub address: Digest16,
    /// Whether at least one enabled control leads there.
    pub open: bool,
    /// The names a form submits. `None` if the page does not list them.
    pub fields: Option<Vec<Digest16>>,
    /// Whether the form names an object in an input of its own.
    pub named: bool,
    pub segments: Vec<Segment>,
    /// Whether a JSON reply listed rows there.
    pub list: bool,
    /// The record or page that its last word names.
    pub name: Option<Digest16>,
    /// How this login could have written the address itself.
    pub marks: Vec<Digest16>,
    pub follows: Beyond,
    /// Links with parameters and forms that lead there.
    pub served: Vec<Served>,
}

/// Write a path as a browser sends it: `/uploads/张三.pdf` is percent-encoded.
fn encoded(path: &str) -> Cow<'_, str> {
    if path.bytes().all(|b| b.is_ascii_graphic()) {
        return Cow::Borrowed(path);
    }
    let write = |b: u8| {
        if b.is_ascii_graphic() {
            char::from(b).to_string()
        } else {
            format!("%{b:02X}")
        }
    };
    Cow::Owned(path.bytes().map(write).collect())
}

/// The key of a stored document whose folder the origin did not give.
pub(in crate::business) fn document_name(key: &ContextKey, name: &str) -> Option<Digest16> {
    is_document(name).then(|| key.mac("business.document-name", name.as_bytes()))
}

/// Stored documents that a JSON reply names by address or by name only.
pub(in crate::business) fn documents(reader: &Reader<'_>, url: &str) -> Vec<Offer> {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let name = super::percent_decode(path.rsplit('/').next().unwrap_or_default(), false);
    let Some(tail) = document_name(reader.key, &name).filter(|_| !reader.sensitive(url)) else {
        return Vec::new();
    };
    let mut offers = Offers::default();
    if path.starts_with('/') && !path.starts_with("//") {
        // The exact file. A signature in its query changes nothing else.
        let fields = (path == url).then(Vec::new);
        offers.offer(reader, "GET", path, true, fields, false);
    } else if !url.contains("//") {
        offers.found.push(Offer {
            address: tail,
            open: true,
            fields: None,
            named: false,
            list: false,
            name: None,
            segments: vec![segment(reader, &name)],
            marks: planted::marks(reader.key, reader.site, "/", path)
                .unwrap_or_default()
                .into_iter()
                .chain([tail])
                .collect(),
            follows: Beyond::default(),
            served: Vec::new(),
        });
    }
    offers.finish().0
}

/// The key of a request address. `None` for one that a page cannot offer.
pub(in crate::business) fn address(key: &ContextKey, method: &str, path: &str) -> Option<Digest16> {
    let method = match method {
        "GET" | "HEAD" => "GET",
        "POST" => "POST",
        _ => return None,
    };
    let path = encoded(path);
    let path = path.strip_prefix('/')?;
    let plain = path.len() <= 1024
        && !path.split('/').any(|s| matches!(s, "." | ".."))
        && !path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\&<>\"'".contains(&b));
    // Links to such documents have their own, stricter rules.
    let nested = method == "GET" && navigation::document_template(&format!("/{path}")).is_some();
    (plain && !nested).then(|| key.mac("business.offer", format!("{method}\0{path}").as_bytes()))
}

/// The path a relative or site-local reference leads to.
pub(in crate::business) fn resolve(document: &str, url: &str) -> Option<String> {
    let url = url.trim().split(['?', '#']).next().unwrap_or_default();
    if url.contains([':', '\\']) || url.starts_with("//") {
        return None;
    }
    if url.is_empty() {
        return Some(document.to_owned());
    }
    if url.starts_with('/') {
        return Some(url.to_owned());
    }
    let (folder, _) = document.rsplit_once('/')?;
    Some(format!(
        "{folder}/{}",
        url.strip_prefix("./").unwrap_or(url)
    ))
}

/// A file that a page or a JSON reply names.
pub(in crate::business) fn file(reader: &Reader<'_>, document: &str, url: &str) -> Option<Offer> {
    let (path, query) = crate::assets::resolve(document, url)?;
    let address = crate::assets::address(reader.key, &path, query.as_deref())?;
    if reader.sensitive(&path) {
        return None;
    }
    // `/photos/9.png` for a request that sent `9` or the whole address.
    let words = (reader.site.below_home(&path).split('/'))
        .chain(path.rsplit(['/', '.']).nth(1))
        .chain([path.as_str(), url])
        .chain(query.iter().flat_map(|query| query.split(['=', '&'])));
    let segments = words
        .filter(|word| !word.is_empty())
        .map(|word| segment(reader, word))
        .collect();
    Some(Offer {
        address,
        open: true,
        fields: None,
        named: false,
        list: false,
        name: None,
        segments,
        // Compared when the file is requested, see `FileAddress`.
        marks: Vec::new(),
        follows: Beyond::default(),
        served: Vec::new(),
    })
}

fn segment(reader: &Reader<'_>, word: &str) -> Segment {
    let id = reader.key.mac("value", word.as_bytes());
    Segment {
        id,
        echoed: reader.echoed(&id),
        numbered: is_document(word) || word.bytes().any(|b| b.is_ascii_digit()),
    }
}

/// The address a JSON reply tells the page to open next.
pub(in crate::business) fn redirected(reader: &Reader<'_>, url: &str) -> Vec<Offer> {
    let mut offers = Offers::default();
    if url.starts_with('/')
        && let Some(path) = resolve("/", url)
    {
        offers.offer(reader, "GET", &path, true, Some(Vec::new()), false);
    }
    offers.finish().0
}

impl Served {
    fn query(&mut self, reader: &Reader<'_>, query: &str, required: bool) {
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = super::percent_decode(name, true);
            let value = super::percent_decode(value, true);
            self.value(reader, &name, &value);
            for id in super::routed::named(pair) {
                let own = served::pair(reader.key, &name, &value);
                let id = reader.key.mac("value", id.as_bytes());
                self.inside.push((own, id));
            }
            if required {
                self.required.push(served::name(reader.key, &name));
            }
        }
    }

    /// A value that the origin wrote down.
    fn value(&mut self, reader: &Reader<'_>, name: &str, value: &str) {
        self.fixed.push(served::pair(reader.key, name, value));
        self.follows.value(reader.key, name, value);
        if value.bytes().any(|b| b.is_ascii_digit()) {
            self.segments.push(segment(reader, value));
            self.marks.push(planted::value_mark(reader.key, value));
        }
    }
}

struct Form {
    post: bool,
    path: Option<String>,
    disabled: bool,
    submit: Option<bool>,
    fields: Vec<Digest16>,
    named: bool,
    served: Served,
}

#[derive(Default)]
pub(super) struct Offers {
    found: Vec<Offer>,
    form: Option<Form>,
    fieldsets: Vec<bool>,
    moved: bool,
    files: Vec<Offer>,
    base: Option<String>,
    // How much the page serves so far.
    size: usize,
}

impl Offers {
    pub(super) fn tag(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, document: &str) {
        let disabled = forms::disabled(tag) || self.fieldsets.contains(&true);
        match tag.name.as_str() {
            // Every relative address on the page would mean something else.
            "base" => {
                self.moved = true;
                self.base = tag.get("href").map(str::to_owned);
            }
            "fieldset" => self.fieldsets.push(disabled),
            "form" => {
                let method = tag.get("method").unwrap_or_default();
                // A dialog form closes its dialog and sends nothing.
                let action = tag
                    .get("action")
                    .or(Some(""))
                    .filter(|_| !method.eq_ignore_ascii_case("dialog"));
                let path = action.and_then(|action| resolve(document, action));
                self.form = Some(Form {
                    post: method.eq_ignore_ascii_case("post"),
                    disabled,
                    submit: None,
                    fields: Vec::new(),
                    named: false,
                    served: Served {
                        follows: Beyond::link(
                            reader.key,
                            reader.site,
                            "POST",
                            path.as_deref().unwrap_or_default(),
                        ),
                        ..Served::default()
                    },
                    path,
                });
                if let Some(form) = &mut self.form
                    && form.post
                    && let Some((_, query)) = action.and_then(|url| url.split_once('?'))
                {
                    form.served.query(reader, query, true);
                }
            }
            "input" | "select" | "textarea" | "button" => self.control(reader, tag, disabled),
            "a" => {
                if let Some(path) = tag
                    .get("href")
                    .filter(|href| !href.starts_with('#') && !tag.contributed())
                {
                    self.link(reader, document, path, disabled);
                }
            }
            _ => {}
        }
        if tag.contributed() {
            return;
        }
        self.file(reader, tag, document);
        self.script(reader, tag, document, disabled);
        // A scripted control names its endpoint in a data attribute. Take it
        // only for an operation below an object, never for the object itself:
        // the attribute does not say which method the script uses.
        for (name, url) in &tag.attrs {
            if name
                .strip_prefix("data-")
                .is_some_and(|rest| rest == "url" || rest.ends_with("-url"))
                && let Some(path) = resolve(document, url)
                && path.rsplit('/').next().is_some_and(|word| {
                    !word.is_empty() && !word.bytes().any(|b| b.is_ascii_digit())
                })
            {
                self.offer(reader, "POST", &path, !disabled, None, false);
            }
        }
    }

    fn link(&mut self, reader: &Reader<'_>, document: &str, url: &str, disabled: bool) {
        let Some(path) = resolve(document, url) else {
            return;
        };
        self.offer(reader, "GET", &path, !disabled, Some(Vec::new()), false);
        let url = url.split('#').next().unwrap_or_default();
        let Some((_, query)) = url.split_once('?').filter(|_| !disabled) else {
            return;
        };
        let query = planted::unescape(query);
        if reader.sensitive(&query) {
            return;
        }
        let url = format!("{path}?{query}");
        let mut served = Served {
            marks: planted::marks(reader.key, reader.site, "/", &url).unwrap_or_default(),
            follows: Beyond::link(reader.key, reader.site, "GET", &url),
            ..Served::default()
        };
        served.query(reader, &query, true);
        self.serve(reader, "GET", &path, served);
    }

    /// `onclick="location.href='/patient/edit.do?id=101'"`, and the way in
    /// which ASP.NET names a control in the form around it.
    fn script(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, document: &str, disabled: bool) {
        let scripts = ["href", "onclick", "ondblclick"];
        for script in scripts.iter().filter_map(|name| tag.get(name)) {
            if disabled || !script.contains(['\'', '&']) {
                continue;
            }
            let script = planted::unescape(&script.replace("&#39;", "'"));
            let mut quoted = script.split(['\'', '"']).skip(1).step_by(2);
            if script.contains("__doPostBack") {
                if let Some(form) = &mut self.form
                    && let (Some(control), argument) = (quoted.next(), quoted.next())
                {
                    let sent = [control, argument.unwrap_or_default()];
                    for (field, value) in ["__EVENTTARGET", "__EVENTARGUMENT"].iter().zip(sent) {
                        (form.served.fixed).push(served::pair(reader.key, field, value));
                    }
                    form.submit = Some(form.submit.unwrap_or_default() || !form.disabled);
                }
                continue;
            }
            for url in quoted.filter(|url| {
                url.contains('?') && !url.contains(|c: char| c.is_whitespace() || c == '<')
            }) {
                self.link(reader, document, url, false);
            }
        }
    }

    /// Keep what a link or a form sends with the address it leads to.
    fn serve(&mut self, reader: &Reader<'_>, method: &str, path: &str, served: Served) {
        self.size += served.len();
        if self.size <= SERVED
            && let Some(address) = address(reader.key, method, path)
            && let Some(offer) = self.found.iter_mut().find(|o| o.address == address)
        {
            offer.served.push(served);
        }
    }

    /// What the browser loads to show the page.
    fn file(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, document: &str) {
        let names: &[&str] = match tag.name.as_str() {
            "script" => &["src"],
            "img" | "source" => &["src", "srcset"],
            "link" | "image" | "use" => &["href", "xlink:href"],
            "video" => &["poster"],
            _ => return,
        };
        // A base outside this site resolves to no local file.
        let base = self.base.clone();
        let document = base.as_deref().unwrap_or(document);
        if !document.starts_with('/') || document.starts_with("//") {
            return;
        }
        for name in names {
            let Some(value) = tag.get(name) else { continue };
            let several = if *name == "srcset" { ',' } else { '\0' };
            for url in value.split(several) {
                let url = url.split_whitespace().next().unwrap_or_default();
                if let Some(file) = file(reader, document, url) {
                    if self.files.len() < OFFERS {
                        self.files.push(file);
                    }
                } else if tag.name == "img"
                    && !url.is_empty()
                    && let Some(path) = resolve(document, url)
                {
                    // `/avatars/7f3e2a?size=48` could be any record, so it is
                    // judged like a link.
                    self.offer(reader, "GET", &path, true, Some(Vec::new()), false);
                }
            }
        }
    }

    fn control(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, disabled: bool) {
        let Some(form) = &mut self.form else { return };
        let ty = tag.get("type").unwrap_or_default().to_ascii_lowercase();
        if (tag.name == "button" && matches!(ty.as_str(), "" | "submit"))
            || (tag.name == "input" && matches!(ty.as_str(), "submit" | "image"))
        {
            let enabled = !disabled
                && !form.disabled
                && tag.get("formaction").is_none()
                && tag.get("formmethod").is_none();
            form.submit = Some(form.submit.unwrap_or_default() | enabled);
        }
        let Some(name) = tag.get("name").filter(|_| !disabled) else {
            return;
        };
        if form.fields.len() < FIELDS {
            form.fields
                .push(reader.key.mac("business.field", name.as_bytes()));
        }
        form.named |= id_field(name);
        let own = served::name(reader.key, name);
        let value = planted::unescape(tag.get("value").unwrap_or_default());
        let fixed = match ty.as_str() {
            "hidden" => !value.is_empty(),
            "checkbox" | "radio" | "submit" | "image" => true,
            _ => tag.name == "button",
        };
        if ty == "hidden" || !fixed && matches!(tag.name.as_str(), "input" | "textarea") {
            form.served.required.push(own);
        }
        if form.served.len() > served::PAIRS * 8 {
            form.disabled = true;
        } else if fixed {
            form.served.value(reader, name, &value);
        } else if !served::postback(name) {
            form.served.open.push(own);
        }
    }

    pub(super) fn end(&mut self, reader: &Reader<'_>, name: &str) {
        if name.eq_ignore_ascii_case("fieldset") {
            self.fieldsets.pop();
        } else if name.eq_ignore_ascii_case("form")
            && let Some(form) = self.form.take()
            && let (Some(path), Some(open)) = (form.path, form.submit)
        {
            let method = if form.post { "POST" } else { "GET" };
            self.offer(reader, method, &path, open, Some(form.fields), form.named);
            if open && !form.disabled {
                self.serve(reader, method, &path, form.served);
            }
        }
    }

    fn offer(
        &mut self,
        reader: &Reader<'_>,
        method: &str,
        path: &str,
        open: bool,
        fields: Option<Vec<Digest16>>,
        named: bool,
    ) {
        let Some(address) = address(reader.key, method, path).filter(|_| !reader.sensitive(path))
        else {
            return;
        };
        if let Some(prior) = self.found.iter_mut().find(|o| o.address == address) {
            if !open {
                return;
            }
            if prior.open {
                if let (Some(known), Some(more)) = (&mut prior.fields, fields) {
                    known.extend(more);
                } else {
                    prior.fields = None;
                }
                prior.named |= named;
            } else {
                prior.open = true;
                prior.fields = fields;
                prior.named = named;
            }
            return;
        }
        let words = reader.site.below_home(path).split('/');
        let words: Vec<&str> = words.filter(|s| !s.is_empty()).collect();
        if self.found.len() >= OFFERS || words.len() > SEGMENTS {
            return;
        }
        let name = if let [.., before, last] = words.as_slice()
            && method == "GET"
            && names::word(last)
        {
            let id = reader
                .key
                .mac("value", super::percent_decode(last, false).as_bytes());
            let kind = kind(reader.key, before);
            Some(names::tag(reader.key, Target { id, kind }))
        } else {
            None
        };
        let segments = words
            .into_iter()
            .map(|word| segment(reader, &super::percent_decode(word, false)))
            .collect();
        self.found.push(Offer {
            address,
            open,
            fields,
            named,
            list: false,
            name,
            segments,
            marks: planted::marks(reader.key, reader.site, "/", path).unwrap_or_default(),
            follows: Beyond::link(reader.key, reader.site, method, path),
            served: Vec::new(),
        });
    }

    /// The addresses the page offers and the files it loads.
    pub(super) fn finish(self) -> (Vec<Offer>, Vec<Offer>) {
        let found = if self.moved { Vec::new() } else { self.found };
        (found, self.files)
    }
}
