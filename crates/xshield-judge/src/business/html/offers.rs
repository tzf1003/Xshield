//! Complete same-site addresses that a page offers through its own links,
//! forms and buttons. A request for exactly such an address needs no guess
//! about which path segment names the object or what its last word means.
use super::super::planted;
use super::{Reader, Tag, forms, id_field, navigation};
use crate::context::{ContextKey, Digest16};

const OFFERS: usize = 512;
const FIELDS: usize = 128;
const SEGMENTS: usize = 16;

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
    /// How this login could have written the address itself.
    pub marks: Vec<Digest16>,
}

/// The key of a request address. `None` for one that a page cannot offer.
pub(in crate::business) fn address(key: &ContextKey, method: &str, path: &str) -> Option<Digest16> {
    let method = match method {
        "GET" | "HEAD" => "GET",
        "POST" => "POST",
        _ => return None,
    };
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

/// The address a JSON reply tells the page to open next.
pub(in crate::business) fn redirected(reader: &Reader<'_>, url: &str) -> Vec<Offer> {
    let mut offers = Offers::default();
    if url.starts_with('/')
        && let Some(path) = resolve("/", url)
    {
        offers.offer(reader, "GET", &path, true, Some(Vec::new()), false);
    }
    offers.finish()
}

struct Form {
    post: bool,
    path: Option<String>,
    disabled: bool,
    submit: Option<bool>,
    fields: Vec<Digest16>,
    named: bool,
}

#[derive(Default)]
pub(super) struct Offers {
    found: Vec<Offer>,
    form: Option<Form>,
    fieldsets: Vec<bool>,
    moved: bool,
}

impl Offers {
    pub(super) fn tag(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, document: &str) {
        let disabled = forms::disabled(tag) || self.fieldsets.contains(&true);
        match tag.name.as_str() {
            // Every relative address on the page would mean something else.
            "base" => self.moved = true,
            "fieldset" => self.fieldsets.push(disabled),
            "form" => {
                let method = tag.get("method").unwrap_or_default();
                // A dialog form closes its dialog and sends nothing.
                let action = tag
                    .get("action")
                    .or(Some(""))
                    .filter(|_| !method.eq_ignore_ascii_case("dialog"));
                self.form = Some(Form {
                    post: method.eq_ignore_ascii_case("post"),
                    path: action.and_then(|action| resolve(document, action)),
                    disabled,
                    submit: None,
                    fields: Vec::new(),
                    named: false,
                });
            }
            "input" | "select" | "textarea" | "button" => self.control(reader, tag, disabled),
            "a" => {
                if let Some(path) = tag
                    .get("href")
                    .filter(|href| !href.starts_with('#') && !tag.contributed())
                    && let Some(path) = resolve(document, path)
                {
                    self.offer(reader, "GET", &path, !disabled, Some(Vec::new()), false);
                }
            }
            _ => {}
        }
        if tag.contributed() {
            return;
        }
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
        let words: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if self.found.len() >= OFFERS || words.len() > SEGMENTS {
            return;
        }
        let segments = words
            .into_iter()
            .map(|word| {
                let word = super::percent_decode(word, false);
                let id = reader.key.mac("value", word.as_bytes());
                Segment {
                    id,
                    echoed: reader.echoed(&id),
                    numbered: word.bytes().any(|b| b.is_ascii_digit()),
                }
            })
            .collect();
        self.found.push(Offer {
            address,
            open,
            fields,
            named,
            segments,
            marks: planted::marks(reader.key, "/", path).unwrap_or_default(),
        });
    }

    pub(super) fn finish(self) -> Vec<Offer> {
        if self.moved { Vec::new() } else { self.found }
    }
}
