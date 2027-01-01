//! Small, bounded reader for explicit local links, form and per-row controls.
//! Script contents, text outside controls and external links are never evidence.
mod dependency;
pub(super) use dependency::Dependency;
pub(crate) use dependency::style_digest;
mod forms;
pub(super) mod navigation;
mod offers;
pub(super) mod pair;
pub(super) mod radio;
pub(super) mod workflow;
pub(super) use forms::{Binding, is_form, submission};
pub(super) use offers::{Offer, address, redirected, resolve};

use super::origin::Reader;
use super::place::Place;
use super::planted;
use super::{
    Action, Actions, Permission, id_field, identifier, operation, record, route_kind, secret,
};
use crate::values::percent_decode;

pub(super) fn compatible(url: &str, id: &str) -> bool {
    link(url).is_some_and(|(_, target)| target.is_none_or(|target| target == id))
}

pub(super) fn link(url: &str) -> Option<(Option<Action>, Option<String>)> {
    if url.is_empty() || url.len() > 1024 || url.starts_with("//") || url.contains([':', '\\']) {
        return None;
    }
    let clean = url.split('#').next()?.replace("&amp;", "&");
    let (path, query) = clean.split_once('?').unwrap_or((&clean, ""));
    let mut action = None;
    let mut target = None;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let value = percent_decode(segment, false);
        if let Some(op) = Action::parse(&value.to_ascii_lowercase()) {
            action = Some(op);
        } else if identifier(&value)
            && value.bytes().any(|b| b.is_ascii_digit())
            && !value
                .strip_prefix('v')
                .is_some_and(|s| s.bytes().all(|c| c.is_ascii_digit()))
        {
            if target.is_some() {
                return None;
            }
            target = Some(value);
        }
    }
    for pair in query.split('&') {
        let Some((name, text)) = pair.split_once('=') else {
            continue;
        };
        let value = percent_decode(text, true);
        if id_field(name) {
            if !identifier(&value) || target.as_ref().is_some_and(|id| id != &value) {
                return None;
            }
            target = Some(value);
        } else if matches!(name, "action" | "op" | "operation") {
            action = operation(&value);
        }
    }
    Some((action, target))
}

struct Tag<'a> {
    name: String,
    closed: bool,
    attrs: Vec<(String, &'a str)>,
}

impl<'a> Tag<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        // In foreign content an explicit slash after a quoted attribute or
        // whitespace closes an element. An unquoted value may end in '/'.
        let closed = raw.strip_suffix('/').is_some_and(|s| {
            s.ends_with(['"', '\''])
                || s.ends_with(char::is_whitespace)
                || !s.contains(char::is_whitespace)
        });
        let raw = raw.trim_end_matches('/');
        let end = raw.find(char::is_whitespace).unwrap_or(raw.len());
        let mut tag = Self {
            name: raw[..end].to_ascii_lowercase(),
            closed,
            attrs: Vec::new(),
        };
        let mut rest = raw[end..].trim_start();
        while !rest.is_empty() {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(rest.len());
            if end == 0 || tag.attrs.len() >= 64 {
                return None;
            }
            let key = rest[..end].to_ascii_lowercase();
            rest = rest[end..].trim_start();
            let mut value = "";
            if let Some(tail) = rest.strip_prefix('=') {
                rest = tail.trim_start();
                if let Some(quote @ ('\'' | '"')) = rest.chars().next() {
                    (value, rest) = rest[1..].split_once(quote)?;
                } else {
                    let next = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    (value, rest) = rest.split_at(next);
                }
            }
            if tag.attrs.iter().any(|(k, _)| k == &key) {
                return None;
            }
            tag.attrs.push((key, value));
            rest = rest.trim_start();
        }
        Some(tag)
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.attrs
            .iter()
            .find_map(|(k, v)| (k == name).then_some(*v))
    }

    fn id(&self, reader: &Reader<'_>) -> Option<forms::Owner<'a>> {
        let mut ids = self.attrs.iter().filter_map(|(field, id)| {
            let field = field.strip_prefix("data-")?;
            (id_field(field) && !secret(reader.site, field) && identifier(id)).then(|| {
                forms::Owner {
                    id,
                    kind: super::kind(reader.key, field),
                }
            })
        });
        let first = ids.next()?;
        ids.next().is_none().then_some(first)
    }

    /// The origin marks links that its users wrote.
    fn contributed(&self) -> bool {
        self.name == "a"
            && self.get("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace().any(|word| {
                    ["ugc", "nofollow"]
                        .iter()
                        .any(|w| word.eq_ignore_ascii_case(w))
                })
            })
    }

    fn control(&self, reader: &mut Reader<'_>, owner: Option<forms::Owner<'_>>, caption: &str) {
        let row = owner.map(|row| row.id);
        let url = self
            .get("href")
            .or_else(|| self.get("action"))
            .or_else(|| self.get("formaction"));
        let (verb, target) = if let Some(url) = url {
            let Some(pair) = link(url) else { return };
            pair
        } else {
            (None, None)
        };
        if row.is_some() && target.as_deref().is_some_and(|id| Some(id) != row) {
            return;
        }
        let Some(id) = target.as_deref().or(row) else {
            return;
        };
        let mut actions = Actions::new();
        for (name, text) in &self.attrs {
            if let Some(action) = name.strip_prefix("data-can-").and_then(Action::parse) {
                let state = match *text {
                    "true" | "1" => Permission::Allow,
                    "false" | "0" => Permission::Deny,
                    _ => continue,
                };
                record(&mut actions, action, state);
            }
        }
        if self.get("disabled").is_none()
            && self.get("hidden").is_none()
            && self.get("aria-disabled") != Some("true")
            && self.get("aria-hidden") != Some("true")
        {
            let op = self
                .get("data-action")
                .or_else(|| self.get("data-operation"))
                .or_else(|| self.get("aria-label"))
                .and_then(operation)
                .or(verb)
                .or_else(|| {
                    matches!(self.name.as_str(), "button" | "a")
                        .then(|| operation(caption.trim()))
                        .flatten()
                })
                .or_else(|| (self.name == "a" && target.is_some()).then_some(Action::View));
            if let Some(action) = op {
                record(&mut actions, action, Permission::Allow);
            }
        }
        if self.contributed() {
            // Whoever wrote the link cannot grant anything with it.
            actions.retain(|_, permission| *permission == Permission::Deny);
            if actions.is_empty() {
                return;
            }
        }
        // A local action URL may be named for the operation's destination
        // rather than the object. Keep the enclosing row's explicit type.
        let collection = owner.map_or_else(
            || url.and_then(|s| route_kind(reader.key, s.split('?').next().unwrap_or_default())),
            |row| row.kind,
        );
        let place = url
            .filter(|_| target.is_some())
            .and_then(|url| Place::link(reader.key, url, id));
        let marks = url
            .filter(|_| row.is_none())
            .and_then(|url| planted::marks(reader.key, reader.document, url));
        if let Some(marks) = marks {
            reader.add_link(id, marks, collection, place, actions);
        } else {
            reader.add(id, collection, place, actions);
        }
    }
}

pub(super) fn read(
    reader: &mut Reader<'_>,
    html: &str,
    document: &str,
) -> (Vec<Binding>, workflow::EditorPage, Vec<Offer>) {
    let mut page = Page {
        workflow: Some(workflow::Document::new(reader, document)),
        styles: reader
            .public_entry(document)
            .then(dependency::Styles::default),
    };
    let mut forms = forms::Forms::default();
    let mut offers = offers::Offers::default();
    let mut rest = html;
    let mut rows = Vec::<(String, forms::Owner<'_>)>::new();
    let mut tags = 0;
    let mut skip = None::<String>;
    while let Some((_, tail)) = rest.split_once('<') {
        if let Some(comment) = tail.strip_prefix("!--") {
            let Some((_, after)) = comment.split_once("-->") else {
                reader.incomplete();
                return Default::default();
            };
            rest = after;
            continue;
        }
        let Some((raw, after)) = tail.split_once('>') else {
            page = Page::default();
            break;
        };
        rest = after;
        tags += 1;
        if tags > 16_384 || raw.len() > 8192 {
            reader.incomplete();
            return Default::default();
        }
        if let Some(end) = &skip {
            if raw.trim().eq_ignore_ascii_case(end) {
                skip = None;
            }
            continue;
        }
        if let Some(name) = raw.strip_prefix('/') {
            page.close(reader, name.trim(), &mut forms, &mut rows);
            offers.end(reader, name.trim());
            continue;
        }
        if raw.starts_with(['!', '?']) {
            continue;
        }
        let Some(tag) = Tag::parse(raw) else {
            reader.incomplete();
            return Default::default();
        };
        let caption = after.split('<').next().unwrap_or_default();
        page.tag(reader, &tag, caption, document);
        offers.tag(reader, &tag, document);
        if matches!(tag.name.as_str(), "script" | "style" | "template") {
            skip = Some(format!("/{}", tag.name));
            continue;
        }
        let own = tag.id(reader);
        if let Some(id) = own
            && !raw.ends_with('/')
            && !matches!(
                tag.name.as_str(),
                "input" | "img" | "br" | "hr" | "meta" | "link"
            )
        {
            if rows.len() >= 16 {
                reader.incomplete();
                return Default::default();
            }
            rows.push((tag.name.clone(), id));
        }
        let row = own.or_else(|| rows.last().map(|(_, id)| *id));
        if tag.name == "textarea" {
            skip = Some("/textarea".to_owned());
        }
        if forms.tag(reader, &tag, row, caption, document) {
            continue;
        }
        if own.is_some()
            || tag.get("data-action").is_some()
            || matches!(tag.name.as_str(), "a" | "button" | "form" | "input")
        {
            tag.control(reader, row, caption);
        }
    }
    (
        forms.finish(),
        page.finish(reader, skip.is_none()),
        offers.finish(),
    )
}

// The head and native forms use the same bounded tokenizer. An ambiguous body
// invalidates the form without erasing a completed, unambiguous resource list.
#[derive(Default)]
struct Page {
    workflow: Option<workflow::Document>,
    styles: Option<dependency::Styles>,
}

impl Page {
    fn tag(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, caption: &str, document: &str) {
        if let Some(head) = &mut self.styles
            && !head.tag(reader, tag)
        {
            self.styles = None;
        }
        if let Some(form) = &mut self.workflow
            && form.tag(reader, tag, caption, document).is_none()
        {
            self.workflow = None;
        }
    }
    fn close(
        &mut self,
        reader: &Reader<'_>,
        name: &str,
        forms: &mut forms::Forms<'_>,
        rows: &mut Vec<(String, forms::Owner<'_>)>,
    ) {
        if let Some(head) = self.styles.as_mut()
            && !head.end(name)
        {
            self.styles = None;
        }
        if let Some(form) = self.workflow.as_mut()
            && !form.end(name)
        {
            self.workflow = None;
        }
        forms.end(name);
        if name.eq_ignore_ascii_case("form") {
            forms.close(reader.key);
        }
        if rows
            .last()
            .is_some_and(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            rows.pop();
        }
    }

    fn finish(self, reader: &mut Reader<'_>, complete: bool) -> workflow::EditorPage {
        if complete && let Some(head) = self.styles {
            head.finish(reader);
        }
        self.workflow
            .filter(|_| complete)
            .and_then(|sheet| sheet.finish(reader.key))
            .unwrap_or_default()
    }
}
