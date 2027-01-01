//! A submit control describes one form, never the object's other operations.
//! Only the keyed shape and the observed submit state leave the HTML reader.
use super::{Action, Reader, Tag, id_field, identifier, operation, percent_decode, secret};
use crate::business::RequestEvidence;
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::values::{RequestValue, media_kind};

pub(super) const MEDIA: &str = "application/x-www-form-urlencoded";
const MAX_FORMS: usize = 128;
pub(super) const MAX_FIELDS: usize = 128;

pub(crate) fn is_form(req: &RequestFacts<'_>) -> bool {
    req.content_type.is_some_and(|ty| media_kind(ty) == MEDIA)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub object: Digest16,
    pub signature: Digest16,
    pub action: Action,
    pub enabled: bool,
}

pub(super) fn path_ok(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 1024
        && !path.contains("//")
        && !path.split('/').any(|s| matches!(s, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-~.".contains(&b))
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

// The accepted path, identifier and field alphabets exclude the separator.
fn signature(
    key: &ContextKey,
    path: &str,
    name: &str,
    id: &str,
    fields: &mut [String],
) -> Digest16 {
    fields.sort_unstable();
    let shape = format!("POST\0{path}\0{name}\0{id}\0{}", fields.join("\0"));
    key.mac("business.form", shape.as_bytes())
}

pub(super) fn form_body<'a>(req: &RequestFacts<'a>) -> Option<&'a str> {
    if req.method != "POST"
        || req.query.is_some()
        || !path_ok(req.path)
        || !is_form(req)
        || req.body.len() > 64 * 1024
    {
        return None;
    }
    std::str::from_utf8(req.body).ok()
}

impl RequestEvidence<'_> {
    // The shared extractor skips empty strings. Restore explicit clears only
    // for business field checks, subject to the same privacy and ID rules.
    pub(in crate::business) fn empty_form_fields(req: &RequestFacts<'_>) -> Vec<RequestValue> {
        let Some(body) = form_body(req) else {
            return Vec::new();
        };
        let mut empty = Vec::new();
        for pair in body.split('&') {
            let Some((name, "")) = pair.split_once('=') else {
                continue;
            };
            let name = percent_decode(name, true);
            if !name_ok(&name) || empty.len() == MAX_FIELDS {
                return Vec::new();
            }
            empty.push(RequestValue {
                at: format!("body.{name}"),
                key: Some(name),
                value: String::new(),
                inert: true,
            });
        }
        empty
    }
}

/// Verify the entire wire shape, including duplicates and empty fields.
pub(crate) fn submission(
    key: &ContextKey,
    req: &RequestFacts<'_>,
    target: Digest16,
    submitted: &[String],
) -> Option<Digest16> {
    let mut object = None;
    let mut fields = Vec::new();
    for pair in form_body(req)?.split('&') {
        let (name, value) = pair.split_once('=')?;
        let name = percent_decode(name, true);
        if !name_ok(&name) {
            return None;
        }
        if id_field(&name) {
            let id = percent_decode(value, true);
            if object.is_some() || !identifier(&id) || key.mac("value", id.as_bytes()) != target {
                return None;
            }
            object = Some((name, id));
        } else if fields.len() == MAX_FIELDS || fields.contains(&name) || !submitted.contains(&name)
        {
            return None;
        } else {
            fields.push(name);
        }
    }
    let (name, id) = object?;
    (fields.len() == submitted.len()).then(|| signature(key, req.path, &name, &id, &mut fields))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Owner<'a> {
    pub id: &'a str,
    pub kind: Option<Digest16>,
}

struct Form<'a> {
    row: Owner<'a>,
    path: String,
    id: Option<&'a str>,
    fields: Vec<String>,
    submit: Option<(Action, bool)>,
}

pub(super) fn disabled(tag: &Tag<'_>) -> bool {
    tag.get("disabled").is_some()
        || tag.get("hidden").is_some()
        || ["aria-disabled", "aria-hidden"]
            .iter()
            .any(|key| tag.get(key).is_some_and(|v| v.eq_ignore_ascii_case("true")))
}

impl<'a> Form<'a> {
    fn open(tag: &Tag<'_>, row: Option<Owner<'a>>, document: &str) -> Option<Self> {
        if !tag.get("method")?.eq_ignore_ascii_case("post")
            || disabled(tag)
            || tag
                .get("enctype")
                .is_some_and(|v| !v.eq_ignore_ascii_case(MEDIA))
        {
            return None;
        }
        let action = tag.get("action")?;
        let path = if action.starts_with('/') {
            action.to_owned()
        } else if !action.is_empty() && path_ok(document) {
            format!("{}/{action}", document.rsplit_once('/')?.0)
        } else {
            return None;
        };
        path_ok(&path).then_some(Self {
            row: row?,
            path,
            id: None,
            fields: Vec::new(),
            submit: None,
        })
    }

    fn control(&mut self, reader: &Reader<'_>, tag: &Tag<'a>, caption: &str) -> Option<()> {
        if ["form", "formaction", "formmethod", "formenctype"]
            .iter()
            .any(|k| tag.get(k).is_some())
            || tag.id(reader).is_some_and(|id| id != self.row)
        {
            return None;
        }
        let ty = tag.get("type").unwrap_or_default().to_ascii_lowercase();
        if (tag.name == "button" && matches!(ty.as_str(), "" | "submit"))
            || (tag.name == "input" && ty == "submit")
        {
            if self.submit.is_some() || tag.get("name").is_some() {
                return None;
            }
            let label = if tag.name == "input" {
                tag.get("value")?
            } else {
                caption.trim()
            };
            let mut action = operation(label);
            for attr in ["data-action", "data-operation", "aria-label"] {
                if let Some(verb) = tag.get(attr).and_then(operation) {
                    if action.is_some_and(|a| a != verb) {
                        return None;
                    }
                    action = Some(verb);
                }
            }
            self.submit = Some((action?, !disabled(tag)));
        } else if matches!(tag.name.as_str(), "input" | "select" | "textarea") {
            let name = tag.get("name")?;
            if !name_ok(name)
                || secret(reader.site, name)
                || disabled(tag)
                || tag.get("readonly").is_some()
                || tag.get("multiple").is_some()
            {
                return None;
            }
            if ty == "hidden" {
                let kind = crate::business::kind(reader.key, name);
                if !id_field(name)
                    || self.id.is_some()
                    || tag.get("value")? != self.row.id
                    || self
                        .row
                        .kind
                        .zip(kind)
                        .is_some_and(|(row, field)| row != field)
                {
                    return None;
                }
                self.id = Some(name);
            } else {
                if id_field(name)
                    || self.fields.len() == MAX_FIELDS
                    || self.fields.iter().any(|field| field == name)
                    || !matches!(
                        ty.as_str(),
                        "" | "text" | "number" | "date" | "email" | "tel" | "url" | "search"
                    )
                {
                    return None;
                }
                self.fields.push(name.to_owned());
            }
        } else if disabled(tag) || tag.name == "button" {
            return None;
        }
        Some(())
    }

    fn finish(mut self, key: &ContextKey) -> Option<Binding> {
        let (action, enabled) = self.submit?;
        Some(Binding {
            object: key.mac("value", self.row.id.as_bytes()),
            signature: signature(key, &self.path, self.id?, self.row.id, &mut self.fields),
            action,
            enabled,
        })
    }
}

#[derive(Default)]
pub(super) struct Forms<'a> {
    fieldsets: Vec<bool>,
    inside: bool,
    invalid: bool,
    active: Option<Form<'a>>,
    completed: Vec<Binding>,
}

impl<'a> Forms<'a> {
    pub(super) fn end(&mut self, name: &str) {
        if name.eq_ignore_ascii_case("fieldset") {
            self.fieldsets.pop();
        }
    }

    pub(super) fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'a>,
        row: Option<Owner<'a>>,
        caption: &str,
        document: &str,
    ) -> bool {
        if tag.name == "base" || tag.get("form").is_some() {
            self.invalid = true;
        }
        if tag.name == "fieldset" {
            if self.fieldsets.len() < 16 {
                self.fieldsets.push(disabled(tag));
            } else {
                self.invalid = true;
            }
        }
        if tag.name == "form" {
            self.invalid |= self.inside;
            self.inside = true;
            self.active = if self.fieldsets.contains(&true) {
                None
            } else {
                Form::open(tag, row, document)
            };
        } else if let Some(form) = &mut self.active
            && (row != Some(form.row) || form.control(reader, tag, caption).is_none())
        {
            self.active = None;
        }
        self.inside && tag.name != "a"
    }

    pub(super) fn close(&mut self, key: &ContextKey) {
        self.inside = false;
        if let Some(binding) = self.active.take().and_then(|form| form.finish(key)) {
            if self.completed.len() < MAX_FORMS {
                self.completed.push(binding);
            } else {
                self.invalid = true;
            }
        }
    }

    pub(super) fn finish(self) -> Vec<Binding> {
        if self.inside || self.invalid {
            Vec::new()
        } else {
            self.completed
        }
    }
}
