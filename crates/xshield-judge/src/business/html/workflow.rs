//! A native editor can narrow an existing edit grant to the fields and choice
//! in one origin document. It cannot create an object or an independent grant.
mod sheet;
pub(super) use sheet::Document;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::business) enum Link {
    Exact(Digest16),
    ReturnToPage(Digest16),
    Dependency(Digest16),
}

#[derive(Default)]
pub(in crate::business) struct EditorPage {
    pub navigation: super::navigation::Page,
    pub radio: Option<super::radio::Menu>,
    pub links: std::collections::HashSet<Link>,
    pub offer: Option<Offer>,
}

use super::{forms, id_field, percent_decode, secret};
use crate::business::{Target, kind, request};
use crate::context::{ContextKey, Digest16};
use crate::engine::RequestFacts;
use crate::trace::carries_credential;
use crate::values::ExtractedRequest;
use xshield_core::context::SiteSpec;
use xshield_core::context::business::SelectedState;

#[derive(Debug, Clone)]
pub(in crate::business) struct Offer {
    pub target: Target,
    pub path: Digest16,
    stamp: Digest16,
    choices: Vec<SelectedState>,
}

pub(in crate::business) struct Submission {
    pub target: Target,
    pub selected: SelectedState,
    pub fields: Vec<String>,
    pub metadata: Vec<Digest16>,
    stamp: Digest16,
}

impl Offer {
    pub(in crate::business) fn covers(&self, post: &Submission) -> bool {
        self.target == post.target
            && self.stamp == post.stamp
            && self.choices.contains(&post.selected)
    }
}

// A single canonical path segment supplies the object. The path including
// its collection must also match the original form and its GET byte for byte.
pub(in crate::business) fn editor(key: &ContextKey, path: &str) -> Option<Target> {
    numbered(key, path.strip_suffix("/edit")?)
}

pub(super) fn numbered(key: &ContextKey, path: &str) -> Option<Target> {
    let (prefix, id) = path.rsplit_once('/')?;
    let collection = prefix.strip_prefix('/')?;
    if !forms::path_ok(path)
        || collection.is_empty()
        || !collection
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b"-_".contains(&b))
        || id.is_empty()
        || id.starts_with('0')
        || id.len() > 20
        || !id.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(Target {
        id: key.mac("value", id.as_bytes()),
        kind: kind(key, collection),
    })
}

fn state(s: &str) -> Option<SelectedState> {
    match s {
        "draft" => Some(SelectedState::Draft),
        "review" => Some(SelectedState::Review),
        "published" => Some(SelectedState::Published),
        _ => None,
    }
}

fn word(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Text,
    State,
    Submit,
    Hidden,
    Panel,
}

fn field(site: &SiteSpec, name: &str) -> Option<Field> {
    if name.len() > 64 {
        return None;
    }
    if matches!(site.session(), xshield_core::context::SessionCredential::Header(n)
        | xshield_core::context::SessionCredential::Cookie(n) if name.eq_ignore_ascii_case(n))
        || site
            .advanced()
            .secret_fields()
            .iter()
            .any(|s| name.to_ascii_lowercase().contains(s.as_str()))
    {
        return None;
    }
    match name {
        "form_id" | "form_build_id" | "form_token" | "csrf_token" | "changed" => {
            return Some(Field::Hidden);
        }
        "op" | "action" => return Some(Field::Submit),
        _ => {}
    }
    if secret(site, name) {
        return None;
    }
    // A single flat field or one scalar in row zero. Never collapse subscripts,
    // merge different rows, or treat nested object/authority keys as text.
    let base = if let Some((parent, child)) = name.split_once("[0][") {
        let child = child.strip_suffix(']')?;
        if !matches!(child, "value" | "state" | "status" | "stage") {
            return None;
        }
        parent
    } else {
        name
    };
    if !word(base)
        || id_field(base)
        || request::authority_field(base)
        || request::selector(base)
        || matches!(
            base,
            "prefetch" | "poll" | "background" | "targets" | "options"
        )
    {
        return None;
    }
    Some(if SelectedState::is_field(name) {
        Field::State
    } else if name.ends_with("__active_tab") {
        Field::Panel
    } else {
        Field::Text
    })
}

// Only the structural names of editable fields cross the reader boundary.
// Every fixed control contributes to a single keyed stamp, including the
// selected submit button. Free text contributes its name, including clears.
#[derive(Default)]
struct Controls {
    names: Vec<String>,
    parts: Vec<Digest16>,
    fields: Vec<String>,
}

impl Controls {
    fn insert(&mut self, key: &ContextKey, name: &str, ty: Field, value: &str) -> Option<()> {
        let base = name.split('[').next()?;
        if self.names.len() >= forms::MAX_FIELDS
            || self.names.iter().any(|old| {
                old.split('[')
                    .next()
                    .is_some_and(|root| root.eq_ignore_ascii_case(base))
            })
        {
            return None;
        }
        let mark = match ty {
            Field::Text | Field::State => {
                self.fields.push(name.to_owned());
                key.mac("workflow.field", name.as_bytes())
            }
            _ => {
                let valid = match (ty, name) {
                    (Field::Submit, _) => matches!(value, "Save" | "Update"),
                    (Field::Panel, _) => word(value),
                    (_, "form_build_id") => request::login::valid_build_id(value),
                    (_, "form_id") => word(value) && value.ends_with("_form"),
                    (_, "changed") => {
                        !value.is_empty()
                            && value.len() <= 20
                            && value.bytes().all(|b| b.is_ascii_digit())
                    }
                    (_, "form_token" | "csrf_token") => {
                        (16..=128).contains(&value.len())
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    }
                    _ => false,
                };
                if !valid || value.len() > 128 {
                    return None;
                }
                let mut data = key.mac("workflow.name", name.as_bytes()).to_vec();
                data.extend_from_slice(&key.mac("workflow.value", value.as_bytes()));
                key.mac("workflow.fixed", &data)
            }
        };
        self.names.push(name.to_owned());
        self.parts.push(mark);
        Some(())
    }

    fn seal(&mut self, key: &ContextKey, path: &str) -> Option<Digest16> {
        let has = |name| self.names.iter().any(|n| n == name);
        // Metadata is only meaningful together with this issued form. A lone
        // identifier is still handled by the ordinary object extractor.
        if !(has("op") ^ has("action"))
            || !((has("form_id")
                && has("form_build_id")
                && has("form_token")
                && !has("csrf_token"))
                || (has("csrf_token")
                    && !has("form_id")
                    && !has("form_build_id")
                    && !has("form_token")))
        {
            return None;
        }
        self.parts.sort_unstable();
        self.parts
            .push(key.mac("business.document", path.as_bytes()));
        Some(key.mac("workflow.form", &self.parts.concat()))
    }
}

pub(super) fn decode(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next()?.is_ascii_hexdigit() || !bytes.next()?.is_ascii_hexdigit() {
                return None;
            }
        } else if !b.is_ascii_alphanumeric() && !b"*-._+".contains(&b) {
            return None;
        }
    }
    let value = percent_decode(raw, true);
    (!value.contains(['\0', '\u{fffd}'])).then_some(value)
}

// The common extractor intentionally omits empty strings and can stop at
// its limit. A present state slot must still prevent generic edit fallback.
pub(in crate::business) fn has_state(body: &[u8]) -> bool {
    // The 64 KiB limit applies to proving a closed workflow, not to regular
    // text edits. Inspect only the bounded key of each submitted pair here.
    body.split(|&b| b == b'&').any(|pair| {
        let name = pair.split(|&b| b == b'=').next().unwrap_or_default();
        name.len() <= 3 * 64
            && std::str::from_utf8(name)
                .is_ok_and(|raw| SelectedState::is_field(&percent_decode(raw, true)))
    })
}

// Keep the same fail-closed policy when the choice is absent, including a
// truncated or incomplete edit that no longer carries a decodable value.
pub(crate) fn incomplete_editor(req: &RequestFacts<'_>) -> bool {
    req.method == "POST" && req.path.ends_with("/edit") && forms::is_form(req)
}

pub(in crate::business) fn submission(
    key: &ContextKey,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
    values: &ExtractedRequest,
) -> Option<Submission> {
    let body = forms::form_body(req)?;
    let target = editor(key, req.path)?;
    if !req.method_overrides.is_empty()
        || req.content_type?.contains(';')
        || req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .count()
            > 1
        || req
            .route
            .is_some_and(|r| r.entry_path() != Some(req.path) || r.api().is_some())
        || carries_credential(req.path, req.credential)
    {
        return None;
    }
    let mut controls = Controls::default();
    let mut metadata = Vec::new();
    let mut selected = None;
    let mut decoded = values.values.iter().filter(|v| v.at.starts_with("body."));
    for pair in body.split('&') {
        let (wire, raw) = pair.split_once('=')?;
        let name = decode(wire)?;
        let value = decode(raw)?;
        if wire != name.replace('[', "%5B").replace(']', "%5D")
            || carries_credential(&name, req.credential)
            || carries_credential(&value, req.credential)
        {
            return None;
        }
        if !value.is_empty() {
            let v = decoded.next()?;
            if v.at.strip_prefix("body.") != Some(&name) || v.value != value {
                return None;
            }
        }
        let ty = field(site, &name)?;
        if ty == Field::State && selected.replace(state(&value)?).is_some() {
            return None;
        }
        if matches!(name.as_str(), "form_id" | "form_build_id") {
            metadata.push(key.mac("value", value.as_bytes()));
        }
        controls.insert(key, &name, ty, &value)?;
    }
    if decoded.next().is_some() {
        return None;
    }
    let stamp = controls.seal(key, req.path)?;
    Some(Submission {
        target,
        selected: selected?,
        fields: controls.fields,
        metadata,
        stamp,
    })
}
