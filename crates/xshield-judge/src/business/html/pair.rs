//! Local audit of two ordered choices in a single revision form.
use super::{Reader, Tag, forms, navigation, secret, workflow};
use crate::context::ContextKey;
use crate::engine::RequestFacts;
use crate::trace::carries_credential;
use xshield_core::context::SiteSpec;

mod document;
pub(in crate::business::html) use document::Document;

#[cfg(test)]
mod tests;

type Mark = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Field {
    name: Mark,
    value: Mark,
}

impl Field {
    fn new(key: &ContextKey, name: &str, value: &str) -> Self {
        Self {
            name: key.mac("pair.name", name.as_bytes()),
            value: value_mark(key, value),
        }
    }
}

fn value_mark(key: &ContextKey, value: &str) -> Mark {
    key.mac("pair.value", value.as_bytes())
}

#[derive(Clone)]
pub(in crate::business) struct Menu {
    pub query: [u8; 16],
    fields: Vec<Field>,
    group: Mark,
    current: u8,
}

impl std::fmt::Debug for Menu {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Menu")
            .field("controls", &self.fields.len())
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

pub(in crate::business) struct Submission {
    fields: [Field; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::business) struct Selection {
    pub options: u8,
    pub current: u8,
    pub selected: [u8; 2],
}

impl Menu {
    // Only unchecked boxes can be absent. The browser serializes both fixed
    // controls and the two checked boxes in document order, even across rows.
    pub(in crate::business) fn selected(&self, post: &Submission) -> Option<Selection> {
        let mut sent = post.fields.iter().peekable();
        let mut options = 0;
        let mut selected = [0; 2];
        let mut picks = selected.iter_mut();
        for field in &self.fields {
            if field.name == self.group {
                if sent.next_if_eq(&field).is_some() {
                    *picks.next()? = options;
                }
                options += 1;
            } else if sent.next()? != field {
                return None;
            }
        }
        if picks.next().is_some() || sent.next().is_some() {
            return None;
        }
        Some(Selection {
            options,
            current: self.current,
            selected,
        })
    }
}

fn word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn valid_name(site: &SiteSpec, name: &str) -> bool {
    // At submission time the field's role is unknown. Only the issued menu
    // can match an extra site-redacted name, and only in the fixed slot.
    if name.len() > 64
        || super::super::credential_name(site, name)
        || crate::state::business_secret(name, &[])
    {
        return false;
    }
    let base = match name.split_once('[') {
        None => name,
        Some((base, tail)) if tail == "]" || tail.strip_suffix(']').is_some_and(word) => base,
        Some(_) => return false,
    };
    // Redaction can remove an entire body from the generic target list.
    // Reject controls denoting another object before discarding their names.
    word(base)
        && !name.split(['[', ']']).any(super::id_field)
        && !matches!(
            base.to_ascii_lowercase().as_str(),
            "method" | "_method" | "_charset_"
        )
}

pub(in crate::business) fn submission(
    key: &ContextKey,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
) -> Option<Submission> {
    // The shared form_body helper is for query-free routes. Here the history
    // query is bound separately from the four successful body controls.
    if req.method != "POST"
        || !req.content_type?.eq_ignore_ascii_case(forms::MEDIA)
        || req.body_over_limit
        || req.body.len() > 64 * 1024
        || !req.method_overrides.is_empty()
        || carries_credential(req.path, req.credential)
        || carries_credential(req.query?, req.credential)
    {
        return None;
    }
    let mut media = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if media
        .next()
        .is_some_and(|(_, v)| !v.eq_ignore_ascii_case(forms::MEDIA))
        || media.next().is_some()
    {
        return None;
    }
    let mut pairs = std::str::from_utf8(req.body).ok()?.split('&');
    let mut read = || {
        let (raw, value) = pairs.next()?.split_once('=')?;
        let name = workflow::decode(raw)?;
        if !valid_name(site, &name) || carries_credential(&name, req.credential) {
            return None;
        }
        let value = workflow::decode(value)?;
        (!carries_credential(&value, req.credential)).then(|| Field::new(key, &name, &value))
    };
    let fields = [read()?, read()?, read()?, read()?];
    if pairs.next().is_some() {
        return None;
    }
    let mut repeated = false;
    for (i, field) in fields.iter().enumerate() {
        let before = &fields[..i];
        if before.contains(field) {
            return None;
        }
        if before.iter().any(|f| f.name == field.name) {
            if repeated {
                return None;
            }
            repeated = true;
        }
    }
    repeated.then_some(Submission { fields })
}
