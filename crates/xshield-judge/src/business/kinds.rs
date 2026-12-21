//! Object types are structural evidence. A generic type label can distinguish
//! rows in one collection, but cannot join unrelated collections by itself.
use super::{ContextKey, Digest16, kind};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Scope {
    pub collection: Digest16,
    pub subtype: Digest16,
}

impl Scope {
    fn digest(self, key: &ContextKey) -> Digest16 {
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&self.collection);
        bytes[16..].copy_from_slice(&self.subtype);
        key.mac("business.scope", &bytes)
    }

    pub fn matches(self, hint: Digest16) -> bool {
        self.collection == hint || self.subtype == hint
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Labels {
    pub declared: Option<Digest16>,
    subtype: Option<Digest16>,
    pub ambiguous: bool,
}

impl Labels {
    pub fn from_row(key: &ContextKey, row: &Map<String, Value>) -> Self {
        let mut labels = Self::default();
        for (name, value) in row {
            if let Some(text) = value.as_str() {
                labels.observe(key, name, text);
            }
        }
        labels
    }

    pub fn observe(&mut self, key: &ContextKey, name: &str, value: &str) {
        let slot = if name.eq_ignore_ascii_case("objectType")
            || name.eq_ignore_ascii_case("object_type")
            || name.eq_ignore_ascii_case("object-type")
        {
            &mut self.declared
        } else if name.eq_ignore_ascii_case("kind") || name.eq_ignore_ascii_case("type") {
            &mut self.subtype
        } else {
            return;
        };
        if value.len() > 48
            || !value
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            || !value
                .bytes()
                .all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'-'))
        {
            return;
        }
        // Preserve compound labels in full. Distinct compound types may
        // share their last word, unlike a field name such as invoiceId.
        let lower = value.to_ascii_lowercase();
        let singular = lower.strip_suffix('s').unwrap_or(&lower);
        let digest = key.mac("business.kind", singular.as_bytes());
        self.ambiguous |= slot.replace(digest).is_some_and(|old| old != digest);
    }

    pub fn present(self) -> bool {
        self.declared.is_some() || self.subtype.is_some()
    }

    // Directly named arrays can identify the collection even when a row
    // uses a business serial number. Keep the serial as a second, qualified
    // hint. Never promote arbitrary foreign keys or enclosing route names.
    pub fn resolve_row(
        self,
        key: &ContextKey,
        name: &str,
        collection: Option<Digest16>,
        named_array: bool,
    ) -> (Option<Digest16>, Option<Scope>) {
        let serial = name.ends_with("No")
            || name.ends_with("_no")
            || name.ends_with("-no")
            || name.ends_with("Num")
            || name.ends_with("_num")
            || name.ends_with("-num");
        if named_array && serial && !self.present() {
            let labels = Self {
                subtype: kind(key, name),
                ..self
            };
            return labels.resolve(key, "id", collection);
        }
        self.resolve(key, name, collection)
    }

    pub fn resolve(
        self,
        key: &ContextKey,
        name: &str,
        collection: Option<Digest16>,
    ) -> (Option<Digest16>, Option<Scope>) {
        if let Some(primary) = kind(key, name).or(self.declared) {
            return (Some(primary), None);
        }
        match (collection, self.subtype) {
            (Some(collection), Some(subtype)) if collection != subtype => {
                let scope = Scope {
                    collection,
                    subtype,
                };
                (Some(scope.digest(key)), Some(scope))
            }
            _ => (collection.or(self.subtype), None),
        }
    }
}
