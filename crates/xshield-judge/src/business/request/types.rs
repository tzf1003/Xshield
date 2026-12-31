//! Bind type claims to their own JSON rows before consulting the session.
//! A name in an unrelated row must never qualify the entire batch.
use super::{
    ContextKey, Digest16, ExtractedRequest, Privacy, RequestEvidence, TARGETS, Target, Value,
    id_field, kind,
};
use crate::business::{kinds::Labels, origin::scalar};

#[derive(Default)]
struct RowTypes {
    rows: Vec<Target>,
    untyped: Vec<Digest16>,
    incomplete: bool,
}

impl RowTypes {
    fn collect(
        &mut self,
        key: &ContextKey,
        node: &Value,
        collection: Option<Digest16>,
        guard: &Privacy<'_>,
    ) {
        if self.incomplete {
            return;
        }
        match node {
            Value::Array(items) => {
                for item in items {
                    self.collect(key, item, collection, guard);
                }
            }
            Value::Object(row) => {
                let labels = Labels::from_row(key, row);
                self.incomplete |= labels.ambiguous;
                for (name, value) in row {
                    if !guard.visible(name) {
                        continue;
                    }
                    if value.is_object() || value.is_array() {
                        let parent = kind(key, name).or(labels.declared).or(collection);
                        self.collect(key, value, parent, guard);
                    } else if id_field(name)
                        && let Some(id) = scalar(value)
                    {
                        if self.rows.len() + self.untyped.len() >= TARGETS {
                            self.incomplete = true;
                            return;
                        }
                        let id = key.mac("value", id.as_bytes());
                        if !labels.present() {
                            self.untyped.push(id);
                            continue;
                        }
                        self.rows.push(Target {
                            id,
                            kind: labels.resolve(key, name, collection).0,
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

impl RequestEvidence<'_> {
    pub(super) fn qualify(
        &mut self,
        document: Option<&Value>,
        values: &ExtractedRequest,
        collection: Option<Digest16>,
        guard: &Privacy<'_>,
    ) {
        if self.targets.is_empty() {
            return;
        }
        let mut labels = document
            .and_then(Value::as_object)
            .map(|row| Labels::from_row(self.key, row))
            .unwrap_or_default();
        for value in &values.values {
            if let Some(name) = value.at.strip_prefix("query.").or_else(|| {
                value
                    .at
                    .strip_prefix("body.")
                    .filter(|_| document.is_none())
            }) {
                labels.observe(self.key, name, &value.value);
            }
        }
        let mut typed = RowTypes::default();
        if let Some(root) = document {
            typed.collect(self.key, root, collection, guard);
        }
        if typed.incomplete
            || labels.ambiguous
            || typed.rows.iter().any(|row| typed.untyped.contains(&row.id))
        {
            self.input.incomplete = true;
            return;
        }
        if !labels.present() && typed.rows.is_empty() {
            return;
        }
        for target in std::mem::take(&mut self.targets) {
            if target.kind.is_some() && target.kind != collection {
                self.push_qualified(target, target);
                continue;
            }
            let mut matched = false;
            for row in typed.rows.iter().filter(|row| row.id == target.id) {
                matched = true;
                self.push_qualified(target, *row);
            }
            if !matched {
                let hint = labels.resolve(self.key, "id", target.kind.or(collection)).0;
                self.push_qualified(
                    target,
                    Target {
                        kind: hint,
                        ..target
                    },
                );
            }
        }
    }

    fn push_qualified(&mut self, read: Target, target: Target) {
        self.fields.requalify(read, target);
        if !self.targets.contains(&target) {
            if self.targets.len() < TARGETS {
                self.targets.push(target);
            } else {
                self.input.incomplete = true;
            }
        }
    }
}
