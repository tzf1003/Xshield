//! Object numbers that stand behind another name: `id__in=901`,
//! `filter[id][_eq]=901`, `{"column": "id", "value": 901}`, `where=id = 901`,
//! and `patient(id: $x)` with `{"x": 901}`. Each of them selects a record as
//! `id=901` does.
use std::borrow::Cow;

use serde_json::Value;

use super::embedded::{self, Embedded};
use super::{Privacy, id_field, identifier, pagination};
use crate::business::origin::scalar;
use crate::values::{RequestValue, readable_document};

/// Bounds what one request may add.
const FOUND: usize = 300;
const DEPTH: usize = 32;
/// A condition under names this long comes from no application, and its place
/// would be written out again for every value.
const PLACE: usize = 1024;

/// The same values under the plain name of the field that they select, and
/// whether there are more than it can keep.
pub(super) fn implied(
    values: &[RequestValue],
    document: Option<&Value>,
    guard: &Privacy<'_>,
) -> (Vec<RequestValue>, bool) {
    let mut found = Found::default();
    if let Some(root) = document {
        found.walk(root, "body", None, guard, 0);
    }
    let flat = || {
        values.iter().filter_map(|value| {
            let (from, field) = value.at.split_once('.')?;
            let read = from == "query" || from == "body" && document.is_none();
            (read && guard.visible(&value.at)).then_some((from, field, value))
        })
    };
    for (from, field, value) in flat() {
        if let Some(name) = compared(field) {
            for id in value.value.split(',') {
                found.add(from, name, id);
            }
        }
        if condition(field) {
            found.equations(from, &value.value);
        }
        let text = value.value.trim();
        if text.starts_with(['{', '['])
            && let Some(root) = readable_document(text.as_bytes())
        {
            found.walk(&root, &value.at, None, guard, 0);
        }
        // `searchField=id&searchString=901`
        if names_field(field) && selects(&value.value) {
            let beside = |other: &str, name: &str| other == from && parent(name) == parent(field);
            let excludes = flat().any(|(other, name, sign)| {
                beside(other, name) && !holds_value(name) && negative(&sign.value)
            });
            for (other, name, text) in flat().filter(|_| !excludes) {
                if beside(other, name) && holds_value(name) {
                    for id in text.value.split(',') {
                        found.add(from, &value.value, id);
                    }
                }
            }
        }
    }
    found.variables(values, document, guard);
    (found.values, found.more)
}

#[derive(Default)]
struct Found {
    values: Vec<RequestValue>,
    more: bool,
}

impl Found {
    fn add(&mut self, path: &str, name: &str, id: &str) {
        let id = id.trim().trim_matches(['"', '\'', '%']);
        if self.more || id.is_empty() {
            return;
        }
        if path.len() + name.len() > PLACE {
            self.more = true;
            return;
        }
        let at = format!("{path}.{name}");
        // A thousand rows may repeat the number of one object.
        if self
            .values
            .iter()
            .any(|own| own.value == id && own.at == at)
        {
            return;
        }
        self.more = self.values.len() == FOUND;
        if !self.more {
            self.values.push(RequestValue {
                at,
                key: Some(name.to_owned()),
                value: id.to_owned(),
                ..RequestValue::default()
            });
        }
    }

    fn walk(
        &mut self,
        node: &Value,
        path: &str,
        above: Option<&str>,
        guard: &Privacy<'_>,
        depth: usize,
    ) {
        self.more |= depth > DEPTH && !node.is_null();
        if self.more {
            return;
        }
        match node {
            Value::Object(map) => {
                // `{"column": "id", "value": 901}`
                let text = |name: &str| map.get(name).and_then(Value::as_str);
                let excludes = map
                    .iter()
                    .any(|(name, sign)| !holds_value(name) && sign.as_str().is_some_and(negative));
                let field = (map.keys()).filter(|name| !excludes && names_field(name));
                for field in field.filter_map(|name| text(name)).filter(|f| selects(f)) {
                    for (_, value) in map.iter().filter(|(name, _)| holds_value(name)) {
                        self.each(value, path, field);
                    }
                }
                for (name, value) in map.iter().filter(|(name, _)| guard.visible(name)) {
                    let suffixed = compared(name);
                    let above = above.filter(|_| !negative(name));
                    if let Some(field) = suffixed.or(above.filter(|_| comparator(name))) {
                        self.each(value, path, field);
                    }
                    if let Some(text) = value.as_str().filter(|_| condition(name)) {
                        self.equations(path, text);
                    }
                    let above = if id_field(name) {
                        Some(name.as_str())
                    } else {
                        above.filter(|_| comparator(name))
                    };
                    // Past the bound nothing is added: the path need not grow.
                    let below = if path.len() > PLACE {
                        Cow::Borrowed(path)
                    } else {
                        Cow::Owned(format!("{path}.{name}"))
                    };
                    self.walk(value, &below, above, guard, depth + 1);
                }
            }
            Value::Array(items) => {
                // `["id", "=", 901]`
                if let [Value::String(field), Value::String(sign), value] = items.as_slice()
                    && selects(field)
                    && (comparator(sign) && !negative(sign)
                        || sign.trim_matches(['=', '<', '>']).is_empty())
                {
                    self.each(value, path, field);
                }
                for item in items {
                    self.walk(item, path, above, guard, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// Every number below one condition.
    fn each(&mut self, node: &Value, path: &str, name: &str) {
        match node {
            Value::Array(items) => items.iter().for_each(|item| self.each(item, path, name)),
            Value::String(text) => text.split(',').for_each(|id| self.add(path, name, id)),
            _ => {
                if let Some(id) = scalar(node) {
                    self.add(path, name, &id);
                }
            }
        }
    }

    /// `id = 901`, `id==901`, `id:901`, `id in (901, 902)`
    fn equations(&mut self, path: &str, text: &str) {
        if text.contains('{') {
            return;
        }
        let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
        let mut rest = text;
        while let Some(start) = rest.find(word) {
            rest = rest.get(start..).unwrap_or_default();
            let end = rest.find(|c| !word(c)).unwrap_or(rest.len());
            let (name, after) = rest.split_at(end);
            rest = after;
            if !selects(name) {
                continue;
            }
            let Some(mut right) = sign(after.trim_start_matches(['"', '`', ']', '\''])) else {
                continue;
            };
            loop {
                right = right.trim_start_matches([' ', '(', '[', '"', '\'', '%', '*']);
                let end = right.find(|c| !word(c)).unwrap_or(right.len());
                let (id, after) = right.split_at(end);
                if id.bytes().any(|b| b.is_ascii_digit()) {
                    self.add(path, name, id);
                }
                let after = after.trim_start_matches([' ', '"', '\'', '%', '*']);
                let Some(next) = after.strip_prefix(',').filter(|_| end > 0) else {
                    break;
                };
                right = next;
            }
        }
    }

    /// What a GraphQL document compares an object number with.
    fn variables(
        &mut self,
        values: &[RequestValue],
        document: Option<&Value>,
        guard: &Privacy<'_>,
    ) {
        let mut read = Embedded::default();
        for value in values {
            let name = super::leaf(value.at.split_once('.').map_or("", |(_, name)| name));
            if value.value.contains('$') && embedded::graphql(name, embedded::blank(&value.value)) {
                read.graphql(embedded::blank(&value.value));
            }
        }
        if read.bound.is_empty() {
            return;
        }
        let mut given = Vec::new();
        let items = match document {
            Some(Value::Array(items)) => items.as_slice(),
            Some(root) => std::slice::from_ref(root),
            None => &[],
        };
        for sent in items.iter().filter_map(|item| item.get("variables")) {
            given.push(match sent {
                Value::String(text) => readable_document(text.as_bytes()).unwrap_or_default(),
                _ => sent.clone(),
            });
        }
        let texts = values
            .iter()
            .filter(|value| matches!(value.at.as_str(), "query.variables" | "body.variables"));
        given.extend(texts.filter_map(|value| readable_document(value.value.as_bytes())));
        for (variable, field) in &read.bound {
            let path = format!("body.variables.{variable}");
            let mut sent = given.iter().filter_map(|all| all.get(variable)).peekable();
            if sent.peek().is_none() {
                for (_, id) in read.defaults.iter().filter(|(own, _)| own == variable) {
                    self.add(&path, field, id);
                }
            }
            // The plain reading of the request knows a variable of such a name,
            // but not that `patient(id: $userID)` takes it for a patient.
            let plain = matches!(field.to_ascii_lowercase().as_str(), "id" | "ids" | "uuid");
            let read = id_field(variable) && (!plain || variable.eq_ignore_ascii_case(field));
            if read || !guard.visible(variable) {
                continue;
            }
            for value in sent {
                self.each(value, &path, field);
                if self.more {
                    return;
                }
            }
        }
        // Documents together may bind more than is kept.
        self.more |= read.unread;
    }
}

/// The value of a field that says what another field is compared with.
fn holds_value(field: &str) -> bool {
    let name = super::leaf(field).to_ascii_lowercase().replace('_', "");
    matches!(
        name.as_str(),
        "value" | "values" | "val" | "searchstring" | "searchvalue" | "data" | "term"
    )
}

/// A field that says which field the other one is.
fn names_field(field: &str) -> bool {
    let name = super::leaf(field).to_ascii_lowercase().replace('_', "");
    matches!(
        name.as_str(),
        "field"
            | "fieldname"
            | "column"
            | "columnname"
            | "col"
            | "searchfield"
            | "property"
            | "attribute"
            | "name"
    )
}

/// `filter`, `where`: a field that holds conditions as text.
fn condition(field: &str) -> bool {
    field.split(['.', '[', ']']).any(|part| {
        matches!(
            part.trim_start_matches(['$', '_'])
                .to_ascii_lowercase()
                .as_str(),
            "filter"
                | "filters"
                | "q"
                | "query"
                | "search"
                | "where"
                | "wheresql"
                | "sql"
                | "condition"
                | "conditions"
                | "cond"
                | "criteria"
                | "expr"
                | "expression"
                | "rsql"
                | "fiql"
                | "jql"
        )
    })
}

/// Whether a parameter only narrows what a list shows.
pub(in crate::business) fn narrows(field: &str) -> bool {
    compared(field).is_some()
        || names_search(field)
        || condition(field) && !field.to_ascii_lowercase().contains("sql")
}

/// `searchField`, `searchString` and `searchOper` of jqGrid.
fn names_search(field: &str) -> bool {
    matches!(
        field.to_ascii_lowercase().as_str(),
        "searchfield" | "searchstring" | "searchoper" | "searchvalue"
    )
}

/// Whether text such as `id` or `t.patient_id` names the number of a record.
fn selects(field: &str) -> bool {
    let name = field.rsplit('.').next().unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    identifier(name)
        && id_field(name)
        && !pagination(name)
        && ["id", "ids", "uuid", "pk"]
            .iter()
            .any(|end| lower.ends_with(end))
}

/// The field that `id__in`, `id_gte` or `filter[id][_eq]` compares.
fn compared(field: &str) -> Option<&str> {
    let mut parts = field
        .rsplit(['.', '[', ']'])
        .filter(|part| !part.is_empty() && !part.bytes().all(|b| b.is_ascii_digit()));
    let mut last = parts.next()?;
    let mut nested = false;
    while comparator(last) {
        if negative(last) {
            return None;
        }
        last = parts.next()?;
        nested = true;
    }
    let plain = |name: &&str| id_field(name) && !pagination(name) && !name.ends_with("key");
    if nested {
        return Some(last).filter(plain);
    }
    let (name, sign) = last.rsplit_once('_')?;
    (comparator(sign) && !negative(sign))
        .then(|| name.trim_end_matches('_'))
        .filter(plain)
}

/// A word that compares, as `_eq`, `$in` and `gte` do.
pub(super) fn comparator(word: &str) -> bool {
    matches!(
        word.trim_start_matches(['$', '_'])
            .to_ascii_lowercase()
            .as_str(),
        "eq" | "equals"
            | "equal"
            | "is"
            | "in"
            | "any"
            | "exact"
            | "iexact"
            | "gt"
            | "gte"
            | "ge"
            | "lt"
            | "lte"
            | "le"
            | "like"
            | "ilike"
            | "contains"
            | "between"
            | "range"
    ) || negative(word)
}

/// A word that leaves records out, as `notIn` does.
fn negative(word: &str) -> bool {
    let word = word.trim_start_matches(['$', '_']).to_ascii_lowercase();
    matches!(
        word.replace('_', "").as_str(),
        "ne" | "neq" | "nin" | "not" | "notin" | "notequals" | "notequal" | "!=" | "<>"
    )
}

/// `where[0]` for `where[0][value]`
fn parent(field: &str) -> &str {
    let field = field.trim_end_matches("[]");
    field
        .rfind(['.', '['])
        .and_then(|at| field.get(..at))
        .unwrap_or_default()
}

/// What follows `=`, `==`, `=in=`, `:`, ` eq ` or ` in `.
fn sign(text: &str) -> Option<&str> {
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix(['=', ':', '<', '>']) {
        let rest = rest.trim_start_matches(['=', '>', '<']);
        let inner = rest.split_once('=').filter(|(word, _)| comparator(word));
        return Some(inner.map_or(rest, |(_, rest)| rest));
    }
    let (word, _) = text.split_once([' ', '('])?;
    comparator(word).then(|| text.get(word.len()..)).flatten()
}
