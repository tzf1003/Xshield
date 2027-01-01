//! Object numbers that stand behind another name: `id__in=901`,
//! `filter[id][_eq]=901`, `{"column": "id", "value": 901}`, `where=id = 901`,
//! and `patient(id: $x)` with `{"x": 901}`. Each of them selects a record as
//! `id=901` does.
use std::borrow::Cow;
use std::collections::HashMap;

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
/// How many fields one row may name. An application names one.
const NAMES: usize = 8;

/// The same values under the plain name of the field that they select.
pub(super) fn implied(
    values: &[RequestValue],
    document: Option<&Value>,
    guard: &Privacy<'_>,
) -> Found {
    let mut found = Found::default();
    if let Some(root) = document {
        found.walk(root, "body", Under::default(), guard, 0);
    }
    let flat = || {
        values.iter().filter_map(|value| {
            let (from, field) = value.at.split_once('.')?;
            let read = from == "query" || from == "body" && document.is_none();
            (read && guard.visible(&value.at)).then_some((from, field, value))
        })
    };
    // `searchField=id&searchString=901`
    let mut rows = Rows::default();
    if flat().any(|(_, field, value)| names_field(field) && selects(&value.value)) {
        for (_, field, value) in flat() {
            let text = value.value.as_str();
            rows.put(field, parent(&value.at), Some(text), text);
        }
    }
    for (from, field, value) in flat() {
        found.by.open |= opened(field);
        found.by.any |= parts(field).any(|part| part.starts_with('$'))
            || condition(field)
                && !value.value.trim().is_empty()
                && selects_by(field, &value.value);
        if let Some(name) = compared(field, false) {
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
            let under = Under {
                negated: parts(field).any(negates),
                either: parts(field).any(either),
                ..Under::default()
            };
            found.walk(&root, &value.at, under, guard, 0);
        }
        if let Some(row) = rows.take(field, parent(&value.at)) {
            found.pair(&row, false, |found, field, text| {
                text.split(',').for_each(|id| found.add(from, field, id));
            });
        }
    }
    found.variables(values, document, guard);
    found
}

/// What stands around a node.
#[derive(Clone, Copy, Default)]
struct Under<'a> {
    /// The field that a condition here compares, and how often it is negated
    /// below that field.
    field: Option<(&'a str, usize)>,
    /// Whether anything further out negates. Only ever adds numbers to check.
    negated: bool,
    /// Whether this is one of several conditions, of which one is enough.
    either: bool,
}

#[derive(Default)]
pub(super) struct Found {
    pub values: Vec<RequestValue>,
    /// There are more than it can keep.
    pub more: bool,
    pub by: Conditions,
}

/// How a request selects what it works on.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::business) struct Conditions {
    /// There is a condition, on whatever field.
    pub any: bool,
    /// One on the number of a record does not say which record it is:
    /// `{"id": {"$ne": 0}}`, `id > 0`, `id = 101 or 1 = 1`.
    pub open: bool,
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
        under: Under<'_>,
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
                let named = || map.keys().filter(|name| names_field(name));
                // `{"not": true, "rules": [..]}`, `{"op": "not", "filters": [..]}`
                let group = named().next().is_none();
                let negated = under.negated
                    || map.iter().any(|(name, sign)| {
                        negates(name) && sign.as_bool() == Some(true)
                            || group && !holds_value(name) && sign.as_str().is_some_and(negates)
                    });
                let either = under.either
                    || map
                        .iter()
                        .any(|(name, word)| joins(name) && word.as_str().is_some_and(either));
                if named().filter_map(|name| text(name)).any(selects) {
                    self.by.open |= negated || either;
                    let mut rows = Rows::default();
                    for (name, value) in map {
                        rows.put(name, parent(name), value.as_str(), value);
                    }
                    for row in map.keys().filter_map(|name| rows.take(name, parent(name))) {
                        self.pair(&row, negated, |found, field, value| {
                            found.each(value, path, field);
                        });
                    }
                }
                for (name, value) in map.iter().filter(|(name, _)| guard.visible(name)) {
                    let filled = !value.is_null() && value != "";
                    self.by.open |= opened(name)
                        || under.field.is_some() && widens(name)
                        || (negated || either) && id_field(name) && filled;
                    self.by.any |= name.starts_with('$')
                        || condition(name)
                            && filled
                            && value.as_str().is_none_or(|text| selects_by(name, text));
                    if let Some(field) = compared(name, negated) {
                        self.each(value, path, field);
                    }
                    let flips = negates(name);
                    let above = (under.field)
                        .filter(|_| comparator(name) || flips)
                        .map(|(field, own)| (field, own + usize::from(flips)));
                    // Two negations select again. One negation around the field
                    // and one below it do too, and so a number that both
                    // surround is checked, however many stand around them.
                    if let Some((field, own)) = above.filter(|_| comparator(name))
                        && (own % 2 == 0 || negated)
                    {
                        self.each(value, path, field);
                    }
                    if let Some(text) = value.as_str().filter(|_| condition(name)) {
                        self.equations(path, text);
                    }
                    let below_under = Under {
                        field: if id_field(name) {
                            Some((name.as_str(), 0))
                        } else {
                            above
                        },
                        negated: negated || flips,
                        either: either || self::either(name),
                    };
                    // Past the bound nothing is added: the path need not grow.
                    let below = if path.len() > PLACE {
                        Cow::Borrowed(path)
                    } else {
                        Cow::Owned(format!("{path}.{name}"))
                    };
                    self.walk(value, &below, below_under, guard, depth + 1);
                }
            }
            Value::Array(items) => {
                let mut under = under;
                // `[["id", "=", 901], "or", ["id", ">", 0]]`
                under.either |= items.iter().any(|item| item.as_str().is_some_and(either));
                if let [Value::String(field), Value::String(sign), _] = items.as_slice()
                    && selects(field)
                {
                    self.by.open |= widens(sign) || under.negated || under.either;
                }
                // `["id", "=", 901]`
                if let [Value::String(field), Value::String(sign), value] = items.as_slice()
                    && selects(field)
                    && (comparator(sign) && !negative(sign)
                        || sign.trim_matches(['=', '<', '>']).is_empty()
                        || under.negated && negates(sign))
                {
                    self.each(value, path, field);
                }
                for item in items {
                    self.walk(item, path, under, guard, depth + 1);
                    // `["!", ["id", "!=", 901]]`
                    under.negated |= item.as_str().is_some_and(negates);
                }
            }
            _ => {}
        }
    }

    /// What one row compares, each name with each value. One that leaves its
    /// numbers out selects them where something further out negates it.
    fn pair<V: Copy>(
        &mut self,
        row: &Row<'_, V>,
        negated: bool,
        mut add: impl FnMut(&mut Self, &str, V),
    ) {
        self.by.open |= row.widens;
        self.more |= row.fields.len() > NAMES;
        if row.excludes && !negated {
            return;
        }
        for field in &row.fields {
            for value in &row.values {
                if self.more {
                    return;
                }
                add(self, field, *value);
            }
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
        let mut words = text.split(|c| !word(c));
        let open = text.contains(['|', '!']) || words.any(|word| either(word) || negates(word));
        let mut rest = text;
        while let Some(start) = rest.find(word) {
            rest = rest.get(start..).unwrap_or_default();
            let end = rest.find(|c| !word(c)).unwrap_or(rest.len());
            let (name, after) = rest.split_at(end);
            rest = after;
            if !selects(name) {
                continue;
            }
            let after = after.trim_start_matches(['"', '`', ']', '\'']);
            let Some(mut right) = sign(after) else {
                continue;
            };
            // `id > 0`, `id = id`, `id in (select ..)`
            let value = right.trim_start_matches([' ', '(', '[']);
            let plain = value.starts_with(|c: char| matches!(c, '"' | '\'') || c.is_ascii_digit())
                || value
                    .split(|c| !word(c))
                    .next()
                    .is_some_and(|value| value.bytes().any(|b| b.is_ascii_digit()));
            self.by.open |= open || !plain || !equal(after);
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

/// Names that stand together and spell one condition: `a[0][column]`, `a[0][op]`
/// and `a[0][value]`.
struct Row<'a, V> {
    fields: Vec<&'a str>,
    values: Vec<V>,
    excludes: bool,
    widens: bool,
}

/// The rows of a request or of one object, by what their names have in common.
/// Collected once: a request may hold thousands.
struct Rows<'a, V>(HashMap<&'a str, Row<'a, V>>);

impl<V> Default for Rows<'_, V> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<'a, V> Rows<'a, V> {
    fn put(&mut self, name: &str, parent: &'a str, text: Option<&'a str>, value: V) {
        let row = self.0.entry(parent).or_insert_with(|| Row {
            fields: Vec::new(),
            values: Vec::new(),
            excludes: false,
            widens: false,
        });
        if holds_value(name) {
            row.values.push(value);
        } else if let Some(text) = text {
            row.excludes |= negative(text);
            row.widens |= widens(text);
            let new = row.fields.len() <= NAMES && !row.fields.contains(&text);
            if new && names_field(name) && selects(text) {
                row.fields.push(text);
            }
        }
    }

    /// The row of a name that says which field it is about, once, if it is about
    /// the number of a record.
    fn take(&mut self, name: &str, parent: &str) -> Option<Row<'a, V>> {
        if self.0.is_empty() || !names_field(name) {
            return None;
        }
        self.0.remove(parent).filter(|row| !row.fields.is_empty())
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

/// Whether the text of such a field selects records. The mutation in `query`
/// does so only by an argument such as `where`. `{status: "x"}` may be either.
fn selects_by(field: &str, text: &str) -> bool {
    let text = embedded::blank(text);
    let mut read = Embedded::default();
    if embedded::graphql(super::leaf(field), text) {
        read.graphql(text);
    }
    !read.changes || read.conditions > 0 || read.unread
}

/// `filter`, `where`: a field that holds conditions as text.
pub(super) fn condition(field: &str) -> bool {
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
    compared(field, false).is_some()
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

/// The field that `id__in`, `id_gte` or `filter[id][_eq]` compares, unless it
/// only leaves that number out.
fn compared(field: &str, negated: bool) -> Option<&str> {
    let mut parts = parts(field);
    let mut last = parts.next()?;
    let mut nested = false;
    let mut own = 0;
    while comparator(last) || nested && negates(last) {
        own += usize::from(negates(last));
        last = parts.next()?;
        nested = true;
    }
    let plain = |name: &&str| id_field(name) && !pagination(name) && !name.ends_with("key");
    let field = if nested {
        Some(last).filter(plain)?
    } else {
        let (name, sign) = last.rsplit_once('_')?;
        own += usize::from(negates(sign));
        comparator(sign)
            .then(|| name.trim_end_matches('_'))
            .filter(plain)?
    };
    (own % 2 == 0 || negated || parts.any(negates)).then_some(field)
}

/// Whether a name such as `id__gt`, `filter[id][_neq]` or `_or[0][id]` holds a
/// condition on a record that does not say which one.
pub(super) fn opened(field: &str) -> bool {
    let sign = |word: &str| comparator(word) || widens(word);
    let mut parts = parts(field);
    let mut open = false;
    let Some(mut name) = parts.find(|part| {
        open |= widens(part);
        !sign(part)
    }) else {
        return false;
    };
    while let Some((rest, last)) = name.rsplit_once('_')
        && (last.is_empty() || sign(last))
    {
        open |= widens(last);
        name = rest;
    }
    id_field(name)
        && !pagination(name)
        && !name.ends_with("key")
        && (open || parts.any(|part| negates(part) || either(part)))
}

/// The names in `filter[id][_eq]`, the last one first.
fn parts(field: &str) -> impl Iterator<Item = &str> {
    field
        .rsplit(['.', '[', ']'])
        .filter(|part| !part.is_empty() && !part.bytes().all(|b| b.is_ascii_digit()))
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

/// A word that turns a condition around, as `$not`, `nor` and `!` do.
pub(super) fn negates(word: &str) -> bool {
    let word = word
        .trim_start_matches(['$', '_'])
        .to_ascii_lowercase()
        .replace(' ', "");
    negative(&word)
        || matches!(
            word.as_str(),
            "nor" | "!" | "exclude" | "negate" | "negated"
        )
}

/// A word that compares, and does not say which record is meant.
pub(super) fn widens(word: &str) -> bool {
    let plain = word.trim_start_matches(['$', '_']).to_ascii_lowercase();
    let plain = plain.replace([' ', '_'], "");
    let pins = matches!(
        plain.as_str(),
        "eq" | "equals" | "equal" | "is" | "in" | "any" | "exact" | "iexact"
    );
    !pins
        && (comparator(word)
            || negates(word)
            || word.len() > 1 && word.starts_with('$') && !id_field(&plain)
            || matches!(
                plain.as_str(),
                "regex"
                    | "iregex"
                    | "regexp"
                    | "exists"
                    | "null"
                    | "isnull"
                    | "notnull"
                    | "isnotnull"
                    | "startswith"
                    | "istartswith"
                    | "endswith"
                    | "iendswith"
                    | "matches"
                    | ">"
                    | ">="
                    | "<"
                    | "<="
            ))
}

/// A word that joins conditions of which one is enough.
pub(super) fn either(word: &str) -> bool {
    let word = word.trim_start_matches(['$', '_']);
    word.eq_ignore_ascii_case("or") || word == "||"
}

/// `{"logic": "or", "filters": [..]}`
fn joins(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "logic"
            | "condition"
            | "connector"
            | "conjunction"
            | "combinator"
            | "relation"
            | "operator"
            | "op"
            | "groupop"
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

/// Whether the sign at the start says that two things are equal.
fn equal(text: &str) -> bool {
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix(['=', ':']) {
        let rest = rest.trim_start_matches('=');
        // `id=gt=0`
        let (word, after) = first_word(rest);
        return !(rest.starts_with(['<', '>']) || after.starts_with('=') && widens(word));
    }
    let (word, _) = first_word(text);
    comparator(word) && !widens(word)
}

/// What follows `=`, `==`, `=in=`, `:`, ` eq ` or ` in `.
fn sign(text: &str) -> Option<&str> {
    let text = text.trim_start();
    let text = text
        .strip_prefix('!')
        .filter(|t| t.starts_with('='))
        .unwrap_or(text);
    if let Some(rest) = text.strip_prefix(['=', ':', '<', '>']) {
        let rest = rest.trim_start_matches(['=', '>', '<']);
        let (word, after) = first_word(rest);
        let inner = after.strip_prefix('=').filter(|_| comparator(word));
        return Some(inner.unwrap_or(rest));
    }
    let (word, after) = first_word(text);
    (after.starts_with([' ', '(']) && comparator(word)).then_some(after)
}

/// The word at the start, and what follows it. Looks no further than that: a
/// long text may hold thousands of names.
fn first_word(text: &str) -> (&str, &str) {
    let end = text.find(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$')));
    text.split_at(end.unwrap_or(text.len()))
}
