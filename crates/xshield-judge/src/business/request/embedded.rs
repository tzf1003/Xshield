//! Requests written inside one value: a GraphQL document, or JSON as text.
//! An object number written there selects a record like any other field.
use std::borrow::Cow;

use serde_json::Value;

use super::filters::{comparator, condition, either, negates, opened, widens};
use super::{Action, Privacy, id_field, identifier, operation, pagination, selector};
use crate::business::origin::scalar;
use crate::business::written::measure;
use crate::values::readable_document;

/// Bounds what is read from one value.
const IDS: usize = 64;
/// Bounds the fields around a value of a GraphQL document that say what it is
/// about. The nearest ones do.
const NEAR: usize = 16;
/// Bounds the names and numbers kept from one value, each with its overhead.
const SIZE: usize = 1 << 20;
const EACH: usize = 64;
/// Bounds the values of one GraphQL document.
const USES: usize = 1024;
/// No field of a schema has a longer name.
const WORD: usize = 128;

/// Where a GraphQL document uses a variable or a number.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Use {
    /// `id` in `patient(id: $id)`, or the number.
    pub what: String,
    /// The fields around it, the nearest first: `patient` and `ward` in
    /// `ward { patient(id: $id) }`.
    pub words: Vec<String>,
    /// Which of the fields with arguments takes it.
    pub call: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Embedded {
    /// The name of the field, and the object number written there.
    pub ids: Vec<(String, String)>,
    pub uses: Vec<Use>,
    /// How many fields of the document take arguments.
    pub calls: usize,
    /// What the first fields of its mutations do, each answer once. `None` is
    /// not known.
    pub deeds: Vec<Option<Action>>,
    pub selectors: Vec<String>,
    /// It names an object or an operation in a way that is not understood.
    pub unread: bool,
    /// The document holds a mutation.
    pub changes: bool,
    /// It is a GraphQL document that only reads.
    pub reads: bool,
    /// A variable, and the field that the document compares it with.
    pub bound: Vec<(String, String)>,
    /// A variable, and its default value.
    pub defaults: Vec<(String, String)>,
    /// The other fields, such as `zyh`, and the numbers written there.
    pub numbers: Vec<(String, String)>,
    /// How many arguments hold conditions, as `where` does.
    pub conditions: usize,
    /// How many conditions on a record do not say which one.
    wide: usize,
    /// How much was kept of them.
    size: usize,
}

pub(super) fn read(name: &str, text: &str, guard: &Privacy<'_>) -> Embedded {
    let text = blank(text);
    let mut found = Embedded::default();
    if text.starts_with(['{', '['])
        && let Ok(Value::Object(_) | Value::Array(_)) = serde_json::from_str(text)
    {
        // A repeated name can hide a number from one of two readers.
        match readable_document(text.as_bytes()) {
            Some(root) => found.json(&root, Name::new(""), "", guard),
            None => found.unread = true,
        }
    } else if graphql(name, text) {
        found.graphql(text);
        found.reads = !found.changes && !text.contains("subscription");
    } else {
        // Another reader may still find a document in it.
        found.unread = matches!(name, "query" | "mutation")
            && text.contains('{')
            && ["mutation", "subscription"]
                .iter()
                .any(|word| text.contains(word));
    }
    found
}

/// A document may begin with a byte order mark.
pub(super) fn blank(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}')
}

/// Whether this is the field, or the whole body, that carries a document. A
/// note can hold the same characters, for example as Markdown with code.
pub(super) fn graphql(name: &str, text: &str) -> bool {
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
    let whole = name.is_empty() && !text.starts_with('#');
    (whole || matches!(name, "query" | "mutation"))
        && text.contains('{')
        && ["{", "#", "query", "mutation", "subscription", "fragment"]
            .iter()
            .any(|start| text.starts_with(start))
}

/// What a name says about its value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Says {
    /// The number of a record.
    Record,
    /// The number of a page, or how many rows to show.
    Page,
    /// How to compare, as `$in` in `{"zyh": {"$in": [901]}}`.
    Compare,
    /// What to do.
    Select,
    Other,
}

/// A name is looked at once. It can be long, and stand before or around
/// thousands of values.
#[derive(Clone, Copy)]
struct Name<'a> {
    text: &'a str,
    says: Says,
    /// It turns what is below it around, or makes it one of several conditions.
    turns: bool,
}

impl<'a> Name<'a> {
    fn new(text: &'a str) -> Self {
        let says = if selector(text) {
            Says::Select
        } else if pagination(text) {
            Says::Page
        } else if id_field(text) {
            Says::Record
        } else if comparator(text) {
            Says::Compare
        } else {
            Says::Other
        };
        Self {
            text,
            says,
            turns: negates(text) || either(text),
        }
    }
}

/// Where a GraphQL literal stands.
#[derive(Clone, Copy, Default)]
struct Level<'a> {
    /// `(`: the arguments of one field start here.
    opens: bool,
    /// There is a `(` here or further out.
    within: bool,
    /// The field that a value here stands for: `id` in
    /// `where: {id: {_eq: 999}}`.
    id: Option<Name<'a>>,
    /// `zyh` in `patient(zyh: 999)` and `where: {zyh: {_eq: 999}}`.
    other: Option<Name<'a>>,
    /// Below `_not` or `_or`.
    turned: bool,
}

impl<'a> Level<'a> {
    fn arguments() -> Self {
        Self {
            opens: true,
            within: true,
            ..Self::default()
        }
    }

    /// `{` or `[`, or a value, below the argument of this name.
    fn below(self, name: Option<Name<'a>>) -> Self {
        Self {
            opens: false,
            within: self.within,
            id: name.filter(|name| name.says == Says::Record).or(self.id),
            other: name
                .filter(|name| name.says != Says::Compare)
                .or(self.other),
            turned: self.turned || name.is_some_and(|name| name.turns),
        }
    }
}

impl Embedded {
    /// `column` is the field that a value belongs to, `zyh` in
    /// `{"zyh": {"$in": [901]}}`.
    fn json(&mut self, node: &Value, name: Name<'_>, column: &str, guard: &Privacy<'_>) {
        match node {
            Value::Object(map) => {
                for (key, value) in map {
                    if guard.visible(key) {
                        let name = Name::new(key);
                        let wraps = name.says == Says::Compare || key == "value";
                        self.json(value, name, if wraps { column } else { key }, guard);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.json(item, name, column, guard);
                }
            }
            Value::String(text) if name.says == Says::Select => self.selectors.push(text.clone()),
            _ if name.says == Says::Record => match scalar(node) {
                Some(id) => self.id(name.text, &id),
                None => {
                    self.unread |=
                        !(node.is_null() || node.is_boolean() || node.as_str() == Some(""));
                }
            },
            _ => {
                if let Some(text) = scalar(node) {
                    self.number(column, &text);
                }
            }
        }
    }

    /// Whether the site numbers records by this field is not known here.
    fn number(&mut self, name: &str, text: &str) {
        if !text.bytes().any(|b| b.is_ascii_digit()) {
            return;
        }
        // A long name can stand before thousands of short numbers.
        self.size += name.len() + text.len() + EACH;
        if self.size > SIZE {
            self.unread = true;
        } else if !pagination(name) && !measure(name) {
            self.numbers.push((name.to_owned(), text.to_owned()));
        }
    }

    fn id(&mut self, name: &str, id: &str) {
        if self.ids.len() < IDS && identifier(id) {
            self.ids.push((name.to_owned(), id.to_owned()));
        } else {
            self.unread = true;
        }
    }

    /// Read the arguments and the default values that the document spells out.
    pub(super) fn graphql(&mut self, text: &str) {
        let mut levels: Vec<Level<'_>> = Vec::new();
        // The field whose arguments or selection each level holds.
        let mut around: Vec<Option<&str>> = Vec::new();
        let mut field = None;
        let mut name = None;
        let mut variable = None;
        // Whether the definition is a mutation, and the mark before a name.
        let (mut changing, mut mark) = (None, ' ');
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            // The head of an operation declares its variables.
            let here = levels.last().copied().unwrap_or_default();
            let head = levels.first().is_some_and(|level| level.opens);
            let first = changing == Some(true) && levels.len() == 1 && !here.within;
            let mut end = c.len_utf8();
            match c {
                '#' => end = rest.find(['\n', '\r']).unwrap_or(rest.len()),
                '(' => {
                    self.calls += usize::from(!here.within);
                    levels.push(Level::arguments());
                    around.push(field);
                    name = None;
                }
                '{' | '[' => {
                    let level = here.below(name);
                    levels.push(level);
                    around.push(field.filter(|_| !level.within));
                }
                ')' | '}' | ']' => {
                    levels.pop();
                    around.pop();
                    name = None;
                    if levels.is_empty() && c == '}' {
                        changing = None;
                    }
                }
                '"' => {
                    let Some((literal, length)) = string(rest) else {
                        self.unread = true;
                        return;
                    };
                    self.literal(here.below(name), name, literal.as_deref());
                    self.preset(variable.filter(|_| head), literal.as_deref());
                    end = length;
                }
                '-' | '0'..='9' => {
                    end = word(rest, "+-.");
                    self.literal(here.below(name), name, rest.get(..end));
                    self.preset(variable.filter(|_| head), rest.get(..end));
                }
                '$' => end = 1 + word(rest.get(1..).unwrap_or_default(), ""),
                // A fragment adds fields that are not looked for.
                '.' if first => {
                    self.unread = true;
                    self.deed(None);
                }
                _ if c.is_alphabetic() || c == '_' => {
                    end = word(rest, "");
                    let (found, after) = rest.split_at(end);
                    self.changes |= levels.is_empty() && found == "mutation";
                    if levels.is_empty() {
                        changing.get_or_insert(found == "mutation");
                    }
                    if !here.within {
                        field = Some(found);
                    }
                    if ignored(after).starts_with(':') {
                        let open = opened(found) || here.id.is_some() && widens(found);
                        self.wide += usize::from(here.within && open);
                        self.conditions += usize::from(here.within && condition(found));
                        name = Some(Name::new(found));
                    } else if first && mark != '@' {
                        // `openBed` changes it, whatever `open` means elsewhere.
                        self.deed(operation(found).filter(|deed| *deed != Action::View));
                    }
                }
                _ => {}
            }
            if !c.is_whitespace() {
                mark = c;
            }
            // `$id: ID = 999` names its default value.
            if c == '$' {
                variable = rest.get(1..end);
                self.unread |= end == 1;
                if let Some(variable) = variable.filter(|_| !head) {
                    self.bind(variable, here.below(name));
                }
                name = variable.map(Name::new);
            }
            // The declaration of a variable says nothing about its use.
            let declared = matches!(around.as_slice(), [_]) && here.within;
            let value = matches!(c, '$' | '"' | '-' | '0'..='9');
            if value && !declared && here.within && !self.full(self.uses.len()) {
                let used = rest.get(..end).unwrap_or_default().trim_matches(['"', '$']);
                let near = around.iter().rev().flatten().take(NEAR);
                let words = near.filter(|word| word.len() <= WORD);
                let words = words.map(|word| (*word).to_owned());
                self.uses.push(Use {
                    what: used.to_owned(),
                    words: words.collect(),
                    call: self.calls,
                });
            }
            rest = rest.get(end..).unwrap_or_default();
        }
        self.unread |= self.wide > 0 && self.changes;
    }

    /// `zyh: $x`
    fn bind(&mut self, variable: &str, at: Level<'_>) {
        self.wide += usize::from(at.turned && at.id.is_some());
        let other = at.other.filter(|name| at.within && name.text != variable);
        if let Some(field) = at.id.or(other)
            && !self.full(self.bound.len())
        {
            let field = field.text.get(..WORD).unwrap_or(field.text);
            self.bound.push((variable.to_owned(), field.to_owned()));
        }
    }

    fn deed(&mut self, deed: Option<Action>) {
        if !self.deeds.contains(&deed) {
            self.deeds.push(deed);
        }
    }

    /// `$x: ID = 901`
    fn preset(&mut self, variable: Option<&str>, value: Option<&str>) {
        let Some(variable) = variable else { return };
        self.unread |= value.is_none();
        if let Some(value) = value
            && !self.full(self.defaults.len())
        {
            self.defaults.push((variable.to_owned(), value.to_owned()));
        }
    }

    /// Whoever keeps only a part of a document has not read it.
    fn full(&mut self, kept: usize) -> bool {
        self.unread |= kept == USES;
        kept == USES
    }

    fn literal(&mut self, at: Level<'_>, name: Option<Name<'_>>, literal: Option<&str>) {
        self.wide += usize::from(at.turned && at.id.is_some());
        let other = at.other.filter(|_| at.within && at.id.is_none());
        match (other, literal) {
            (Some(field), Some(text)) => self.number(field.text, text),
            (Some(_), None) => self.unread = true,
            _ => {}
        }
        match (at.id, literal) {
            (Some(field), Some(id)) if !id.is_empty() => self.id(field.text, id),
            (Some(_), None) => self.unread = true,
            // `deletePatient(patient: 999)`: a change of something unnamed.
            (None, Some(text)) if self.changes && !name.is_some_and(size) => {
                self.unread |= identifier(text) && text.bytes().any(|b| b.is_ascii_digit());
            }
            _ => {}
        }
    }
}

fn size(name: Name<'_>) -> bool {
    name.says == Says::Page || matches!(name.text, "first" | "last")
}

fn word(text: &str, more: &str) -> usize {
    text.find(|c: char| !(c.is_alphanumeric() || c == '_' || more.contains(c)))
        .unwrap_or(text.len())
}

/// What comes after the blanks, commas and comments.
fn ignored(text: &str) -> &str {
    let blank = |c: char| c.is_whitespace() || matches!(c, ',' | '\u{feff}');
    let mut text = text.trim_start_matches(blank);
    while text.starts_with('#') {
        let end = text.find(['\n', '\r']).unwrap_or(text.len());
        text = text.split_at(end).1.trim_start_matches(blank);
    }
    text
}

/// A quoted literal, unless its escapes are unknown, and its length with the
/// quotes.
fn string(text: &str) -> Option<(Option<Cow<'_, str>>, usize)> {
    let quote = if text.starts_with("\"\"\"") {
        "\"\"\""
    } else {
        "\""
    };
    let inner = text.get(quote.len()..)?;
    let mut at = 0;
    let mut escaped = false;
    while let Some(c) = inner.get(at..)?.chars().next() {
        if c == '\\' {
            escaped = true;
            let after = inner.get(at + 1..)?;
            // Only `\"""` is an escape in a block.
            at += 1 + match quote {
                "\"" => after.chars().next()?.len_utf8(),
                block if after.starts_with(block) => block.len(),
                _ => 0,
            };
        } else if inner.get(at..)?.starts_with(quote) {
            let length = at + 2 * quote.len();
            let literal = match inner.get(..at)?.trim() {
                plain if !escaped => Some(Cow::Borrowed(plain)),
                block if quote.len() > 1 => Some(Cow::Owned(block.replace("\\\"\"\"", quote))),
                // They are those of JSON.
                _ => serde_json::from_str(text.get(..length)?).ok(),
            };
            return Some((literal, length));
        } else {
            at += c.len_utf8();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> (Vec<String>, bool) {
        let mut found = Embedded::default();
        found.graphql(text);
        let ids = found.ids.into_iter().map(|(_, id)| id).collect();
        (ids, found.unread)
    }

    #[test]
    fn a_document_gives_the_numbers_it_spells_out() {
        for (text, expected) in [
            ("mutation { deletePatient(id: 999) { ok } }", &["999"][..]),
            ("{ a: patient(id:\"p-9\") { id name } }", &["p-9"]),
            ("{ patient(id: \"\"\"999\"\"\") { id } }", &["999"]),
            ("{ patient(id: \"\\u0039\") { id } }", &["9"]),
            // A backslash in a block only escapes the quotes that end it.
            ("{ a(x: \"\"\"\\\\\"\"\" (id: 1) \"\"\") b(id: 2) }", &["2"]),
            (
                "query Q($id: ID! = 999) { patient(id: $id) { id } }",
                &["999"],
            ),
            ("{ patients(where: {id: {_eq: 999}}) { id } }", &["999"]),
            ("mutation { remove(ids: [7, 8]) }", &["7", "8"]),
            ("{ x # (id: 1)\n (id: 2) }", &["2"]),
            // Neither a page size nor the text of a note selects a record.
            (
                "query Q($id: ID!) { patient(id: $id) { notes(first: 10) { id } } }",
                &[],
            ),
            ("mutation { note(text: \"see id: 999\") { id } }", &[]),
        ] {
            assert_eq!(
                ids(text),
                (expected.iter().map(ToString::to_string).collect(), false),
                "{text}"
            );
        }
        for text in [
            "{ patient(id: \"\\u{39}\") { id } }",
            "{ patient(id: \"9",
            "{ patient(id: $ id) { id } }",
            "mutation { deletePatient(patient: 999) { ok } }",
        ] {
            assert!(ids(text).1, "{text}");
        }
    }
}
