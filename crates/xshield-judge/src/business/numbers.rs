//! The other numbers of a record: `inpNo`, or `zyh` in a system that names its
//! fields in pinyin. A response says which row has such a number, so a request
//! that sends it under the same name means that row. Only the name tells that
//! 5 is a bed here and no patient, so the number never answers for an `id`, or
//! for a number in an address.
use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};
use xshield_core::context::SiteSpec;

use super::origin::scalar;
use super::written::measure;
use super::{Action, ContextKey, Digest16, Shared, Target, id_field, kind, secret};

/// Bounds the numbers of one response, and among them those that only describe
/// a row, such as `zt: 1`.
const SHOWN: usize = 4096;
const PLAIN: usize = 1024;
/// Bounds the rows kept for one number.
pub(super) const ROWS: usize = 64;
/// So many rows of a list must have numbers that differ, before a column counts
/// as their number.
const DIFFERENT: usize = 3;
const COMPARED: usize = 100;
/// Bounds what is kept per site: columns, and each half of the pairs.
const COLUMNS: usize = 4096;
const PAIRS: usize = 131_072;

/// What a field is called, without the plural of `zyhs` and `zyhList`. `None`
/// if the name says nothing by itself, and the kind of its row is not known.
fn column(key: &ContextKey, name: &str, row: Option<Digest16>) -> Option<Digest16> {
    let name = name.trim_end_matches("[]").to_ascii_lowercase();
    let name = name.replace(['-', '_'], "");
    let name = ["list", "str", "arr", "s"]
        .iter()
        .find_map(|end| name.strip_suffix(end).filter(|stem| stem.len() >= 2))
        .unwrap_or(&name);
    match name {
        // The number of the row itself, or of anything.
        "" | "id" | "uid" | "uuid" | "guid" | "pk" | "keyvalue" | "value" | "val" | "v" | "x"
        | "item" | "object" | "record" | "target" | "row" => None,
        "code" | "key" | "no" | "num" | "number" | "sn" | "serial" | "ref" | "name" | "type"
        | "parent" | "parentid" | "parentcode" | "bh" | "bm" | "dm" | "xh" | "lsh" => {
            let bytes = [&row?[..], name.as_bytes()].concat();
            Some(key.mac("business.column", &bytes))
        }
        name => Some(key.mac("business.column", name.as_bytes())),
    }
}

/// A column that numbers the rows of one kind.
fn counts(key: &ContextKey, column: Digest16, row: Option<Digest16>) -> Digest16 {
    key.mac(
        "business.counts",
        &[column, row.unwrap_or_default()].concat(),
    )
}

fn digits(text: &str) -> usize {
    text.bytes().filter(u8::is_ascii_digit).count()
}

/// Whether somebody gave this number to one thing: `ZY0012`, `2026000101`, or
/// a random one. A quantity, a day, a telephone and an identity card are none.
fn assigned(text: &str) -> bool {
    let plain = text.replace(['-', '_'], "");
    if plain.len() == 32 && plain.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // `20260101-0007` is the seventh of that day. Six digits would be a time.
    let serial = text.split_once(['-', '_']).is_some_and(|(day, serial)| {
        day.len() == 8
            && digits(day) == 8
            && (1..6).contains(&serial.len())
            && digits(serial) == serial.len()
    });
    if serial {
        return true;
    }
    if !plain.bytes().all(|b| b.is_ascii_alphanumeric()) || super::request::dated(text) {
        return false;
    }
    let number = plain.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    if number.len() < plain.len() {
        return digits(number) >= 3;
    }
    if digits(number) < number.len() {
        return digits(number) >= 6;
    }
    let part = |from: usize, to: usize| {
        let part = number.get(from..to).and_then(|part| part.parse().ok());
        part.unwrap_or(0_u32)
    };
    let day = |at: usize| {
        (1900..2100).contains(&part(at, at + 4))
            && (1..=12).contains(&part(at + 4, at + 6))
            && (1..=31).contains(&part(at + 6, at + 8))
    };
    match number.len() {
        0..=3 => false,
        4 | 5 => number.starts_with('0'),
        // Seconds, milliseconds and telephones.
        10 | 13 if (15..=19).contains(&part(0, 2)) => false,
        11 if (13..=19).contains(&part(0, 2)) => false,
        8 | 12 | 14 | 17 => !day(0),
        18 => !day(6),
        _ => true,
    }
}

/// A number under the name of its field, in one response.
pub(crate) struct Shown {
    pub value: Digest16,
    /// The rows that have it, and whether there are more of them.
    pub rows: Vec<Target>,
    pub many: bool,
    /// Somebody wrote it there who had not seen it.
    pub doubted: bool,
    /// How `Written` remembers this field, and a form that held it.
    written: Target,
    held: Option<Digest16>,
    /// The kind of row whose own number it is by its name, such as `orderNo`.
    own: Option<Digest16>,
    plain: bool,
}

/// The numbers of one response.
#[derive(Default)]
pub(crate) struct Response {
    pub(super) shown: HashMap<Digest16, Shown>,
    plain: usize,
    columns: HashSet<Digest16>,
}

impl Response {
    /// The fields of one object, and the row that it is, if it says so.
    pub(super) fn row(
        &mut self,
        key: &ContextKey,
        site: &SiteSpec,
        row: &Map<String, Value>,
        own: Option<(&str, Target)>,
        sensitive: impl Fn(&str) -> bool,
    ) {
        for (name, value) in row {
            if own.is_some_and(|(own, _)| own == name) || secret(site, name) {
                continue;
            }
            if let Some(text) = scalar(value).filter(|text| !sensitive(text)) {
                let target = own.map(|(_, target)| target);
                self.field(key, (name, &text), target, None);
            }
        }
    }

    pub(super) fn field(
        &mut self,
        key: &ContextKey,
        (name, text): (&str, &str),
        row: Option<Target>,
        held: Option<Digest16>,
    ) {
        let plain = !(id_field(name) || assigned(text));
        let full = self.shown.len() >= SHOWN || plain && self.plain >= PLAIN;
        if digits(text) == 0 || measure(name) {
            return;
        }
        let Some(column) = column(key, name, row.and_then(|row| row.kind)) else {
            return;
        };
        let value = key.mac("value", text.as_bytes());
        let number = key.mac("business.number", &[column, value].concat());
        if full && !self.shown.contains_key(&number) {
            return;
        }
        self.plain += usize::from(plain);
        let shown = self.shown.entry(number).or_insert_with(|| Shown {
            value,
            rows: Vec::new(),
            many: false,
            doubted: false,
            written: Target {
                id: value,
                kind: kind(key, name),
            },
            held,
            own: kind(key, name).filter(|_| super::origin::own_code(name)),
            plain,
        });
        if let Some(row) = row.filter(|row| !shown.rows.contains(row)) {
            if shown.rows.len() < ROWS {
                shown.rows.push(row);
            } else {
                shown.many = true;
            }
        }
    }

    /// Find the columns in which every row has a number of its own.
    pub(super) fn compare(&mut self, key: &ContextKey, rows: &[Value], of: Option<Digest16>) {
        let rows = || rows.iter().take(COMPARED).filter_map(Value::as_object);
        let Some(first) = rows().next() else { return };
        for name in first.keys().filter(|name| !measure(name)) {
            let mut seen = HashSet::new();
            let mut length = None;
            let different = (rows().filter_map(|row| row.get(name)))
                .filter(|value| !value.is_null() && *value != "")
                .all(|value| {
                    scalar(value).is_some_and(|text| {
                        // `120000` may be an amount.
                        let long = value.is_string() || text.len() >= 8;
                        let alike = *length.get_or_insert(text.len()) == text.len();
                        long && alike && assigned(&text) && seen.insert(text)
                    })
                });
            if different
                && seen.len() >= DIFFERENT
                && let Some(column) = column(key, name, of)
            {
                self.columns.extend([column, counts(key, column, of)]);
                self.columns.extend(kind(key, name));
            }
        }
    }

    /// Mark what somebody wrote who had not seen it. What a row had before
    /// remains its number, whoever writes it later, and so does what the row
    /// calls its own, `patientNo` of a patient.
    pub(super) fn distrust(&mut self, shared: &Shared) {
        for (number, shown) in &mut self.shown {
            let held = shown
                .held
                .is_some_and(|mark| shared.written.contains(&mark));
            if held || shared.written.doubts(shown.written) {
                let own = shown.own;
                shown.rows.retain(|row| {
                    own.is_some() && row.kind == own || shared.columns.had(&pair(*number, *row))
                });
                shown.doubted = shown.rows.is_empty();
            }
        }
    }

    pub(super) fn columns(&self) -> impl Iterator<Item = Digest16> {
        self.columns.iter().copied()
    }

    pub(super) fn pairs(&self) -> impl Iterator<Item = Digest16> {
        let shown = self.shown.iter();
        let shown = shown.filter(|(_, shown)| !shown.doubted && !shown.plain && !shown.many);
        shown.flat_map(|(number, shown)| shown.rows.iter().map(|row| pair(*number, *row)))
    }
}

/// A row and a number that it has. Both are digests of the same key.
fn pair(number: Digest16, row: Target) -> Digest16 {
    let kind = row.kind.unwrap_or_default();
    let mut pair = number;
    for (at, byte) in pair.iter_mut().enumerate() {
        *byte ^= row.id[(at + 5) % 16].rotate_left(3) ^ kind[(at + 11) % 16].rotate_left(5);
    }
    pair
}

/// What the responses of a site say about its numbers.
#[derive(Debug, Default)]
pub(crate) struct Columns {
    known: HashSet<Digest16>,
    /// Rows with their numbers. The oldest half is dropped when the newest is
    /// full.
    recent: HashSet<Digest16>,
    older: HashSet<Digest16>,
}

impl Columns {
    pub(crate) fn learn(&mut self, response: &Response) {
        for column in response.columns() {
            if self.known.len() < COLUMNS {
                self.known.insert(column);
            }
        }
        for pair in response.pairs() {
            if self.recent.contains(&pair) {
                continue;
            }
            if self.recent.len() >= PAIRS {
                self.older = std::mem::take(&mut self.recent);
            }
            self.recent.insert(pair);
        }
    }

    /// Whether the site numbers records by this column, or by fields that name
    /// this kind.
    pub(super) fn contains(&self, column: &Digest16) -> bool {
        self.known.contains(column)
    }

    /// The same for the name of a field.
    pub(super) fn numbers(
        &self,
        key: &ContextKey,
        name: &str,
        collection: Option<Digest16>,
    ) -> bool {
        column(key, name, collection).is_some_and(|column| self.contains(&column))
    }

    fn had(&self, pair: &Digest16) -> bool {
        self.recent.contains(pair) || self.older.contains(pair)
    }
}

/// What the request does with a number that a field sends.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Does {
    /// It may narrow what a request reads, or select what one changes.
    pub narrows: bool,
    pub selects: bool,
    /// A request that only reads takes its parameters from here.
    pub reads: bool,
}

/// A text that a request sends, JSON or a GraphQL document: where it stands,
/// and the numbers in it with the names of their fields.
#[derive(Debug)]
pub(super) struct Inside {
    pub at: String,
    pub numbers: Vec<(String, String)>,
}

/// A number that a request sends under the name of a field.
#[derive(Debug, Clone)]
pub(super) struct Sent {
    pub at: String,
    pub name: String,
    pub target: Target,
    /// The same number without a sign or zeros before it.
    pub plain: Digest16,
    /// The name itself says that it selects a record, as in `inpNo`.
    pub named: bool,
    pub does: Does,
    pub number: Option<Digest16>,
    /// The site numbers records by this column, whatever its name says.
    pub counted: bool,
    /// The kinds of records that its operation works on, if the request says so.
    pub kinds: Vec<Digest16>,
    /// It numbers those very records, or may.
    pub own: bool,
    /// The fields of a GraphQL document that take it, and what they do if all
    /// of them do the same.
    pub calls: Vec<usize>,
    pub action: Option<Action>,
}

/// A field name longer than this is none of an application. Its end, which
/// says what it holds, stands for it: every number found under it keeps it.
const NAME: usize = 256;

impl Sent {
    pub(super) fn new((at, name): (&str, &str), target: Target) -> Self {
        let start = name.len().saturating_sub(NAME);
        let start = (start..=name.len()).find(|start| name.is_char_boundary(*start));
        let name = name.get(start.unwrap_or_default()..).unwrap_or_default();
        Self {
            at: at.to_owned(),
            name: name.to_owned(),
            target,
            plain: target.id,
            named: true,
            does: Does::default(),
            number: None,
            counted: false,
            kinds: Vec::new(),
            own: false,
            calls: Vec::new(),
            action: None,
        }
    }

    pub(super) fn settle(&mut self, key: &ContextKey, columns: Option<&Columns>) {
        let known = |name| columns.is_some_and(|columns| columns.contains(&name));
        // `code` is another column for every kind of row.
        let kinds = self.kinds.iter().copied().map(Some).chain([None]);
        let mut all = kinds.filter_map(|kind| column(key, &self.name, kind));
        let first = all.next();
        let Some(column) = first
            .filter(|c| known(*c))
            .or(all.find(|c| known(*c)))
            .or(first)
        else {
            return;
        };
        self.number = Some(key.mac("business.number", &[column, self.target.id].concat()));
        self.counted = known(column);
        self.own = if self.kinds.is_empty() {
            self.counted
        } else {
            let name = kind(key, &self.name);
            let mut kinds = self.kinds.iter().copied().map(Some);
            kinds.any(|own| name == own || known(counts(key, column, own)))
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_that_somebody_gave_differ_from_amounts_and_days() {
        for text in [
            "ZY0012",
            "2026000101",
            "000123",
            "0012",
            "B-230107",
            "20260101-0007",
            "7f8de1a24c554f1e9a3b0c9d8e7f6a51",
            "7f8de1a2-4c55-4f1e-9a3b-0c9d8e7f6a51",
        ] {
            assert!(assigned(text), "{text}");
        }
        for text in [
            "5",
            "120",
            "2026",
            "A1",
            "2026-12-31",
            "20261231",
            "20261231120000",
            "13800138000",
            "1767225600",
            "1767225600000",
            "110101199001011234",
            "3.5",
        ] {
            assert!(!assigned(text), "{text}");
        }
    }
}
