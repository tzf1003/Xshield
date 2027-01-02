//! Values and addresses that a login of this site submitted without having
//! seen them. An application may show them later as a reference, `patientId`,
//! or as an address in JSON. That repeats its author and proves nothing.
use std::collections::HashMap;

use super::{Digest16, Target};

/// Bounds each of the two halves kept per site and kind of author.
const VALUES: usize = 262_144;
/// Bounds the kinds remembered for one value.
const KINDS: usize = 4;

/// The kinds of object that the author knew by this value. None, if the value
/// was new to its author.
type Known = Vec<Digest16>;
/// A value and the kind of object that its field names. 120 as a blood
/// pressure says nothing about patient 120.
type Field = (Digest16, Option<Digest16>);

#[derive(Debug, Default)]
struct Recent {
    new: HashMap<Field, Known>,
    old: HashMap<Field, Known>,
}

impl Recent {
    fn get(&self, value: &Field) -> Option<&Known> {
        self.new.get(value).or_else(|| self.old.get(value))
    }

    fn add(&mut self, value: Field, mut known: Known) -> bool {
        known.truncate(KINDS);
        if let Some(prior) = self.get(&value) {
            known.retain(|kind| prior.contains(kind));
        }
        if self.new.get(&value) == Some(&known) {
            return false;
        }
        if self.new.len() >= VALUES && !self.new.contains_key(&value) {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(value, known);
        true
    }
}

/// Visitors are not limited per login, and neither are fields that name no kind
/// of object the site ever showed. They have a table of their own and cannot
/// displace the rest of what logins wrote.
#[derive(Debug, Default)]
pub(crate) struct Written {
    logins: Recent,
    unlimited: Recent,
}

/// What one request adds to the table, once it is on its way to the origin. A
/// request that was refused told the application nothing.
#[derive(Debug, Default)]
pub(crate) struct Writes {
    visitor: bool,
    marks: Vec<Digest16>,
    values: Vec<(Target, Known)>,
}

impl Writes {
    pub(super) fn visitor(marks: Vec<Digest16>, values: Vec<Target>) -> Self {
        let values = values.into_iter().map(|v| (v, Known::new())).collect();
        Self {
            visitor: true,
            marks,
            values,
        }
    }

    pub(super) fn login(marks: Vec<Digest16>, values: Vec<(Target, Known)>) -> Self {
        Self {
            visitor: false,
            marks,
            values,
        }
    }

    /// Returns how much a login added to what is counted for it.
    pub(super) fn store(self, shared: &mut super::Shared) -> usize {
        let written = &mut shared.written;
        let marks = self
            .marks
            .into_iter()
            .map(|m| (Target::untyped(m), Vec::new()));
        if self.visitor {
            marks
                .chain(self.values)
                .for_each(|(value, _)| written.visitor(value));
            return 0;
        }
        let mut count = 0;
        for (value, known) in marks.chain(self.values) {
            // A blood pressure would use up what this login may add.
            let trusted =
                |kind: Digest16| shared.kinds.contains(&kind) || shared.columns.contains(&kind);
            if value.kind.is_some_and(|kind| !trusted(kind)) {
                written.unseen(value, known);
            } else {
                count += usize::from(written.login(value, known));
            }
        }
        count
    }
}

impl Written {
    /// Returns whether the value was not remembered like this before.
    pub(super) fn login(&mut self, value: Target, known: Known) -> bool {
        self.logins.add((value.id, value.kind), known)
    }

    pub(super) fn visitor(&mut self, value: Target) {
        self.unseen(value, Known::new());
    }

    /// A field whose kind of object the site has not shown so far.
    pub(super) fn unseen(&mut self, value: Target, known: Known) {
        self.unlimited.add((value.id, value.kind), known);
    }

    /// Whether an author made this object up, as far as it can be told.
    pub(super) fn doubts(&self, target: Target) -> bool {
        [&self.logins, &self.unlimited]
            .into_iter()
            .flat_map(|table| [target.kind, None].map(|kind| table.get(&(target.id, kind))))
            .flatten()
            // A hidden input called `id` does not say which kind it means.
            .any(|known| (target.kind).map_or(known.is_empty(), |kind| !known.contains(&kind)))
    }

    pub(super) fn contains(&self, mark: &Digest16) -> bool {
        let field = (*mark, None);
        self.logins.get(&field).is_some() || self.unlimited.get(&field).is_some()
    }
}

/// Fields that may refer to an object of any kind.
pub(super) fn vague(field: &str) -> bool {
    let words = super::kind_words(field);
    field.bytes().any(|b| b.is_ascii_digit())
        || words.last().is_some_and(|word| {
            matches!(
                word.as_str(),
                "to" | "from"
                    | "for"
                    | "with"
                    | "by"
                    | "ref"
                    | "reference"
                    | "link"
                    | "related"
                    | "relation"
                    | "parent"
                    | "source"
                    | "subject"
                    | "entity"
                    | "item"
                    | "record"
                    | "object"
                    | "target"
                    | "value"
                    | "val"
                    | "values"
                    | "data"
                    | "field"
                    | "attribute"
                    | "attr"
                    | "custom"
                    | "extra"
                    | "no"
                    | "sn"
                    | "q"
            )
        })
}

/// Fields whose numbers count, measure, date or arrange something.
pub(super) fn measure(field: &str) -> bool {
    let name: String = field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let ends = [
        "time", "date", "count", "total", "amount", "price", "size", "width", "height", "weight",
        "status", "state", "type", "level", "sort", "score", "version", "phone", "mobile", "email",
        "color", "enabled", "flag", "days", "hours", "minutes", "seconds",
    ];
    field.ends_with("At")
        || field.ends_with("_at")
        || !name.ends_with("account") && ends.iter().any(|end| name.ends_with(end))
        || matches!(
            name.as_str(),
            "" | "t"
                | "ts"
                | "v"
                | "r"
                | "rnd"
                | "rand"
                | "random"
                | "timestamp"
                | "nocache"
                | "since"
                | "until"
                | "start"
                | "end"
                | "before"
                | "after"
                | "year"
                | "month"
                | "day"
                | "days"
                | "hour"
                | "minute"
                | "duration"
                | "age"
                | "sex"
                | "gender"
                | "quantity"
                | "qty"
                | "num"
                | "max"
                | "min"
                | "position"
                | "seq"
                | "priority"
                | "progress"
                | "percent"
                | "rate"
                | "lang"
                | "locale"
                | "depth"
                | "x"
                | "y"
                | "zoom"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_doubted_unless_every_author_knew_it_as_that_kind() {
        let [patient, dept] = [[1; 16], [2; 16]].map(Some);
        let target = |id: u8, kind| Target { id: [id; 16], kind };
        let mut written = Written::default();
        assert!(!written.doubts(target(9, patient)));
        written.login(target(9, None), dept.into_iter().collect());
        assert!(written.doubts(target(9, patient)));
        assert!(!written.doubts(target(9, dept)));
        assert!(!written.doubts(target(9, None)));
        // Another author had never seen it.
        assert!(written.login(target(9, None), Vec::new()));
        assert!(!written.login(target(9, None), dept.into_iter().collect()));
        assert!(written.doubts(target(9, dept)) && written.doubts(target(9, None)));
        written.visitor(target(8, None));
        assert!(written.doubts(target(8, dept)));
        // A field that names its kind says nothing about another kind.
        written.visitor(target(7, dept));
        assert!(written.doubts(target(7, dept)));
        assert!(!written.doubts(target(7, patient)));
    }

    #[test]
    fn dates_and_amounts_are_no_object_numbers() {
        for name in ["createTime", "updated_at", "age", "bed_count", "_", "t"] {
            assert!(measure(name), "{name}");
        }
        for name in ["patient", "bed", "admission", "sn", "q", "seat", "account"] {
            assert!(!measure(name), "{name}");
        }
    }
}
