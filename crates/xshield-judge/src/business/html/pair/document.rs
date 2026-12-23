use super::{
    ContextKey, Field, Mark, Menu, Reader, Tag, forms, navigation, secret, valid_name, value_mark,
    word,
};
use crate::business::request::{authority_field, selector};

enum Reference {
    Current,
    Revision(Mark),
}

// One row lives only until the common HTML stack closes its li or tr.
// A comparison icon may accompany a historical link but cannot replace it.
#[derive(Default)]
struct Row {
    depth: usize,
    choice: Option<Mark>,
    link: Option<Reference>,
    icon: Option<Mark>,
    declared: Option<bool>,
}

impl Row {
    fn declaration(&mut self, tag: &Tag<'_>) -> Option<()> {
        if let Some(value) = tag.get("aria-current") {
            let current = match value {
                "true" | "page" => true,
                "false" => false,
                _ => return None,
            };
            if self
                .declared
                .replace(current)
                .is_some_and(|old| old != current)
            {
                return None;
            }
        }
        Some(())
    }

    fn link(&mut self, key: &ContextKey, query: Option<&str>) -> Option<()> {
        let link = if let Some(query) = query {
            let rev = query.strip_prefix("rev=")?;
            let icon = rev
                .strip_suffix("&do=diff")
                .or_else(|| rev.strip_suffix("&amp;do=diff"));
            let value = value_mark(key, revision(icon.unwrap_or(rev))?);
            if icon.is_some() {
                return self.icon.replace(value).is_none().then_some(());
            }
            Reference::Revision(value)
        } else {
            Reference::Current
        };
        self.link.replace(link).is_none().then_some(())
    }

    fn is_current(&self) -> Option<bool> {
        let choice = self.choice?;
        let current = match self.link.as_ref()? {
            Reference::Current if self.icon.is_none() => true,
            Reference::Revision(value)
                if *value == choice && self.icon.is_none_or(|v| v == choice) =>
            {
                false
            }
            _ => return None,
        };
        self.declared
            .is_none_or(|v| v == current)
            .then_some(current)
    }
}

fn revision(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c)))
    .then_some(value)
}

#[derive(Default, PartialEq, Eq)]
enum Position {
    #[default]
    Outside,
    Other,
    Separate,
    Pair,
    Invalid,
}

#[derive(Default)]
pub(in crate::business::html) struct Document {
    position: Position,
    owners: Vec<(Mark, bool)>,
    query: Option<Mark>,
    fields: Vec<Field>,
    hidden: Option<Mark>,
    submit: Option<Mark>,
    group: Option<Mark>,
    row: Option<Row>,
    options: u8,
    current: Option<u8>,
}

impl Document {
    pub(in crate::business::html) fn new(path: &str) -> Option<Self> {
        forms::path_ok(path).then(Self::default)
    }

    pub(in crate::business::html) fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        path: &str,
        depth: usize,
        unavailable: bool,
    ) -> Option<()> {
        let name = tag.name.as_str();
        if self.position == Position::Invalid
            || tag.get("formaction").is_some()
            || (self.position != Position::Separate
                && tag
                    .get("formmethod")
                    .is_some_and(|v| v.eq_ignore_ascii_case("post")))
        {
            return None;
        }
        // An external submitter is unrelated only if its owner was already
        // parsed and posts or reads a different, unambiguous local path.
        if let Some(id) = tag.get("form") {
            if self.position != Position::Outside
                || !matches!(name, "button" | "input")
                || id.len() > 64
                || !word(id)
                || reader.sensitive(id)
                || !self
                    .owners
                    .contains(&(reader.key.mac("pair.owner", id.as_bytes()), true))
            {
                return None;
            }
            return Some(());
        }
        if name == "form" {
            return self.open(reader, tag, path, unavailable);
        }
        if self.position != Position::Pair {
            return Some(());
        }
        if name.contains('-') || tag.get("is").is_some() {
            return None;
        }
        match name {
            "li" | "tr" => {
                if unavailable || self.row.is_some() {
                    return None;
                }
                let mut row = Row {
                    depth,
                    ..Row::default()
                };
                row.declaration(tag)?;
                self.row = Some(row);
            }
            "a" => {
                if let Some(href) = tag.get("href") {
                    let (dest, query) = href
                        .split_once('?')
                        .map_or((href, None), |(p, q)| (p, Some(q)));
                    if dest == path {
                        if unavailable
                            || reader.sensitive(href)
                            || has(tag, &["download", "target", "onclick"])
                        {
                            return None;
                        }
                        let row = self.row.as_mut()?;
                        row.declaration(tag)?;
                        row.link(reader.key, query)?;
                    }
                }
            }
            "input" | "button" if !unavailable => self.control(reader, tag)?,
            "input" | "button" | "textarea" | "select" | "option" | "optgroup" | "object"
            | "datalist" | "template" | "script" | "style" | "noscript" | "iframe" | "embed"
            | "svg" | "math" | "xmp" | "plaintext" | "title" => return None,
            _ => {}
        }
        Some(())
    }

    fn open(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        path: &str,
        unavailable: bool,
    ) -> Option<()> {
        if self.position != Position::Outside {
            return None;
        }
        self.position = Position::Other;
        let separate = tag
            .get("action")
            .is_some_and(|action| forms::path_ok(action) && action != path);
        if let Some(id) = tag.get("id").filter(|id| id.len() <= 64 && word(id)) {
            let owner = reader.key.mac("pair.owner", id.as_bytes());
            if self.owners.len() >= forms::MAX_FIELDS
                || reader.sensitive(id)
                || self.owners.iter().any(|(seen, _)| *seen == owner)
            {
                return None;
            }
            self.owners.push((owner, separate));
        }
        if separate {
            self.position = Position::Separate;
            return Some(());
        }
        if !tag
            .get("method")
            .is_some_and(|v| v.eq_ignore_ascii_case("post"))
        {
            return Some(());
        }
        let action = tag.get("action")?;
        let (dest, query) = action.split_once('?').unwrap_or((action, ""));
        if !forms::path_ok(dest) {
            return None;
        }
        if dest != path {
            return Some(());
        }
        // A fragment is removed from the destination before the POST. Do
        // not silently skip a second form for the same wire destination.
        if query.contains('#') {
            return None;
        }
        if !navigation::history(query) {
            return Some(());
        }
        if self.query.is_some()
            || unavailable
            || reader.sensitive(action)
            || has(tag, &["target", "onsubmit"])
            || tag
                .get("enctype")
                .is_some_and(|v| !v.eq_ignore_ascii_case(forms::MEDIA))
            || tag
                .get("accept-charset")
                .is_some_and(|v| !v.eq_ignore_ascii_case("utf-8"))
        {
            return None;
        }
        self.position = Position::Pair;
        self.query = Some(reader.key.mac("business.query", query.as_bytes()));
        Some(())
    }

    fn control(&mut self, reader: &Reader<'_>, tag: &Tag<'_>) -> Option<()> {
        let name = tag.get("name")?;
        let value = tag.get("value").unwrap_or("");
        if self.fields.len() >= forms::MAX_FIELDS
            || !valid_name(reader.site, name)
            || value.contains(['&', '\u{fffd}'])
            || value.chars().any(char::is_control)
            || reader.sensitive(name)
            || reader.sensitive(value)
            || has(
                tag,
                &[
                    "formaction",
                    "formmethod",
                    "formenctype",
                    "formtarget",
                    "formnovalidate",
                    "readonly",
                    "multiple",
                    "dirname",
                    "checked",
                    "onclick",
                ],
            )
        {
            return None;
        }
        let field = Field::new(reader.key, name, value);
        let input = tag.name == "input";
        let ty = tag
            .get("type")
            .unwrap_or(if input { "text" } else { "submit" });
        let fixed = input && ty.eq_ignore_ascii_case("hidden");
        // The private fixed value is checked for equality in memory. No
        // redacted control may identify a selection or a submit action.
        if (!fixed && secret(reader.site, name))
            || (fixed && (selector(name) || authority_field(name)))
        {
            return None;
        }
        if input && ty.eq_ignore_ascii_case("checkbox") {
            let row = self.row.as_mut()?;
            if row.choice.is_some()
                || !word(name.strip_suffix("[]").unwrap_or(name))
                || self.group.is_some_and(|g| g != field.name)
                || self.fields.contains(&field)
                || tag.get("aria-checked").is_some_and(|v| v != "false")
            {
                return None;
            }
            revision(value)?;
            row.declaration(tag)?;
            row.choice = Some(field.value);
            self.group = Some(field.name);
        } else if self.row.is_some() {
            return None;
        } else if fixed && word(name) && !value.is_empty() && self.hidden.is_none() {
            self.hidden = Some(field.name);
        } else if ty.eq_ignore_ascii_case("submit")
            && (!input || tag.get("value").is_some())
            && comparison(tag, name, value)
            && self.submit.is_none()
        {
            self.submit = Some(field.name);
        } else {
            return None;
        }
        self.fields.push(field);
        Some(())
    }

    pub(in crate::business::html) fn end(&mut self, name: &str, depth: usize) {
        if self.position == Position::Invalid {
            return;
        }
        if self.row.as_ref().is_some_and(|row| row.depth == depth) {
            match self.row.take().and_then(|row| row.is_current()) {
                Some(true) if self.current.is_none() => self.current = Some(self.options),
                Some(false) => {}
                _ => {
                    self.position = Position::Invalid;
                    return;
                }
            }
            self.options += 1;
        }
        if name.eq_ignore_ascii_case("form") {
            self.position = Position::Outside;
        }
    }

    pub(in crate::business::html) fn finish(self) -> Option<Menu> {
        let group = self.group?;
        let hidden = self.hidden?;
        let submit = self.submit?;
        if self.position != Position::Outside
            || self.row.is_some()
            || !(2..=30).contains(&self.options)
            || group == hidden
            || group == submit
            || hidden == submit
        {
            return None;
        }
        Some(Menu {
            query: self.query?,
            fields: self.fields,
            group,
            current: self.current?,
        })
    }
}

fn has(tag: &Tag<'_>, names: &[&str]) -> bool {
    names.iter().any(|k| tag.get(k).is_some())
}

fn comparison(tag: &Tag<'_>, name: &str, value: &str) -> bool {
    let verb = |s: &str| s.eq_ignore_ascii_case("diff") || s.eq_ignore_ascii_case("compare");
    if super::super::operation(name).is_some()
        || ["data-action", "data-operation"]
            .iter()
            .any(|k| tag.get(k).is_some_and(|s| !verb(s)))
    {
        return false;
    }
    if let Some((_, sub)) = name.split_once('[') {
        return sub.strip_suffix(']').is_some_and(verb)
            && (matches!(value, "" | "1") || verb(value));
    }
    (verb(name) && matches!(value, "" | "1")) || verb(value)
}
