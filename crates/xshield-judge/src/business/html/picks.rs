//! Objects that a page hands out in its forms: a hidden `id`, or the options
//! of `<select name="ownerId">`.
use crate::business::origin::Named;

use super::{Reader, Tag, id_field, route_kind, secret};
use crate::business::{kind, request::leaf};
use crate::context::Digest16;

#[derive(Default)]
pub(super) struct Picks {
    form: Option<Digest16>,
    select: Option<Digest16>,
    /// It is a list of records, with room for more than one line.
    lines: bool,
    /// What the select calls its options.
    options: Option<String>,
}

impl Picks {
    pub(super) fn tag(&mut self, reader: &mut Reader<'_>, tag: &Tag<'_>, document: &str) {
        self.number(reader, tag);
        // `issue[priority_id]` is the `priority_id` of the row that is saved.
        let field = tag
            .get("name")
            .filter(|name| !secret(reader.site, name))
            .map(|name| leaf(name.trim_end_matches("[]")))
            .filter(|name| id_field(name) && !secret(reader.site, name));
        let named = |form: Option<Digest16>| {
            let field = field?;
            // `id` belongs to whatever the form is about.
            kind(reader.key, field.trim_end_matches("[]"))
                .or(form)
                .or_else(|| route_kind(reader.key, document))
        };
        let object = match tag.name.as_str() {
            "form" => {
                let path = tag.get("action").and_then(|url| url.split('?').next());
                self.form = path.and_then(|path| route_kind(reader.key, path));
                return;
            }
            "select" => {
                self.select = named(self.form);
                let size = tag
                    .get("size")
                    .and_then(|size| size.trim().parse::<u32>().ok());
                self.lines = size.is_some_and(|size| size > 1) || tag.get("multiple").is_some();
                return;
            }
            "option" => self.select,
            "input"
                if tag
                    .get("type")
                    .is_some_and(|ty| ["hidden", "radio", "checkbox"].contains(&ty)) =>
            {
                named(self.form)
            }
            _ => return,
        };
        if let (Some(kind), Some(id)) = (object, tag.get("value")) {
            let choice = tag.name == "option" && !self.lines;
            let named = if choice {
                Named::Mention
            } else {
                Named::Reference
            };
            reader.refer(id, kind, named);
            reader.hold(id);
        }
    }

    /// `<input name="inpNo" value="ZY0012">` shows that number.
    fn number(&mut self, reader: &mut Reader<'_>, tag: &Tag<'_>) {
        let name = || {
            let name = tag.get("name").filter(|name| !secret(reader.site, name))?;
            Some(leaf(name.trim_end_matches("[]")).to_owned())
        };
        match tag.name.as_str() {
            "select" => self.options = name(),
            "option" => {
                if let (Some(name), Some(value)) = (&self.options, tag.get("value")) {
                    reader.number(name, value);
                }
            }
            "input" => {
                if let (Some(name), Some(value)) = (name(), tag.get("value")) {
                    reader.number(&name, value);
                }
            }
            _ => {}
        }
    }

    pub(super) fn end(&mut self, name: &str) {
        match name.to_ascii_lowercase().as_str() {
            "form" => self.form = None,
            "select" => (self.select, self.options) = (None, None),
            _ => {}
        }
    }
}
