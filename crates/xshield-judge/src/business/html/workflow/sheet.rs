//! Collect one closed native form during the existing bounded HTML walk.
use super::Link;
use super::{Controls, Field, Offer, SelectedState, Target, editor, field, forms, state};
use crate::business::html::{Reader, Tag};
use crate::business::html::{navigation, pair, radio};
use crate::context::ContextKey;

mod cards;

#[derive(PartialEq, Eq)]
enum Position {
    Before,
    Inside,
    After,
}

struct Ancestor {
    name: String,
    blocked: bool,
    unavailable: bool,
    object: Option<Target>,
}

impl Ancestor {
    fn new(reader: &Reader<'_>, tag: &Tag<'_>, parent: Option<&Self>) -> Self {
        let name = tag.name.as_str();
        let declared = tag
            .attrs
            .iter()
            .any(|(name, _)| name.strip_prefix("data-").is_some_and(super::id_field));
        let object = tag.id(reader).map(|owner| Target {
            id: reader.key.mac("value", owner.id.as_bytes()),
            kind: owner.kind,
        });
        let unavailable = unavailable(tag)
            || (declared && object.is_none())
            || parent.is_some_and(|p| p.unavailable || object.is_some_and(|t| !p.contains(t)))
            || matches!(
                name,
                "noscript" | "iframe" | "object" | "svg" | "math" | "datalist"
            )
            || name == "details" && tag.get("open").is_none();
        Self {
            name: name.to_owned(),
            blocked: unavailable || name == "fieldset" || parent.is_some_and(|p| p.blocked),
            unavailable,
            object: object.or_else(|| parent.and_then(|p| p.object)),
        }
    }

    fn contains(&self, target: Target) -> bool {
        self.object.is_none_or(|owner| {
            owner.id == target.id && owner.kind.is_none_or(|kind| target.kind == Some(kind))
        })
    }
}

/// The editor link and its destination are different responses. Track enclosing
/// restrictions on both, without treating a link as proof of a submitted form.
pub(in crate::business::html) struct Document {
    pair: Option<pair::Document>,
    destinations: navigation::Destinations,
    cards: cards::Cards,
    radio: Option<radio::Document>,
    sheet: Option<Sheet>,
    links: std::collections::HashSet<Link>,
    stack: Vec<Ancestor>,
}

impl Document {
    pub(in crate::business::html) fn new(reader: &Reader<'_>, path: &str) -> Self {
        Self {
            sheet: Sheet::new(reader, path),
            pair: pair::Document::new(path),
            destinations: navigation::Destinations::default(),
            cards: cards::Cards::default(),
            radio: radio::Document::new(reader, path),
            links: std::collections::HashSet::new(),
            stack: Vec::new(),
        }
    }

    pub(in crate::business::html) fn end(&mut self, name: &str) -> bool {
        let name = name.trim();
        if !self
            .stack
            .pop()
            .is_some_and(|open| open.name.eq_ignore_ascii_case(name))
        {
            return false;
        }
        if name.eq_ignore_ascii_case("form")
            && let Some(sheet) = &mut self.sheet
        {
            sheet.position = Position::After;
        }
        if let Some(radio) = &mut self.radio {
            radio.end(name, self.stack.len());
        }
        if let Some(pair) = &mut self.pair {
            pair.end(name, self.stack.len());
        }
        self.cards.end(self.stack.len());
        true
    }

    fn navigation(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        path: &str,
        caption: &str,
        here: &Ancestor,
    ) {
        if tag.name == "a"
            && !unavailable(tag)
            && self
                .stack
                .last()
                .is_none_or(|a| !a.blocked && a.object.is_none())
        {
            // An invalid or multiple owner declaration must still be seen
            // when another anchor claims this same document.
            let declared = here.blocked || here.object.is_some();
            if !declared || !self.stack.iter().any(|a| a.name == "form") {
                self.destinations.observe(reader, tag, caption, declared);
            }
        }
        if let Some(pair) = &mut self.pair
            && pair
                .tag(
                    reader,
                    tag,
                    path,
                    self.stack.len(),
                    here.unavailable || here.object.is_some(),
                )
                .is_none()
        {
            self.pair = None;
        }
    }

    pub(in crate::business::html) fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        path: &str,
    ) -> Option<()> {
        let name = tag.name.as_str();
        if self.stack.len() >= 64 || name == "base" {
            return None;
        }
        let here = Ancestor::new(reader, tag, self.stack.last());
        let blocked = here.blocked;
        self.cards.tag(reader, tag, caption, &here, &self.stack);
        self.navigation(reader, tag, path, caption, &here);
        let parent = self.stack.last();
        if let Some(radio) = &mut self.radio
            && radio
                .tag(
                    reader,
                    tag,
                    caption,
                    path,
                    self.stack.len(),
                    here.unavailable || !here.contains(radio.target()),
                )
                .is_none()
        {
            self.radio = None;
        }
        if let Some(form) = &mut self.sheet {
            if name == "form" && !here.contains(form.target) {
                return None;
            }
            form.tag(
                reader,
                tag,
                caption,
                path,
                parent.map(|p| p.name.as_str()),
                blocked,
            )?;
        }
        if !blocked
            && self.links.len() < 256
            && let Some(file) = super::super::dependency::linked(reader, tag)
        {
            self.links.insert(file);
        }
        if !blocked
            && name == "a"
            && self.links.len() < 256
            && let Some(href) = tag.get("href")
            && !reader.sensitive(href)
        {
            let (route, back) = href
                .split_once('?')
                .map_or((href, None), |(s, q)| (s, Some(q)));
            if route.ends_with("/edit")
                && editor(reader.key, route).is_some_and(|t| here.contains(t))
            {
                let key = reader.key.mac("business.document", route.as_bytes());
                if back.is_none() {
                    self.links.insert(Link::Exact(key));
                } else if forms::path_ok(path)
                    && back
                        .and_then(|q| q.strip_prefix("destination="))
                        .is_some_and(|value| super::percent_decode(value, false) == path)
                {
                    // A return link alone never explains a query-free GET.
                    self.links.insert(Link::ReturnToPage(key));
                }
            }
        }
        // The outer reader consumes the matching end tag for raw text.
        // A self-closing drawing under an inert SVG has no HTML end tag.
        // Never apply this to ordinary HTML elements or their children.
        if tag.closed && name == "path" && parent.is_some_and(|p| p.name == "svg") {
            return Some(());
        }
        if !matches!(
            name,
            "area"
                | "base"
                | "br"
                | "col"
                | "embed"
                | "hr"
                | "img"
                | "input"
                | "link"
                | "meta"
                | "param"
                | "source"
                | "track"
                | "wbr"
                | "script"
                | "template"
                | "style"
                | "textarea"
        ) {
            self.stack.push(here);
        }
        Some(())
    }

    pub(in crate::business::html) fn finish(self, key: &ContextKey) -> Option<super::EditorPage> {
        if !self.stack.is_empty() {
            return None;
        }
        Some(super::EditorPage {
            navigation: navigation::Page {
                complete: true,
                cards: self.cards.finish(),
                menu: self.pair.and_then(pair::Document::finish).map(Box::new),
                ..self.destinations.finish()
            },
            radio: self.radio.and_then(|form| form.finish(key)),
            links: self.links,
            offer: self.sheet.and_then(|form| form.finish(key)),
        })
    }
}

struct Sheet {
    target: Target,
    path: String,
    position: Position,
    controls: Controls,
    choices: Vec<SelectedState>,
    buttons: Vec<String>,
    select: bool,
    panel_field: Option<String>,
    panel_id: Option<String>,
}

impl Sheet {
    fn new(reader: &Reader<'_>, path: &str) -> Option<Self> {
        let target = editor(reader.key, path)?;
        if reader.sensitive(path) {
            return None;
        }
        Some(Self {
            target,
            path: path.to_owned(),
            position: Position::Before,
            controls: Controls::default(),
            choices: Vec::new(),
            buttons: Vec::new(),
            select: false,
            panel_field: None,
            panel_id: None,
        })
    }

    fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        document: &str,
        parent: Option<&str>,
        blocked: bool,
    ) -> Option<()> {
        let element = tag.name.as_str();
        if element == "base" || tag.get("form").is_some() {
            return None;
        }
        if element == "form" {
            if blocked {
                return None;
            }
            return self.open(tag, document);
        }
        if self.position != Position::Inside {
            return Some(());
        }
        // Only a single group of scalar controls. Bind neither subdocuments nor
        // external controls, overrides, repeated rows or script-only choices.
        if tag.id(reader).is_some()
            || [
                "formaction",
                "formenctype",
                "formmethod",
                "formtarget",
                "multiple",
                "readonly",
                "dirname",
            ]
            .iter()
            .any(|attr| tag.get(attr).is_some())
            || matches!(
                element,
                "base"
                    | "object"
                    | "template"
                    | "style"
                    | "script"
                    | "iframe"
                    | "optgroup"
                    | "datalist"
                    | "noscript"
                    | "svg"
                    | "math"
                    | "fieldset"
            )
        {
            return None;
        }
        if parent == Some("option") || (element == "option") != (parent == Some("select")) {
            return None;
        }
        if element == "input"
            && tag.get("disabled").is_some()
            && tag
                .get("type")
                .is_some_and(|ty| ty.eq_ignore_ascii_case("checkbox"))
        {
            // Disabled checkboxes are not successful controls. They can never
            // stand in for a submitted field.
            return Some(());
        }
        if blocked
            && matches!(
                element,
                "input" | "button" | "select" | "option" | "textarea" | "details"
            )
        {
            return None;
        }
        match element {
            "details" => {
                if tag.get("open").is_none() || self.panel_id.is_some() {
                    return None;
                }
                let id = tag.get("id")?;
                if id.len() > 128 || reader.sensitive(id) {
                    return None;
                }
                self.panel_id = Some(id.to_owned());
            }
            "input" | "select" | "textarea" | "button" => self.control(reader, tag, caption)?,
            "option" => {
                let option = state(tag.get("value")?)?;
                let label = caption.trim();
                if self.choices.contains(&option)
                    || !(option.name().eq_ignore_ascii_case(label)
                        || (option == SelectedState::Review
                            && label.eq_ignore_ascii_case("in review")))
                {
                    return None;
                }
                self.choices.push(option);
            }
            _ => {}
        }
        Some(())
    }

    fn open(&mut self, tag: &Tag<'_>, document: &str) -> Option<()> {
        if self.position != Position::Before
            || tag.get("action")? != document
            || !tag.get("method")?.eq_ignore_ascii_case("post")
            || tag
                .get("enctype")
                .is_some_and(|ty| !ty.eq_ignore_ascii_case(forms::MEDIA))
            || tag.get("target").is_some()
            || tag
                .get("accept-charset")
                .is_some_and(|s| !s.eq_ignore_ascii_case("utf-8"))
        {
            return None;
        }
        self.position = Position::Inside;
        Some(())
    }

    fn control(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, caption: &str) -> Option<()> {
        let name = tag.get("name")?;
        if reader.sensitive(name) {
            return None;
        }
        let kind = field(reader.site, name)?;
        let ty = tag.get("type").unwrap_or_default().to_ascii_lowercase();
        let value = tag.get("value").unwrap_or_default();
        match (kind, tag.name.as_str(), ty.as_str()) {
            (Field::Panel, "input", "hidden") if value.is_empty() && self.panel_field.is_none() => {
                self.panel_field = Some(name.to_owned());
                return Some(());
            }
            (Field::Hidden, "input", "hidden") if !reader.sensitive(value) => {}
            (Field::Text, "textarea", "") | (Field::Text, "input", "" | "text") => {}
            (Field::State, "select", "") if !self.select => self.select = true,
            (Field::Submit, "input" | "button", "submit") => {
                if self.buttons.len() >= 2
                    || self.buttons.iter().any(|s| s == value)
                    || tag.name == "button" && caption.trim() != value
                    || ["data-action", "data-operation", "aria-label"]
                        .iter()
                        .any(|attr| tag.get(attr).is_some_and(|label| label != value))
                {
                    return None;
                }
                self.buttons.push(value.to_owned());
                if value == "Preview" {
                    return Some(());
                }
            }
            _ => return None,
        }
        self.controls.insert(reader.key, name, kind, value)
    }

    fn finish(mut self, key: &ContextKey) -> Option<Offer> {
        if self.position != Position::After || self.choices.is_empty() {
            return None;
        }
        if let Some(name) = self.panel_field {
            // A tab picker may populate an initially empty hidden control with
            // the id of the sole open panel in the original document.
            self.controls
                .insert(key, &name, Field::Panel, &self.panel_id?)?;
        }
        Some(Offer {
            target: self.target,
            path: key.mac("business.document", self.path.as_bytes()),
            stamp: self.controls.seal(key, &self.path)?,
            choices: self.choices,
        })
    }
}

fn unavailable(tag: &Tag<'_>) -> bool {
    forms::disabled(tag)
        || tag.get("inert").is_some()
        || tag.get("style").is_some()
        || tag.get("class").is_some_and(|s| {
            s.split_ascii_whitespace()
                .any(|part| matches!(part, "hidden" | "visually-hidden" | "js-hide"))
        })
}
