//! Join one same-document action group to an ordinary form submission for
//! local observation. The join never supplies a right, verb or page report.
use super::{Reader, Tag, dependency, forms, id_field, secret, workflow};
use crate::business::{Target, credential_name};
use crate::context::ContextKey;
use crate::engine::RequestFacts;
use crate::trace::carries_credential;
use xshield_core::context::SiteSpec;
use xshield_core::context::trace::{TraceFormDetail, TraceFormHint};

type Mark = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::business) struct Route {
    pub target: Target,
    path: Mark,
}

pub(in crate::business) fn route(key: &ContextKey, path: &str) -> Option<Route> {
    let target = workflow::numbered(key, path)?;
    target.kind?;
    Some(Route {
        target,
        path: key.mac("business.document", path.as_bytes()),
    })
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        && !id_field(name)
        && !matches!(name, "_method" | "method" | "password" | "passwd")
}

fn name_mark(key: &ContextKey, name: &str) -> Mark {
    key.mac("radio.name", name.as_bytes())
}

fn value_mark(key: &ContextKey, name: &str, value: &str) -> Mark {
    key.mac("radio.value", format!("{name}\0{value}").as_bytes())
}

#[derive(Debug, Clone)]
enum Control {
    Value(Mark),
    Options { items: Vec<Mark>, reportable: bool },
    Button { value: Mark, preview: bool },
    Unchecked,
}

#[derive(Debug, Clone)]
struct Field {
    name: Mark,
    row: Option<usize>,
    control: Control,
}

#[derive(Debug, Clone)]
pub(in crate::business) struct Menu {
    pub route: Route,
    pub revision: Mark,
    group: Mark,
    ordered: Vec<(Mark, Option<TraceFormHint>)>,
    fields: Vec<Field>,
}

pub(in crate::business) struct Submission {
    group: Mark,
    choice: Mark,
    fields: Vec<(Mark, Mark)>,
    pub preview: bool,
}

// The final submit must repeat every offered choice, including any
// subordinate selectors. Fixed fields always match the original markup.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::business) struct Selection {
    pub count: u8,
    pub index: u8,
    pub hint: Option<TraceFormHint>,
    pub detail: Option<TraceFormDetail>,
    values: Vec<Mark>,
}

// Only exact codes on the issued control carry hints. A matching caption
// or submitted string alone cannot provide one.
fn operation_hint(code: &str) -> Option<TraceFormHint> {
    Some(match code {
        "accept" => TraceFormHint::TakeOwnership,
        "unassign" => TraceFormHint::ReleaseOwnership,
        "reassign" => TraceFormHint::Transfer,
        "resolve" => TraceFormHint::ResolveItem,
        "leave" => TraceFormHint::RetainState,
        _ => return None,
    })
}

impl Menu {
    pub(in crate::business) fn selected(&self, post: &Submission) -> Option<Selection> {
        if self.group != post.group {
            return None;
        }
        let index = self.ordered.iter().position(|(v, _)| *v == post.choice)?;
        let mut button = false;
        let mut matched = 0;
        let mut values = Vec::new();
        let mut detail = None;
        let mut seen_submenu = false;
        for field in &self.fields {
            let actual = post.fields.iter().find(|(name, _)| *name == field.name);
            if field.row.is_some_and(|i| i != index) {
                continue;
            }
            match (&field.control, actual) {
                (Control::Button { .. } | Control::Unchecked, None) => continue,
                (Control::Button { value, preview }, Some((_, got)))
                    if !button && post.preview == *preview && (post.preview || got == value) =>
                {
                    button = true;
                }
                (Control::Options { items, reportable }, Some((_, got))) => {
                    let pos = items.iter().position(|v| v == got)?;
                    if field.row.is_some() {
                        // Several child controls have no single unambiguous position.
                        detail = if !seen_submenu && *reportable && items.len() >= 2 {
                            Some(TraceFormDetail {
                                options: u8::try_from(items.len()).ok()?,
                                selected: u8::try_from(pos).ok()?,
                            })
                        } else {
                            None
                        };
                        seen_submenu = true;
                    }
                    values.push(*got);
                }
                (Control::Value(v), Some((_, got))) if got == v => {}
                _ => return None,
            }
            matched += 1;
        }
        (button && matched == post.fields.len()).then_some(Selection {
            count: u8::try_from(self.ordered.len()).ok()?,
            index: u8::try_from(index).ok()?,
            hint: self.ordered.get(index)?.1,
            detail,
            values,
        })
    }
}

// All form values, including clears, are compared inside the gateway.
// No posted value or keyed marker is serialized into a decision or a trace.
pub(in crate::business) fn submission(
    key: &ContextKey,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
) -> Option<Submission> {
    let mut choice = None;
    let mut fields = Vec::new();
    let mut preview = false;
    for pair in forms::form_body(req)?.split('&') {
        let (raw, val) = pair.split_once('=')?;
        let name = workflow::decode(raw)?;
        let value = workflow::decode(val)?;
        if !name_ok(&name) || value.len() > 4096 || carries_credential(&value, req.credential) {
            return None;
        }
        let k = name_mark(key, &name);
        let v = value_mark(key, &name, &value);
        if name == "preview" {
            use dependency::single;
            if value != "1"
                || single(req, "x-requested-with")? != "XMLHttpRequest"
                || single(req, "sec-fetch-site")? != "same-origin"
                || single(req, "sec-fetch-mode")? != "cors"
                || single(req, "sec-fetch-dest")? != "empty"
                || dependency::referring_path(req)? != req.path
            {
                return None;
            }
            preview = true;
        }
        if matches!(name.as_str(), "action" | "operation") {
            if choice.replace((k, v)).is_some() || secret(site, &name) {
                return None;
            }
        } else {
            if fields.len() >= forms::MAX_FIELDS || fields.iter().any(|&(n, _)| n == k) {
                return None;
            }
            fields.push((k, v));
        }
    }
    let (group, choice) = choice?;
    Some(Submission {
        group,
        choice,
        fields,
        preview,
    })
}

#[derive(PartialEq, Eq)]
enum Position {
    Before,
    Inside,
    After,
}

pub(in crate::business::html) struct Document {
    menu: Menu,
    position: Position,
    // Only while walking the response. Never retain a clear-text value in a session.
    group: Option<String>,
    select: Option<String>,
    row: Option<(usize, String)>,
    checked: bool,
    versions: Vec<Mark>,
}

impl Document {
    pub(in crate::business::html) fn new(reader: &Reader<'_>, path: &str) -> Option<Self> {
        Some(Self {
            menu: Menu {
                route: route(reader.key, path)?,
                revision: [0; 16],
                group: [0; 16],
                ordered: Vec::new(),
                fields: Vec::new(),
            },
            position: Position::Before,
            group: None,
            select: None,
            row: None,
            checked: false,
            versions: Vec::new(),
        })
    }

    pub(in crate::business::html) fn target(&self) -> Target {
        self.menu.route.target
    }

    pub(in crate::business::html) fn end(&mut self, name: &str, depth: usize) {
        if self.position != Position::Inside {
            return;
        }
        if self.row.as_ref().is_some_and(|(level, _)| depth < *level) {
            self.row = None;
        }
        if name.eq_ignore_ascii_case("select") {
            self.select = None;
        } else if name.eq_ignore_ascii_case("form") {
            self.position = Position::After;
        }
    }

    pub(in crate::business::html) fn tag(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        path: &str,
        depth: usize,
        unavailable: bool,
    ) -> Option<()> {
        let node = tag.name.as_str();
        if tag.get("form").is_some()
            || matches!(node, "template" | "iframe")
            || (node == "noscript" && self.position == Position::Inside)
        {
            return None;
        }
        if node == "form" {
            if self.position == Position::Inside {
                return None;
            }
            if tag
                .get("method")
                .is_some_and(|m| m.eq_ignore_ascii_case("post"))
            {
                let action = tag.get("action")?;
                let dest = action.split('#').next()?;
                if dest == path {
                    if self.position != Position::Before
                        || unavailable
                        || tag.get("target").is_some()
                        || tag
                            .get("enctype")
                            .is_some_and(|e| !e.eq_ignore_ascii_case(forms::MEDIA))
                    {
                        return None;
                    }
                    self.position = Position::Inside;
                } else if !forms::path_ok(dest) {
                    return None;
                }
            }
            return Some(());
        }
        if self.position != Position::Inside {
            return Some(());
        }
        if let Some(name) = self.select.as_deref() {
            if node != "option" || unavailable {
                return None;
            }
            let value = tag.get("value").unwrap_or_else(|| caption.trim());
            let Control::Options { items: options, .. } = &mut self.menu.fields.last_mut()?.control
            else {
                return None;
            };
            let v = value_mark(reader.key, name, value);
            if options.len() >= 64
                || options.contains(&v)
                || value.contains('&')
                || reader.sensitive(value)
            {
                return None;
            }
            options.push(v);
            return Some(());
        }
        if matches!(node, "input" | "button" | "select" | "textarea") {
            if unavailable
                || [
                    "formaction",
                    "formmethod",
                    "formenctype",
                    "formtarget",
                    "multiple",
                    "readonly",
                    "dirname",
                ]
                .iter()
                .any(|k| tag.get(k).is_some())
            {
                return None;
            }
            self.control(reader, tag, caption, depth)?;
        }
        Some(())
    }

    fn control(
        &mut self,
        reader: &Reader<'_>,
        tag: &Tag<'_>,
        caption: &str,
        depth: usize,
    ) -> Option<()> {
        let name = tag.get("name")?;
        let ty = match tag.name.as_str() {
            "input" => tag.get("type").unwrap_or("text"),
            "button" => tag.get("type").unwrap_or("submit"),
            n => n,
        };
        let value = if ty == "textarea" {
            caption.strip_prefix('\n').unwrap_or(caption)
        } else {
            tag.get("value").unwrap_or("")
        };
        if !name_ok(name) || value.len() > 4096 || value.contains('&') || reader.sensitive(value) {
            return None;
        }
        let key = reader.key;
        let mark = name_mark(key, name);
        let v = value_mark(key, name, value);
        if ty == "radio" {
            if !matches!(name, "action" | "operation")
                || secret(reader.site, name)
                || value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
                || self.group.as_deref().is_some_and(|n| n != name)
                || self.menu.ordered.len() >= 8
                || self.menu.ordered.iter().any(|(mark, _)| *mark == v)
            {
                return None;
            }
            if tag.get("checked").is_some() && std::mem::replace(&mut self.checked, true) {
                return None;
            }
            self.group = Some(name.into());
            self.menu.group = mark;
            self.menu.ordered.push((v, operation_hint(value)));
            self.row = Some((depth, format!("{name}_{value}_")));
            return Some(());
        }
        if self.menu.fields.len() >= forms::MAX_FIELDS
            || matches!(name, "action" | "operation")
            || self.menu.fields.iter().any(|field| field.name == mark)
        {
            return None;
        }
        let row = if name.starts_with("action_") || name.starts_with("operation_") {
            let (_, prefix) = self.row.as_ref()?;
            if !name.starts_with(prefix) {
                return None;
            }
            Some(self.menu.ordered.len().checked_sub(1)?)
        } else {
            None
        };
        let control = match ty {
            "hidden" | "textarea" | "text" => {
                if ty == "hidden"
                    && row.is_none()
                    && !value.is_empty()
                    && matches!(
                        name,
                        "revision" | "version" | "view_time" | "modified" | "last_modified"
                    )
                {
                    self.versions.push(v);
                }
                Control::Value(v)
            }
            "checkbox" if tag.get("checked").is_none() => Control::Unchecked,
            "select" => {
                self.select = Some(name.into());
                Control::Options {
                    items: Vec::new(),
                    reportable: !credential_name(reader.site, name)
                        && !crate::state::business_secret(
                            name,
                            reader.site.advanced().secret_fields(),
                        ),
                }
            }
            "submit" if row.is_none() && !value.is_empty() => Control::Button {
                value: v,
                preview: name == "preview",
            },
            _ => return None,
        };
        self.menu.fields.push(Field {
            name: mark,
            row,
            control,
        });
        Some(())
    }

    pub(in crate::business::html) fn finish(mut self, key: &ContextKey) -> Option<Menu> {
        if self.position != Position::After
            || !self.checked
            || self.versions.is_empty()
            || self.menu.ordered.len() < 2
        {
            return None;
        }
        // Reordering the hidden inputs on refresh does not identify a new revision.
        self.versions.sort_unstable();
        self.versions.push(self.menu.route.path);
        self.menu.revision = key.mac("radio.revision", self.versions.as_flattened());
        Some(self.menu)
    }
}
