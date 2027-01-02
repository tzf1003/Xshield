//! Small, bounded reader for explicit local links, form and per-row controls.
//! Script contents, text outside controls and external links are never evidence.
mod dependency;
pub(crate) use dependency::style_digest;
mod forms;
pub(super) mod navigation;
mod offers;
pub(super) mod pair;
mod picks;
pub(super) mod radio;
pub(super) mod workflow;
pub(super) use forms::{Binding, is_form, submission};
pub(super) use offers::{
    Offer, Segment, address, document_name, documents, file, redirected, resolve,
};

use super::authored::Context;
use super::origin::Reader;
use super::place::Place;
use super::planted;
use super::reads::Beyond;
use super::request::routed;
use super::{
    Action, Actions, Permission, fixed, id_field, identifier, operation, record, route_kind, secret,
};
use crate::values::percent_decode;

pub(super) fn compatible(url: &str, id: &str) -> bool {
    link(url).is_some_and(|(_, target)| target.is_none_or(|target| target == id))
}

pub(super) fn link(url: &str) -> Option<(Option<Action>, Option<String>)> {
    if url.is_empty() || url.len() > 1024 || url.starts_with("//") || url.contains([':', '\\']) {
        return None;
    }
    let clean = url.split('#').next()?.replace("&amp;", "&");
    let (path, query) = clean.split_once('?').unwrap_or((&clean, ""));
    let inner = routed::unfold(query);
    let (path, query) = (inner.as_ref()).map_or((path, query), |(path, query)| (path, query));
    let mut action = None;
    let mut target = None;
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        let value = percent_decode(segment, false);
        if let Some(op) = Action::parse(&value.to_ascii_lowercase()) {
            action = Some(op);
        } else if identifier(&value) && value.bytes().any(|b| b.is_ascii_digit()) && !fixed(&value)
        {
            if target.is_some() {
                return None;
            }
            target = Some(value);
        }
    }
    for pair in query.split('&') {
        let Some((name, text)) = pair.split_once('=') else {
            continue;
        };
        let value = percent_decode(text, true);
        if id_field(name) {
            if !identifier(&value) || target.as_ref().is_some_and(|id| id != &value) {
                return None;
            }
            target = Some(value);
        } else if matches!(name, "action" | "op" | "operation") {
            action = operation(&value);
        }
    }
    Some((action, target))
}

/// The page script reads the same Chinese words. The verb leads: 编辑患者.
fn labelled(caption: &str) -> Option<Action> {
    let caption = caption.trim();
    let leads = |words: &[&str]| words.iter().any(|word| caption.starts_with(word));
    let words: [(Action, &[&str]); 6] = [
        (Action::View, &["查看", "详情", "浏览"]),
        (
            Action::Edit,
            &[
                "编辑", "修改", "保存", "更新", "重置", "分配", "授权", "启用", "停用", "解锁",
            ],
        ),
        (Action::Delete, &["删除", "移除", "清空", "强退"]),
        (Action::Approve, &["审批", "审核", "批准"]),
        (Action::Export, &["导出", "下载"]),
        (Action::Create, &["创建", "新增", "新建", "添加"]),
    ];
    if caption == "通过" {
        return Some(Action::Approve);
    }
    let short = caption.chars().count() <= 8;
    words
        .into_iter()
        .find_map(|(action, words)| (short && leads(words)).then_some(action))
}

fn scripts(url: &str) -> bool {
    let scheme = url.trim_start().get(..11);
    scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("javascript:"))
}

/// Pages keep the state of a whole component in one attribute.
const TAG_BYTES: usize = 1024 * 1024;

/// Split after a tag. A quoted attribute value may contain `>`.
fn split_tag(tail: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    let mut value = false;
    for (at, c) in tail.char_indices() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (None, '"' | '\'') if value => quote = Some(c),
            (None, '>') => return Some((&tail[..at], &tail[at + 1..])),
            _ => {}
        }
        value = quote.is_none() && (c == '=' || value && c.is_whitespace());
    }
    // An unclosed quote: read it as before, and let the tag fail.
    tail.split_once('>')
}

struct Tag<'a> {
    name: String,
    closed: bool,
    attrs: Vec<(String, &'a str)>,
}

impl<'a> Tag<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        // In foreign content an explicit slash after a quoted attribute or
        // whitespace closes an element. An unquoted value may end in '/'.
        let closed = raw.strip_suffix('/').is_some_and(|s| {
            s.ends_with(['"', '\''])
                || s.ends_with(char::is_whitespace)
                || !s.contains(char::is_whitespace)
        });
        let raw = raw.trim_end_matches('/');
        let end = raw.find(char::is_whitespace).unwrap_or(raw.len());
        let mut tag = Self {
            name: raw[..end].to_ascii_lowercase(),
            closed,
            attrs: Vec::new(),
        };
        let mut rest = raw[end..].trim_start();
        while !rest.is_empty() {
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '=')
                .unwrap_or(rest.len());
            if end == 0 || tag.attrs.len() >= 64 {
                return None;
            }
            let key = rest[..end].to_ascii_lowercase();
            rest = rest[end..].trim_start();
            let mut value = "";
            if let Some(tail) = rest.strip_prefix('=') {
                rest = tail.trim_start();
                if let Some(quote @ ('\'' | '"')) = rest.chars().next() {
                    (value, rest) = rest[1..].split_once(quote)?;
                } else {
                    let next = rest.find(char::is_whitespace).unwrap_or(rest.len());
                    (value, rest) = rest.split_at(next);
                }
            }
            if tag.attrs.iter().any(|(k, _)| k == &key) {
                return None;
            }
            tag.attrs.push((key, value));
            rest = rest.trim_start();
        }
        Some(tag)
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.attrs
            .iter()
            .find_map(|(k, v)| (k == name).then_some(*v))
    }

    /// Write a complete address of this site as a path.
    fn localize(&mut self, reader: &Reader<'_>) {
        for (name, value) in &mut self.attrs {
            if (matches!(name.as_str(), "href" | "action" | "formaction" | "src")
                || name.ends_with("-url"))
                && value.contains("://")
                && let Some(path) = reader.local(value)
            {
                *value = path;
            }
        }
    }

    fn id(&self, reader: &Reader<'_>) -> Option<forms::Owner<'a>> {
        let mut ids = self.attrs.iter().filter_map(|(field, id)| {
            let field = field.strip_prefix("data-")?;
            (id_field(field) && !secret(reader.site, field) && identifier(id)).then(|| {
                forms::Owner {
                    id,
                    kind: super::kind(reader.key, field),
                }
            })
        });
        let first = ids.next()?;
        ids.next().is_none().then_some(first)
    }

    /// The origin marks links that its users wrote.
    fn contributed(&self) -> bool {
        self.name == "a"
            && self.get("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace().any(|word| {
                    ["ugc", "nofollow"]
                        .iter()
                        .any(|w| word.eq_ignore_ascii_case(w))
                })
            })
    }

    /// The one object that a script call of this control names.
    fn called(&self) -> Option<(Option<Action>, Option<String>)> {
        let script = (self.get("onclick").or_else(|| self.get("ondblclick")))
            .or_else(|| self.get("href").filter(|url| scripts(url)))?;
        let (before, rest) = script.split_once('(')?;
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let name = before.rsplit(|c| !word(c)).next()?;
        let mut ids = (rest.split_once(')')?.0.split(','))
            .map(|value| value.trim().trim_matches(['"', '\'']))
            .filter(|id| identifier(id) && id.bytes().any(|b| b.is_ascii_digit()));
        let id = ids.next().filter(|_| ids.next().is_none())?;
        Some((operation(name), Some(id.to_owned())))
    }

    /// Greyed or put away by its own class or style.
    fn faded(&self) -> bool {
        let class = self.get("class").unwrap_or_default();
        let style = self.get("style").unwrap_or_default().to_ascii_lowercase();
        let hides = |rule: &str| {
            let (name, value) = rule.split_once(':').unwrap_or_default();
            let value = value.split('!').next().unwrap_or_default().trim();
            matches!(
                (name.trim(), value),
                ("display", "none") | ("visibility", "hidden")
            )
        };
        style.split(';').any(hides)
            || class.split_ascii_whitespace().any(|word| {
                let last = word.rsplit(['-', '_']).next();
                last.is_some_and(|last| last.eq_ignore_ascii_case("disabled"))
            })
    }

    fn control(&self, reader: &mut Reader<'_>, owner: Option<forms::Owner<'_>>, caption: &str) {
        let row = owner.map(|row| row.id);
        let url = self
            .get("href")
            .or_else(|| self.get("action"))
            .or_else(|| self.get("formaction"));
        // `<a href="javascript:del(101)">`, or a button with `onclick`.
        let url = url.filter(|url| !scripts(url));
        let called = self.called().filter(|_| url.is_none());
        let scripted = called.is_some();
        let (verb, target) = if let Some(url) = url {
            let Some(pair) = link(reader.site.below_home(url)) else {
                return;
            };
            pair
        } else {
            called.unwrap_or_default()
        };
        if row.is_some() && target.as_deref().is_some_and(|id| Some(id) != row) {
            return;
        }
        let Some(id) = target.as_deref().or(row) else {
            return;
        };
        let mut actions = Actions::new();
        for (name, text) in &self.attrs {
            if let Some(action) = name.strip_prefix("data-can-").and_then(Action::parse) {
                let state = match *text {
                    "true" | "1" => Permission::Allow,
                    "false" | "0" => Permission::Deny,
                    _ => continue,
                };
                record(&mut actions, action, state);
            }
        }
        if self.get("disabled").is_none()
            && self.get("hidden").is_none()
            && self.get("aria-disabled") != Some("true")
            && self.get("aria-hidden") != Some("true")
            && !(scripted && self.faded())
        {
            let op = self
                .get("data-action")
                .or_else(|| self.get("data-operation"))
                .or_else(|| self.get("aria-label"))
                .and_then(operation)
                .or(verb)
                .or_else(|| {
                    matches!(self.name.as_str(), "button" | "a")
                        .then(|| operation(caption.trim()).or_else(|| labelled(caption)))
                        .flatten()
                })
                .or_else(|| (self.name == "a" && target.is_some()).then_some(Action::View));
            if let Some(action) = op {
                record(&mut actions, action, Permission::Allow);
            }
        }
        if self.contributed() {
            // Whoever wrote the link cannot grant anything with it.
            actions.retain(|_, permission| *permission == Permission::Deny);
            if actions.is_empty() {
                return;
            }
        }
        // A local action URL may be named for the operation's destination
        // rather than the object. Keep the enclosing row's explicit type.
        let collection = owner.map_or_else(
            || {
                let (path, query) = url?.split_once('?').unwrap_or((url?, ""));
                let inner = routed::unfold(&query.replace("&amp;", "&"));
                route_kind(reader.key, inner.as_ref().map_or(path, |(path, _)| path))
            },
            |row| row.kind,
        );
        // A bare number needs the page to say what it is, unless a row does.
        let collection = if scripted && row.is_none() {
            let Some(page) = route_kind(reader.key, reader.document) else {
                return;
            };
            reader.guess(id, page);
            Some(page)
        } else {
            collection
        };
        let place = url
            .filter(|_| target.is_some())
            .and_then(|url| Place::link(reader.key, url, id));
        let marks = url
            .filter(|_| row.is_none())
            .and_then(|url| planted::marks(reader.key, reader.site, reader.document, url));
        if let Some(marks) = marks {
            let post = self.name == "form"
                && self
                    .get("method")
                    .is_some_and(|method| method.eq_ignore_ascii_case("post"));
            let method = if post { "POST" } else { "GET" };
            let follows = Beyond::link(reader.key, reader.site, method, url.unwrap_or_default());
            reader.add_link(id, (marks, follows), collection, place, actions);
        } else {
            (reader.context).get_or_insert_with(|| Context::control(reader.key, caption, id));
            reader.add(id, collection, place, actions);
        }
    }
}

pub(super) fn read(
    reader: &mut Reader<'_>,
    html: &str,
    document: &str,
) -> (Vec<Binding>, workflow::EditorPage, (Vec<Offer>, Vec<Offer>)) {
    let mut page = Page {
        workflow: Some(workflow::Document::new(reader, document)),
        styles: reader
            .public_entry(document)
            .then(dependency::Styles::default),
    };
    let mut forms = forms::Forms::default();
    let mut offers = offers::Offers::default();
    let mut picks = picks::Picks::default();
    let mut rest = html;
    let mut rows = Vec::<(String, forms::Owner<'_>, Context)>::new();
    let mut tags = 0;
    let mut skip = None::<String>;
    while let Some((_, tail)) = rest.split_once('<') {
        if let Some(comment) = tail.strip_prefix("!--") {
            let Some((_, after)) = comment.split_once("-->") else {
                reader.incomplete();
                return Default::default();
            };
            rest = after;
            continue;
        }
        let Some((raw, after)) = split_tag(tail) else {
            page = Page::default();
            break;
        };
        (rest, tags) = (after, tags + 1);
        if tags > 16_384 || raw.len() > TAG_BYTES {
            reader.incomplete();
            return Default::default();
        }
        if let Some(end) = &skip {
            if raw.trim().eq_ignore_ascii_case(end) {
                skip = None;
            }
            continue;
        }
        if let Some(name) = raw.strip_prefix('/') {
            page.close(reader, name.trim(), &mut forms, &mut rows);
            offers.end(reader, name.trim());
            picks.end(name.trim());
            continue;
        }
        if raw.starts_with(['!', '?']) {
            continue;
        }
        let Some(mut tag) = Tag::parse(raw) else {
            reader.incomplete();
            return Default::default();
        };
        tag.localize(reader);
        let caption = after.split('<').next().unwrap_or_default();
        page.tag(reader, &tag, caption, document);
        offers.tag(reader, &tag, document);
        picks.tag(reader, &tag, document);
        if matches!(tag.name.as_str(), "script" | "style" | "template") {
            if tag.name == "script" && tag.get("src").is_none() {
                let end = after.to_ascii_lowercase().find("</script");
                reader.read_script(end.map_or("", |end| &after[..end]));
            }
            skip = Some(format!("/{}", tag.name));
            continue;
        }
        let own = tag.id(reader);
        if tag.name == "tr" && own.is_none() {
            add_ticked(reader, after);
        }
        if let Some(id) = own
            && !raw.ends_with('/')
            && !void(&tag.name)
        {
            if rows.len() >= 16 {
                reader.incomplete();
                return Default::default();
            }
            let context = Context::element(reader.key, &tag.name, after, id.id);
            rows.push((tag.name.clone(), id, context));
        }
        let row = own.or_else(|| rows.last().map(|(_, id, _)| *id));
        if tag.name == "textarea" {
            skip = Some("/textarea".to_owned());
        }
        if forms.tag(reader, &tag, row, caption, document) {
            continue;
        }
        if own.is_some()
            || tag.get("data-action").is_some()
            || matches!(tag.name.as_str(), "a" | "button" | "form" | "input")
            // `<tr onclick="view('101')">`, but not `toggle(3)`.
            || tag.called().is_some_and(|(action, _)| action.is_some())
        {
            let beside = rows.last().filter(|(_, id, _)| Some(*id) == row);
            reader.context = beside.map(|(.., context)| context.clone());
            tag.control(reader, row, caption);
        }
    }
    (
        forms.finish(),
        page.finish(reader, skip.is_none()),
        offers.finish(),
    )
}

fn void(name: &str) -> bool {
    ["input", "img", "br", "hr", "meta", "link"].contains(&name)
}

fn add_ticked(reader: &mut Reader<'_>, after: &str) {
    if let Some(id) = ticked(reader, after) {
        let context = Context::element(reader.key, "tr", after, id);
        reader.ticked.push((id.to_owned(), context));
    }
}

/// The number of a table row whose only tick box is `name=ckItem value=101`.
/// The picks of the page already read a box that is called `ids`.
fn ticked<'h>(reader: &Reader<'_>, after: &'h str) -> Option<&'h str> {
    let mut found = None;
    for piece in after.split('<').skip(1) {
        let name = piece
            .split(|c: char| c.is_whitespace() || c == '>')
            .next()?;
        if ["/tr", "tr", "/table", "table"].map(|end| name.eq_ignore_ascii_case(end)) != [false; 4]
        {
            break;
        }
        if !name.eq_ignore_ascii_case("input") {
            continue;
        }
        let tag = Tag::parse(split_tag(piece)?.0)?;
        if !matches!(
            tag.get("type").map(str::to_ascii_lowercase).as_deref(),
            Some("checkbox" | "radio")
        ) {
            continue;
        }
        let known = |name: &str| id_field(super::request::leaf(name)) || secret(reader.site, name);
        // A page of switches has `value="1"` on every row.
        let id = tag.get("value").filter(|id| {
            !matches!(*id, "0" | "1") && identifier(id) && id.bytes().any(|b| b.is_ascii_digit())
        })?;
        if found.replace(id).is_some() || tag.get("name").is_some_and(known) {
            return None;
        }
    }
    found
}

// The head and native forms use the same bounded tokenizer. An ambiguous body
// invalidates the form without erasing a completed, unambiguous resource list.
#[derive(Default)]
struct Page {
    workflow: Option<workflow::Document>,
    styles: Option<dependency::Styles>,
}

impl Page {
    fn tag(&mut self, reader: &Reader<'_>, tag: &Tag<'_>, caption: &str, document: &str) {
        if let Some(head) = &mut self.styles
            && !head.tag(reader, tag)
        {
            self.styles = None;
        }
        if let Some(form) = &mut self.workflow
            && form.tag(reader, tag, caption, document).is_none()
        {
            self.workflow = None;
        }
    }
    fn close(
        &mut self,
        reader: &Reader<'_>,
        name: &str,
        forms: &mut forms::Forms<'_>,
        rows: &mut Vec<(String, forms::Owner<'_>, Context)>,
    ) {
        if let Some(head) = self.styles.as_mut()
            && !head.end(name)
        {
            self.styles = None;
        }
        if let Some(form) = self.workflow.as_mut()
            && !form.end(name)
        {
            self.workflow = None;
        }
        forms.end(name);
        if name.eq_ignore_ascii_case("form") {
            forms.close(reader.key);
        }
        if rows
            .last()
            .is_some_and(|(n, ..)| n.eq_ignore_ascii_case(name))
        {
            rows.pop();
        }
    }

    fn finish(self, reader: &mut Reader<'_>, complete: bool) -> workflow::EditorPage {
        if complete && let Some(head) = self.styles {
            head.finish(reader);
        }
        self.workflow
            .filter(|_| complete)
            .and_then(|sheet| sheet.finish(reader.key))
            .unwrap_or_default()
    }
}
