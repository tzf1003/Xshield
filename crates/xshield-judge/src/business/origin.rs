//! Origin observations retain the parent row of each operation. A nested
//! object starts a fresh row; neighbouring IDs never inherit its controls.
use std::collections::{HashMap, HashSet};

use super::authored::{Context, Shape};
use super::kinds::{Labels, Scope};
use super::place::Place;
use crate::context::{ContextKey, Digest16, SessionContext, request_number};
use crate::engine::Observation;
use crate::trace::carries_credential;
use crate::values::{
    RESPONSE_PARSE_MAX, RESPONSE_VALUES_MAX, is_data_media, is_json_media, media_kind,
    without_path_sessions,
};
use serde_json::{Map, Value};
use xshield_core::context::SiteSpec;

use super::reads::Beyond;
use super::{
    Action, Actions, Evidence, Permission, Target, formats, html, id_field, identifier, kind,
    names, numbers, operation, record, route_kind, secret,
};

type Object = Map<String, Value>;

/// Bounds the pictures read from one JSON reply.
const FILES: usize = 512;
/// Bounds the rows of one response. The long part of a list is kept in short.
const ROWS: usize = 65_536;
/// Parents retained for one identifier, in a response and in a session.
pub(super) const PLACES: usize = 64;
/// Bounds the unexplained numbers of one response, and what a session keeps.
pub(super) const MENTIONED: usize = 4096;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Identity(pub [Option<Digest16>; 3]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Body {
    Skip,
    Gap {
        option_list: bool,
    },
    Json,
    Html,
    /// A text whose format is not known. It has no rows, but may show numbers.
    Text,
    /// A redirect: no rows, only the address the origin leads to.
    Moved,
}

#[derive(Clone)]
pub(super) struct Row {
    pub target: Target,
    pub actions: Actions,
    pub revoked: bool,
    pub write_fields: Option<Vec<Digest16>>,
    pub position: usize,
    pub options: Option<super::local::Offers>,
    pub echoed: bool,
    pub places: Vec<Place>,
    pub named: Named,
    /// What each link to the object alone would prove.
    pub links: Vec<Linked>,
}

/// What names the object of a row.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Named {
    /// Nothing but the address of a link.
    Link,
    /// Another name of a row.
    Alias,
    /// A hidden field or a box of a form, or another number of a row.
    Reference,
    /// A field of a row about something else, or one choice of many.
    Mention,
    /// The same, but somebody wrote that number without having seen it.
    Doubted,
    Row,
}

#[derive(Clone)]
pub(super) struct Linked {
    pub shape: Shape,
    pub marks: Vec<Digest16>,
    pub follows: Beyond,
    /// Somebody wrote it without having been shown it.
    pub doubted: bool,
    pub place: Option<Place>,
    pub actions: Actions,
}

impl Row {
    pub(super) fn aside(&self) -> bool {
        let own = |link: &Linked| link.shape != Shape::Link && !link.doubted;
        !matches!(self.named, Named::Link | Named::Row) && !self.links.iter().any(own)
    }

    /// The response is about other records, and this one only comes up there.
    pub(super) fn mentioned(&self) -> bool {
        self.aside() && matches!(self.named, Named::Mention | Named::Doubted)
    }

    /// Add what the links prove, except for those this login wrote itself.
    pub fn settle(&self, wrote: impl Fn(&Linked) -> bool) -> Option<std::borrow::Cow<'_, Self>> {
        use std::borrow::Cow;
        if self.links.is_empty() {
            return Some(Cow::Borrowed(self));
        }
        let mut row = self.clone();
        for link in std::mem::take(&mut row.links) {
            if link.doubted || wrote(&link) {
                continue;
            }
            if row.named == Named::Link || link.shape != Shape::Link {
                row.named = Named::Row;
            }
            row.merge(link.place, link.actions);
        }
        (row.named != Named::Link).then_some(Cow::Owned(row))
    }

    fn merge(&mut self, place: Option<Place>, actions: Actions) {
        if let Some(place) = place
            && self.places.len() < PLACES
            && !self.places.contains(&place)
        {
            self.places.push(place);
        }
        for (action, permission) in actions {
            record(&mut self.actions, action, permission);
        }
    }

    /// Whether the origin says nothing about it but that it exists.
    pub fn plain(&self) -> bool {
        self.actions.is_empty()
            && self.links.iter().all(|link| link.actions.is_empty())
            && !self.revoked
            && self.write_fields.is_none()
            && self.options.is_none()
    }

    /// Permissions of a row merged from several parents belong to none of them.
    pub fn place(&self) -> Option<Place> {
        let several = self.places.iter().enumerate().any(|(index, place)| {
            let mut rest = self.places.iter().skip(index + 1);
            rest.any(|other| other.conflicts(*place))
        });
        self.places.first().copied().filter(|_| !several)
    }
}

/// Bounded, hashed observations from one origin response. Only successful,
/// whole JSON or HTML representations can supply positive evidence.
pub struct OriginEvidence {
    pub(super) policy: Vec<u8>,
    pub(super) id: u128,
    pub(super) now: u64,
    pub(super) ttl: u64,
    pub(super) body: Body,
    pub(super) signed_record: bool,
    pub(super) prefetch: bool,
    pub(super) background: bool,
    pub(super) rows: Vec<Row>,
    pub(super) scopes: HashMap<Digest16, Scope>,
    pub(super) mixed_ids: HashSet<Digest16>,
    /// The rows themselves, without their other names and references.
    pub(super) row_ids: HashSet<Digest16>,
    /// Numbers that the response shows without saying what they are.
    pub(super) mentioned: HashSet<Digest16>,
    /// Values of form fields, and what somebody who wrote such a field is
    /// remembered by.
    pub(super) held: HashMap<Digest16, Digest16>,
    /// What the fields of the rows called their numbers.
    pub(super) numbers: numbers::Response,
    /// Names without a digit, for the whole site.
    pub(super) names: Vec<Digest16>,
    pub(super) document: Option<Digest16>,
    pub(super) forms: Vec<html::Binding>,
    pub(super) links: HashSet<html::workflow::Link>,
    pub(super) offers: Vec<html::Offer>,
    pub(super) files: Vec<html::Offer>,
    pub(super) workflow: Option<html::workflow::Offer>,
    pub(super) radio: Option<html::radio::Menu>,
    pub(super) navigation: html::navigation::Page,
    pub(super) styles: Vec<Digest16>,
    pub(super) identity: Identity,
    // Only unqualified root claims need the original request to distinguish
    // a session envelope from a selected user, role or organisation.
    pub(super) envelope: Identity,
    pub(super) envelope_ids: [Option<Digest16>; 3],
}

impl OriginEvidence {
    pub(super) fn blank() -> Self {
        Self {
            policy: Vec::new(),
            id: 0,
            now: 0,
            ttl: 0,
            body: Body::Skip,
            signed_record: false,
            prefetch: false,
            background: false,
            rows: Vec::new(),
            scopes: HashMap::new(),
            mixed_ids: HashSet::new(),
            row_ids: HashSet::new(),
            mentioned: HashSet::new(),
            held: HashMap::new(),
            numbers: numbers::Response::default(),
            names: Vec::new(),
            document: None,
            forms: Vec::new(),
            links: HashSet::new(),
            offers: Vec::new(),
            files: Vec::new(),
            workflow: None,
            radio: None,
            navigation: html::navigation::Page::default(),
            styles: Vec::new(),
            identity: Identity::default(),
            envelope: Identity::default(),
            envelope_ids: [None; 3],
        }
    }

    /// Perform body parsing, structural validation and keyed hashing outside
    /// the session lock. A partially parsed response never publishes its prefix.
    #[must_use]
    pub fn extract(key: &ContextKey, site: &SiteSpec, obs: &Observation<'_>) -> Self {
        Self::extract_for(key, site, obs, false)
    }

    pub(crate) fn extract_for(
        key: &ContextKey,
        site: &SiteSpec,
        obs: &Observation<'_>,
        local: bool,
    ) -> Self {
        let mut data = Self {
            policy: site.policy_digest().to_vec(),
            id: request_number(obs.request_id),
            now: obs.now_ms,
            ttl: site
                .business_ai()
                .map_or(0, |c| u64::from(c.evidence_ttl_minutes) * 60_000),
            ..Self::blank()
        };
        let moved = redirected(obs);
        if data.ttl == 0 || data.id == 0 || !(moved || representation(obs)) {
            return data;
        }
        if !moved && obs.body.is_empty() && obs.unread.is_none() {
            // Nothing was returned, so nothing was missed.
            return data;
        }
        let option_list = local && obs.method == "GET" && obs.path == "/orders";
        let media = obs.content_type.map(media_kind).unwrap_or_default();
        let whole =
            obs.unread.is_none() && obs.status != 206 && obs.body.len() <= RESPONSE_PARSE_MAX;
        // JSON, JSONP and XML under another name.
        let other = is_data_media(&media);
        let page = page_media(&media);
        let text = contents(obs, &media).filter(|_| !moved && whole);
        let root = (text.as_deref()).and_then(|text| formats::document(obs.content_type, text));
        let resource = crate::values::page_resource(&media) || stored_document(&media);
        if !moved && !option_list && resource && root.is_none() {
            return data;
        }
        data.body = Body::Gap { option_list };
        if !(moved || whole) {
            return data;
        }
        let path = obs.route.map_or(obs.path, |r| r.logical_path());
        let mut reader = Reader {
            local: option_list,
            echoes: obs
                .sent
                .iter()
                .chain(obs.typed)
                .chain(obs.echo)
                .copied()
                .collect(),
            credentials: [obs.credential, obs.issued_credential],
            place: Place::listing(key, path),
            ..Reader::over(key, site, obs.path, &mut data)
        };
        if moved {
            reader.data.body = Body::Moved;
            reader.follow(obs);
            return data;
        }
        if let Some(root) = root {
            reader.read_json(&root, obs, path);
        } else if page && let Some(text) = text.as_deref().filter(|text| text.contains('<')) {
            reader.read_html(
                text,
                obs,
                obs.method == "GET" && path == obs.path && media == "text/html",
            );
        } else if let Some(text) = text
            .as_deref()
            .filter(|text| other || page && !text.is_empty())
        {
            reader.read_text(text);
        }
        if data.body == Body::Html {
            // In JSON such an address is a list or a menu page, whose word may
            // well name a function elsewhere.
            let named = data.offers.iter().filter_map(|offer| offer.name);
            data.names.extend(named);
        }
        if stored(obs) {
            // What is in a file says nothing about the records of the site.
            return Self {
                policy: data.policy,
                id: data.id,
                now: data.now,
                ttl: data.ttl,
                body: data.body,
                document: data.document,
                styles: data.styles,
                ..Self::blank()
            };
        }
        // A login keeps only so many permissions at a time.
        if data.rows.iter().filter(|row| !row.plain()).count() > RESPONSE_VALUES_MAX {
            data.body = Body::Gap { option_list };
        }
        data.mark_mixed();
        data
    }

    /// Page reports identify a source and ID only. A mixed response
    /// stays ambiguous even after a different response refreshes one row.
    fn mark_mixed(&mut self) {
        for row in self.rows.iter().filter(|row| !row.aside()) {
            if !self.row_ids.insert(row.target.id) {
                self.mixed_ids.insert(row.target.id);
            }
        }
    }

    /// Take back what only repeats the author of a record: a reference to a
    /// record, an address in JSON, or one on a page that changes something.
    pub(crate) fn distrust(&mut self, shared: &super::Shared) {
        let written = &shared.written;
        let doubts = |marks: &[Digest16]| marks.iter().any(|mark| written.contains(mark));
        for row in &mut self.rows {
            let held = self.held.get(&row.target.id);
            if matches!(row.named, Named::Reference | Named::Mention)
                && (written.doubts(row.target) || held.is_some_and(|mark| written.contains(mark)))
            {
                row.named = Named::Doubted;
            }
            for link in &mut row.links {
                link.doubted = (link.shape != Shape::Link || link.follows.changes(&shared.kinds))
                    && doubts(&link.marks);
            }
        }
        for offer in &mut self.offers {
            (offer.served)
                .retain(|served| !(served.follows.changes(&shared.kinds) && doubts(&served.marks)));
        }
        self.numbers.distrust(shared);
        let json = self.body == Body::Json;
        self.offers.retain(|offer| {
            offer.follows.shown
                || !(json || offer.follows.changes(&shared.kinds))
                || !doubts(&offer.marks)
        });
    }

    /// The kinds of object that this response shows.
    pub(crate) fn kinds(&self) -> impl Iterator<Item = Digest16> {
        // `/patients/901/discharge` is no proof of rows that are called so.
        let teaches = |link: &Linked| !link.doubted && link.follows.plain();
        let shown = self.rows.iter().filter(move |row| {
            row.named != Named::Doubted
                && (row.named != Named::Link || row.links.iter().any(teaches))
        });
        shown.filter_map(|row| row.target.kind)
    }

    pub(crate) fn numbers(&self) -> &numbers::Response {
        &self.numbers
    }

    pub(crate) fn names(&self) -> &[Digest16] {
        &self.names
    }

    pub(crate) fn visitor_styles(&self) -> &[Digest16] {
        if self.body == Body::Html && !self.prefetch && !self.background {
            &self.styles
        } else {
            &[]
        }
    }

    pub(crate) fn is_redirect(&self) -> bool {
        self.body == Body::Moved
    }

    /// Apply after the engine has established the response's live recipient
    /// and refreshed configured identity claims. No parsed body is retained.
    pub fn publish(&self, session: &mut SessionContext) {
        if self.ttl == 0 || self.body == Body::Skip {
            if let Some(evidence) = &mut session.business {
                evidence.cancel(self.id);
            }
            return;
        }
        if session
            .business
            .as_ref()
            .is_some_and(|state| !state.accepts(&self.policy))
        {
            return;
        }
        Evidence::for_session(session, &self.policy, self.id).learn(self);
    }
}

fn taught(obs: &Observation<'_>) -> bool {
    !obs.would_block && !obs.skip_learning && obs.method != "HEAD"
}

/// Whether the origin sent a file, which a user may have uploaded.
fn stored(obs: &Observation<'_>) -> bool {
    let name = obs.path.rsplit('/').next().unwrap_or_default();
    obs.delivery == crate::engine::Delivery::File
        || crate::assets::is_document(&crate::values::percent_decode(name, false))
}

fn redirected(obs: &Observation<'_>) -> bool {
    taught(obs) && obs.location.is_some() && matches!(obs.status, 301 | 302 | 303 | 307 | 308)
}

fn representation(obs: &Observation<'_>) -> bool {
    taught(obs) && (200..300).contains(&obs.status) && obs.status != 204
}

/// The text of a response that may show rows.
fn contents(obs: &Observation<'_>, media: &str) -> Option<String> {
    let other = is_data_media(media);
    if !(other || is_json_media(media) || page_media(media)) {
        return None;
    }
    let text = formats::decode(obs.content_type, obs.body)
        .or_else(|| other.then(|| String::from_utf8_lossy(obs.body)))?;
    Some(without_path_sessions(&text).into_owned())
}

fn page_media(media: &str) -> bool {
    matches!(media, "text/html" | "application/xhtml+xml")
}

/// Documents an application stores and hands out again. Like the resources of a
/// page they return no business rows.
fn stored_document(media: &str) -> bool {
    media.starts_with("application/vnd.openxmlformats-officedocument.")
        || matches!(
            media,
            "application/pdf"
                | "application/msword"
                | "application/vnd.ms-excel"
                | "application/vnd.ms-powerpoint"
                | "application/zip"
                | "application/x-zip-compressed"
                | "application/ofd"
        )
}

pub(super) struct Reader<'a> {
    local: bool,
    pub document: &'a str,
    pub key: &'a ContextKey,
    pub site: &'a SiteSpec,
    echoes: HashSet<Digest16>,
    credentials: [Option<&'a str>; 2],
    positions: HashMap<Target, usize>,
    // Parents of the rows in the collection named by the response path.
    place: Option<Place>,
    /// What stands beside the next row.
    pub context: Option<Context>,
    /// Table rows that only their tick box numbers.
    pub ticked: Vec<(String, Context)>,
    /// Numbers whose type only the address of the page suggests.
    guessed: HashSet<Target>,
    data: &'a mut OriginEvidence,
}

impl<'a> Reader<'a> {
    pub(super) fn over(
        key: &'a ContextKey,
        site: &'a SiteSpec,
        document: &'a str,
        data: &'a mut OriginEvidence,
    ) -> Self {
        Self {
            local: false,
            document,
            key,
            site,
            echoes: HashSet::new(),
            credentials: [None; 2],
            positions: HashMap::new(),
            place: None,
            context: None,
            ticked: Vec::new(),
            guessed: HashSet::new(),
            data,
        }
    }

    pub(super) fn read_rows(&mut self, root: &Value) {
        self.walk(root, None, false);
    }
}

impl Reader<'_> {
    /// What the scripts of a page start with: rows, and `var patientId = 101`.
    pub(super) fn read_script(&mut self, script: &str) {
        let mut fields = Object::new();
        let page = self.data.body;
        for (name, value) in formats::assigned(script) {
            if value.is_object() || value.is_array() {
                let named = kind(self.key, &name);
                let page = || route_kind(self.key, self.document);
                self.walk(
                    &value,
                    named.or_else(page),
                    named.is_some() && value.is_array(),
                );
            } else {
                fields.insert(name, value);
            }
        }
        self.references(&fields, None, "");
        self.numbers(&fields, None);
        // Rows that contradict themselves are left out here. The page around
        // them was read all the same.
        self.data.body = page;
    }

    pub(super) fn incomplete(&mut self) {
        self.data.body = Body::Gap {
            option_list: self.local,
        };
    }

    pub(super) fn record_styles(&mut self, styles: Vec<Digest16>) {
        self.data.styles = styles;
    }

    fn read_json(&mut self, root: &Value, obs: &Observation<'_>, path: &str) {
        if self.local && !root.get("orders").is_some_and(Value::is_array) {
            return;
        }
        self.data.body = Body::Json;
        self.data.signed_record = obs.method == "POST"
            && obs.status == 200
            && obs.issued_credential.is_none()
            && path
                .trim_matches('/')
                .rsplit_once('/')
                .is_some_and(|(_, verb)| {
                    Action::parse(&verb.to_ascii_lowercase()) == Some(Action::Approve)
                })
            && root.as_object().is_some_and(signed_receipt);
        self.metadata(root, path);
        self.walk(root, route_kind(self.key, path), false);
        self.redirect(root, obs);
        self.files(root);
        self.menu(root, "");
        if sealed(root) {
            self.incomplete();
        }
        let holds = |value: &Value| {
            value.is_array()
                || value
                    .as_object()
                    .is_some_and(|map| map.values().any(Value::is_array))
        };
        // An empty list is one as well: `{"data": {"items": []}}`.
        let list = !self.data.rows.is_empty()
            || holds(root)
            || root.as_object().is_some_and(|map| map.values().any(holds));
        if obs.method == "GET" && list {
            self.listing(path);
        }
    }

    fn read_text(&mut self, text: &str) {
        self.data.body = Body::Text;
        if super::sealed::ciphertext_reply(text) {
            self.incomplete();
        }
        text.split(|c: char| !identifier(c.encode_utf8(&mut [0; 4])))
            .for_each(|word| self.mention(word));
    }

    /// Keep a number that nothing explains, so that a request for it is not
    /// taken for an invented one. It grants nothing.
    pub(super) fn mention(&mut self, word: &str) {
        let number = |word: &str| identifier(word) && word.bytes().any(|b| b.is_ascii_digit());
        if self.data.mentioned.len() < MENTIONED && number(word) && !self.sensitive(word) {
            let id = self.key.mac("value", word.as_bytes());
            if !self.echoes.contains(&id) {
                self.data.mentioned.insert(id);
            }
        }
    }

    fn read_html(&mut self, html: &str, obs: &Observation<'_>, canonical: bool) {
        self.data.body = Body::Html;
        formats::cells(html).for_each(|number| self.mention(number));
        self.data.document = Some(self.key.mac("business.document", obs.path.as_bytes()));
        let (forms, editor, (offers, files)) = html::read(self, html, obs.path);
        self.add_ticked();
        self.data.forms = forms;
        self.data.offers = offers;
        self.data.files = files;
        if canonical {
            // A qualified link supplies a view only at this exact document.
            // Neither its parent nor the bare declared name receives a right.
            for named in &editor.navigation.named {
                if !self.echoes.contains(&named.name) && !self.echoes.contains(&named.parent) {
                    self.add_target(
                        named.target,
                        None,
                        Actions::from([(Action::View, Permission::Allow)]),
                    );
                }
            }
            self.data.workflow = editor.offer;
            self.data.radio = editor.radio;
            self.data.navigation = editor.navigation;
            self.data.links = editor.links;
            self.list_page(obs.path);
        } else {
            self.data.styles.clear();
        }
        self.settle_names();
    }

    pub(super) fn guess(&mut self, id: &str, kind: Digest16) {
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind: Some(kind),
        };
        // Something on this page may have named it so before.
        if !self.positions.contains_key(&target) {
            self.guessed.insert(target);
        }
    }

    /// A page that names a record by a row of its own, `<tr data-id="101">`,
    /// means that one with `onclick="edit(101)"` and, unless the row says what
    /// it is, with a box called `patientIds` or an option of a form too.
    fn settle_names(&mut self) {
        let guessed = std::mem::take(&mut self.guessed);
        let mut own = HashMap::<Digest16, Option<usize>>::new();
        for (index, row) in self.data.rows.iter().enumerate() {
            if !row.aside() && !guessed.contains(&row.target) {
                // Two rows with one number leave open which one is meant.
                own.entry(row.target.id)
                    .and_modify(|index| *index = None)
                    .or_insert(Some(index));
            }
        }
        let mut gone = HashSet::new();
        for index in 0..self.data.rows.len() {
            let row = &self.data.rows[index];
            let Some(Some(to)) = own.get(&row.target.id).copied() else {
                continue;
            };
            if row.aside() {
                let alias = matches!(row.named, Named::Alias);
                if !alias && self.data.rows[to].target.kind.is_none() {
                    gone.insert(row.target);
                }
            } else if guessed.contains(&row.target) {
                gone.insert(row.target);
                let row = &mut self.data.rows[index];
                let (actions, links) = (
                    std::mem::take(&mut row.actions),
                    std::mem::take(&mut row.links),
                );
                let row = &mut self.data.rows[to];
                row.merge(None, actions);
                let room = PLACES.saturating_sub(row.links.len());
                row.links.extend(links.into_iter().take(room));
            }
        }
        self.data.rows.retain(|row| !gone.contains(&row.target));
    }

    /// A page below `/issues` that names `/issues/7` lists issues. The page of
    /// one article, `/wiki/bed-plan`, names other articles but no plans.
    fn list_page(&mut self, path: &str) {
        let word = path.trim_end_matches('/').rsplit('/').next();
        let named = word
            .filter(|word| !word.bytes().any(|b| b.is_ascii_digit()))
            .and_then(|word| kind(self.key, word));
        let mut rows = self.data.rows.iter();
        if named.is_some() && rows.any(|row| !row.aside() && row.target.kind == named) {
            self.listing(path);
        }
    }

    pub(super) fn public_entry(&self, path: &str) -> bool {
        self.credentials == [None, None]
            && self.site.is_exact_entry(path)
            && self.data.body == Body::Html
    }

    /// Where a reply leads. The reply to a creation names the new record,
    /// whoever wrote its number before. A stored record that happens to have
    /// such a field names another one.
    fn redirect(&mut self, root: &Value, obs: &Observation<'_>) {
        let url = ["redirect", "redirect_url", "redirectUrl", "location"]
            .iter()
            .find_map(|name| root.get(name)?.as_str());
        self.lead_to(url);
        let own = match root.get("id") {
            None => true,
            Some(Value::String(id)) => url.is_some_and(|url| url.rsplit('/').next() == Some(id)),
            Some(id) => url.is_some_and(|url| url.rsplit('/').next() == Some(&id.to_string())),
        };
        if own && !matches!(obs.method, "GET" | "HEAD") {
            for offer in &mut self.data.offers {
                offer.follows.shown = offer.follows.plain();
            }
        }
    }

    /// Files that a JSON reply names, such as a photo or an attachment.
    fn files(&mut self, value: &Value) {
        match value {
            Value::Array(rows) => rows.iter().for_each(|row| self.files(row)),
            Value::Object(row) => {
                for (name, value) in row {
                    self.files(value);
                    if self.data.offers.len() < FILES
                        && address(name)
                        && let Some(url) = value.as_str().and_then(|url| self.local(url))
                        // Without a number nobody could tell who wrote it.
                        && url.bytes().any(|b| b.is_ascii_digit())
                    {
                        let page = html::redirected(self, url);
                        self.data.offers.extend(page);
                    }
                }
            }
            Value::String(url) => {
                let Some(url) = self.local(url) else { return };
                if url.starts_with('/') && self.data.files.len() < FILES {
                    let file = html::file(self, "/", url);
                    self.data.files.extend(file);
                }
                if self.data.offers.len() < FILES {
                    let documents = html::documents(self, url);
                    self.data.offers.extend(documents);
                }
            }
            _ => {}
        }
    }

    /// `/system/user/list` lists what `/system/user` stands for.
    fn listing(&mut self, path: &str) {
        let path = path.trim_end_matches('/');
        let list = path
            .rsplit_once('/')
            .filter(|(_, word)| word.eq_ignore_ascii_case("list"))
            .map_or(path, |(list, _)| list);
        for path in [list.to_owned(), format!("{list}/")] {
            let mut list = html::redirected(self, &path);
            for offer in &mut list {
                offer.list = true;
            }
            self.data.offers.extend(list);
        }
    }

    /// The pages of a client-side menu, `{"path": "/system", "children":
    /// [{"path": "user", ..}]}`. An address with a number names a record.
    fn menu(&mut self, value: &Value, base: &str) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| self.menu(item, base)),
            Value::Object(item) => {
                let page = ["component", "children"]
                    .iter()
                    .any(|k| item.contains_key(*k));
                let path = item.get("path").and_then(Value::as_str).filter(|_| page);
                let full = path.map(|path| {
                    if path.starts_with('/') {
                        path.to_owned()
                    } else {
                        format!("{}/{path}", base.trim_end_matches('/'))
                    }
                });
                if let Some(full) = &full
                    && !full.contains([':', '?', '#'])
                    && !full.bytes().any(|b| b.is_ascii_digit())
                    && self.data.offers.len() < FILES
                {
                    let pages = html::redirected(self, full);
                    self.data.offers.extend(pages);
                }
                let base = full.as_deref().unwrap_or(base);
                for value in item.values().filter(|v| v.is_array() || v.is_object()) {
                    self.menu(value, base);
                }
            }
            _ => {}
        }
    }

    /// Unlike an address in JSON, a `Location` may be relative to the request.
    fn follow(&mut self, obs: &Observation<'_>) {
        let page = obs.location.filter(|url| !url.contains("//"));
        let page = page.and_then(|url| html::resolve(obs.path, url));
        self.lead_to(page.as_deref().or(obs.location));
    }

    /// The origin itself sent this login to a page of the same site.
    fn lead_to(&mut self, url: Option<&str>) {
        if let Some(url) = url.and_then(|url| self.local(url)) {
            self.data.offers = html::redirected(self, &without_path_sessions(url));
        }
    }

    /// Another name of a row, or an object that a row only refers to. Neither
    /// has the permissions of the row.
    pub(super) fn refer(&mut self, id: &str, kind: Digest16, named: Named) {
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind: Some(kind),
        };
        if !identifier(id) || self.sensitive(id) || self.data.rows.len() >= RESPONSE_VALUES_MAX / 2
        {
            return;
        }
        let known = self.positions.contains_key(&target);
        if let Some(row) = self.row(target) {
            // Another row may have referred to it before.
            let more = match named {
                Named::Alias => matches!(row.named, Named::Reference | Named::Mention),
                Named::Reference => row.named == Named::Mention,
                _ => false,
            };
            if known && !more {
                return;
            }
            row.named = named;
        }
        if names::word(id) {
            self.data.names.push(names::tag(self.key, target));
        }
    }

    /// Keep the numbers of a row under the names of their fields.
    fn numbers(&mut self, row: &Object, own: Option<(&str, Target)>) {
        let credentials = self.credentials;
        let sensitive = |text: &str| sensitive(credentials, text);
        (self.data.numbers).row(self.key, self.site, row, own, sensitive);
    }

    /// A number that a field of a form holds.
    pub(super) fn number(&mut self, name: &str, value: &str) {
        if identifier(value) && !self.sensitive(value) {
            let mark = super::planted::value_mark(self.key, value);
            (self.data.numbers).field(self.key, (name, value), None, Some(mark));
        }
    }

    /// The value of a form field.
    pub(super) fn hold(&mut self, value: &str) {
        if self.data.held.len() < RESPONSE_VALUES_MAX {
            let id = self.key.mac("value", value.as_bytes());
            let mark = super::planted::value_mark(self.key, value);
            self.data.held.insert(id, mark);
        }
    }

    /// What a row says besides its own number: `slug`, `username`, `patientId`.
    fn references(&mut self, row: &Object, hint: Option<Digest16>, own_id: &str) {
        for (name, value) in row {
            if secret(self.site, name) {
                continue;
            }
            if let Some(own) =
                hint.filter(|own| alias(name) || code(name) && kind(self.key, name) == Some(*own))
            {
                if let Some(id) = scalar(value)
                    .filter(|name| !numbered_like(name, own_id) && !names::function(name))
                {
                    let own_name = alias(name) || own_code(name);
                    let named = if own_name {
                        Named::Alias
                    } else {
                        Named::Reference
                    };
                    self.refer(&id, own, named);
                }
                continue;
            }
            let field = compact(name);
            if !(field.ends_with("id") || field.ends_with("ids")) || !id_field(name) {
                continue;
            }
            // `originalOrderId` of an order is that of another order.
            let Some(other) =
                kind(self.key, name).filter(|kind| Some(*kind) != hint || !own_word(name))
            else {
                continue;
            };
            let many = value.as_array().map_or(&[][..], Vec::as_slice);
            for id in std::iter::once(value).chain(many).filter_map(scalar) {
                self.refer(&id, other, Named::Mention);
            }
        }
    }

    /// An address without its host. `None` for one of another site.
    pub(super) fn local<'b>(&self, url: &'b str) -> Option<&'b str> {
        url.split_once("://").map_or(Some(url), |(scheme, rest)| {
            let (authority, _) = rest.split_once('/')?;
            let host = authority
                .rsplit_once(':')
                .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
                .map_or(authority, |(host, _)| host);
            let own = self.site.hosts().iter().any(|known| {
                known.eq_ignore_ascii_case(authority) || known.eq_ignore_ascii_case(host)
            });
            (own && matches!(scheme, "http" | "https"))
                .then(|| rest.get(authority.len()..))
                .flatten()
        })
    }

    pub(super) fn echoed(&self, id: &Digest16) -> bool {
        self.echoes.contains(id)
    }

    pub(super) fn sensitive(&self, value: &str) -> bool {
        sensitive(self.credentials, value)
    }

    // A structurally declared canArchive flag can bind "archive" without
    // requiring a site vocabulary. Ignore free-form names and response values.
    fn declared_actions(&mut self, row: &Object, rights: &mut Actions) {
        let mut count = 0;
        for (field, raw) in row {
            let Some(value) = raw.as_bool() else { continue };
            let Some(name) = field
                .strip_prefix("can")
                .filter(|s| s.as_bytes().first().is_some_and(u8::is_ascii_uppercase))
            else {
                continue;
            };
            let name = name.to_ascii_lowercase();
            if !super::operation_name(&name)
                || operation(&name).is_some()
                || flag_action(&compact(field)).is_some()
                || secret(self.site, field)
                || secret(self.site, &name)
                || self.sensitive(field)
                || self.sensitive(&name)
            {
                continue;
            }
            count += 1;
            if count > super::DECLARED_MAX {
                self.incomplete();
                return;
            }
            record(
                rights,
                Action::declared(self.key, &name),
                availability(value),
            );
        }
    }

    pub(super) fn add(
        &mut self,
        id: &str,
        hint: Option<Digest16>,
        place: Option<Place>,
        actions: Actions,
    ) {
        if !identifier(id) || self.sensitive(id) {
            return;
        }
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind: hint,
        };
        if let Some(context) = self.context.take() {
            let link = (context.shape(), context.marks, Beyond::default());
            self.link(target, link, place, actions);
        } else {
            self.add_target(target, place, actions);
        }
    }

    /// A tick box says nothing about a record that the page names elsewhere.
    fn add_ticked(&mut self) {
        let named: HashSet<_> = self.data.rows.iter().map(|row| row.target.id).collect();
        for (id, context) in std::mem::take(&mut self.ticked) {
            if !named.contains(&self.key.mac("value", id.as_bytes())) {
                self.context = Some(context);
                self.add(&id, None, None, Actions::new());
            }
        }
    }

    fn add_target(&mut self, target: Target, place: Option<Place>, actions: Actions) {
        if let Some(row) = self.row(target) {
            row.named = Named::Row;
            row.merge(place, actions);
            self.check_actions(target);
        }
    }

    /// An object that the page names only in the address of a link.
    pub(super) fn add_link(
        &mut self,
        id: &str,
        (marks, follows): (Vec<Digest16>, Beyond),
        hint: Option<Digest16>,
        place: Option<Place>,
        actions: Actions,
    ) {
        if !identifier(id) || self.sensitive(id) {
            return;
        }
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind: hint,
        };
        self.link(target, (Shape::Link, marks, follows), place, actions);
    }

    fn link(
        &mut self,
        target: Target,
        (shape, marks, follows): (Shape, Vec<Digest16>, Beyond),
        place: Option<Place>,
        mut actions: Actions,
    ) {
        let Some(row) = self.row(target) else { return };
        // A prohibition holds whoever wrote the link.
        let prohibited = actions.extract_if(.., |_, p| *p != Permission::Allow);
        row.merge(None, prohibited.collect());
        let same = |l: &&mut Linked| l.shape == shape && l.marks == marks;
        if let Some(link) = row.links.iter_mut().find(same) {
            link.actions.extend(actions);
        } else if row.links.len() < PLACES {
            row.links.push(Linked {
                shape,
                marks,
                follows,
                doubted: false,
                place,
                actions,
            });
        }
        self.check_actions(target);
    }

    fn check_actions(&mut self, target: Target) {
        if self
            .row(target)
            .is_some_and(|row| row.actions.len() > Action::ALL.len() + super::DECLARED_MAX)
        {
            self.incomplete();
        }
    }

    fn row(&mut self, target: Target) -> Option<&mut Row> {
        if !self.positions.contains_key(&target) {
            if self.data.rows.len() >= ROWS {
                self.incomplete();
                return None;
            }
            let position = self.data.rows.len();
            self.positions.insert(target, position);
            self.data.rows.push(Row {
                target,
                actions: Actions::new(),
                revoked: false,
                write_fields: None,
                position,
                options: None,
                echoed: self.echoes.contains(&target.id),
                places: Vec::new(),
                named: Named::Link,
                links: Vec::new(),
            });
        }
        let index = *self.positions.get(&target)?;
        self.data.rows.get_mut(index)
    }

    /// Returns what the value itself is, if it is a row.
    fn walk(
        &mut self,
        value: &Value,
        collection: Option<Digest16>,
        named_array: bool,
    ) -> Option<Target> {
        if matches!(self.data.body, Body::Gap { .. }) {
            return None;
        }
        let mut found = None;
        match value {
            Value::Array(rows) => {
                let mut first = None;
                for row in rows {
                    if let Some(cell) = scalar(row) {
                        self.mention(&cell);
                    }
                    first = first.or(self.walk(row, collection, named_array && row.is_object()));
                }
                let of = first.map_or(collection, |row| row.kind);
                self.data.numbers.compare(self.key, rows, of);
            }
            Value::Object(row) => {
                let labels = Labels::from_row(self.key, row);
                let collection = labels.declared.or(collection);
                if let Some((name, id)) = row_id(self.key, row, self.site, collection) {
                    if labels.ambiguous {
                        self.incomplete();
                        return None;
                    }
                    let (hint, scope) = labels.resolve_row(self.key, name, collection, named_array);
                    if let (Some(tag), Some(scope)) = (hint, scope) {
                        self.data.scopes.insert(tag, scope);
                    }
                    let mut rights = actions(self.site, row, &id);
                    self.declared_actions(row, &mut rights);
                    let duplicate = self.local
                        && self.positions.contains_key(&Target {
                            id: self.key.mac("value", id.as_bytes()),
                            kind: hint,
                        });
                    let place = self.place.filter(|p| hint == Some(p.collection()));
                    self.references(row, hint, &id);
                    let target = Target {
                        id: self.key.mac("value", id.as_bytes()),
                        kind: hint,
                    };
                    self.numbers(row, Some((name, target)));
                    found = Some(target);
                    self.context = Some(Context::object(self.key, row, &id));
                    self.add(&id, hint, place, rights);
                    if self.local && name == "orderId" && named_array {
                        if duplicate {
                            self.incomplete();
                            return None;
                        }
                        if let Some(found) = self
                            .positions
                            .get(&target)
                            .and_then(|i| self.data.rows.get_mut(*i))
                        {
                            found.options =
                                super::local::offers(self.key, self.site, row, self.credentials);
                        }
                    }
                    self.revoke(row, target);
                    if let Some(fields) = write_fields(row) {
                        self.restrict_fields(&id, hint, fields);
                    }
                } else {
                    self.numbers(row, None);
                }
                for (name, child) in row {
                    if !matches!(child, Value::Object(_) | Value::Array(_))
                        || secret(self.site, name)
                        || controls(name)
                        || matches!(
                            compact(name).as_str(),
                            "identity"
                                | "principal"
                                | "session"
                                | "currentuser"
                                | "viewer"
                                | "meta"
                        )
                    {
                        continue;
                    }
                    let named = kind(self.key, name);
                    self.walk(
                        child,
                        named.or(collection),
                        named.is_some() && child.is_array(),
                    );
                }
            }
            _ => {}
        }
        found
    }

    fn revoke(&mut self, row: &serde_json::Map<String, Value>, target: Target) {
        if row
            .iter()
            .any(|(key, value)| compact(key) == "revoked" && value.as_bool() == Some(true))
            && let Some(index) = self.positions.get(&target)
            && let Some(found) = self.data.rows.get_mut(*index)
        {
            found.revoked = true;
        }
    }

    fn restrict_fields(&mut self, id: &str, kind: Option<Digest16>, fields: &Value) {
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind,
        };
        let Some(index) = self.positions.get(&target) else {
            return;
        };
        let Some(fields) = fields.as_array().filter(|items| items.len() <= 32) else {
            self.incomplete();
            return;
        };
        let mut allowed = Vec::with_capacity(fields.len());
        for field in fields {
            let Some(name) = field.as_str().filter(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .chars()
                        .all(|c| c.is_alphanumeric() || "_-.[]".contains(c))
            }) else {
                self.incomplete();
                return;
            };
            allowed.push(self.key.mac("business.field", name.as_bytes()));
        }
        allowed.sort_unstable();
        allowed.dedup();
        if let Some(row) = self.data.rows.get_mut(*index) {
            if let Some(first) = &mut row.write_fields {
                first.retain(|f| allowed.contains(f));
            } else {
                row.write_fields = Some(allowed);
            }
        }
    }

    fn metadata(&mut self, root: &Value, path: &str) {
        let Some(map) = root.as_object() else { return };
        let endpoint = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let declares = matches!(
            compact(endpoint).as_str(),
            "me" | "self" | "login" | "session" | "identity" | "profile" | "whoami" | "currentuser"
        );
        self.claims(map, declares);
        for (name, value) in map {
            match compact(name).as_str() {
                "prefetch" | "prefetched" | "preload" => self.data.prefetch |= value == true,
                "poll" | "polling" | "background" => self.data.background |= value == true,
                "session" | "identity" | "principal" | "currentuser" | "viewer" | "actor" => {
                    if let Some(identity) = value.as_object() {
                        self.claims(identity, true);
                    }
                }
                "data" | "result" | "user" if declares => {
                    if let Some(identity) = value.as_object() {
                        self.claims(identity, true);
                    }
                }
                "meta" => {
                    self.data.prefetch |= value.get("prefetch").is_some_and(|v| v == true);
                    self.data.background |= value.get("polling").is_some_and(|v| v == true);
                }
                _ => {}
            }
        }
    }

    // Restrict subject hints to the response envelope. A row's owner, role
    // or tenant is about that row and must never switch the login's scope.
    fn claims(&mut self, map: &Object, identity: bool) {
        // Stage claims until every key has been checked. Even tied row IDs
        // distinguish a detail from an envelope, e.g. memberId plus userId.
        let mut claims = self.data.identity.clone();
        let mut envelope = Identity::default();
        let mut ids = [None; 3];
        for (name, value) in map {
            let field = compact(name);
            let index = match field.as_str() {
                "sub" | "subject" | "subjectid" | "userid" | "currentuserid" | "principalid" => 0,
                "user" | "id" if identity => 0,
                "tenant" | "tenantid" | "organizationid" | "organisationid" | "org" | "orgid" => 1,
                "role" | "roles" | "roleid" | "currentrole" => 2,
                "id" => return,
                _ if !identity && row_id_candidate(name, value, self.site).is_some() => return,
                _ => continue,
            };
            let item = value.get("id").unwrap_or(value);
            let text = if item.is_null() {
                Some(String::new())
            } else if let Some(group) = item.as_array().filter(|a| a.len() <= 32) {
                let Some(mut names) = group.iter().map(scalar).collect::<Option<Vec<_>>>() else {
                    continue;
                };
                names.sort_unstable();
                Some(names.join("\0"))
            } else {
                scalar(item)
            };
            if let Some(text) = text {
                let id = self.key.mac("value", text.as_bytes());
                let explicit = identity
                    || matches!(
                        field.as_str(),
                        "sub"
                            | "subject"
                            | "subjectid"
                            | "currentuserid"
                            | "principalid"
                            | "currentrole"
                    );
                if !explicit && field.ends_with("id") {
                    // Retain only a digest for comparison, even if the
                    // requested reference is filtered out as an echo.
                    ids[index] = Some(id);
                }
                if !self.echoes.contains(&id) && !self.sensitive(&text) {
                    if explicit {
                        claims.0[index] = Some(id);
                    } else {
                        envelope.0[index] = Some(id);
                    }
                }
            }
        }
        self.data.identity = claims;
        if !identity {
            self.data.envelope = envelope;
            self.data.envelope_ids = ids;
        }
    }
}

fn sensitive(credentials: [Option<&str>; 2], value: &str) -> bool {
    credentials
        .iter()
        .flatten()
        .any(|s| carries_credential(value, s.split_ascii_whitespace().next_back()))
}

pub(super) fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if identifier(text) => Some(text.clone()),
        Value::Number(number) if number.is_i64() || number.is_u64() => Some(number.to_string()),
        _ => None,
    }
}

/// Fields that hold another unique name of the row.
fn alias(name: &str) -> bool {
    matches!(
        compact(name).as_str(),
        "slug" | "username" | "login" | "loginname" | "handle" | "identifier"
    )
}

/// `roleKey` and `postCode` name a row beside its `roleId` or `postId`.
fn code(name: &str) -> bool {
    let name = compact(name);
    ["key", "code", "no", "number"]
        .iter()
        .any(|end| name.ends_with(end))
}

/// `orderNo` is what an order calls its own number. `originalOrderNo` is that
/// of another one.
pub(super) fn own_code(name: &str) -> bool {
    code(name) && own_word(name)
}

/// Whether a field is called after a kind of record and nothing else.
fn own_word(name: &str) -> bool {
    let words = super::kind_words(name);
    let ends = ["key", "code", "number"];
    words.iter().filter(|w| !ends.contains(&w.as_str())).count() < 2
}

/// Whether a name that somebody chose could be the number of another row.
fn numbered_like(name: &str, id: &str) -> bool {
    let digits = |text: &str| text.bytes().any(|b| b.is_ascii_digit());
    name.bytes().all(|b| b.is_ascii_digit()) || digits(name) && name.len() == id.len()
}

/// Fields that hold an address of the application.
fn address(name: &str) -> bool {
    let name = compact(name);
    ["url", "uri", "href", "link", "path"]
        .iter()
        .any(|end| name.ends_with(end))
}

/// Whether a reply carries nothing but data that the application encrypted.
fn sealed(root: &Value) -> bool {
    let text = match root {
        // Its code and message are no records.
        Value::Object(map) if map.values().any(|v| v.is_array() || v.is_object()) => None,
        Value::Object(map) => map
            .iter()
            .filter(|(name, _)| super::sealed::carrier(&compact(name)))
            .find_map(|(_, value)| value.as_str()),
        root => root.as_str(),
    };
    text.is_some_and(super::sealed::ciphertext_reply)
}

fn compact(name: &str) -> String {
    name.to_ascii_lowercase().replace(['-', '_'], "")
}

// Only explicitly described writable fields constrain the edit candidate.
// Object properties by themselves do not say what may be modified.
fn write_fields(row: &Object) -> Option<&Value> {
    row.iter()
        .find_map(|(name, value)| {
            matches!(
                compact(name).as_str(),
                "writefields" | "editablefields" | "writablefields"
            )
            .then_some(value)
        })
        .or_else(|| row.get("permissions")?.get("edit")?.get("fields"))
}

const AVAILABILITY: [&str; 4] = ["enabled", "allowed", "available", "permitted"];

fn controls(name: &str) -> bool {
    let field = compact(name);
    // A positive qualifier has to name the whole operation collection.
    // Unavailable actions and activity histories do not convey permission.
    if AVAILABILITY.iter().any(|prefix| {
        matches!(
            field.strip_prefix(prefix),
            Some("actions" | "operations" | "buttons" | "controls")
        )
    }) {
        return true;
    }
    matches!(
        field.as_str(),
        "actions"
            | "permissions"
            | "links"
            | "operations"
            | "capabilities"
            | "abilities"
            | "acl"
            | "buttons"
            | "controls"
            | "menu"
            | "can"
    )
}

// A compact receipt on a record action must say what happened to that
// record. Generic success, extra claims and a bare echo cannot identify it.
fn signed_receipt(row: &Object) -> bool {
    row.len() == 2
        && row.iter().any(|(name, value)| {
            matches!(name.as_str(), "status" | "state" | "progress")
                && matches!(value.as_str(), Some("signed" | "approved"))
        })
}

fn row_id_candidate(name: &str, value: &Value, site: &SiteSpec) -> Option<(u8, String)> {
    let score = match compact(name).as_str() {
        "id" | "pk" | "uuid" | "guid" => 4,
        "objectid" | "rowid" | "rowkey" | "key" | "identifier" => 3,
        "tenantid" | "orgid" | "ownerid" | "roleid" | "parentid" | "createdbyid" => return None,
        _ if id_field(name) => 2,
        _ => return None,
    };
    if secret(site, name) {
        return None;
    }
    Some((score, scalar(value)?))
}

/// Whether a row carries the object behind a reference beside it, as in
/// `{"deptId": 103, "dept": {..}}`.
fn embeds(row: &Object, name: &str) -> bool {
    let name = compact(name);
    name.strip_suffix("id").is_some_and(|stem| {
        row.iter()
            .any(|(other, value)| value.is_object() && compact(other) == stem)
    })
}

fn row_id<'a>(
    key: &ContextKey,
    row: &'a Object,
    site: &SiteSpec,
    collection: Option<Digest16>,
) -> Option<(&'a str, String)> {
    let mut candidate = None;
    let mut rank = 0;
    for (name, value) in row {
        // In a list of roles `roleId` is the row, elsewhere its reference.
        let own = collection.is_some()
            && id_field(name)
            && compact(name).ends_with("id")
            && kind(key, name) == collection;
        let found = if own && !secret(site, name) {
            scalar(value).map(|id| (3, id))
        } else {
            row_id_candidate(name, value, site).filter(|_| !embeds(row, name))
        };
        if let Some((score, id)) = found {
            if score > rank {
                candidate = Some((name.as_str(), id));
                rank = score;
            } else if score == rank {
                candidate = None;
            }
        }
    }
    candidate
}

fn actions(site: &SiteSpec, row: &Object, id: &str) -> Actions {
    let mut out = Actions::new();
    for (name, value) in row {
        let field = compact(name);
        if controls(name) {
            control_values(site, &mut out, value, id);
        } else if let Some(flag) = value.as_bool() {
            if field == "revoked" && flag {
                for action in Action::ALL {
                    record(&mut out, action, Permission::Revoked);
                }
            } else if field == "readonly" && flag {
                record(&mut out, Action::Edit, Permission::Deny);
            } else if let Some(action) = flag_action(&field) {
                record(&mut out, action, availability(flag));
            }
        } else if let Some(verb) = field
            .strip_suffix("url")
            .or_else(|| field.strip_suffix("link"))
            && let Some(action) = Action::parse(verb)
            && value
                .as_str()
                .is_some_and(|link| html::compatible(site.below_home(link), id))
        {
            record(&mut out, action, Permission::Allow);
        }
    }
    out
}

fn flag_action(field: &str) -> Option<Action> {
    match field.strip_prefix("is").unwrap_or(field) {
        "editable" | "writable" => Some(Action::Edit),
        "deletable" => Some(Action::Delete),
        "readable" | "viewable" => Some(Action::View),
        "approvable" => Some(Action::Approve),
        "exportable" => Some(Action::Export),
        _ => ["can", "may", "allow", "allowed", "has", "isableto"]
            .iter()
            .find_map(|prefix| field.strip_prefix(prefix).and_then(Action::parse)),
    }
}

fn availability(allowed: bool) -> Permission {
    if allowed {
        Permission::Allow
    } else {
        Permission::Deny
    }
}

fn control_values(site: &SiteSpec, out: &mut Actions, value: &Value, id: &str) {
    match value {
        Value::Array(items) => {
            for item in items {
                control_values(site, out, item, id);
            }
        }
        Value::String(text) => {
            if let Some(action) = Action::parse(&text.to_ascii_lowercase()) {
                record(out, action, Permission::Allow);
            } else if let Some((Some(action), Some(target))) = html::link(site.below_home(text))
                && target == id
            {
                record(out, action, Permission::Allow);
            }
        }
        Value::Object(map) => {
            for (name, item) in map {
                let field = compact(name);
                let verb = Action::parse(&field)
                    .or_else(|| flag_action(&field))
                    .or_else(|| {
                        if matches!(
                            field.as_str(),
                            "action" | "rel" | "name" | "type" | "code" | "key"
                        ) {
                            return item.as_str().and_then(operation);
                        }
                        None
                    });
                if let Some(action) = verb {
                    let data = if item.is_object() { item } else { value };
                    let href = data
                        .get("href")
                        .or_else(|| data.get("url"))
                        .and_then(Value::as_str)
                        .or_else(|| item.as_str().filter(|s| s.contains('/')));
                    if href.is_some_and(|url| !html::compatible(site.below_home(url), id)) {
                        continue;
                    }
                    let flag = AVAILABILITY
                        .iter()
                        .filter_map(|name| data.get(name).and_then(Value::as_bool))
                        .chain(item.as_bool())
                        .chain(data.get("disabled").and_then(Value::as_bool).map(|b| !b))
                        .min();
                    let state = if data.get("revoked").is_some_and(|v| v == true) {
                        Permission::Revoked
                    } else if let Some(flag) = flag {
                        availability(flag)
                    } else if href.is_some() || item.as_str().and_then(operation) == Some(action) {
                        Permission::Allow
                    } else {
                        continue;
                    };
                    record(out, action, state);
                }
            }
        }
        _ => {}
    }
}
