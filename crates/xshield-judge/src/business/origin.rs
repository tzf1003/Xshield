//! Origin observations retain the parent row of each operation. A nested
//! object starts a fresh row; neighbouring IDs never inherit its controls.
use std::collections::{HashMap, HashSet};

use super::kinds::{Labels, Scope};
use super::place::Place;
use crate::context::{ContextKey, Digest16, SessionContext, request_number};
use crate::engine::Observation;
use crate::trace::carries_credential;
use crate::values::{
    RESPONSE_PARSE_MAX, RESPONSE_VALUES_MAX, business_document, is_json_media, media_kind,
};
use serde_json::{Map, Value};
use xshield_core::context::SiteSpec;

use super::{
    Action, Actions, Evidence, Permission, Target, html, id_field, identifier, kind, operation,
    record, route_kind, secret,
};

type Object = Map<String, Value>;

/// Parents retained for one identifier, in a response and in a session.
pub(super) const PLACES: usize = 64;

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
    /// Whether something other than a link's address names the object.
    pub own: bool,
    /// What each link to the object alone would prove.
    pub links: Vec<Linked>,
}

#[derive(Clone)]
pub(super) struct Linked {
    pub marks: Vec<Digest16>,
    pub place: Option<Place>,
    pub actions: Actions,
}

impl Row {
    /// Add what the links prove, except for those this login wrote itself.
    pub fn settle(&self, planted: &super::planted::Planted) -> Option<std::borrow::Cow<'_, Self>> {
        use std::borrow::Cow;
        if self.links.is_empty() {
            return Some(Cow::Borrowed(self));
        }
        let mut row = self.clone();
        for link in std::mem::take(&mut row.links) {
            if planted.contains(&link.marks) {
                continue;
            }
            row.own = true;
            row.merge(link.place, link.actions);
        }
        row.own.then_some(Cow::Owned(row))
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
    pub(super) document: Option<Digest16>,
    pub(super) forms: Vec<html::Binding>,
    pub(super) links: HashSet<html::workflow::Link>,
    pub(super) offers: Vec<html::Offer>,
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
            body: Body::Skip,
            signed_record: false,
            prefetch: false,
            background: false,
            rows: Vec::new(),
            scopes: HashMap::new(),
            mixed_ids: HashSet::new(),
            document: None,
            forms: Vec::new(),
            links: HashSet::new(),
            offers: Vec::new(),
            workflow: None,
            radio: None,
            navigation: html::navigation::Page::default(),
            styles: Vec::new(),
            identity: Identity::default(),
            envelope: Identity::default(),
            envelope_ids: [None; 3],
        };
        let moved = redirected(obs);
        if data.ttl == 0 || data.id == 0 || !(moved || representation(obs)) {
            return data;
        }
        let option_list = local && obs.method == "GET" && obs.path == "/orders";
        let media = obs.content_type.map(media_kind).unwrap_or_default();
        if !moved && !option_list && page_resource(&media) {
            return data;
        }
        data.body = Body::Gap { option_list };
        if !moved
            && (obs.unread.is_some() || obs.status == 206 || obs.body.len() > RESPONSE_PARSE_MAX)
        {
            return data;
        }
        let path = obs.route.map_or(obs.path, |r| r.logical_path());
        let collection = route_kind(key, path);
        let mut reader = Reader {
            local: option_list,
            document: obs.path,
            key,
            site,
            echoes: obs
                .sent
                .iter()
                .chain(obs.typed)
                .chain(obs.echo)
                .copied()
                .collect(),
            credentials: [obs.credential, obs.issued_credential],
            positions: HashMap::new(),
            place: Place::listing(key, path),
            data: &mut data,
        };
        if moved {
            reader.data.body = Body::Moved;
            // Unlike an address in JSON, this one may be relative to the request.
            let page = obs.location.filter(|url| !url.contains("//"));
            let page = page.and_then(|url| html::resolve(obs.path, url));
            reader.lead_to(page.as_deref().or(obs.location));
            return data;
        }
        if is_json_media(&media) {
            if let Some(root) = business_document(obs.body) {
                if reader.local && !root.get("orders").is_some_and(Value::is_array) {
                    return data;
                }
                reader.data.body = Body::Json;
                reader.data.signed_record = obs.method == "POST"
                    && obs.status == 200
                    && obs.issued_credential.is_none()
                    && path
                        .trim_matches('/')
                        .rsplit_once('/')
                        .is_some_and(|(_, verb)| {
                            Action::parse(&verb.to_ascii_lowercase()) == Some(Action::Approve)
                        })
                    && root.as_object().is_some_and(signed_receipt);
                reader.metadata(&root, path);
                reader.walk(&root, collection, false);
                reader.redirect(&root);
            }
        } else if matches!(media.as_str(), "text/html" | "application/xhtml+xml")
            && let Ok(html) = std::str::from_utf8(obs.body)
            && !html.is_empty()
        {
            reader.read_html(
                html,
                obs,
                obs.method == "GET" && path == obs.path && media == "text/html",
            );
        }
        data.mark_mixed();
        data
    }

    /// Page reports identify a source and ID only. A mixed response
    /// stays ambiguous even after a different response refreshes one row.
    fn mark_mixed(&mut self) {
        let mut ids = HashSet::new();
        for row in &self.rows {
            if !ids.insert(row.target.id) {
                self.mixed_ids.insert(row.target.id);
            }
        }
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

fn redirected(obs: &Observation<'_>) -> bool {
    taught(obs) && obs.location.is_some() && matches!(obs.status, 301 | 302 | 303 | 307 | 308)
}

fn representation(obs: &Observation<'_>) -> bool {
    taught(obs) && (200..300).contains(&obs.status) && obs.status != 204
}

/// Styles, scripts and pictures of a page. They return no business rows, so
/// leaving them unread hides none.
fn page_resource(media: &str) -> bool {
    ["image/", "font/", "audio/", "video/"]
        .iter()
        .any(|family| media.starts_with(family))
        || matches!(
            media,
            "text/css"
                | "text/javascript"
                | "application/javascript"
                | "application/x-javascript"
                | "application/wasm"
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
    data: &'a mut OriginEvidence,
}

impl Reader<'_> {
    pub(super) fn incomplete(&mut self) {
        self.data.body = Body::Gap {
            option_list: self.local,
        };
    }

    pub(super) fn record_styles(&mut self, styles: Vec<Digest16>) {
        self.data.styles = styles;
    }

    fn read_html(&mut self, html: &str, obs: &Observation<'_>, canonical: bool) {
        self.data.body = Body::Html;
        self.data.document = Some(self.key.mac("business.document", obs.path.as_bytes()));
        let (forms, editor, offers) = html::read(self, html, obs.path);
        self.data.forms = forms;
        self.data.offers = offers;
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
        } else {
            self.data.styles.clear();
        }
    }

    pub(super) fn public_entry(&self, path: &str) -> bool {
        self.credentials == [None, None]
            && self.site.is_exact_entry(path)
            && self.data.body == Body::Html
    }

    fn redirect(&mut self, root: &Value) {
        let url = ["redirect", "redirect_url", "redirectUrl", "location"]
            .iter()
            .find_map(|name| root.get(name)?.as_str());
        self.lead_to(url);
    }

    /// The origin itself sent this login to a page of the same site.
    fn lead_to(&mut self, url: Option<&str>) {
        let Some(url) = url else { return };
        let url = url.split_once("://").map_or(Some(url), |(scheme, rest)| {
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
        });
        if let Some(url) = url {
            self.data.offers = html::redirected(self, url);
        }
    }

    pub(super) fn echoed(&self, id: &Digest16) -> bool {
        self.echoes.contains(id)
    }

    pub(super) fn sensitive(&self, value: &str) -> bool {
        self.credentials
            .iter()
            .flatten()
            .any(|s| carries_credential(value, s.split_ascii_whitespace().next_back()))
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
        self.add_target(target, place, actions);
    }

    fn add_target(&mut self, target: Target, place: Option<Place>, actions: Actions) {
        if let Some(row) = self.row(target) {
            row.own = true;
            row.merge(place, actions);
            self.check_actions(target);
        }
    }

    /// An object that the page names only in the address of a link.
    pub(super) fn add_link(
        &mut self,
        id: &str,
        marks: Vec<Digest16>,
        hint: Option<Digest16>,
        place: Option<Place>,
        mut actions: Actions,
    ) {
        if !identifier(id) || self.sensitive(id) {
            return;
        }
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind: hint,
        };
        let Some(row) = self.row(target) else { return };
        // A prohibition holds whoever wrote the link.
        let prohibited = actions.extract_if(.., |_, p| *p != Permission::Allow);
        row.merge(None, prohibited.collect());
        if let Some(link) = row.links.iter_mut().find(|l| l.marks == marks) {
            link.actions.extend(actions);
        } else if row.links.len() < PLACES {
            row.links.push(Linked {
                marks,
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
            if self.data.rows.len() >= RESPONSE_VALUES_MAX {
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
                own: false,
                links: Vec::new(),
            });
        }
        let index = *self.positions.get(&target)?;
        self.data.rows.get_mut(index)
    }

    fn walk(&mut self, value: &Value, collection: Option<Digest16>, named_array: bool) {
        if matches!(self.data.body, Body::Gap { .. }) {
            return;
        }
        match value {
            Value::Array(rows) => {
                for row in rows {
                    self.walk(row, collection, named_array && row.is_object());
                }
            }
            Value::Object(row) => {
                let labels = Labels::from_row(self.key, row);
                let collection = labels.declared.or(collection);
                if let Some((name, id)) = row_id(row, self.site) {
                    if labels.ambiguous {
                        self.incomplete();
                        return;
                    }
                    let (hint, scope) = labels.resolve_row(self.key, name, collection, named_array);
                    if let (Some(tag), Some(scope)) = (hint, scope) {
                        self.data.scopes.insert(tag, scope);
                    }
                    let mut rights = actions(row, &id);
                    self.declared_actions(row, &mut rights);
                    let duplicate = self.local
                        && self.positions.contains_key(&Target {
                            id: self.key.mac("value", id.as_bytes()),
                            kind: hint,
                        });
                    let place = self.place.filter(|p| hint == Some(p.collection()));
                    self.add(&id, hint, place, rights);
                    if self.local && name == "orderId" && named_array {
                        if duplicate {
                            self.incomplete();
                            return;
                        }
                        let target = Target {
                            id: self.key.mac("value", id.as_bytes()),
                            kind: hint,
                        };
                        if let Some(found) = self
                            .positions
                            .get(&target)
                            .and_then(|i| self.data.rows.get_mut(*i))
                        {
                            found.options =
                                super::local::offers(self.key, self.site, row, self.credentials);
                        }
                    }
                    if row.iter().any(|(key, value)| {
                        compact(key) == "revoked" && value.as_bool() == Some(true)
                    }) {
                        let target = Target {
                            id: self.key.mac("value", id.as_bytes()),
                            kind: hint,
                        };
                        if let Some(index) = self.positions.get(&target)
                            && let Some(found) = self.data.rows.get_mut(*index)
                        {
                            found.revoked = true;
                        }
                    }
                    if let Some(fields) = write_fields(row) {
                        self.restrict_fields(&id, hint, fields);
                    }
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

pub(super) fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if identifier(text) => Some(text.clone()),
        Value::Number(number) if number.is_i64() || number.is_u64() => Some(number.to_string()),
        _ => None,
    }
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

fn row_id<'a>(row: &'a Object, site: &SiteSpec) -> Option<(&'a str, String)> {
    let mut candidate = None;
    let mut rank = 0;
    for (name, value) in row {
        if let Some((score, id)) = row_id_candidate(name, value, site) {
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

fn actions(row: &Object, id: &str) -> Actions {
    let mut out = Actions::new();
    for (name, value) in row {
        let field = compact(name);
        if controls(name) {
            control_values(&mut out, value, id);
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
                .is_some_and(|link| html::compatible(link, id))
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

fn control_values(out: &mut Actions, value: &Value, id: &str) {
    match value {
        Value::Array(items) => {
            for item in items {
                control_values(out, item, id);
            }
        }
        Value::String(text) => {
            if let Some(action) = Action::parse(&text.to_ascii_lowercase()) {
                record(out, action, Permission::Allow);
            } else if let Some((Some(action), Some(target))) = html::link(text)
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
                    if href.is_some_and(|url| !html::compatible(url, id)) {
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
