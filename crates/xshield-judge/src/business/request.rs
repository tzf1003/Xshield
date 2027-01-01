//! Request-side structural hints. No candidate grants a right.
pub(super) mod login;
mod types;

use std::collections::{HashMap, HashSet};

use crate::context::{ContextKey, Digest16, SessionContext, request_number};
use crate::engine::RequestFacts;
use crate::trace::carries_credential;
use crate::values::{
    ExtractedRequest, RequestValue, business_document, is_header_at, path_segment,
};
use serde_json::Value;
use xshield_core::context::SiteSpec;
use xshield_core::context::business::{
    BusinessInput, PageButton, PageItem, PageReport, SelectedState, Tamper,
};

use super::place::Place;
use super::{
    Action, Control, Evidence, Target, id_field, identifier, kind, operation, route_kind, secret,
};

// The compact business input must fit alongside request values in each 8 KiB state.
const TARGETS: usize = 32;
const FIELDS: usize = u32::BITS as usize;
const FIELD_BYTES: usize = 64;
const SENT: usize = 256;

// Only lives during extraction. Match the flat reading to the same JSON
// occurrence before carrying its keyed target into the session.
struct RowBinding {
    at: String,
    value: String,
    target: Target,
}

// The wire format carries an ordered union of fields. Keep row membership
// locally so heterogeneous batches check each row's own writable fields.
#[derive(Debug, Default)]
pub(super) struct Submitted {
    pub(super) workflow: Option<Box<Workflow>>,
    pub form: Option<Digest16>,
    // The complete address, for one that a page can offer.
    pub(super) address: Option<Digest16>,
    pub(super) selection: Option<Box<super::local::Selection>>,
    // Where the request selects each target, for the typed input.
    spots: Vec<(Target, String)>,
    places: Vec<(Target, Place)>,
    names: Vec<Digest16>,
    shared: u32,
    rows: HashMap<Target, u32>,
}

/// Restrictions that can narrow this destination. They cannot grant it.
/// Keep them on the lease so a new restriction also invalidates a pending edit.
#[derive(Debug)]
pub(super) struct Workflow {
    pub document: u128,
    pub restrictions: Vec<Action>,
}

impl Workflow {
    fn new(key: &ContextKey, document: u128, state: SelectedState) -> Self {
        let names: &[&str] = match state {
            SelectedState::Draft => &["draft", "savedraft"],
            SelectedState::Review => &["review", "submit", "submitreview", "submitforreview"],
            SelectedState::Published => &["publish", "published"],
        };
        let mut restrictions: Vec<_> = names
            .iter()
            .map(|name| Action::declared(key, name))
            .collect();
        // A transition to public can include an approval. Treat an explicit
        // veto as binding, without inferring approval authority from the UI.
        if state == SelectedState::Published {
            restrictions.push(Action::Approve);
        }
        Self {
            document,
            restrictions,
        }
    }
}

impl Submitted {
    pub(super) fn in_path(&self, target: Target) -> bool {
        self.spots
            .iter()
            .any(|(other, at)| *other == target && path_segment(at).is_some())
    }

    /// Whether a form with these inputs could have sent every field.
    pub(super) fn within(&self, form: Option<&[Digest16]>) -> bool {
        form.is_none_or(|known| self.names.iter().all(|name| known.contains(name)))
    }

    pub(super) fn spot(&self, target: Target) -> Option<String> {
        self.spots
            .iter()
            .find_map(|(other, at)| (*other == target).then(|| at.clone()))
    }

    /// Keep what is known about a target whose kind was read later.
    fn requalify(&mut self, read: Target, target: Target) {
        if read != target
            && let Some(at) = self.spot(read)
        {
            self.spots.push((target, at));
        }
        if let Some(place) = self.place(read)
            && self.place(target).is_none()
        {
            self.places.push((target, place));
        }
    }

    pub(super) fn place(&self, target: Target) -> Option<Place> {
        self.places
            .iter()
            .find_map(|(other, place)| (*other == target).then_some(*place))
    }

    pub(super) fn workflow(
        key: &ContextKey,
        document: u128,
        state: SelectedState,
        fields: &[String],
    ) -> Self {
        let mut selected = Self {
            workflow: Some(Box::new(Workflow::new(key, document, state))),
            ..Self::default()
        };
        for (i, field) in fields.iter().enumerate() {
            selected
                .names
                .push(key.mac("business.field", field.as_bytes()));
            selected.shared |= 1 << i;
        }
        selected
    }

    pub(super) fn permitted_since(
        &self,
        target: Target,
        allowed: &[(Digest16, u128)],
    ) -> Option<u128> {
        let qualified = self.rows.get(&target);
        let mask = self
            .rows
            .iter()
            .filter(|(row, _)| {
                row.id == target.id
                    && (qualified.is_none() || row.kind.is_none() || row.kind == target.kind)
            })
            .fold(self.shared, |union, (_, fields)| union | fields);
        self.names
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1 << index) != 0)
            .try_fold(0, |since, (_, name)| {
                let (_, first) = allowed.iter().find(|(field, _)| field == name)?;
                Some(since.max(*first))
            })
    }
}

pub(super) struct Item {
    pub source: u128,
    pub id: Digest16,
    pub action: Action,
    pub state: Control,
    pub tamper: Option<Tamper>,
}

/// A clicked control whose words name no action. The request it was sent
/// with names the action once the site's own route classifies it.
pub(super) struct UnresolvedClick {
    pub source: u128,
    pub id: Digest16,
    pub state: Control,
    pub tamper: Option<Tamper>,
}

pub(super) struct Report {
    pub tamper: Option<Tamper>,
    pub scripted: bool,
    pub page: u128,
    pub seq: u32,
    pub items: Vec<Item>,
    pub unresolved: Vec<UnresolvedClick>,
    // Only keyed comparisons survive extraction. A report never supplies an
    // option grant, and the page cache stores no captions or field values.
    pub selections: Vec<(Digest16, Digest16)>,
    /// Objects whose selection control was changed from outside the page.
    pub forced: Vec<(Digest16, Tamper)>,
    /// The clicked control when it names no object.
    pub button: Option<PageButton>,
}

impl Report {
    fn extract(key: &ContextKey, report: &PageReport) -> Option<Self> {
        let page = request_number(&report.page);
        if report.v != 1 || report.seq == 0 || page == 0 || report.items.len() > 32 {
            return None;
        }
        let mut items = Vec::with_capacity(report.items.len());
        let mut selections = Vec::new();
        let mut forced = Vec::new();
        let mut unresolved = Vec::new();
        for item in &report.items {
            let source = request_number(&item.source);
            // A selected form option is scoped to the current submission.
            // It never contributes an ordinary action to the page cache.
            if item.action == "option" && item.selection.is_some() {
                let id = key.mac("value", item.object.as_bytes());
                if source == 0
                    || !identifier(&item.object)
                    || selections.iter().any(|(prior, _)| *prior == id)
                {
                    return None;
                }
                // A mark is not part of what the form showed.
                let shown = PageItem {
                    tamper: None,
                    ..item.clone()
                };
                let digest = key.mac("local.display", &serde_json::to_vec(&shown).ok()?);
                selections.push((id, digest));
                forced.extend(item.tamper.map(|cause| (id, cause)));
                continue;
            }
            // A clicked control whose words name no action is resolved once
            // the request it was sent with names the action by its route.
            if item.clicked && item.action == "unknown" {
                let id = key.mac("value", item.object.as_bytes());
                let state = match item.state.as_str() {
                    "enabled" => Control::Enabled,
                    "disabled" => Control::Disabled,
                    "hidden" => Control::Hidden,
                    "unknown" => Control::Unknown,
                    _ => return None,
                };
                if source == 0 || !identifier(&item.object) {
                    return None;
                }
                unresolved.push(UnresolvedClick {
                    source,
                    id,
                    state,
                    tamper: item.tamper,
                });
                continue;
            }
            let action = Action::parse(&item.action)?;
            if source == 0 || item.action != action.name() || !identifier(&item.object) {
                return None;
            }
            let state = match item.state.as_str() {
                "enabled" => Control::Enabled,
                "disabled" => Control::Disabled,
                "hidden" => Control::Hidden,
                "unknown" => Control::Unknown,
                _ => return None,
            };
            items.push(Item {
                source,
                id: key.mac("value", item.object.as_bytes()),
                action,
                state,
                tamper: item.tamper,
            });
        }
        Some(Self {
            tamper: report.tamper,
            scripted: report.scripted,
            page,
            seq: report.seq,
            items,
            unresolved,
            selections,
            forced,
            button: report.button.clone(),
        })
    }
}

/// Request facts safe to carry to the authenticated session. All object values,
/// including the ones reported by a page, have already been keyed.
pub struct RequestEvidence<'a> {
    pub(super) key: &'a ContextKey,
    pub(super) policy: &'a [u8],
    pub(super) id: u128,
    pub(super) now: u64,
    pub(super) ttl: u64,
    pub(super) targets: Vec<Target>,
    pub(super) hints: Vec<Target>,
    pub(super) editor: Option<(Target, Digest16)>,
    pub(super) native: Option<super::html::workflow::Submission>,
    pub(super) radio: Option<super::html::radio::Route>,
    pub(super) posted: Option<super::html::radio::Submission>,
    pub(super) visit: Option<super::html::navigation::Visit>,
    pub(super) form_target: Option<Target>,
    pub(super) dependency: Option<super::html::Dependency>,
    pub(super) fields: Submitted,
    // Location of the value being read.
    at: String,
    pub(super) input: BusinessInput,
    pub(super) candidate: Option<String>,
    // The last route word of a readable POST without an operation selector,
    // empty if that word is private.
    pub(super) word: Option<String>,
    pub(super) report: Option<Report>,
    pub(super) sent: HashSet<Digest16>,
    pub(super) written: super::planted::Links,
    pub(super) query: Option<Digest16>,
    landing: Option<Target>,
    pub(super) background: bool,
    pub(super) prefetch: bool,
    pub(super) suppress: bool,
}

impl<'a> RequestEvidence<'a> {
    /// Parse once before taking the site lock. Use the complete extracted
    /// request, including inert path components and repeated fields.
    #[must_use]
    pub fn extract(
        key: &'a ContextKey,
        site: &'a SiteSpec,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        report: Option<&PageReport>,
    ) -> Self {
        Self::extract_for(key, site, req, values, report, None).0
    }

    // Decode a closed, typed form before the general ID heuristics: a
    // membership flag such as fields.booking_ref=true is not an object ID.
    pub(crate) fn extract_for(
        key: &'a ContextKey,
        site: &'a SiteSpec,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        report: Option<&PageReport>,
        local_generation: Option<u64>,
    ) -> (Self, Option<super::local::Capture>) {
        let parsed = report.and_then(|r| Report::extract(key, r));
        let mut data = Self {
            key,
            policy: site.policy_digest(),
            id: request_number(req.request_id),
            now: req.now_ms,
            ttl: site
                .business_ai()
                .map_or(0, |c| u64::from(c.evidence_ttl_minutes) * 60_000),
            targets: Vec::new(),
            hints: Vec::new(),
            editor: None,
            native: None,
            radio: None,
            posted: None,
            visit: None,
            form_target: None,
            dependency: None,
            fields: Submitted::default(),
            at: String::new(),
            candidate: None,
            word: None,
            input: BusinessInput {
                hook: if report.is_some() && parsed.is_none() {
                    "invalid"
                } else {
                    "missing"
                }
                .into(),
                incomplete: req.body_over_limit || values.truncated || values.method_field_unread,
                ..BusinessInput::default()
            },
            report: parsed,
            sent: HashSet::new(),
            written: super::planted::read(key, site.hosts(), req),
            landing: None,
            query: req
                .query
                .map(|query| key.mac("business.query", query.as_bytes())),
            prefetch: report.is_some_and(|p| p.prefetch)
                || req.headers.iter().any(|(name, value)| {
                    matches!(
                        name.to_ascii_lowercase().as_str(),
                        "purpose" | "sec-purpose" | "x-purpose"
                    ) && value
                        .split([';', ',', ' '])
                        .any(|p| p.eq_ignore_ascii_case("prefetch"))
                }),
            background: false,
            suppress: req.body_over_limit || values.truncated,
        };
        let capture = local_generation.map(|gen_id| data.capture(gen_id, site, req, report));
        if data.ttl > 0 && data.fields.selection.is_none() {
            data.read_editor(site, req, values, report);
            data.read(site, req, values);
            if req
                .route
                .is_none_or(|route| route.logical_path() == req.path)
            {
                data.radio = super::html::radio::route(key, req.path);
                if report.is_none()
                    && !data.prefetch
                    && !data.background
                    && !data.suppress
                    && req.method_overrides.is_empty()
                {
                    data.visit = super::html::navigation::Visit::read(key, site, req);
                }
                if data.radio.is_some()
                    && matches!(data.input.action.as_str(), "unknown" | "declared")
                    && report.is_none()
                    && !req.body_over_limit
                    && !values.truncated
                    && !values.method_field_unread
                    && req.method_overrides.is_empty()
                {
                    data.posted = super::html::radio::submission(key, site, req);
                }
            }
            if !data.input.incomplete
                && let Some((reference, prefix)) = landing_reference(site, req)
            {
                let id = data.digest(reference);
                if data.targets.iter().all(|target| target.id == id) {
                    data.landing = Some(Target {
                        id,
                        kind: route_kind(key, prefix),
                    });
                }
            }
            // A native form can corroborate a known verb or supply a missing one.
            // Site-declared operations require their own per-object evidence.
            if data.candidate.is_none()
                && !data.input.incomplete
                && let [target] = data.targets.as_slice()
            {
                data.fields.form = super::html::submission(key, req, target.id, &data.input.fields);
            }
        }
        (data, capture)
    }

    fn read_editor(
        &mut self,
        site: &SiteSpec,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        report: Option<&PageReport>,
    ) {
        use super::html::{is_form, workflow};
        let Some(target) = workflow::editor(self.key, req.path) else {
            return;
        };
        if req.method == "GET" {
            self.editor = Some((
                target,
                self.key.mac("business.document", req.path.as_bytes()),
            ));
            return;
        }
        if req.method != "POST" || !is_form(req) {
            return;
        }
        self.form_target = Some(target);
        if !self.input.incomplete && !self.prefetch && report.is_none() {
            self.native = workflow::submission(self.key, site, req, values);
        }
        // The generic classifier remains authoritative for prohibitions. It
        // cannot prove a workflow change by the edit verb alone.
        if self.native.is_some() || workflow::has_state(req.body) {
            self.input.incomplete = true;
        }
    }

    /// Register the request and return its owned model input. The caller can
    /// release the session lock as soon as this method returns.
    #[must_use]
    pub fn apply(self, session: Option<&mut SessionContext>) -> BusinessInput {
        self.apply_for(session, None, &mut super::FormAudit::default())
    }

    pub(crate) fn apply_for(
        mut self,
        session: Option<&mut SessionContext>,
        capture: Option<&mut super::local::Capture>,
        audit: &mut super::FormAudit,
    ) -> BusinessInput {
        if self.ttl == 0 {
            return BusinessInput::default();
        }
        if let Some(reference) = self.landing
            && !session
                .as_deref()
                .and_then(|s| s.business.as_ref())
                .is_some_and(|state| state.knows(reference))
        {
            self.targets.retain(|target| target.id != reference.id);
            self.hints.retain(|target| target.id != reference.id);
            self.input.action = "entry".into();
        }
        let Some(session) = session else {
            return Evidence::unbound(self);
        };
        Evidence::for_session(session, self.policy, self.id).prepare(self, capture, audit)
    }

    fn read(&mut self, site: &SiteSpec, req: &RequestFacts<'_>, values: &ExtractedRequest) {
        let path = req.route.map_or(req.path, |route| route.logical_path());
        let route = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default();
        let registered = site
            .matching_method_entry(req.method, path)
            .is_some_and(|entry| !entry.contains("{id}"));
        // The administrator registered this very address. Its digits, as in
        // `/h5/home`, name no object.
        let exact = registered && req.method == "GET" && site.is_exact_entry(path);
        self.background |= matches!(
            route.to_ascii_lowercase().as_str(),
            "poll" | "polling" | "heartbeat" | "keepalive"
        );
        let guard = Privacy::new(site, req.credential);
        let login =
            registered && route == "login" && req.method == "POST" && super::html::is_form(req);
        let controls = login && self.login_controls(req, values, &guard);
        let mut verbs = Verbs::from_route(req, route, &guard);
        // A resolved custom verb is an operation, not an object type.
        let collection_path = if verbs.candidate.is_some() {
            req.path
        } else {
            path
        };
        let collection = route_kind(self.key, collection_path);
        let mut rows = Vec::new();
        let (json, document) = self.read_document(req.body, &guard, collection, &mut rows);
        let rpc = document
            .as_ref()
            .is_some_and(|root| root.get("jsonrpc").is_some());
        let mut preceding = None;
        let mut possible_path_target = None;
        let mut trail: Vec<&str> = Vec::new();
        for value in values.values.iter().chain(&Self::empty_form_fields(req)) {
            if is_header_at(&value.at) || value.at.ends_with("#name") {
                continue;
            }
            value.at.clone_into(&mut self.at);
            if login && self.read_login_field(value, controls) {
                continue;
            }
            if !guard.visible(&value.at) || carries_credential(&value.value, guard.credential) {
                continue;
            }
            if path_segment(&value.at).is_some() {
                if exact {
                    continue;
                }
                if preceding.is_some()
                    && !registered
                    && value.value == route
                    && self.may_name_object(route)
                {
                    possible_path_target = Some((route, preceding, value.at.clone()));
                }
                self.path_part(&value.value, &mut preceding, &trail);
                trail.push(&value.value);
                continue;
            }
            self.remember_address(&value.value);
            let field = value.at.split_once('.').map_or("", |(_, name)| name);
            let name = leaf(field);
            if rpc && field == "id" {
                continue;
            }
            if selector(name) {
                verbs.add(&value.value, &guard);
                continue;
            }
            if self.background_marker(name, &value.value) {
                continue;
            }
            if (id_field(name) && !pagination(name))
                || value.at == "body[]"
                || value.at == "body.params[]"
            {
                self.take_ids(value, name, collection, &mut rows);
            } else if !pagination(name) {
                if !json || value.at.starts_with("query.") {
                    self.add_field(field, None);
                }
                self.hint(&value.value, collection);
                self.suppress |= field.split('.').any(|part| authority_field(leaf(part)));
            }
        }
        if self.targets.is_empty()
            && let Some((value, hint, at)) = possible_path_target
        {
            self.at = at;
            self.add_target(value, hint);
        }
        self.qualify(document.as_ref(), values, collection, &guard);
        self.settle(
            req,
            values,
            verbs,
            registered,
            guard.visible(route).then_some(route),
            route,
        );
    }

    fn settle(
        &mut self,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        verbs: Verbs,
        registered: bool,
        word: Option<&str>,
        route: &str,
    ) {
        self.locate(req, &verbs, word);
        self.input.action = verbs
            .action(
                req,
                route,
                registered,
                !self.targets.is_empty(),
                &mut self.input.incomplete,
            )
            .into();

        self.candidate = verbs.candidate.filter(|_| self.input.action == "declared");
        if !req.method_overrides.is_empty() || values.method_field_unread {
            self.input.incomplete = true;
        }
        self.input.sealed = super::sealed_body(&values.values);
        if self.input.sealed && self.targets.is_empty() {
            self.input.incomplete = true;
            if self.input.action == "create" {
                self.input.action = "unknown".into();
            }
        }
        self.suppress |= self.input.incomplete;
    }

    /// Keep the address, so that a page of this session can explain it.
    fn locate(&mut self, req: &RequestFacts<'_>, verbs: &Verbs, word: Option<&str>) {
        let post = req.method == "POST";
        if !req.method_overrides.is_empty()
            || req
                .route
                .is_some_and(|route| route.logical_path() != req.path)
            // The page offered the address, not what a parameter makes of it.
            || verbs.selected()
            || post && self.input.incomplete
        {
            return;
        }
        self.fields.address = super::html::address(self.key, req.method, req.path);
        self.word = post.then(|| word.unwrap_or_default().to_owned());
    }

    /// A last path word without digits can still be an object's name.
    fn may_name_object(&self, route: &str) -> bool {
        operation(route).is_none()
            && identifier(route)
            && (route.len() <= 2 || kind(self.key, route).is_some())
            && !route.contains('.')
            && !route.bytes().any(|c| c.is_ascii_digit())
    }

    fn read_document(
        &mut self,
        body: &[u8],
        guard: &Privacy<'_>,
        collection: Option<Digest16>,
        rows: &mut Vec<RowBinding>,
    ) -> (bool, Option<Value>) {
        let body = body.trim_ascii();
        if !matches!(body.first(), Some(b'{' | b'[')) {
            return (false, None);
        }
        let document = business_document(body);
        if let Some(root) = &document {
            self.read_fields(root, "", guard, None, collection, rows);
        } else {
            self.input.incomplete = true;
            self.suppress = true;
        }
        (true, document)
    }

    fn background_marker(&mut self, name: &str, text: &str) -> bool {
        let yes = matches!(text.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        match name.to_ascii_lowercase().as_str() {
            "prefetch" | "preload" => self.prefetch |= yes,
            "poll" | "polling" | "background" => self.background |= yes,
            _ => return false,
        }
        true
    }

    fn read_fields(
        &mut self,
        node: &Value,
        path: &str,
        guard: &Privacy<'_>,
        owner: Option<Target>,
        collection: Option<Digest16>,
        rows: &mut Vec<RowBinding>,
    ) {
        match node {
            Value::Object(map) if !map.is_empty() => {
                for (name, value) in map {
                    if guard.visible(name)
                        && !selector(name)
                        && !matches!(name.as_str(), "jsonrpc" | "prefetch" | "poll")
                    {
                        let child = if path.is_empty() {
                            name.clone()
                        } else {
                            format!("{path}.{name}")
                        };
                        self.read_fields(value, &child, guard, owner, collection, rows);
                    }
                }
            }
            Value::Array(array) if !array.is_empty() => {
                let item = format!("{path}[]");
                let named = kind(self.key, leaf(path));
                let collection = named.or(collection);
                for child in array {
                    let row = child.as_object().and_then(|row| {
                        let mut ids = row
                            .iter()
                            .filter(|(name, _)| id_field(name) && guard.visible(name));
                        let (name, id) = ids.next()?;
                        if ids.next().is_some() {
                            return None;
                        }
                        let id = super::origin::scalar(id)?;
                        if rows.len() >= TARGETS {
                            self.input.incomplete = true;
                            return None;
                        }
                        let labels = super::kinds::Labels::from_row(self.key, row);
                        let (kind, _) =
                            labels.resolve_row(self.key, name, collection, named.is_some());
                        let target = Target {
                            id: self.key.mac("value", id.as_bytes()),
                            kind,
                        };
                        let separator = if item.starts_with('[') { "" } else { "." };
                        rows.push(RowBinding {
                            at: format!("body{separator}{item}.{name}"),
                            value: id,
                            target,
                        });
                        // An empty write set still belongs to this precise row.
                        self.fields.rows.entry(target).or_default();
                        Some(target)
                    });
                    self.read_fields(child, &item, guard, row.or(owner), collection, rows);
                }
            }
            _ if !path.is_empty() && !id_field(leaf(path)) => self.add_field(path, owner),
            _ if id_field(leaf(path)) && !matches!(node, Value::String(_) | Value::Number(_)) => {
                self.input.incomplete = true;
            }
            _ => {}
        }
    }

    pub(super) fn add_field(&mut self, field: &str, owner: Option<Target>) {
        let index = self.input.fields.iter().position(|prior| prior == field);
        if field.is_empty()
            || field.len() > FIELD_BYTES
            || index.is_none() && self.input.fields.len() >= FIELDS
            || !field
                .chars()
                .all(|c| c.is_alphabetic() || c.is_ascii_digit() || "_-.[]".contains(c))
            || field
                .split(['.', '[', ']'])
                .any(|part| part.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        {
            self.input.incomplete = true;
            return;
        }
        let index = index.unwrap_or_else(|| {
            let index = self.input.fields.len();
            let name = field
                .split_once("[].")
                .filter(|_| owner.is_some())
                .map_or(field, |(_, suffix)| suffix);
            self.fields
                .names
                .push(self.key.mac("business.field", name.as_bytes()));
            self.input.fields.push(field.to_owned());
            index
        });
        if let Some(id) = owner {
            if self.fields.rows.len() < TARGETS || self.fields.rows.contains_key(&id) {
                *self.fields.rows.entry(id).or_default() |= 1 << index;
            } else {
                self.input.incomplete = true;
            }
        } else {
            self.fields.shared |= 1 << index;
        }
    }

    fn path_part(&mut self, value: &str, previous: &mut Option<Digest16>, trail: &[&str]) {
        if let Some(batch) = batch(value) {
            for id in batch {
                self.place_target(id, *previous, trail);
            }
            return;
        }
        if !identifier(value) {
            self.input.incomplete = true;
            return;
        }
        let version = value
            .strip_prefix('v')
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()));
        if !version && value.bytes().any(|b| b.is_ascii_digit()) {
            self.place_target(value, *previous, trail);
        } else {
            if previous.is_some() && operation(value).is_none() && !version {
                self.hint(value, *previous);
            }
            *previous = kind(self.key, value);
        }
    }

    fn place_target(&mut self, id: &str, kind: Option<Digest16>, trail: &[&str]) {
        self.add_target(id, kind);
        if let Some(place) = Place::read(self.key, trail)
            && self.fields.places.len() < TARGETS
        {
            let target = Target {
                id: self.key.mac("value", id.as_bytes()),
                kind,
            };
            self.fields.places.push((target, place));
        }
    }

    fn take_ids(
        &mut self,
        value: &RequestValue,
        name: &str,
        collection: Option<Digest16>,
        rows: &mut Vec<RowBinding>,
    ) {
        // The flat value stream omits row indices. Consume each matching
        // JSON binding once, in document order, even for repeated IDs.
        if let Some(index) = rows
            .iter()
            .position(|row| row.at == value.at && row.value == value.value)
        {
            let target = rows.remove(index).target;
            self.remember(target.id);
            self.push_target(target);
            return;
        }
        let hint = kind(self.key, value.key.as_deref().unwrap_or(name)).or(collection);
        for id in value.value.split(',') {
            if identifier(id) {
                self.add_target(id, hint);
            } else {
                self.input.incomplete = true;
            }
        }
    }

    fn digest(&mut self, value: &str) -> Digest16 {
        let id = self.key.mac("value", value.as_bytes());
        self.remember(id);
        id
    }

    fn remember(&mut self, id: Digest16) {
        if self.sent.len() < SENT {
            self.sent.insert(id);
        } else {
            self.suppress = true;
        }
    }

    /// A page that repeats an address from the request offers nothing new.
    fn remember_address(&mut self, value: &str) {
        let path = value.split_once("://").map_or(value, |(_, rest)| {
            rest.find('/')
                .and_then(|at| rest.get(at..))
                .unwrap_or_default()
        });
        let path = path.split(['?', '#']).next().unwrap_or_default();
        if let Some(address) = super::html::address(self.key, "GET", path) {
            self.remember(address);
            for segment in path.split('/') {
                if segment.bytes().any(|b| b.is_ascii_digit()) {
                    self.digest(segment);
                }
            }
        }
    }

    fn hint(&mut self, value: &str, kind: Option<Digest16>) {
        if identifier(value) && !matches!(value, "true" | "false" | "null") {
            let id = self.digest(value);
            if self.hints.len() < TARGETS {
                self.hints.push(Target { id, kind });
                self.spot(Target { id, kind });
            }
        }
    }

    fn add_target(&mut self, value: &str, kind: Option<Digest16>) {
        let target = Target {
            id: self.digest(value),
            kind,
        };
        self.push_target(target);
    }

    fn push_target(&mut self, target: Target) {
        if self.targets.contains(&target) {
            return;
        }
        if self.targets.len() == TARGETS {
            self.input.incomplete = true;
        } else {
            self.targets.push(target);
            self.spot(target);
        }
    }

    fn spot(&mut self, target: Target) {
        self.fields.spots.push((target, self.at.clone()));
    }
}

// The first ordinary navigation to a registered share link carries its
// entry reference in the template slot. Keep it in echo filtering.
fn landing_reference<'a, 'b>(
    site: &'b SiteSpec,
    req: &RequestFacts<'a>,
) -> Option<(&'a str, &'b str)> {
    if !matches!(req.method, "GET" | "HEAD")
        || req.query.is_some()
        || !req.body.is_empty()
        || !req.method_overrides.is_empty()
        || req
            .route
            .is_some_and(|route| route.entry_path() != Some(req.path))
        || !site.strict_entries()
    {
        return None;
    }
    let entry = site.matching_method_entry(req.method, req.path)?;
    let (_, template) = entry.split_once(' ')?;
    let mut reference = None;
    for (segment, value) in template.split('/').zip(req.path.split('/')) {
        if operation(value).is_some() {
            return None;
        }
        if segment == "{id}" {
            reference = Some(value);
        } else if value.bytes().any(|b| b.is_ascii_digit())
            && !value
                .strip_prefix('v')
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
    }
    Some((reference?, template.split_once("{id}")?.0))
}

struct Privacy<'a> {
    site: &'a SiteSpec,
    credential: Option<&'a str>,
}

impl<'a> Privacy<'a> {
    fn new(site: &'a SiteSpec, credential: Option<&'a str>) -> Self {
        Self {
            site,
            credential: credential.and_then(|s| s.split_ascii_whitespace().next_back()),
        }
    }

    fn visible(&self, name: &str) -> bool {
        !secret(self.site, name) && !carries_credential(name, self.credential)
    }
}

fn leaf(field: &str) -> &str {
    let mut name = field.rsplit('.').next().unwrap_or_default();
    while let Some((parent, suffix)) = name.strip_suffix(']').and_then(|s| s.rsplit_once('[')) {
        if !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return suffix;
        }
        name = parent;
    }
    name
}

pub(crate) fn selector(field: &str) -> bool {
    matches!(
        field.to_ascii_lowercase().as_str(),
        "action"
            | "op"
            | "operation"
            | "operationname"
            | "method"
            | "cmd"
            | "command"
            | "verb"
            | "_method"
    )
}

/// Several numbers in one path segment, as in `DELETE /patients/101,102`.
fn batch(value: &str) -> Option<std::str::Split<'_, char>> {
    let numbered = |id: &str| identifier(id) && id.bytes().any(|b| b.is_ascii_digit());
    (value.contains(',') && value.split(',').all(numbered)).then(|| value.split(','))
}

fn pagination(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace(['_', '-'], "");
    matches!(
        name.as_str(),
        "page"
            | "pageno"
            | "pagenum"
            | "pagenumber"
            | "pageindex"
            | "currentpage"
            | "perpage"
            | "limit"
            | "offset"
            | "size"
            | "pagesize"
            | "skip"
            | "count"
            | "index"
            | "sort"
            | "filter"
    )
}

pub(super) fn authority_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("can")
        || matches!(
            name.as_str(),
            "actions" | "permissions" | "links" | "role" | "roles" | "editable"
        )
}

#[derive(Default)]
struct Verbs {
    explicit: Option<Action>,
    candidate: Option<String>,
    ambiguous: bool,
    list: bool,
}

impl Verbs {
    // A resolved RPC name has already been removed from the ordinary value
    // list. Restore only a single bounded selector, never a raw route value.
    fn from_route(req: &RequestFacts<'_>, route: &str, guard: &Privacy<'_>) -> Self {
        let mut verbs = Self::default();
        if let Some(resolved) = req.route
            && !resolved.is_unknown()
            && !resolved.name_locations().is_empty()
            && resolved.name_locations().iter().all(|at| {
                let field = leaf(at);
                selector(field) && guard.visible(at)
            })
            && operation(route).is_none()
            && super::operation_name(route)
        {
            verbs.add(route, guard);
        }
        verbs
    }

    /// One form can submit several choices. Its address explains none.
    fn selected(&self) -> bool {
        self.candidate.is_some() || self.explicit.is_some() || self.ambiguous || self.list
    }

    fn add(&mut self, value: &str, guard: &Privacy<'_>) {
        if matches!(
            value.to_ascii_lowercase().as_str(),
            "list" | "search" | "query" | "fetch"
        ) {
            self.list = true;
        } else if let Some(action) = operation(value) {
            self.ambiguous |= self.explicit.is_some_and(|a| a != action);
            self.explicit = Some(action);
        } else if super::operation_name(value) && guard.visible(value) {
            self.ambiguous |= self.candidate.as_deref().is_some_and(|s| s != value);
            self.candidate = Some(value.to_owned());
        } else {
            self.ambiguous = true;
        }
    }

    fn action(
        &self,
        req: &RequestFacts<'_>,
        route: &str,
        entry: bool,
        targets: bool,
        incomplete: &mut bool,
    ) -> &'static str {
        let method = req.method;
        // A targetless sign-off retains its ordinary logout semantics.
        let route_action = operation(route).filter(|action| {
            targets || *action != Action::Approve || !crate::engine::is_logout_path(route)
        });
        let fixed = match method {
            "DELETE" => Some(Action::Delete),
            "PATCH" | "PUT" => Some(Action::Edit),
            _ if !route.eq_ignore_ascii_case("save") => route_action,
            _ => None,
        };
        if self.candidate.is_some() {
            if !self.ambiguous
                && !self.list
                && self.explicit.is_none()
                && fixed.is_none()
                && targets
                && method == "POST"
            {
                return "declared";
            }
            *incomplete = true;
            return "unknown";
        }
        if self.ambiguous || self.list && self.explicit.is_some() {
            *incomplete = true;
            return fixed.map_or("unknown", Action::name);
        }
        // An exact POST entry may open a session. Object references, RPC
        // selectors and write verbs still describe the actual operation.
        if entry
            && method == "POST"
            && !targets
            && self.explicit.is_none()
            && !self.list
            && fixed == Some(Action::View)
        {
            return "entry";
        }
        if let Some(action) = fixed {
            *incomplete |= self.explicit.is_some_and(|other| other != action) || self.list;
            return action.name();
        }
        if let Some(action) = self.explicit {
            return action.name();
        }
        if self.list {
            return if targets { "view" } else { "list" };
        }
        if let Some(action) = route_action {
            return action.name();
        }
        match method {
            "GET" | "HEAD" if targets => "view",
            "GET" | "HEAD" if entry && matches!(route, "" | "login") => "entry",
            "GET" | "HEAD" => "list",
            "POST" if targets => "unknown",
            _ if entry && !targets => "entry",
            "POST"
                if matches!(
                    route.to_ascii_lowercase().as_str(),
                    "list" | "search" | "query"
                ) =>
            {
                "list"
            }
            "POST" if super::html::is_form(req) => {
                *incomplete = true;
                "unknown"
            }
            "POST" => "create",
            _ => "unknown",
        }
    }
}
