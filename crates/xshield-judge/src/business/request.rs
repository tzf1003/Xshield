//! Request-side structural hints. No candidate grants a right.
mod digits;
mod embedded;
pub(super) mod filters;
pub(super) mod login;
mod part;
pub(super) mod routed;
mod types;
mod words;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use crate::context::{ContextKey, Digest16, SessionContext, request_number};
use crate::engine::RequestFacts;
use crate::trace::carries_credential;
use crate::values::{
    ExtractedRequest, RequestValue, is_header_at, path_segment, percent_decode, readable_document,
};
use serde_json::Value;
use xshield_core::context::SiteSpec;
use xshield_core::context::business::{
    BusinessInput, PageButton, PageItem, PageReport, SelectedState, Tamper,
};

use self::digits::plain_digits;
use super::envelope::{self, Asked, Stance};
use super::numbers;
use super::place::Place;
use super::reads::Beyond;
use super::served::Sent;
use super::{
    Action, Control, Evidence, Target, fixed, id_field, identifier, kind, operation, route_kind,
    route_kinds, secret, shape,
};

// The compact business input must fit alongside request values in each 8 KiB state.
/// Bounds the objects of one request. A table shows up to 200 rows at once.
const TARGETS: usize = 256;
const FIELDS: usize = u128::BITS as usize;
const FIELD_BYTES: usize = 64;
const SENT: usize = 1024;
/// Bounds the distinct numbers that are compared with what was shown under their
/// names. Of those beyond, only the names are kept.
const NUMBERS: usize = 4096;
const NAMES: usize = 1024;
/// Bounds what is known of the documents and selectors of one request.
const USES: usize = 1024;
/// A position is kept once for every number and every variable found there.
const PLACE: usize = 512;

// Only lives during extraction. Match the flat reading to the same JSON
// occurrence before carrying its keyed target into the session.
struct RowBinding {
    at: String,
    value: String,
    target: Target,
}

/// What is still open about the object that a request selects.
#[derive(Debug, Default)]
pub(super) struct Open {
    // A parameter may select an object, although its name does not say so.
    vague: bool,
    /// Something else may select an object, and nothing could explain it.
    pub(super) obscure: bool,
    /// The request reads what belongs to the login, unless it is vague.
    pub(super) listable: bool,
    pub(super) by: filters::Conditions,
}

// The wire format carries an ordered union of fields. Keep row membership
// locally so heterogeneous batches check each row's own writable fields.
#[derive(Debug, Default)]
pub(super) struct Submitted {
    pub(super) workflow: Option<Box<Workflow>>,
    pub form: Option<Digest16>,
    // The complete address, for one that a page can offer.
    pub(super) address: Option<Digest16>,
    // What a link with parameters or a form of a page could have sent.
    pub(super) sent: Sent,
    /// What a GET says besides the record it names. `None` if its words are
    /// known, or if the administrator registered the address.
    pub(super) beyond: Option<Beyond>,
    // The name of the stored document at that address.
    pub(super) document: Option<Digest16>,
    pub(super) selection: Option<Box<super::local::Selection>>,
    // The kind of object the route works on.
    pub(super) collection: Option<Digest16>,
    // The kind before it in the path, if the last word may be an action, or may
    // only say how something is shown.
    below: Option<Digest16>,
    shape: bool,
    // The only target is the last word of the path.
    pub(super) last_word: bool,
    // That word looks like a random code, such as `kRbQ`.
    code: bool,
    // What the request would do by that word, if the word is no title.
    verb: Option<Meaning>,
    /// The change that the request names, although another of its words is not
    /// known, and so its action.
    pub(super) told: Option<Action>,
    pub(super) open: Open,
    /// What the fields called their numbers.
    pub(super) numbers: Vec<numbers::Sent>,
    inside: Vec<numbers::Inside>,
    /// Targets that an address or a document names, and no field.
    pub(super) bare: HashSet<Target>,
    /// Numbers that were never shown, in columns that number records.
    pub(super) unsure: Vec<Target>,
    // Where each number is recorded, by its position, name and value, and by
    // whether the field itself was taken for one of an object.
    recorded: HashMap<(Digest16, Target, bool), usize>,
    // The names of the numbers that were one too many.
    left: HashSet<String>,
    // What a GraphQL document says around each of its targets.
    words: HashMap<Target, Said>,
    // What it takes, and where.
    taken: Vec<Taken>,
    // The kinds that a selector names: `patient.discharge`.
    selected: Vec<Digest16>,
    // Targets in its variables, whose field may be named after a role.
    loose: Vec<Target>,
    // Targets of an address that may be none, with the kinds that it names.
    doubtful: Vec<(Target, Vec<Digest16>, bool)>,
    /// A target placed right after a verb or a presentation word that only
    /// guessed at its kind, and the kind to use instead once the site never
    /// returns such a record: `/patient/detail/31` still works on a patient,
    /// and `/patient/info/31` only if the site shows records of a kind
    /// called `info`.
    through: Vec<(Target, Option<Digest16>)>,
    // Records that a return address names. Those that were shown do not matter.
    pub(super) afterwards: Vec<Target>,
    // What the request would do without them.
    without: Option<&'static str>,
    // Values that only a random generator produces.
    random: Vec<Digest16>,
    // Codes that no two records share, whatever their kinds.
    pub(super) unique: Vec<Digest16>,
    // Where the request selects each target, for the typed input.
    spots: Vec<(Target, String)>,
    places: Vec<(Target, Place)>,
    names: Vec<Digest16>,
    shared: u128,
    rows: HashMap<Target, u128>,
}

/// The kinds that the words of a GraphQL document name. In a change, as in
/// `discharge(id: 101)`, they may name none.
#[derive(Debug)]
struct Said {
    reads: bool,
    kinds: Vec<Digest16>,
}

/// A variable or a number that a field of a GraphQL document takes.
#[derive(Debug)]
struct Taken {
    /// The document, `body.query`.
    at: String,
    variable: String,
    id: Digest16,
    call: usize,
    /// The kinds that the fields around it may name, the nearest first.
    kinds: Vec<Vec<Digest16>>,
    /// What the nearest one says that it does.
    action: Option<Action>,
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
    fn read(key: &ContextKey, req: &RequestFacts<'_>) -> Self {
        Self {
            sent: Sent::read(key, req),
            ..Self::default()
        }
    }

    /// `{"method": "patient.discharge"}` works on a patient.
    fn select(&mut self, key: &ContextKey, name: &str) {
        if self.selected.len() < USES && name.len() <= 128 {
            self.selected.extend(graphql_kinds(key, name));
        }
    }

    /// The kinds that a GraphQL document names around this target.
    pub(super) fn words(&self, target: Target) -> Option<&Vec<Digest16>> {
        self.words.get(&target).map(|said| &said.kinds)
    }

    /// Where a GraphQL document takes this value.
    fn taken<'t>(&'t self, at: &'t str, id: Digest16) -> impl Iterator<Item = &'t Taken> {
        // `body.variables.input.id` belongs to `$input`.
        let variable = at.split_once("variables.").map(|(_, rest)| {
            let end = rest.find(['.', '[']).unwrap_or(rest.len());
            &rest[..end]
        });
        self.taken.iter().filter(move |taken| match variable {
            Some(variable) => taken.variable == variable,
            // The variables were sent as text.
            None if at.ends_with("variables") => true,
            None => taken.id == id && taken.at == at,
        })
    }

    /// The fields of a GraphQL document that these targets stand in.
    pub(super) fn calls(&self, targets: &[Target]) -> HashSet<usize> {
        let spots = targets.iter().filter_map(|t| Some((self.spot(*t)?, t.id)));
        spots
            .flat_map(|(at, id)| self.taken(&at, id).map(|t| t.call).collect::<Vec<_>>())
            .collect()
    }

    /// Forget the words that name no object of this site.
    fn keep_kinds(&mut self, known: impl Fn(&Digest16) -> bool) {
        let mut seen = HashSet::new();
        self.selected
            .retain(|kind| known(kind) && seen.insert(*kind));
        for taken in &mut self.taken {
            for kinds in &mut taken.kinds {
                kinds.retain(&known);
            }
            // `patient` in `ward { patient(zyh: 901) }`
            taken.kinds.retain(|kinds| !kinds.is_empty());
            taken.kinds.truncate(1);
        }
    }

    /// Whether a name among those left out is a column that numbers records,
    /// for any kind that the request may work on.
    fn left_a_column(&self, key: &ContextKey, shared: &super::Shared) -> bool {
        let taken = self.taken.iter().flat_map(|t| t.kinds.iter().flatten());
        let kinds = self.selected.iter().chain(taken).copied().map(Some);
        let kinds: HashSet<_> = kinds.chain([None, self.collection]).collect();
        self.left.iter().any(|name| {
            kinds
                .iter()
                .any(|kind| shared.columns.numbers(key, name, *kind))
        })
    }

    /// Say which operation takes a number, and on which records it works.
    fn place_number(&self, sent: &mut numbers::Sent) {
        for taken in self.taken(&sent.at, sent.target.id) {
            let same = sent.calls.is_empty() || sent.action == taken.action;
            sent.action = taken.action.filter(|_| same);
            sent.calls.push(taken.call);
            for kind in taken.kinds.iter().flatten() {
                if !sent.kinds.contains(kind) {
                    sent.kinds.push(*kind);
                }
            }
        }
        if sent.calls.is_empty() {
            // All of the request is one operation.
            let own = self.collection.map(|own| vec![own]);
            sent.kinds = own.unwrap_or_else(|| self.selected.clone());
        }
    }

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
    pub(super) fn requalify(&mut self, read: Target, target: Target) {
        if read != target
            && let Some(at) = self.spot(read)
        {
            self.spots.push((target, at));
            let sent = self.numbers.iter().filter(|sent| sent.target == read);
            let moved: Vec<_> = sent
                .map(|sent| numbers::Sent {
                    target,
                    ..sent.clone()
                })
                .collect();
            self.numbers.extend(moved);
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

pub(super) struct Report {
    pub tamper: Option<Tamper>,
    pub scripted: bool,
    pub page: u128,
    pub seq: u32,
    pub items: Vec<Item>,
    // Only keyed comparisons survive extraction. A report never supplies an
    // option grant, and the page cache stores no captions or field values.
    pub selections: Vec<(Digest16, Digest16)>,
    /// Objects whose selection control was changed from outside the page.
    pub forced: Vec<(Digest16, Tamper)>,
    /// The clicked control when it names no object.
    pub button: Option<PageButton>,
    /// The clicked control of a record.
    pub click: Option<Click>,
}

/// Explains the request that carries it, and no other: it is never kept.
pub(super) struct Click {
    pub source: u128,
    pub id: Digest16,
    /// `None` if its words name no action.
    pub action: Option<Action>,
    pub state: Control,
    pub tamper: Option<Tamper>,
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
        let mut click = None;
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
            let action = Action::parse(&item.action).filter(|a| a.name() == item.action);
            let unnamed = item.clicked && item.action == "unknown";
            if source == 0 || action.is_none() && !unnamed || !identifier(&item.object) {
                return None;
            }
            let id = key.mac("value", item.object.as_bytes());
            let state = match item.state.as_str() {
                "enabled" => Control::Enabled,
                "disabled" => Control::Disabled,
                "hidden" => Control::Hidden,
                "unknown" => Control::Unknown,
                _ => return None,
            };
            if item.clicked {
                let next = Click {
                    source,
                    id,
                    action,
                    state,
                    tamper: item.tamper,
                };
                if click.replace(next).is_some() {
                    return None;
                }
            }
            let Some(action) = action else {
                forced.extend(item.tamper.map(|cause| (id, cause)));
                continue;
            };
            items.push(Item {
                source,
                id,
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
            selections,
            forced,
            button: report.button.clone(),
            click,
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
    // How the `id` of a JSON-RPC call reads at this address.
    pub(super) stance: Stance,
    // What the answer may teach about JSON-RPC.
    pub(crate) asked: Option<Asked>,
    // Values that may name an object without a field that says so.
    typed: Vec<Target>,
    pub(super) written: super::planted::Links,
    pub(super) query: Option<Digest16>,
    landing: Option<Target>,
    // Where a GET would list what this POST may create.
    pub(super) listing: Option<Digest16>,
    /// The kind that the last word of the address names, if the site has shown
    /// objects of that kind.
    pub(super) last: Option<Digest16>,
    /// The word that may say what a PUT or PATCH does besides an edit.
    pub(super) deed: Option<Deed>,
    pub(super) background: bool,
    pub(super) prefetch: bool,
    pub(super) suppress: bool,
}

#[derive(Default)]
pub(super) struct Deed {
    /// The kinds of object that its words name.
    kinds: Vec<Option<Digest16>>,
    /// Where a GET would list such objects.
    pub list: Option<Digest16>,
    /// It comes after a record.
    pub behind: bool,
    /// Another field says what the request does.
    pub told: bool,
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
        Self::extract_for(key, site, req, values, report, None, Stance::default()).0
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
        stance: Stance,
    ) -> (Self, Option<super::local::Capture>) {
        let req = &*as_run(req);
        let parsed = report.and_then(|r| Report::extract(key, r));
        let mut data = Self {
            key,
            policy: site.policy_digest(),
            stance,
            asked: None,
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
            fields: Submitted::read(key, req),
            at: String::new(),
            candidate: None,
            word: None,
            deed: None,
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
            typed: Vec::new(),
            written: super::planted::read(key, site, req),
            landing: None,
            listing: None,
            last: None,
            query: req
                .query
                .filter(|query| !query.is_empty())
                .map(|query| key.mac("business.query", query.as_bytes())),
            prefetch: report.is_some_and(|p| p.prefetch) || prefetches(req),
            background: false,
            suppress: req.body_over_limit || values.truncated,
        };
        let capture = local_generation.map(|gen_id| data.capture(gen_id, site, req, report));
        if data.ttl > 0 && data.fields.selection.is_none() {
            data.read_editor(site, req, values, report);
            data.read_words(site, req, values);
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
            self.input.reading.unread = true;
        }
    }

    /// Register the request and return its owned model input. The caller can
    /// release the session lock as soon as this method returns.
    #[must_use]
    pub fn apply(self, session: Option<&mut SessionContext>) -> BusinessInput {
        self.apply_for(session, None, None, &mut super::FormAudit::default())
    }

    pub(crate) fn apply_for(
        mut self,
        session: Option<&mut SessionContext>,
        shared: Option<&super::Shared>,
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
        let known = session.as_deref().and_then(|s| s.business.as_deref());
        if let Some(shared) = shared
            && !known.is_some_and(|state| state.names(&self))
        {
            let page = known.is_some_and(|state| state.led_to_page(&self));
            self.drop_word(&shared.names, page);
        }
        self.settle_through(shared.map(|shared| &shared.kinds));
        if let Some(shared) = shared {
            self.last = self.last.filter(|last| shared.kinds.contains(last));
            if let Some(beyond) = &mut self.fields.beyond {
                beyond.settle(&shared.kinds);
            }
            self.drop_unsure(&shared.kinds);
            self.move_word(&shared.kinds);
            self.drop_values(&shared.kinds);
            // `PUT /patients/101` and `PUT /patients {"id": 101}`
            self.deed = self.deed.take().filter(|deed| {
                deed.behind
                    || !(deed.kinds.iter())
                        // `batch` and `items` name no kind.
                        .all(|kind| kind.is_none_or(|kind| shared.kinds.contains(&kind)))
            });
        }
        if let Some(shared) = shared {
            self.take_inside(&shared.columns);
        }
        self.fields
            .keep_kinds(|kind| shared.is_some_and(|s| s.kinds.contains(kind)));
        // A number that nobody compared may select a record, if the site numbers
        // records by its name.
        self.input.incomplete |= shared.is_some_and(|s| self.fields.left_a_column(self.key, s));
        let mut numbers = std::mem::take(&mut self.fields.numbers);
        for sent in &mut numbers {
            // `{"patient": "999"}` may select a record.
            let kind = sent.target.kind;
            sent.does.selects &= shared.is_some_and(|s| kind.is_none_or(|k| s.kinds.contains(&k)));
            self.fields.place_number(sent);
            sent.settle(self.key, shared.map(|s| &s.columns));
        }
        self.fields.numbers = numbers;
        if shared.is_none() {
            self.deed = self.deed.take().filter(|deed| deed.behind);
        }
        let Some(session) = session else {
            if self.stores() {
                audit.writes = super::written::Writes::visitor(
                    self.written.marks().collect(),
                    self.values().collect(),
                );
            }
            return Evidence::unbound(self);
        };
        let evidence = Evidence::for_session(session, self.policy, self.id);
        evidence.unpack(&self);
        evidence.prepare(self, capture, audit)
    }

    /// Whether the application may keep what the request says.
    pub(super) fn stores(&self) -> bool {
        !matches!(self.input.action.as_str(), "view" | "list" | "entry")
    }

    /// Every value that may name an object.
    pub(super) fn values(&self) -> impl Iterator<Item = Target> {
        self.typed.iter().copied()
    }

    /// A view without an object lists what belongs to the login, unless a
    /// parameter such as `patient=999` may select something.
    pub(super) fn list_unless_vague(&mut self) {
        self.fields.open.listable = true;
        if self.input.action == "view" && self.targets.is_empty() && !self.fields.open.vague {
            self.input.action = "list".into();
        }
    }

    /// Whoever asks names a GraphQL variable. `patient(id: $userID)` names a
    /// patient, and `runs(participantID: $participantID)` a record of a kind
    /// that the site never called so.
    fn name_variables(&mut self, kinds: &super::Kinds) {
        for loose in std::mem::take(&mut self.fields.loose) {
            let Some(at) = self.targets.iter().position(|own| *own == loose) else {
                continue;
            };
            let Some(kind) = loose.kind else { continue };
            let plain = Target::untyped(loose.id);
            let compared = self.targets.contains(&plain);
            if kinds.contains(&kind) {
                // The type of the field that uses it decides, not this name.
                let said = self.fields.words.get(&plain);
                let agrees = said.is_none_or(|said| said.kinds.contains(&kind));
                if compared && agrees {
                    self.targets.retain(|own| *own != plain);
                }
            } else if compared {
                self.targets.remove(at);
            } else {
                self.fields.requalify(loose, plain);
                if let Some(own) = self.targets.get_mut(at) {
                    *own = plain;
                }
            }
        }
    }

    /// Keep the name that a field gave to a number. The same number at the same
    /// place counts once, however often it is repeated.
    fn number(&mut self, name: &str, target: Target, named: bool) -> Option<&mut numbers::Sent> {
        let mut sent = numbers::Sent::new((&self.at, name), target);
        sent.named = named;
        let place = [sent.at.as_bytes(), b"\0", sent.name.as_bytes()].concat();
        let place = (self.key.mac("business.number.place", &place), target, named);
        let index = if let Some(index) = self.fields.recorded.get(&place) {
            *index
        } else if self.fields.numbers.len() < NUMBERS {
            let index = self.fields.numbers.len();
            self.fields.recorded.insert(place, index);
            self.fields.numbers.push(sent);
            index
        } else {
            if self.fields.left.len() < NAMES {
                self.fields.left.insert(sent.name);
            } else {
                self.input.incomplete |= !self.fields.left.contains(&sent.name);
            }
            return None;
        };
        self.fields.numbers.get_mut(index)
    }

    /// `POST /patients/audit` with an `id` works on a patient, unless the site
    /// has rows that are called audits.
    fn move_word(&mut self, kinds: &super::Kinds) {
        self.name_variables(kinds);
        self.fields.words.retain(|_, said| {
            if !said.reads {
                said.kinds.retain(|word| kinds.contains(word));
            }
            said.reads || !said.kinds.is_empty()
        });
        let (Some(word), Some(above)) = (self.fields.collection, self.fields.below) else {
            return;
        };
        if kinds.contains(&word) || !self.fields.shape && !kinds.contains(&above) {
            return;
        }
        for target in &mut self.targets {
            if target.kind == Some(word) {
                let read = *target;
                target.kind = Some(above);
                self.fields.requalify(read, *target);
                if let Some(fields) = self.fields.rows.remove(&read) {
                    *self.fields.rows.entry(*target).or_default() |= fields;
                }
            }
        }
        let moved = self.hints.iter_mut().chain(&mut self.typed);
        for target in moved.filter(|target| target.kind == Some(word)) {
            target.kind = Some(above);
        }
        self.fields.collection = Some(above);
    }

    /// `bedNo`, `icdCode` and `num` describe the record that is edited, as long
    /// as the site has no rows of that kind. `patientNo` always names a record.
    fn drop_values(&mut self, kinds: &super::Kinds) {
        let action = self.input.action.as_str();
        if matches!(action, "view" | "list" | "entry" | "delete" | "export") {
            return;
        }
        let mut values = Vec::new();
        for target in &self.targets {
            let Some(at) = self.fields.spot(*target) else {
                continue;
            };
            let Some(field) = at.strip_prefix("body.") else {
                continue;
            };
            if coded(leaf(field))
                && target.kind != self.fields.collection
                && target.kind.is_some_and(|kind| !kinds.contains(&kind))
            {
                values.push((*target, field.to_owned()));
            }
        }
        if values.is_empty() || action != "create" && values.len() == self.targets.len() {
            return;
        }
        for (target, field) in values {
            self.targets.retain(|other| *other != target);
            self.add_field(&field, None);
        }
    }

    /// The last word of the address is no object if nobody was ever shown one
    /// of that name, or if this login was led to the page without parameters.
    fn drop_word(&mut self, names: &super::Names, page: bool) {
        if !self.fields.last_word {
            return;
        }
        let [word] = self.targets.as_slice() else {
            return;
        };
        let given = names.contains(&super::names::tag(self.key, *word));
        if page || !self.fields.code && !given {
            self.targets.clear();
            self.list_unless_vague();
        }
        // `export-all-data` is a title only if the origin gave it as a name.
        if !given && let Some(verb) = self.fields.verb {
            self.input.action = verb.action.into();
            self.fields.told = verb.told;
            self.input.reading.unread |= verb.disagrees();
            self.input.incomplete |= verb.unclear;
            self.suppress |= verb.unclear;
            self.list_unless_vague();
        }
    }

    /// Values that a plain reading of the request does not show.
    fn implied(
        &mut self,
        req: &RequestFacts<'_>,
        values: &ExtractedRequest,
        document: Option<&Value>,
        guard: &Privacy<'_>,
    ) -> Vec<RequestValue> {
        let mut implied = Self::empty_form_fields(req);
        implied.extend(after_semicolons(req, values));
        let found = filters::implied(&values.values, document, guard);
        self.input.incomplete |= found.more;
        self.fields.open.by = found.by;
        implied.extend(found.values);
        implied
    }

    /// Whether the `id` of this document numbers a JSON-RPC message, and what
    /// its answer may teach about that.
    fn message_number(&mut self, req: &RequestFacts<'_>, document: Option<&Value>) -> bool {
        let Some(root) = document else { return false };
        self.asked = Asked::new(self.key, req.method, req.path, root);
        let numbered = envelope::call_id(root).is_some() && self.stance != Stance::Object;
        if numbered && self.stance == Stance::Unsure {
            self.stance = Stance::Leaned;
        }
        numbered
    }

    fn read(&mut self, site: &SiteSpec, req: &RequestFacts<'_>, values: &ExtractedRequest) {
        let path = req.route.map_or(req.path, |route| route.logical_path());
        let route = last_word(path);
        let entry = site.matching_method_entry(req.method, path);
        let registered = entry.is_some_and(|entry| !entry.contains("{id}"));
        // The fields sent to this address identify a login, not a record.
        let opening = entry.is_some_and(|entry| login::opens(entry, path, req, values));
        // The administrator registered this very address. Its digits, as in
        // `/h5/home`, name no object.
        let exact = registered && req.method == "GET" && site.is_exact_entry(path);
        self.background |= polling(route);
        let guard = Privacy::new(site, req.credential);
        let login =
            registered && route == "login" && req.method == "POST" && super::html::is_form(req);
        let controls = login && self.login_controls(req, values, &guard);
        let mut verbs = Verbs::from_route(req, route, &guard);
        let collection = self.collect(req, path, route, verbs.candidate.is_some());
        let mut rows = Vec::new();
        let (json, document) = self.read_document(req.body, &guard, collection, &mut rows);
        let message = self.message_number(req, document.as_ref());
        let polls = long_polling(req);
        let quiet = polls && keeps_connection(req);
        let mut documents = Documents::default();
        let mut walk = PathWalk::new(site, req.path);
        let implied = self.implied(req, values, document.as_ref(), &guard);
        for value in values.values.iter().chain(&implied) {
            if is_header_at(&value.at) || value.at.ends_with("#name") {
                continue;
            }
            self.at = self.place(&value.at);
            if login && self.read_login_field(value, controls)
                || !guard.visible(&value.at)
                || carries_credential(&value.value, guard.credential)
            {
                continue;
            }
            if path_segment(&value.at).is_some() {
                if !exact {
                    self.path_value(value, route, registered, &mut walk);
                }
                continue;
            }
            self.remember_address(&value.value);
            let field = value.at.split_once('.').map_or("", |(_, name)| name);
            let name = leaf(field);
            if selector(name) {
                verbs.add(By::field(name, &value.value), &value.value, &guard);
                self.fields.select(self.key, &value.value);
                if numbered(&value.value) {
                    // `{"op": "901"}` is not about a row with another number.
                    let id = self.key.mac("value", value.value.as_bytes());
                    self.number(name, Target::untyped(id), false);
                }
                continue;
            }
            if message && value.at == "body.id"
                || polls && (polling_parameter(&value.at) || quiet && value.at == "body")
                || self.background_marker(name, &value.value)
            {
                continue;
            }
            if opening {
                self.add_field(field, None);
                self.hint(&value.value, None);
                continue;
            }
            let embedded = self.read_embedded(name, value, collection, &mut verbs, &guard);
            documents.add(name, &self.at, embedded);
            self.take_field(value, field, name, collection, json, &mut rows);
        }
        self.read_routed(
            req,
            (site, route, login || opening || polls),
            values,
            &guard,
        );
        if self.targets.is_empty()
            && let Some((hint, at)) = walk.last
        {
            self.at = self.place(&at);
            self.add_target(route, hint);
            self.fields.last_word = true;
            self.fields.code = !words::readable(route);
        }
        self.qualify(document.as_ref(), values, collection, &guard);
        // Whatever `operationName` says, a GraphQL endpoint runs the document.
        let runs = documents.found > 0 && graphql_endpoint(req, route);
        if runs {
            self.document_kinds(collection, &documents);
            verbs = documents.verbs().unwrap_or(verbs);
        } else if documents.changes {
            // Another address may run it as well, or know nothing of it.
            documents.tell(&mut verbs);
            verbs.ambiguous = true;
        }
        self.settle(
            req,
            values,
            verbs,
            // A login may be a mutation. Afterwards it opens no session.
            registered && !(documents.changes && req.credential.is_some()),
            guard.visible(route).then_some(route),
            route,
        );
        self.settle_kept(quiet, opening);
    }

    /// A long poll that only keeps its connection lists nothing, and a
    /// login's fields open a session.
    fn settle_kept(&mut self, quiet: bool, opening: bool) {
        if quiet && self.targets.is_empty() {
            self.input.action = "list".into();
            self.input.incomplete = false;
            self.input.reading.unread = false;
        } else if opening && self.input.action == "list" {
            self.input.action = "entry".into();
        }
    }

    /// The records that an address in a parameter names, and in the body of a
    /// request that names no other.
    fn read_routed(
        &mut self,
        req: &RequestFacts<'_>,
        (site, route, login): (&SiteSpec, &str, bool),
        values: &ExtractedRequest,
        guard: &Privacy<'_>,
    ) {
        if login {
            return;
        }
        let mut found = routed::nested(req.query.unwrap_or_default());
        for own in &mut found {
            own.at = format!("query.{}", own.at);
        }
        if self.targets.is_empty() && !words::creates(route) && operation(route).is_none() {
            let texts = values.values.iter().filter(|v| v.at.starts_with("body."));
            // `{"url": "/patient/901", "method": "DELETE"}` hands a request on.
            let hands_on = texts.clone().any(|value| selector(leaf(&value.at)));
            for value in texts.filter(|value| !selector(leaf(&value.at))) {
                let Some(own) = routed::read(leaf(&value.at), &value.value) else {
                    continue;
                };
                let inner = routed::nested(&own.query);
                // `note-46982` is a name here.
                if !own.path.contains('/') || !value.value.contains(['/', '\\', '%', '?']) {
                    continue;
                }
                for mut own in std::iter::once(own).chain(inner) {
                    // Somebody may also write about an address.
                    own.sure = match own.sure {
                        routed::Sure::Yes if !own.commands() && !hands_on => routed::Sure::Perhaps,
                        sure => sure,
                    };
                    own.at.clone_from(&value.at);
                    found.push(own);
                }
            }
        }
        for mut own in found {
            // `?back=/his3/patient/list` names the application's own folder.
            let rooted = format!("/{}", own.path);
            site.below_home(&rooted)
                .trim_start_matches('/')
                .clone_into(&mut own.path);
            if guard.visible(&own.at)
                && !carries_credential(&own.path, guard.credential)
                && !carries_credential(&own.query, guard.credential)
            {
                self.read_address(&own, guard);
            }
        }
    }

    fn read_address(&mut self, own: &routed::Address, guard: &Privacy<'_>) {
        self.at = self.place(&own.at);
        let before = self.targets.len();
        let (mut previous, mut soft, mut trail) = (None, Guess::Sure, Vec::new());
        for part in own.parts() {
            let part = routed::stem(part);
            if identifier(part) || batch(part).is_some() || entity(part).is_some() {
                self.path_part(part, &mut previous, &mut soft, &trail);
            } else {
                self.input.incomplete |= part.bytes().any(|b| b.is_ascii_digit());
            }
            trail.push(part);
        }
        let collection = route_kind(self.key, &own.path);
        for (name, value) in own.parameters() {
            if !id_field(name) || !guard.visible(name) || pagination(name) {
                continue;
            }
            for id in value
                .split(',')
                .map(routed::stem)
                .filter(|id| !id.is_empty())
            {
                if identifier(id) {
                    self.add_target(id, kind(self.key, name).or(collection));
                } else {
                    self.input.incomplete = true;
                }
            }
        }
        if own.sure != routed::Sure::Yes && !own.harms() {
            let kinds: Vec<_> = (own.parts())
                .filter_map(|part| kind(self.key, routed::stem(part)))
                .collect();
            let after = own.sure == routed::Sure::Afterwards;
            for target in self.targets.iter().skip(before) {
                self.fields.doubtful.push((*target, kinds.clone(), after));
            }
        }
    }

    /// Settle the kind of a target that a verb or a presentation word only
    /// guessed at, once it is known which kinds the site actually returns.
    fn settle_through(&mut self, kinds: Option<&super::Kinds>) {
        if self.fields.through.is_empty() {
            return;
        }
        let through = std::mem::take(&mut self.fields.through);
        let trusted = |kind: Digest16| kinds.is_some_and(|kinds| kinds.contains(&kind));
        for (target, fallback) in through {
            if target.kind.is_some_and(trusted) {
                continue;
            }
            if let Some(found) = self.targets.iter_mut().find(|own| **own == target) {
                found.kind = fallback;
                self.fields.requalify(target, *found);
            }
            for hint in &mut self.hints {
                if *hint == target {
                    hint.kind = fallback;
                }
            }
        }
    }

    /// An address that only may be one counts if the site has such records.
    fn drop_unsure(&mut self, kinds: &super::Kinds) {
        let unsure = std::mem::take(&mut self.fields.doubtful);
        if unsure.is_empty() {
            return;
        }
        for (target, words, after) in unsure {
            let known = |kind: &Digest16| kinds.contains(kind);
            if !target.kind.as_ref().is_some_and(known) && !words.iter().any(known) {
                self.targets.retain(|own| *own != target);
                if let Some(action) = self.fields.without.filter(|_| self.targets.is_empty()) {
                    self.input.action = action.into();
                }
            } else if after {
                self.fields.afterwards.push(target);
            }
        }
        self.list_unless_vague();
    }

    fn collect(
        &mut self,
        req: &RequestFacts<'_>,
        path: &str,
        route: &str,
        custom: bool,
    ) -> Option<Digest16> {
        // A resolved custom verb is an operation, not an object type.
        let path = if custom { req.path } else { path };
        // `/users/status/ids` asks for the status of users.
        let path = path.strip_suffix("/status/ids").unwrap_or(path);
        let (own, above) = route_kinds(self.key, path);
        self.fields.collection = own;
        self.fields.shape = above.is_some();
        // `GET /visits/print?ids=1,2` prints visits.
        self.fields.below = above.or_else(|| above_verb(self.key, path, route));
        if !matches!(req.method, "GET" | "HEAD") {
            self.last = Some(route)
                .filter(|word| !word.bytes().any(|b| b.is_ascii_digit()))
                .and_then(|word| kind(self.key, word));
        }
        self.fields.collection
    }

    fn path_value<'v>(
        &mut self,
        value: &'v RequestValue,
        route: &str,
        registered: bool,
        walk: &mut PathWalk<'v>,
    ) {
        if walk.preceding.is_some()
            && !registered
            && value.value == route
            && self.may_name_object(route)
        {
            walk.last = Some((walk.preceding, value.at.clone()));
        }
        let part = plain_digits(&value.value);
        // `/his3` is where the administrator said that the application lives.
        let home = path_segment(&value.at).is_some_and(|index| index < walk.home);
        if !(home && part.bytes().any(|b| b.is_ascii_digit())) {
            self.path_part(&part, &mut walk.preceding, &mut walk.soft, &walk.trail);
        }
        walk.trail.push(&value.value);
    }

    /// Routes one value of the request to an id reference, a dropdown-style
    /// wrapper of one, or a business-number candidate.
    fn take_field(
        &mut self,
        value: &RequestValue,
        field: &str,
        name: &str,
        collection: Option<Digest16>,
        json: bool,
        rows: &mut Vec<RowBinding>,
    ) {
        let wrapped_id = id_wrapper(field).filter(|name| !pagination(name));
        if (id_field(name) && !pagination(name) && !arranges(name, &value.value))
            || value.at == "body[]"
            || value.at == "body.params[]"
        {
            self.take_ids(value, name, collection, rows);
        } else if let Some(parent) = wrapped_id.filter(|name| !arranges(name, &value.value)) {
            let mut wrapped = value.clone();
            wrapped.key = Some(parent.to_owned());
            self.take_ids(&wrapped, parent, collection, rows);
        } else if !pagination(name) {
            self.take_value(value, field, collection, json);
        }
    }

    fn take_value(
        &mut self,
        value: &RequestValue,
        field: &str,
        collection: Option<Digest16>,
        json: bool,
    ) {
        if !json || value.at.starts_with("query.") {
            self.add_field(field, None);
        }
        self.hint(&value.value, collection);
        let name = number_field(field);
        for (target, plain, narrows) in self.numbers_in((field, name), &value.value) {
            self.typed.push(Target {
                id: plain,
                ..target
            });
            if plain != target.id {
                self.typed.push(target);
            }
            self.fields.open.vague |= value.at.starts_with("query.") && narrows;
            let reads = value.at.starts_with("query.");
            if let Some(sent) = self.number(name, target, false) {
                sent.does.selects = true;
                (sent.does.narrows, sent.does.reads, sent.plain) = (narrows, reads, plain);
            }
        }
        self.suppress |= field.split('.').any(|part| authority_field(leaf(part)));
    }

    /// The numbers in one value: each with the same number without a sign or
    /// zeros before it, and whether it may narrow what a request reads.
    fn numbers_in(
        &self,
        (field, name): (&str, &str),
        value: &str,
    ) -> Vec<(Target, Digest16, bool)> {
        // `zyhs=ZY0101,ZY0102` and `zyh=101|901`
        let separator = |c: char| matches!(c, ',' | ';' | '|');
        let list = value.split(separator).all(|part| identifier(part.trim()));
        let mut found = Vec::new();
        // These look at the whole name, which can be as long as the request,
        // so once for all the numbers of one value.
        let measure = super::written::measure(leaf(field));
        let kind = kind(self.key, name).filter(|_| !super::written::vague(name));
        for part in value.split(|c: char| list && separator(c)) {
            // Java's `Long.valueOf` and Python's `int` read full-width and
            // other scripts' digits as plain ASCII ones.
            let text = plain_digits(part);
            let text = text.as_ref();
            if measure || dated(text) {
                continue;
            }
            // `%`, `'`, `"` and `*` are noise some loose parser skips past to
            // reach the number underneath. A value with any at either end is
            // read as itself, garbling included: a shown number wrapped this
            // way is not the same text as the one that was shown, so it reads
            // as a reference this login is never known to have been shown,
            // whether or not the garbling hides a real number underneath.
            let noise = |c: char| matches!(c, '%' | '\'' | '"' | '*');
            let garbled = text.trim_matches(noise) != text;
            if !numbered(plain_number(text)) && (!garbled || filters(field)) {
                continue;
            }
            let target = Target {
                id: self.key.mac("value", text.trim().as_bytes()),
                kind,
            };
            let plain = self.key.mac("value", plain_number(text).as_bytes());
            found.push((target, plain, selects(field, text)));
        }
        found
    }

    /// What a text holds, JSON or a GraphQL document, counts only under a
    /// column that the site numbers records by.
    fn take_inside(&mut self, columns: &numbers::Columns) {
        for inside in std::mem::take(&mut self.fields.inside) {
            self.at = inside.at;
            for (name, text) in &inside.numbers {
                if !columns.numbers(self.key, name, self.fields.collection) {
                    continue;
                }
                for (target, plain, _) in self.numbers_in((name, name), text) {
                    if let Some(sent) = self.number(name, target, false) {
                        sent.plain = plain;
                    }
                }
            }
        }
    }

    /// The name of a GraphQL endpoint is no kind of object.
    fn document_kinds(&mut self, collection: Option<Digest16>, documents: &Documents) {
        self.input.incomplete |= documents.uses.len() > USES;
        let uses = documents.uses.iter().take(USES);
        let taken = uses.map(|(at, used)| Taken {
            at: at.clone(),
            variable: used.what.clone(),
            id: self.key.mac("value", used.what.as_bytes()),
            call: used.call,
            kinds: (used.words.iter())
                .map(|word| graphql_kinds(self.key, word))
                .collect(),
            action: used.words.first().and_then(|word| operation(word)),
        });
        self.fields.taken = taken.collect();
        // `runs(participantID: $user)`
        let variable = |at: String| at.contains(".variables.");
        let loose = self.targets.iter().copied();
        self.fields.loose = loose
            .filter(|target| self.fields.spot(*target).is_some_and(variable))
            .collect();
        // `{"where": {"id": 101}}` names no kind either.
        let holders = ["where", "input", "data", "filter"].map(|word| kind(self.key, word));
        for target in &mut self.targets {
            if target.kind != collection && !holders.contains(&target.kind) {
                continue;
            }
            let read = *target;
            target.kind = None;
            self.fields.requalify(read, *target);
            let at = self.fields.spot(read).unwrap_or_default();
            let kinds = self.fields.taken(&at, target.id);
            let kinds = kinds.flat_map(|taken| taken.kinds.iter().flatten());
            let kinds = kinds.copied().collect();
            let reads = documents.only_read();
            self.fields.words.insert(*target, Said { reads, kinds });
        }
        self.fields.collection = None;
        // Whoever calls the document picks each variable's name; a name such
        // as `inpNo` that looked enough like a field of its own kind to be
        // taken on faith (`named`) is no longer trusted on the strength of
        // that name alone. The column itself, if the site is known to number
        // records by it, still explains and checks the value as before.
        let mut demoted_selecting = false;
        for sent in &mut self.fields.numbers {
            if std::mem::take(&mut sent.named) && sent.does.selects {
                demoted_selecting = true;
            }
        }
        if demoted_selecting {
            self.fields.open.obscure = true;
        }
    }

    fn read_embedded(
        &mut self,
        name: &str,
        value: &RequestValue,
        collection: Option<Digest16>,
        verbs: &mut Verbs,
        guard: &Privacy<'_>,
    ) -> embedded::Embedded {
        let mut inner = embedded::read(name, &value.value, guard);
        for (name, id) in &inner.ids {
            let target = self.target(id, kind(self.key, name).or(collection));
            self.push_target(target);
            // `{"patientNo": "ZY0101"}` may be another number of the row.
            if self.number(name, target, true).is_none() {
                self.fields.bare.insert(target);
            }
        }
        if !inner.numbers.is_empty() {
            self.fields.inside.push(numbers::Inside {
                at: self.at.clone(),
                numbers: std::mem::take(&mut inner.numbers),
            });
        }
        for selector in &inner.selectors {
            verbs.add(By::Field, selector, guard);
            self.fields.select(self.key, selector);
        }
        self.input.incomplete |= inner.unread;
        inner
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
        // `/charts/12-create-a-chart` names a chart, and creates none.
        let numbered = route.bytes().any(|b| b.is_ascii_digit()) && !version(route);
        let title = titled(route).filter(|action| {
            // A GET creates nothing, whatever the word says.
            let harmless = matches!(req.method, "GET" | "HEAD") && *action != Action::Export;
            if self.fields.last_word && !harmless {
                self.fields.verb = Some(verbs.meaning(req, route, registered, false));
            }
            self.fields.last_word || harmless
        });
        let asks = req.method == "POST" && asks(route, values);
        if asks && self.fields.last_word {
            // Unless the origin gave this word as the name of a record.
            self.fields.verb = Some(Meaning::plain("view"));
        }
        let route = if numbered || title.is_some() || asks && self.fields.last_word {
            ""
        } else {
            route
        };
        let targets = !self.targets.is_empty();
        let mut meaning = verbs.meaning(req, route, registered, targets);
        self.input.action = meaning.action.into();
        self.fields.told = meaning.told;
        if targets && self.fields.doubtful.len() == self.targets.len() {
            let without = verbs.meaning(req, route, registered, false);
            self.fields.without = Some(without.action);
        }
        let post = req.method == "POST" && !(self.fields.last_word || verbs.selected());
        if post && self.input.action == "view" && words::reads(route) == words::Reads::AndMore {
            self.input.action = "unknown".into();
        } else if post && asks && matches!(self.input.action.as_str(), "view" | "unknown") {
            self.input.action = "view".into();
            // A body that nobody could read may select anything.
            let sent = values.values.iter().any(|v| v.at.starts_with("body"));
            self.fields.open.obscure |= !sent && !matches!(req.body, b"" | b"{}" | b"null");
            let named: HashSet<_> = self.fields.numbers.iter().map(|n| n.at.as_str()).collect();
            self.fields.open.obscure |= values.values.iter().any(|value| {
                let field = value.at.strip_prefix("body.").unwrap_or_default();
                !field.is_empty()
                    && !named.contains(self.place(&value.at).as_str())
                    && !pagination(leaf(field))
                    && !measured(field, &value.value)
                    && selects(field, &value.value)
            });
            self.fields
                .numbers
                .iter_mut()
                .for_each(|n| n.does.reads = true);
            self.fields.open.vague |= self.fields.open.obscure;
            self.fields.open.vague |= self.fields.numbers.iter().any(|number| number.does.narrows);
            meaning.unclear = false;
            self.list_unless_vague();
        }
        // `GET /getInfo` reads what belongs to the login itself.
        if matches!(req.method, "GET" | "HEAD") {
            self.list_unless_vague();
        }

        // `{"op": "view"}` beside `/discharge` may decide, or mean nothing.
        let told = req.method == "POST" && verbs.by == By::Field;
        let put = match req.method {
            "PUT" | "PATCH" => self.input.action == "edit",
            method => method == "POST" && verbs.by == By::Method,
        };
        if told || put {
            self.name_deed(req.route.map_or(req.path, |r| r.logical_path()), told);
        }

        self.candidate = verbs.candidate.filter(|_| self.input.action == "declared");
        if !req.method_overrides.is_empty() || values.method_field_unread {
            self.input.incomplete = true;
        }
        self.input.reading.sealed = super::sealed_body(&values.values);
        if self.input.reading.sealed && self.targets.is_empty() {
            self.input.incomplete = true;
            if self.input.action == "create" {
                self.input.action = "unknown".into();
            }
        }
        self.input.reading.unread |= self.input.incomplete || meaning.disagrees();
        self.input.incomplete |= meaning.unclear;
        self.suppress |= self.input.incomplete;
        if matches!(req.method, "GET" | "HEAD") {
            // Following a link writes nothing down.
            self.typed.clear();
        } else {
            self.typed.extend(self.targets.iter().copied());
        }
    }

    fn read_words(&mut self, site: &SiteSpec, req: &RequestFacts<'_>, values: &ExtractedRequest) {
        self.read(site, req, values);
        let path = req.route.map_or(req.path, |route| route.logical_path());
        let inner = routed::nested(req.query.unwrap_or_default());
        let routed = !inner.is_empty();
        let command =
            words::changes(last_word(path)) || inner.iter().any(routed::Address::commands);
        // `/dashboard` may be opened by its address, `/clear-old-records` not.
        let read = matches!(req.method, "GET" | "HEAD")
            && (self.input.action == "view"
                || command && matches!(self.input.action.as_str(), "list" | "entry"));
        let entry = || site.matching_method_entry(req.method, path).is_some();
        if read && path == req.path && (routed || !entry()) {
            let scripted = self.report.as_ref().map(|report| report.scripted);
            let coded = self.fields.last_word;
            let mut beyond = Beyond::read(self.key, site, req, scripted, coded);
            beyond.command = command;
            self.fields.beyond = Some(beyond);
        }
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
        let name = req.path.rsplit('/').next().filter(|_| req.method != "POST");
        self.fields.document = name
            .and_then(|name| super::html::document_name(self.key, &percent_decode(name, false)));
        if post {
            let list = req.path.trim_end_matches('/');
            self.listing = super::html::address(self.key, "GET", list);
        }
        self.word = post.then(|| word.unwrap_or_default().to_owned());
    }

    /// `PUT /patients/101/discharge` and `PUT /dischargePatient/101` are no
    /// plain edits, unlike `PUT /patients/101` and `PUT /patients/101/update`.
    fn name_deed(&mut self, path: &str, told: bool) {
        let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
        let at = |index: usize| format!("path[{index}]");
        let record = |index: usize| {
            let mut own = self.targets.iter();
            own.any(|target| self.fields.spot(*target).as_deref() == Some(&at(index)))
        };
        let ends = parts.len().checked_sub(1).is_some_and(record);
        let count = parts.len() - usize::from(ends);
        let Some(word) = count.checked_sub(1).and_then(|last| parts.get(last)) else {
            return;
        };
        match operation(word) {
            // The two verbs were compared before.
            Some(_) if told => {}
            _ if told && words::reads(word) != words::Reads::No => {}
            Some(action @ (Action::Delete | Action::Approve | Action::Export)) => {
                self.input.action = action.name().into();
            }
            Some(Action::Edit) => {}
            // `PUT /discharge/101` looks for a discharge.
            _ if ends && super::kind_words(word).len() < 2 => {}
            _ => {
                let list = format!("/{}", parts.get(..count).unwrap_or_default().join("/"));
                self.deed = Some(Deed {
                    kinds: (super::kind_words(word).iter())
                        .filter(|word| !told || !words::program(word))
                        .map(|word| kind(self.key, word))
                        .collect(),
                    list: super::html::address(self.key, "GET", &list),
                    behind: !told && !ends && (0..count).any(record),
                    told,
                });
            }
        }
    }

    /// A last path word without digits can still be an object's name.
    fn may_name_object(&self, route: &str) -> bool {
        (operation(route).is_none() || titled(route).is_some())
            && !crate::engine::renews_token(route)
            && identifier(route)
            && !super::names::function(route)
            && !words::creates(route)
            && !words::changes(route)
            && (route.len() <= 2 || kind(self.key, route).is_some() || !words::readable(route))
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
        let document = readable_document(body);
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
                    // It could be taken for the path of another member, or for a number.
                    self.input.incomplete |=
                        name.is_empty() || name.bytes().next().is_some_and(|b| b.is_ascii_digit());
                    let plain = self.printable(name);
                    if guard.visible(name)
                        && !selector(name)
                        && !matches!(name.as_str(), "jsonrpc" | "prefetch" | "poll")
                    {
                        let child = if path.is_empty() {
                            plain.into_owned()
                        } else {
                            format!("{path}.{plain}")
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
            // `null` and `[]` select nothing.
            _ if id_field(leaf(path)) => {
                self.input.incomplete |= matches!(node, Value::Bool(_) | Value::Object(_));
            }
            _ => {}
        }
    }

    /// The start and a tag of the path to a member deep inside a form.
    fn shortened<'n>(&self, field: &'n str) -> std::borrow::Cow<'n, str> {
        if field.len() <= FIELD_BYTES {
            return field.into();
        }
        let tag = self.key.mac("business.field", field.as_bytes());
        let mut end = FIELD_BYTES - 9;
        while !field.is_char_boundary(end) {
            end -= 1;
        }
        let mut out = field[..end].to_owned();
        let _ = write!(
            out,
            "-{:02x}{:02x}{:02x}{:02x}",
            tag[0], tag[1], tag[2], tag[3]
        );
        out.into()
    }

    /// `halo.run/editor` as `halo_run_e-5f0c2211`. No origin lists a field
    /// of that name as writable, and no other member has it.
    fn printable<'n>(&self, name: &'n str) -> std::borrow::Cow<'n, str> {
        let odd = |c: char| !(c.is_alphabetic() || c.is_ascii_digit() || "_-@$".contains(c));
        if name.len() <= FIELD_BYTES && !name.contains(odd) {
            return name.into();
        }
        let tag = self.key.mac("business.field", name.as_bytes());
        let mut out: String = name.chars().take(10).collect();
        out = out.replace(odd, "_");
        let _ = write!(
            out,
            "-{:02x}{:02x}{:02x}{:02x}",
            tag[0], tag[1], tag[2], tag[3]
        );
        out.into()
    }

    pub(super) fn add_field(&mut self, field: &str, owner: Option<Target>) {
        let field = unindexed(field);
        let field = self.shortened(field.as_ref());
        let field = field.as_ref();
        let index = self.input.fields.iter().position(|prior| prior == field);
        if field.is_empty()
            || field.len() > FIELD_BYTES
            || index.is_none() && self.input.fields.len() >= FIELDS
            || !field
                .chars()
                .all(|c| c.is_alphabetic() || c.is_ascii_digit() || "_-.[]@$".contains(c))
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

    /// `soft` names the kind that a later record falls back to if the one
    /// currently in `previous` is a guess, and is `Sure` while `previous`
    /// is trusted outright.
    fn path_part(
        &mut self,
        value: &str,
        previous: &mut Option<Digest16>,
        soft: &mut Guess,
        trail: &[&str],
    ) {
        if crate::assets::is_document(value) {
            self.place_target(value, *previous, *soft, trail);
            return;
        }
        if let Some(batch) = batch(value) {
            for id in batch {
                self.place_target(id, *previous, *soft, trail);
            }
            return;
        }
        if let Some((word, ids)) = entity(value) {
            *previous = kind(self.key, word);
            *soft = Guess::Sure;
            for id in ids {
                self.place_target(id, *previous, *soft, trail);
            }
            return;
        }
        if !identifier(value) {
            self.input.incomplete = true;
            return;
        }
        let version = version(value) || fixed(value);
        if !version && value.bytes().any(|b| b.is_ascii_digit()) {
            self.place_target(value, *previous, *soft, trail);
        } else {
            if previous.is_some() && operation(value).is_none() && !version {
                self.hint(value, *previous);
            }
            let found = kind(self.key, value);
            match found {
                // A verb or an unrecognized word, such as `detail` or `edit`,
                // works on the record named before it; it does not start a
                // record of its own, so whatever `previous` already names
                // keeps naming the targets found after it, but only as long
                // as the site actually returns that kind.
                None => {
                    if previous.is_some() && matches!(soft, Guess::Sure) {
                        *soft = Guess::Falls(None);
                    }
                }
                // `info` and `form` only describe how a record is shown,
                // unless the site truly returns records of that name.
                Some(found) if shape(&value.to_ascii_lowercase()) => {
                    *soft = Guess::Falls(*previous);
                    *previous = Some(found);
                }
                Some(found) => {
                    *previous = Some(found);
                    *soft = Guess::Sure;
                }
            }
        }
    }

    fn place_target(&mut self, id: &str, kind: Option<Digest16>, soft: Guess, trail: &[&str]) {
        self.add_target(id, kind);
        let target = Target {
            id: self.key.mac("value", id.as_bytes()),
            kind,
        };
        if let Guess::Falls(fallback) = soft
            && kind.is_some()
        {
            self.fields.through.push((target, fallback));
        }
        if let Some(place) = Place::read(self.key, trail)
            && self.fields.places.len() < TARGETS
        {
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
            self.number(name, target, true);
            return;
        }
        let own = kind(self.key, value.key.as_deref().unwrap_or(name));
        // `objectId` and `target` may refer to a record of any kind.
        let untyped = own.is_none() && !matches!(name, "id" | "ids" | "ID" | "");
        let hint = own.or(collection);
        // `parent=0` and `bucket_id=0` say that there is none. A plain `id` of
        // 0 is still read as one.
        let none = |id: &str| id == "0" && !matches!(name, "id" | "ids" | "ID" | "");
        for id in value.value.split(',').filter(|id| !none(id)) {
            if identifier(id) {
                let target = self.target(id, hint);
                self.push_target(target);
                self.number(name, target, true);
                if untyped {
                    self.typed.push(Target::untyped(target.id));
                }
            } else {
                self.input.incomplete = true;
            }
        }
    }

    /// A position, bounded: a longer one keeps its start, and a digest of all
    /// of it, so that two positions never become one.
    fn place(&self, at: &str) -> String {
        if at.len() <= PLACE {
            return at.to_owned();
        }
        let start = (0..=PLACE).rev().find(|end| at.is_char_boundary(*end));
        let digest = self.key.mac("business.place", at.as_bytes());
        let mut place = at
            .get(..start.unwrap_or_default())
            .unwrap_or_default()
            .to_owned();
        place.push('~');
        for byte in digest {
            let _ = write!(place, "{byte:02x}");
        }
        place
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

    fn target(&mut self, value: &str, kind: Option<Digest16>) -> Target {
        let id = self.digest(value);
        if uuid(value) {
            self.fields.random.push(id);
        }
        if value.len() >= 20 && !value.bytes().all(|b| b.is_ascii_digit()) {
            self.fields.unique.push(id);
        }
        Target { id, kind }
    }

    /// An object that no field gives a name to.
    fn add_target(&mut self, value: &str, kind: Option<Digest16>) {
        let target = self.target(value, kind);
        self.push_target(target);
        self.fields.bare.insert(target);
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

    /// Say where a number stands that turned out to select something.
    pub(super) fn name_target(&mut self, target: Target, at: &str) {
        self.fields.spots.push((target, at.to_owned()));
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

/// `findManyPatients` may read patients, and `patientVisits` either of them.
fn graphql_kinds(key: &ContextKey, word: &str) -> Vec<Digest16> {
    let parts = xshield_core::kind::kind_words(word);
    let parts = parts.iter().map(String::as_str);
    parts
        .chain([word])
        .filter_map(|part| kind(key, part))
        .collect()
}

/// `Patients(101)` and `Patients(Id=101)`, as in `OData`.
fn entity(value: &str) -> Option<(&str, Vec<&str>)> {
    let (word, inner) = value.strip_suffix(')')?.split_once('(')?;
    let ids: Option<Vec<_>> = (inner.split(','))
        .map(|part| {
            let (name, id) = part.split_once('=').unwrap_or(("id", part));
            let id = id.trim_matches('\'');
            (id_field(name) && identifier(id)).then_some(id)
        })
        .collect();
    let ids = ids?;
    identifier(word).then_some((word, ids))
}

/// The GraphQL documents of one request.
#[derive(Default)]
struct Documents {
    found: usize,
    reads: usize,
    /// Where each document stands, and what it uses.
    uses: Vec<(String, embedded::Use)>,
    calls: usize,
    changes: bool,
    deeds: Vec<Option<Action>>,
}

impl Documents {
    fn add(&mut self, name: &str, at: &str, document: embedded::Embedded) {
        self.found += usize::from(matches!(name, "query" | "mutation"));
        self.reads += usize::from(document.reads);
        self.changes |= document.changes;
        self.deeds.extend(document.deeds);
        // Two documents have no field in common.
        let before = self.calls;
        self.calls += document.calls;
        // One more than is read says that there are more.
        let room = (USES + 1).saturating_sub(self.uses.len());
        let uses = document.uses.into_iter().take(room);
        self.uses.extend(uses.map(|mut used| {
            used.call += before;
            (at.to_owned(), used)
        }));
    }

    fn only_read(&self) -> bool {
        self.reads > 0 && self.reads == self.found
    }

    fn tell(&self, verbs: &mut Verbs) {
        for deed in self.deeds.iter().flatten() {
            verbs.tell(*deed);
        }
    }

    /// What they do. Mutations have to agree about it.
    fn verbs(&self) -> Option<Verbs> {
        if !self.changes {
            return self.only_read().then(Verbs::listing);
        }
        let mut verbs = Verbs::default();
        self.tell(&mut verbs);
        // `mutation { deletePatient(id: 101) zzz }`
        verbs.ambiguous |= verbs.explicit.is_some() && self.deeds.contains(&None);
        Some(verbs)
    }
}

/// Whether the kind now in `previous` (see `path_part`) is trusted outright,
/// or only a guess that should fall back once the site never returns it.
#[derive(Clone, Copy, Default)]
enum Guess {
    #[default]
    Sure,
    Falls(Option<Digest16>),
}

/// The part of an address that was read so far.
#[derive(Default)]
struct PathWalk<'v> {
    /// The segments that lead to the application itself.
    home: usize,
    preceding: Option<Digest16>,
    soft: Guess,
    trail: Vec<&'v str>,
    /// The last word, if it may name an object: its kind and position.
    last: Option<(Option<Digest16>, String)>,
}

impl PathWalk<'_> {
    fn new(site: &SiteSpec, path: &str) -> Self {
        let segments = |path: &str| path.split('/').filter(|part| !part.is_empty()).count();
        Self {
            home: segments(path).saturating_sub(segments(site.below_home(path))),
            ..Self::default()
        }
    }
}

/// `0d3c1f5e-8a57-4c39-9a53-2f6f6f0f7a11`
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether the last word of the address says that it takes documents.
fn graphql_endpoint(req: &RequestFacts<'_>, route: &str) -> bool {
    let asked = |query: &str| query.split('&').any(|pair| pair.starts_with("query="));
    let asks = req.method == "GET" && req.query.is_some_and(asked);
    match route.to_ascii_lowercase().as_str() {
        // `/graphql?op=GetPatient` only says it twice.
        "graphql" | "gql" => asks || req.method == "POST",
        "query" => asks || req.method == "POST" && req.query.is_none(),
        _ => false,
    }
}

/// The long polling of Engine.IO: its `sid` names a connection.
fn long_polling(req: &RequestFacts<'_>) -> bool {
    let known = |part| matches!(part, "socket.io" | "engine.io");
    req.path.split('/').any(known)
        && req.query.is_some_and(|query| {
            let has = |name: &str| query.split('&').any(|pair| pair.starts_with(name));
            has("EIO=") && has("transport=polling")
        })
}

fn polling_parameter(at: &str) -> bool {
    matches!(
        at,
        "query.EIO" | "query.transport" | "query.sid" | "query.t" | "query.b64"
    )
}

/// Whether such a request only opens, keeps or closes the connection.
fn keeps_connection(req: &RequestFacts<'_>) -> bool {
    let quiet = |packet: &[u8]| {
        matches!(
            packet,
            [b'1' | b'2' | b'3' | b'5' | b'6', ..] | [b'4', b'0' | b'1', ..]
        )
    };
    !req.body.is_empty() && req.body.split(|b| *b == 0x1e).all(quiet)
}

fn last_word(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or_default()
}

fn polling(route: &str) -> bool {
    matches!(
        route.to_ascii_lowercase().as_str(),
        "poll" | "polling" | "heartbeat" | "keepalive"
    )
}

pub(super) fn leaf(field: &str) -> &str {
    let mut name = field.rsplit('.').next().unwrap_or_default();
    while let Some((parent, suffix)) = name.strip_suffix(']').and_then(|s| s.rsplit_once('[')) {
        if !suffix.bytes().all(|b| b.is_ascii_digit()) {
            return suffix;
        }
        name = parent;
    }
    name
}

/// `{"zyh": {"value": "901", "label": "x"}}` and `{"zyh": [{"value": "901"}]}`
/// are how a dropdown sends its selection; the number belongs to the field
/// that holds the option, not to `value` or `label` themselves.
fn number_field(field: &str) -> &str {
    let name = leaf(field);
    // `{"zyh": {"$in": [901]}}` narrows a list on `zyh` the same way a plain
    // `zyh: 901` would; the operator is MongoDB-style query syntax, not a
    // field of its own.
    if !matches!(name, "value" | "label" | "$in" | "$eq" | "$nin" | "$all") {
        return name;
    }
    let mut parent = field;
    while let Some(shorter) = parent.strip_suffix("[]") {
        parent = shorter;
    }
    let parent = parent.strip_suffix(name).unwrap_or(parent);
    leaf(parent.trim_end_matches('.'))
}

/// `{"patientId": {"value": 901, "label": "x"}}` and `{"patientIds": [{"value":
/// 901}]}` name an id the same dropdown way as [`number_field`], but the
/// field itself is already named like an id (`patientId`, `xxx_id`): the
/// wrapper does not change that, so the value is read as an id reference
/// (like a bare `{"patient": {"id": 901}}`) rather than as a loose business
/// number.
fn id_wrapper(field: &str) -> Option<&str> {
    // `label` is display text a dropdown sends along with its selection,
    // never the id itself: only `value` stands for the wrapped field.
    (leaf(field) == "value" && id_field(number_field(field))).then(|| number_field(field))
}

pub(crate) fn selector(field: &str) -> bool {
    matches!(
        field.to_ascii_lowercase().as_str(),
        "action"
            | "op"
            | "operation"
            | "operationname"
            | "method"
            | "act"
            | "cmd"
            | "command"
            | "oper"
            | "verb"
            | "_method"
    )
}

/// What says which operation a request asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum By {
    /// The address, or the document in the body.
    #[default]
    Address,
    /// `_method=patch`, because a form can only GET and POST.
    Method,
    /// `{"op": "edit"}`, which the application may not know.
    Field,
}

impl By {
    fn field(name: &str, value: &str) -> Self {
        let methods = ["PUT", "PATCH", "DELETE"];
        if name == "_method" && methods.iter().any(|own| own.eq_ignore_ascii_case(value)) {
            return Self::Method;
        }
        Self::Field
    }
}

/// A day, with or without the time.
pub(super) fn dated(value: &str) -> bool {
    let mut parts = value.splitn(3, ['-', '/']);
    let number = |part: Option<&str>, most: usize| {
        part.is_some_and(|p| (1..=most).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    };
    number(parts.next(), 4)
        && number(parts.next(), 2)
        && parts
            .next()
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}

/// The number that an application reads from ` +0999.0`, or the last part of
/// `Patient/999`.
fn plain_number(value: &str) -> &str {
    let value = value.trim();
    let value = value.rsplit(['/', ':', '#']).next().unwrap_or(value);
    let number = value.strip_prefix('+').unwrap_or(value);
    let number = number
        .split_once('.')
        .filter(|(_, rest)| rest.bytes().all(|b| b == b'0'))
        .map_or(number, |(whole, _)| whole);
    if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
        let short = number.trim_start_matches('0');
        return if short.is_empty() { "0" } else { short };
    }
    value
}

/// `filter[user][_eq]` and `where[0][value]` narrow a list.
fn filters(field: &str) -> bool {
    ["filter", "where", "query", "search"]
        .iter()
        .any(|word| field.len() > word.len() && field.starts_with(word))
}

/// `POST /users/ids` sends a list that would be too long for an address. The
/// word before it has to be a list, since `/users/lock/ids` may do anything.
fn reads_batch(path: &str) -> bool {
    path.strip_suffix("/ids").is_some_and(|path| {
        let path = path.strip_suffix("/status").unwrap_or(path);
        let list = path.rsplit('/').next().unwrap_or_default();
        list.len() > 2
            && list.ends_with('s')
            && list.bytes().all(|b| b.is_ascii_lowercase())
            && operation(list).is_none()
    })
}

/// The kind that the address names before its last word, if that word alone
/// does not look like a list of objects.
fn above_verb(key: &ContextKey, path: &str, word: &str) -> Option<Digest16> {
    let (above, last) = path.trim_end_matches('/').rsplit_once('/')?;
    let above = above.rsplit('/').next()?;
    let single = xshield_core::kind::singular(last) == last;
    (last == word && single && !above.bytes().any(|b| b.is_ascii_digit()))
        .then(|| kind(key, above))
        .flatten()
}

/// A title such as `new-employee-guide`, whose verb creates or shows nothing.
/// One that seems to change something keeps its verb.
fn titled(route: &str) -> Option<Action> {
    operation(route).filter(|action| {
        matches!(action, Action::Create | Action::View | Action::Export)
            && route.split('-').filter(|word| !word.is_empty()).count() >= 3
    })
}

/// `v2`, or `v1alpha1` and `v2beta3` as Kubernetes writes them.
fn version(segment: &str) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit());
    segment.strip_prefix('v').is_some_and(|rest| {
        let (major, minor) = rest
            .split_once("alpha")
            .or_else(|| rest.split_once("beta"))
            .unwrap_or((rest, "0"));
        number(major) && number(minor)
    })
}

/// `where[0][value]` names the same field as `where[1][value]`.
fn unindexed(field: &str) -> std::borrow::Cow<'_, str> {
    if !field.contains('[') {
        return field.into();
    }
    let mut out = String::with_capacity(field.len());
    for part in field.split_inclusive(['[', ']']) {
        let index = part
            .strip_suffix(']')
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()));
        out.push_str(if index { "]" } else { part });
    }
    out.into()
}

/// Several numbers in one path segment, as in `DELETE /patients/101,102`.
fn batch(value: &str) -> Option<std::str::Split<'_, char>> {
    let numbered = |id: &str| identifier(id) && id.bytes().any(|b| b.is_ascii_digit());
    (value.contains(',') && value.split(',').all(numbered)).then(|| value.split(','))
}

/// A code or a count that describes something, unless it says whose it is.
fn coded(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace(['_', '-'], "");
    let name = name.trim_end_matches("[]").trim_end_matches('s');
    let Some(stem) = ["number", "num", "code", "no"]
        .iter()
        .find_map(|end| name.strip_suffix(end))
    else {
        return false;
    };
    ![
        "patient",
        "user",
        "member",
        "customer",
        "client",
        "employee",
        "emp",
        "staff",
        "doctor",
        "nurse",
        "order",
        "bill",
        "invoice",
        "account",
        "card",
        "visit",
        "admission",
        "record",
        "case",
        "sample",
        "prescription",
        "recipe",
        "apply",
        "contract",
        "report",
        "student",
        "person",
        "ticket",
        "task",
        "project",
        "file",
        "doc",
        "document",
        "job",
        "work",
    ]
    .iter()
    .any(|own| stem.ends_with(own))
}

/// A small `orderNum` is the position of a department in its list.
fn arranges(name: &str, value: &str) -> bool {
    matches!(name, "orderNum" | "order_num")
        && value.len() <= 4
        && value.bytes().all(|b| b.is_ascii_digit())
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

/// What the words of a request say that it does.
#[derive(Clone, Copy, Debug)]
struct Meaning {
    action: &'static str,
    /// Not all of the words are known, or they disagree.
    unclear: bool,
    /// Two of them name different changes, and no control does both.
    split: bool,
    /// The change that one of them names, if its action is not known.
    told: Option<Action>,
}

impl Meaning {
    const fn plain(action: &'static str) -> Self {
        Self {
            action,
            unclear: false,
            split: false,
            told: None,
        }
    }

    /// Two verbs that disagree have no name that covers both.
    fn disagrees(&self) -> bool {
        self.split || self.unclear && self.action != "unknown"
    }
}

#[derive(Default)]
struct Verbs {
    explicit: Option<Action>,
    candidate: Option<String>,
    ambiguous: bool,
    /// Two of them name different changes.
    split: bool,
    list: bool,
    by: By,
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
            verbs.add(By::Address, route, guard);
        }
        verbs
    }

    /// One form can submit several choices. Its address explains none.
    fn selected(&self) -> bool {
        self.candidate.is_some() || self.explicit.is_some() || self.ambiguous || self.list
    }

    fn listing() -> Self {
        Self {
            list: true,
            ..Self::default()
        }
    }

    fn add(&mut self, by: By, value: &str, guard: &Privacy<'_>) {
        // `{"field": "age", "op": "gt", "value": 60}`
        if filters::comparator(value) {
            return;
        }
        if matches!(
            value.to_ascii_lowercase().as_str(),
            "list" | "search" | "query" | "fetch"
        ) {
            (self.list, self.by) = (true, self.by.max(by));
        } else if let Some(action) = operation(value) {
            self.tell(action);
            self.by = self.by.max(by);
        } else if super::operation_name(value) && guard.visible(value) {
            self.ambiguous |= self.candidate.as_deref().is_some_and(|s| s != value);
            self.candidate = Some(value.to_owned());
        } else {
            self.ambiguous = true;
        }
    }

    fn tell(&mut self, action: Action) {
        let prior = self.explicit.replace(action).filter(|own| *own != action);
        let Some(prior) = prior else { return };
        self.ambiguous = true;
        if prior.changes() {
            // `?action=view` beside `op=delete`
            self.split |= action.changes();
            self.explicit = Some(prior);
        }
    }

    /// What is left if a word beside the known ones is not.
    fn puzzle(&self, fixed: Option<Action>) -> Meaning {
        let fixed = fixed.filter(|action| action.changes());
        let explicit = self.explicit.filter(|action| action.changes());
        let told = explicit.or(fixed);
        let split = self.split || fixed.is_some() && fixed != told;
        Meaning {
            unclear: true,
            split,
            told: told.filter(|_| !split),
            ..Meaning::plain("unknown")
        }
    }

    fn meaning(&self, req: &RequestFacts<'_>, route: &str, entry: bool, targets: bool) -> Meaning {
        // A preflight asks for nothing yet.
        let method = if req.method == "OPTIONS" {
            "GET"
        } else {
            req.method
        };
        // `/layout/sidePanelsEdit` and `/when-i-update-the-schedule` are names
        // that hold a verb. A GET that selects nothing changes nothing there.
        let blank = !targets && method == "GET" && req.query.is_none() && req.body.is_empty();
        let named = blank && Action::parse(&route.to_ascii_lowercase()).is_none();
        // A targetless sign-off retains its ordinary logout semantics.
        let route_action = operation(route).filter(|action| {
            (targets || *action != Action::Approve || !crate::engine::is_logout_path(route))
                && !(named && *action == Action::Edit)
                // `GET /posts/new` opens an empty form.
                && !(blank && *action == Action::Create)
        });
        let fixed = match method {
            "DELETE" => Some(Action::Delete),
            // `PUT /patients/101/approve` does what it says.
            "PATCH" | "PUT" => route_action
                .filter(|action| {
                    matches!(action, Action::Delete | Action::Approve | Action::Export)
                })
                .or(Some(Action::Edit)),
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
                return Meaning::plain("declared");
            }
            return self.puzzle(fixed);
        }
        if self.ambiguous || self.list && self.explicit.is_some() {
            return self.puzzle(fixed);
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
            return Meaning::plain("entry");
        }
        if let Some(action) = fixed {
            return Meaning {
                unclear: self.explicit.is_some_and(|other| other != action) || self.list,
                ..Meaning::plain(action.name())
            };
        }
        if let Some(action) = self.explicit {
            return Meaning::plain(action.name());
        }
        if self.list {
            return Meaning::plain(if targets { "view" } else { "list" });
        }
        if let Some(action) = route_action {
            return Meaning::plain(action.name());
        }
        Meaning::plain(match method {
            // `GET /patients/102/setDischarged`
            "GET" | "HEAD" if targets && words::changes(route) => "edit",
            "GET" | "HEAD" if targets => "view",
            "GET" | "HEAD" if entry && matches!(route, "" | "login") => "entry",
            "GET" | "HEAD" => "list",
            "POST" if targets && reads_batch(req.path) => "view",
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
            // `POST /settings` does not say so.
            "POST" if words::creates(route) || words::renews(req.path) => "create",
            "POST" if super::html::is_form(req) => {
                return Meaning {
                    unclear: true,
                    ..Meaning::plain("unknown")
                };
            }
            _ => "unknown",
        })
    }
}

/// PHP and servlets run the same code for OPTIONS as for GET. A browser's own
/// question before a request carries no credential.
fn as_run<'r, 'v>(req: &'r RequestFacts<'v>) -> Cow<'r, RequestFacts<'v>> {
    if req.method != "OPTIONS" || req.credential.is_none() {
        return Cow::Borrowed(req);
    }
    Cow::Owned(RequestFacts {
        method: "GET",
        ..req.clone()
    })
}

/// Whether a field counts, measures or dates something.
fn measured(field: &str, value: &str) -> bool {
    super::written::measure(leaf(field)) || dated(value)
}

fn numbered(value: &str) -> bool {
    identifier(value) && value.bytes().any(|b| b.is_ascii_digit())
}

/// Whether a field such as `patient=999` may select a record.
fn selects(field: &str, value: &str) -> bool {
    numbered(plain_number(value)) && !filters(field)
}

/// Whether a POST only asks for something, going by the name of its address.
fn asks(route: &str, values: &ExtractedRequest) -> bool {
    let fields = || {
        let sent = values.values.iter().filter_map(|v| v.at.split_once('.'));
        sent.filter(|(from, _)| matches!(*from, "body" | "query"))
            .map(|(_, name)| leaf(name))
    };
    match words::reads(route) {
        words::Reads::No | words::Reads::AndMore => false,
        words::Reads::Yes => true,
        // `/user/info` with a name and a role may store them.
        words::Reads::Perhaps => {
            fields().any(pagination) || fields().all(|name| id_field(name) || pagination(name))
        }
    }
}

/// `?x=1;id=901` names 901 for servers that also split a query there.
fn after_semicolons(req: &RequestFacts<'_>, values: &ExtractedRequest) -> Vec<RequestValue> {
    let form = req.content_type.is_some_and(|ty| ty.contains("urlencoded"));
    let split = values.values.iter().filter_map(|value| {
        let (from, _) = value.at.split_once('.')?;
        (from == "query" || form && from == "body").then_some((from, value))
    });
    split
        .flat_map(|(from, value)| {
            value
                .value
                .split(';')
                .skip(1)
                .map(move |part| (from, value, part))
        })
        .filter_map(|(from, value, part)| {
            let (name, text) = part.split_once('=')?;
            let name = name.trim();
            (!name.is_empty()).then(|| RequestValue {
                at: format!("{from}.{name}"),
                key: Some(name.to_owned()),
                value: text.to_owned(),
                ..value.clone()
            })
        })
        .collect()
}

/// Whether the browser says that it loads this ahead of time.
fn prefetches(req: &RequestFacts<'_>) -> bool {
    req.headers.iter().any(|(name, value)| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            "purpose" | "sec-purpose" | "x-purpose"
        ) && value
            .split([';', ',', ' '])
            .any(|p| p.eq_ignore_ascii_case("prefetch"))
    })
}
