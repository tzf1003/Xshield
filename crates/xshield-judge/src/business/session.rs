//! All mutable state lives inside a single `SessionContext`, under its existing
//! site lock. Request IDs are gateway-assigned UUIDs (docs/07 §7.3.1).
mod forms;
mod local;
mod offers;
mod pairs;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::context::{Digest16, SessionContext, label, request_text};
use xshield_core::context::business::{
    BusinessInput, FieldsGrant, Grant, PageFrom, Shown, TargetDetail, TargetEvidence,
};

use super::kinds::Scope;
use super::origin::{Body, Identity, PLACES, Row};
use super::place::Place;
use super::planted::Planted;
use super::request::{Item, Report, Submitted};
use super::tamper::Tampering;
use super::{Action, Actions, Control, OriginEvidence, Permission, RequestEvidence, Target};

const OBJECTS: usize = 1024;
const KINDS: usize = 4;
const DOCUMENTS: usize = 32;
const IN_FLIGHT: usize = 256;
const LEASE_MS: u64 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Source {
    request: u128,
    mixed: bool,
    document: Option<u128>,
    acquired: u64,
    expires: u64,
    position: usize,
    prefetch: bool,
}

impl Source {
    fn live(self, now: u64) -> bool {
        self.acquired <= now && now < self.expires
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ui {
    document: u128,
    source: u128,
    seq: u32,
    at: u64,
    control: Control,
    // Read by the gateway from the origin's page. Never set from a report.
    verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Right {
    source: Source,
    // Stable across equivalent, overlapping observations. A true state
    // transition starts a fresh interval, even if later reversed.
    interval: u128,
    permission: Option<Permission>,
    ui: Option<Ui>,
    // The parents of the observed row, unless they are unknown or several.
    place: Option<Place>,
}

impl Right {
    fn prohibited(self) -> bool {
        matches!(
            self.permission,
            Some(Permission::Deny | Permission::Revoked)
        )
    }
}

#[derive(Debug)]
struct WriteFields {
    source: Source,
    place: Option<Place>,
    // First request in the current uninterrupted grant for each field.
    allowed: Vec<(Digest16, u128)>,
}

/// One parent below which the origin returned this identifier.
#[derive(Debug, Clone, Copy)]
struct Seen {
    place: Place,
    source: Source,
    since: u128,
}

#[derive(Debug)]
struct Object {
    kind: Option<Digest16>,
    scope: Option<Scope>,
    first_observed: u128,
    editor: u128,
    radio_request: u128,
    preview: Option<Box<forms::Preview>>,
    withdrawn: BTreeMap<Action, u128>,
    latest: Source,
    offers: Option<super::local::Offers>,
    observed_since: u128,
    rights: BTreeMap<Action, Right>,
    staged: Actions,
    staged_fields: Option<Vec<Digest16>>,
    write_fields: Option<WriteFields>,
    places: Vec<Seen>,
    latest_place: Option<Place>,
    // Prohibitions replaced by an observation below another parent.
    barred: Vec<(Action, Right)>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Proof {
    kind: Option<Digest16>,
    scope: Option<Scope>,
    right: Option<Right>,
    ambiguous: bool,
    expired: bool,
    option_missing: bool,
    // Explanations for the typed input. `current` does not compare them:
    // they repeat what `right` and `kind` already decide.
    absent: Shown,
    declared: Option<Permission>,
    fields: FieldsGrant,
}

impl Proof {
    fn current(self, next: Self, now: u64) -> bool {
        if self.kind != next.kind
            || self.ambiguous != next.ambiguous
            || self.expired != next.expired
            || self.option_missing != next.option_missing
        {
            return false;
        }
        match (self.right, next.right) {
            (None, None) => true,
            (Some(old), Some(new)) if !old.prohibited() => {
                old == new
                    || (old.source.live(now)
                        && old.interval == new.interval
                        && new.permission == old.permission
                        && old.source.prefetch == new.source.prefetch
                        && old.ui == new.ui)
            }
            _ => false,
        }
    }

    fn detail(self, link: Digest16, at: Option<String>) -> TargetDetail {
        let shown = match self.right {
            _ if self.ambiguous => Shown::Ambiguous,
            None => self.absent,
            Some(_) if self.expired => Shown::Expired,
            Some(right) if right.source.prefetch && !right.prohibited() => Shown::Prefetched,
            Some(_) => Shown::SameKind,
        };
        let declared = if self.fields == FieldsGrant::Outside {
            self.declared
        } else {
            self.right.and_then(|right| right.permission)
        };
        TargetDetail {
            link,
            at,
            shown,
            grant: match declared {
                Some(Permission::Allow) => Grant::Allow,
                Some(Permission::Deny) => Grant::Deny,
                Some(Permission::Revoked) => Grant::Revoked,
                None => Grant::Undeclared,
            },
            fields: self.fields,
            page_from: match self.right.and_then(|right| right.ui) {
                _ if self.expired => PageFrom::None,
                Some(ui) if ui.verified => PageFrom::Gateway,
                Some(_) => PageFrom::Browser,
                None => PageFrom::None,
            },
        }
    }

    fn describe(self, object: String, link: Digest16, at: Option<String>) -> TargetEvidence {
        let detail = self.detail(link, at);
        let Some(right) = self.right else {
            return TargetEvidence {
                object,
                origin: "absent".into(),
                page: "missing".into(),
                detail,
                ..TargetEvidence::default()
            };
        };
        let page = right.ui.map_or("missing", |u| u.control.name());
        let origin = match right.permission {
            Some(Permission::Revoked) => "revoked",
            Some(Permission::Deny) => "deny",
            _ if self.expired => "expired",
            _ if right.source.prefetch && !self.option_missing => "prefetch",
            Some(Permission::Allow) => "allow",
            None => "unknown",
        };
        TargetEvidence {
            object,
            source: request_text(right.source.request),
            origin: origin.into(),
            page: if self.expired { "missing" } else { page }.into(),
            conflict: (origin == "allow" && matches!(page, "disabled" | "hidden"))
                || (right.prohibited() && page == "enabled"),
            tamper: None,
            detail,
        }
    }
}

impl Object {
    fn matches(&self, hint: Digest16) -> bool {
        self.kind == Some(hint) || self.scope.is_some_and(|scope| scope.matches(hint))
    }

    fn update_fields(
        &mut self,
        source: Source,
        place: Option<Place>,
        fields: &[Digest16],
        restrict: bool,
    ) {
        if let Some(prior) = &mut self.write_fields {
            if prior.source.request >= source.request {
                return;
            }
            if restrict {
                // A detail response repeating the requested object can narrow
                // the known set, but only independent evidence can add fields.
                prior.allowed.retain(|(name, _)| fields.contains(name));
                prior.source = source;
                return;
            }
        }
        let allowed = fields
            .iter()
            .map(|&field| {
                let first = self
                    .write_fields
                    .as_ref()
                    .and_then(|prior| prior.allowed.iter().find(|(name, _)| *name == field))
                    .map_or(source.request, |(_, first)| *first);
                (field, first)
            })
            .collect();
        self.write_fields = Some(WriteFields {
            source,
            place,
            allowed,
        });
    }

    fn scoped_proof(
        &self,
        target: Target,
        action: Option<Action>,
        fields: &Submitted,
        now: u64,
        form: Option<forms::Bound>,
    ) -> Proof {
        let place = fields.place(target);
        let mut proof = self.placed(action, place, now);
        if let Some(bound) = form {
            bound.apply(&mut proof);
        }
        if matches!(action, Some(Action::Edit | Action::Declared(_)))
            && let Some(right) = &mut proof.right
            && !right.prohibited()
            && let Some(scope) = &self.write_fields
        {
            if let (Some(asked), Some(known)) = (place, scope.place)
                && asked.conflicts(known)
            {
                // The writable fields of the requested row were replaced by
                // another parent's. Do not let its permission outlive them.
                right.permission = None;
                return proof;
            }
            // Look up fields by the same collection and subtype used during extraction.
            if let Some(since) = fields.permitted_since(target, &scope.allowed) {
                proof.fields = FieldsGrant::Inside;
                right.interval = right.interval.max(since);
            } else {
                proof.fields = FieldsGrant::Outside;
                proof.declared = right.permission;
                *right = Right {
                    source: scope.source,
                    interval: scope.source.request,
                    permission: Some(Permission::Deny),
                    ui: None,
                    place: scope.place,
                };
            }
        }
        proof
    }

    fn proof(&self, action: Option<Action>, now: u64) -> Proof {
        let existing = action.and_then(|a| self.rights.get(&a)).copied();
        let fallback = Right {
            source: self.latest,
            interval: self.observed_since,
            permission: None,
            ui: None,
            place: self.latest_place,
        };
        self.prove(existing.unwrap_or(fallback), now)
    }

    fn prove(&self, right: Right, now: u64) -> Proof {
        Proof {
            kind: self.kind,
            scope: self.scope,
            right: Some(right),
            expired: !right.prohibited() && !right.source.live(now),
            ambiguous: false,
            option_missing: false,
            ..Proof::default()
        }
    }

    /// Whether the origin returned this identifier only below other parents.
    fn elsewhere(&self, place: Place) -> bool {
        self.places.iter().any(|seen| seen.place.conflicts(place)) && self.seen(place).is_none()
    }

    fn seen(&self, place: Place) -> Option<&Seen> {
        self.places
            .iter()
            .filter(|seen| seen.place.differs(place) == Some(false))
            .max_by_key(|seen| seen.source.request)
    }

    /// Evidence for the row below the requested parents. Once the identifier
    /// is known below several, an unattributed permission belongs to none.
    fn placed(&self, action: Option<Action>, place: Option<Place>, now: u64) -> Proof {
        let proof = self.proof(action, now);
        let Some(place) = place else { return proof };
        if !self.places.iter().any(|seen| seen.place.conflicts(place)) {
            return proof;
        }
        let Some(seen) = self.seen(place) else {
            return proof;
        };
        if let Some((_, right)) = self.barred.iter().find(|(barred, right)| {
            Some(*barred) == action && right.place.is_some_and(|p| !p.conflicts(place))
        }) {
            return self.prove(*right, now);
        }
        match proof.right {
            Some(right) if right.place.is_some_and(|p| !p.conflicts(place)) => proof,
            Some(right) if right.place.is_none() && right.prohibited() => proof,
            _ => self.prove(
                self.unplaced_bar(action).unwrap_or(Right {
                    source: seen.source,
                    interval: seen.since,
                    permission: None,
                    ui: None,
                    place: Some(seen.place),
                }),
                now,
            ),
        }
    }

    /// Record the parents of an independently returned row. Returns whether
    /// an older parent had to be dropped.
    fn locate(&mut self, row: &Row, source: Source) -> bool {
        let mut dropped = row.places.len() >= PLACES;
        for &place in &row.places {
            if let Some(seen) = self.places.iter_mut().find(|seen| seen.place == place) {
                if source.request < seen.source.request {
                    continue;
                }
                if !seen.source.live(source.acquired) || seen.source.prefetch != source.prefetch {
                    seen.since = source.request;
                }
                seen.source = source;
                continue;
            }
            if self.places.len() >= PLACES {
                let oldest = (0..self.places.len()).min_by_key(|&i| self.places[i].source.request);
                if let Some(index) = oldest {
                    self.places.swap_remove(index);
                    dropped = true;
                }
            }
            self.places.push(Seen {
                place,
                source,
                since: source.request,
            });
        }
        dropped
    }

    fn unplaced_bar(&self, action: Option<Action>) -> Option<Right> {
        self.barred
            .iter()
            .find(|(barred, right)| Some(*barred) == action && right.place.is_none())
            .map(|(_, right)| *right)
    }

    /// Replace a right without losing another parent's prohibition.
    fn replace(&mut self, action: Action, right: Right) {
        self.barred.retain(|(barred, old)| {
            *barred != action
                || match (old.place, right.place) {
                    (Some(old), Some(new)) => old.conflicts(new),
                    _ => true,
                }
        });
        if let Some(old) = self.rights.insert(action, right)
            && old.prohibited()
            && let (Some(before), Some(after)) = (old.place, right.place)
            && before.conflicts(after)
        {
            if self.barred.len() >= PLACES
                && let Some(index) = self.barred.iter().position(|(_, old)| old.place.is_some())
            {
                // Its parent is forgotten, so it holds below every parent.
                let (action, old) = self.barred.remove(index);
                if self.unplaced_bar(Some(action)).is_none() {
                    self.barred.push((action, Right { place: None, ..old }));
                }
            }
            self.barred.push((action, old));
        }
    }

    fn learn(&mut self, row: &Row, source: Source, restrict: bool) {
        let newest = source.request >= self.latest.request;
        let place = row.place();
        if newest && (!restrict || row.options.is_some() || row.revoked) {
            // A later snapshot replaces all choices. A restricted observation
            // can only invalidate, never introduce new grants.
            self.offers = if restrict || row.revoked || source.mixed {
                None
            } else {
                row.options.clone()
            };
        }
        if !restrict && newest {
            if !self.latest.live(source.acquired) || self.latest.prefetch != source.prefetch {
                self.observed_since = source.request;
            }
            self.latest = source;
            self.latest_place = place;
            self.staged.clear();
            self.staged_fields = source.prefetch.then(|| row.write_fields.clone()).flatten();
        }
        // An unrelated observation can refresh another action while an
        // earlier detail is in flight. Field order is checked in update_fields.
        if (restrict || (newest && !source.prefetch))
            && let Some(fields) = &row.write_fields
        {
            self.update_fields(source, place, fields, restrict);
        }
        let revoked = row.revoked;
        if revoked {
            // A blanket revocation also retires every site-defined action.
            for (action, right) in &mut self.rights {
                if matches!(action, Action::Declared(_)) && source.request >= right.source.request {
                    *right = Right {
                        source,
                        interval: source.request,
                        permission: Some(Permission::Revoked),
                        ui: None,
                        place,
                    };
                }
            }
        }
        for (&action, &permission) in &row.actions {
            if matches!(action, Action::Declared(_))
                && (revoked
                    || (source.prefetch && permission == Permission::Allow)
                    || (!self.rights.contains_key(&action)
                        && self
                            .rights
                            .keys()
                            .filter(|a| matches!(a, Action::Declared(_)))
                            .count()
                            >= super::DECLARED_MAX))
            {
                continue;
            }
            if self
                .rights
                .get(&action)
                .is_some_and(|r| r.source.request >= source.request)
            {
                continue;
            }
            if permission == Permission::Allow {
                if restrict || !newest {
                    continue;
                }
                if source.prefetch {
                    self.staged.insert(action, permission);
                    continue;
                }
            } else if !matches!(action, Action::Declared(_)) {
                self.withdrawn.insert(action, source.request);
            }
            let interval = self
                .rights
                .get(&action)
                .filter(|old| {
                    old.source.live(source.acquired)
                        && old.permission == Some(permission)
                        && old.ui.is_none()
                        && !old.source.prefetch
                })
                .map_or(source.request, |old| old.interval);
            self.replace(
                action,
                Right {
                    source,
                    interval,
                    permission: Some(permission),
                    ui: None,
                    place,
                },
            );
        }
    }

    fn report(&mut self, item: &Item, ui: Ui, detail: bool, place: Option<Place>) -> &'static str {
        let Some(mut right) = self.proof(Some(item.action), ui.at).right else {
            return "mismatch";
        };
        // A page shows one parent's row. Its control says nothing about the
        // permission another parent's row left under the same identifier.
        if let (Some(shown), Some(known)) = (place, right.place)
            && shown.conflicts(known)
            && let Some(seen) = self.seen(shown)
        {
            right = Right {
                source: seen.source,
                interval: seen.since,
                permission: None,
                ui: None,
                place,
            };
        }
        // A detail may explain where this document rendered a control. It
        // never supplies a grant, changes its source, or advances its expiry.
        let latest = detail || self.latest.request == item.source;
        if latest && !right.prohibited() {
            // New UI-only evidence can use only a newly obtained object. It cannot
            // renew the earlier operation's TTL by reporting the same control.
            if right.source.request != self.latest.request
                && (right.permission.is_none()
                    || !right.source.live(ui.at)
                    || self.staged.contains_key(&item.action))
            {
                right = Right {
                    source: self.latest,
                    interval: self.latest.request,
                    permission: None,
                    ui: None,
                    place,
                };
            }
        }
        // A newer ordinary page can report a disabled control while the
        // previous independent origin grant is still in force.
        let supplied = if latest && !self.latest.prefetch {
            self.latest
        } else {
            right.source
        };
        if !detail
            && (supplied.request != item.source
                || supplied.document.is_some_and(|id| id != ui.document))
        {
            return "mismatch";
        }
        if !supplied.live(ui.at)
            || item.source < ui.document
            || item.source < self.latest.request && !right.prohibited()
        {
            return "late";
        }
        if right
            .ui
            .is_some_and(|old| old.document != ui.document && old.source >= ui.source)
        {
            return "mismatch";
        }
        if right.source.prefetch && ui.control == Control::Enabled && !right.prohibited() {
            right.permission = self.staged.remove(&item.action);
            if item.action == Action::Edit
                && let Some(fields) = self.staged_fields.take()
            {
                self.update_fields(right.source, right.place, &fields, false);
            }
            right.source.prefetch = false;
        }
        if right
            .ui
            .is_none_or(|prior| prior.control != ui.control || prior.source != ui.source)
        {
            right.ui = Some(ui);
        }
        self.replace(item.action, right);
        "valid"
    }
}

#[derive(Debug)]
struct Document {
    seq: u32,
    expires: u64,
    // A replaced form can still be open in a second tab. Keep only a
    // keyed path/revision mark after discarding the old controls.
    radio_revision: Option<[u8; 16]>,
    history: Option<[u8; 16]>,
    forms: Option<forms::Page>,
    // (fingerprint, first sequence of this uninterrupted selection).
    selections: HashMap<Digest16, (Digest16, u32)>,
    // Only a view already bound to an independent row can link the most
    // recent detail response to this document. Indexed by exact collection.
    details: HashMap<Target, (u128, Option<Place>)>,
}

#[derive(Debug)]
struct Lease {
    navigation: Option<pairs::Reading>,
    editor_link: Option<u128>,
    dependency: Option<(super::html::Dependency, u128)>,
    until: u64,
    action: Option<Action>,
    fields: Submitted,
    checks: Vec<(Target, Proof)>,
    document: Option<u128>,
    query: Option<Digest16>,
    sent: HashSet<Digest16>,
    prefetch: bool,
    background: bool,
    suppress: bool,
}

impl Lease {
    fn place(&self, id: Digest16) -> Option<Place> {
        let mut places = self
            .checks
            .iter()
            .filter(|(target, _)| target.id == id)
            .filter_map(|(target, _)| self.fields.place(*target));
        let place = places.next()?;
        places.next().is_none().then_some(place)
    }

    /// Resolve a repeated identifier using only the original request's
    /// unambiguous binding. Never attach a grant through this path.
    fn bound_row(&self, response: Target) -> Option<(Target, Proof)> {
        let mut candidates =
            self.checks.iter().filter(|(target, proof)| {
                target.id == response.id
                    && proof.right.is_some()
                    && !proof.ambiguous
                    && proof.kind.or(target.kind).zip(response.kind).is_none_or(
                        |(known, received)| {
                            known == received || proof.scope.is_some_and(|s| s.matches(received))
                        },
                    )
            });
        let (_, proof) = candidates.next()?;
        candidates.next().is_none().then_some((
            Target {
                id: response.id,
                kind: proof.kind,
            },
            *proof,
        ))
    }
}

#[derive(Debug, Default)]
pub(crate) struct Evidence {
    tampering: Tampering,
    planted: Planted,
    policy: Vec<u8>,
    generation: u128,
    identity: Identity,
    // Observation order is independent for subject, tenant and role. Only
    // an actual identity transition advances the session generation.
    claim_at: [u128; 3],
    objects: HashMap<Digest16, Vec<Object>>,
    order: VecDeque<Digest16>,
    offered: HashMap<Digest16, offers::Offered>,
    documents: BTreeMap<u128, Document>,
    pending: HashMap<u128, Lease>,
    bootstrap: bool,
    gap: bool,
    evicted_before: u128,
    radio_gap_until: u64,
    comparison: pairs::Comparison,
    object_floor: u128,
    option_gap: u128,
}

// The request's own action: a site-defined operation if it named one,
// otherwise whatever its route or body already classified it as.
fn request_action(req: &RequestEvidence<'_>) -> Option<Action> {
    req.candidate
        .as_deref()
        .map(|name| Action::declared(req.key, name))
        .or_else(|| Action::parse(&req.input.action))
}

// Only expose a structural verb after every row advertised its permission.
// A missing selector stays private, while an explicit denial stays decisive.
fn bind_declared_operation(input: &mut BusinessInput, name: String) {
    if !input.incomplete
        && !input.targets.is_empty()
        && input.targets.iter().all(|target| target.origin == "allow")
    {
        input.declared_operation = Some(name);
    } else {
        if !super::confirmed_denial(input) {
            input.action = "unknown".into();
        }
        input.incomplete = true;
    }
}

impl Evidence {
    pub(super) fn knows(&self, reference: Target) -> bool {
        self.objects.get(&reference.id).is_some_and(|rows| {
            rows.iter().any(|row| {
                row.kind.is_none() || reference.kind.is_none_or(|hint| row.matches(hint))
            })
        })
    }

    pub(super) fn accepts(&self, policy: &[u8]) -> bool {
        self.policy == policy
    }

    pub(super) fn for_session<'a>(
        session: &'a mut SessionContext,
        policy: &[u8],
        id: u128,
    ) -> &'a mut Self {
        let state = session
            .business
            .get_or_insert_with(|| Box::new(Self::default()));
        if state.policy != policy {
            **state = Self {
                policy: policy.to_vec(),
                generation: id,
                bootstrap: true,
                ..Self::default()
            };
        }
        state
    }

    /// Generation zero invalidates dispatch immediately. Prepared claims and
    /// their response are published under the same lock. Keep the leases only
    /// until that publication, so its echo and prefetch checks still apply.
    pub(crate) fn retire(&mut self, observing: bool) {
        *self = Self {
            policy: std::mem::take(&mut self.policy),
            pending: if observing {
                std::mem::take(&mut self.pending)
            } else {
                HashMap::new()
            },
            ..Self::default()
        };
    }

    pub(super) fn cancel(&mut self, id: u128) {
        if self.generation == 0 {
            self.pending.clear();
        } else {
            self.pending.remove(&id);
        }
    }

    // Disambiguate a successful record sign-off from ending the session.
    // A matching reply alone cannot create an approval or revive an old one.
    pub(crate) fn approved_record(&self, obs: &OriginEvidence) -> bool {
        let [row] = obs.rows.as_slice() else {
            return false;
        };
        let Some(lease) = self.pending.get(&obs.id) else {
            return false;
        };
        let [(target, proof)] = lease.checks.as_slice() else {
            return false;
        };
        obs.signed_record
            && obs.body == Body::Json
            && self.accepts(&obs.policy)
            && !lease.suppress
            && !lease.prefetch
            && !lease.background
            && lease.action == Some(Action::Approve)
            && target.kind.is_some()
            && *target == row.target
            && proof.right.is_some_and(|r| {
                r.permission == Some(Permission::Allow)
                    && !r.source.prefetch
                    && r.source.live(obs.now)
            })
            && self.current(obs.id, obs.now)
    }

    /// A response must still belong to the login that dispatched it. The
    /// target rights themselves may have changed while the origin was busy.
    pub(crate) fn awaiting_response(&self, id: u128, now: u64) -> bool {
        self.generation != 0
            && id >= self.generation
            && self.pending.get(&id).is_some_and(|lease| lease.until > now)
    }

    pub(super) fn current(&self, id: u128, now: u64) -> bool {
        self.generation != 0
            && self.pending.get(&id).is_some_and(|lease| {
                lease.until > now
                    && lease
                        .navigation
                        .as_ref()
                        .is_none_or(|reading| self.reading_current(reading, now))
                    && lease.dependency.is_none_or(|(file, source)| {
                        self.dependency_source(file, now) == Some(source)
                    })
                    && lease.checks.iter().all(|(target, expected)| {
                        expected.current(
                            self.lookup(*target, lease.action, &lease.fields, lease.document, now),
                            now,
                        )
                    })
            })
    }

    fn lookup(
        &self,
        target: Target,
        action: Option<Action>,
        fields: &Submitted,
        document: Option<u128>,
        now: u64,
    ) -> Proof {
        let proof = self.known(target, action, fields, document, now);
        self.offered_proof(&proof, target, action, fields, now)
    }

    fn known(
        &self,
        target: Target,
        action: Option<Action>,
        fields: &Submitted,
        document: Option<u128>,
        now: u64,
    ) -> Proof {
        let Some(rows) = self.objects.get(&target.id) else {
            return Proof::default();
        };
        let mut matching = rows.iter().filter(|row| {
            target
                .kind
                .is_none_or(|hint| row.matches(hint) || (rows.len() == 1 && row.kind.is_none()))
        });
        let object = matching.next();
        if matching.next().is_some() {
            return Proof {
                ambiguous: true,
                ..Proof::default()
            };
        }
        // The object is known, but nothing explains this submission.
        let unexplained = Proof {
            absent: if object.is_some() {
                Shown::SameKind
            } else {
                Shown::OtherKind
            },
            ..Proof::default()
        };
        if let (Some(row), Some(place)) = (object, fields.place(target))
            && row.elsewhere(place)
        {
            return Proof::default();
        }
        if let Some(workflow) = fields.workflow.as_deref() {
            return self
                .workflow_proof(workflow, target, fields, now)
                .unwrap_or(unexplained);
        }
        let form = fields.form.and_then(|s| self.form(s, document, now));
        if fields.form.is_some() && form.map(forms::Bound::action) != action {
            return unexplained;
        }
        object.map_or(unexplained, |row| {
            if let Some(selection) = fields.selection.as_deref() {
                self.option_proof(target, row, selection, document, now)
            } else {
                row.scoped_proof(target, action, fields, now, form)
            }
        })
    }

    pub(super) fn unbound(mut req: RequestEvidence<'_>) -> BusinessInput {
        if req.candidate.is_some() {
            req.input.action = "unknown".into();
            req.input.incomplete = true;
        }
        if req.report.is_some() {
            req.input.hook = "mismatch".into();
        }
        let display = req.visit.as_ref().and_then(|v| v.display(&req.targets));
        for target in &req.targets {
            let object = opaque(req.key, req.id, display.unwrap_or(*target));
            req.input.targets.push(Proof::default().describe(
                object,
                target.id,
                req.fields.spot(*target),
            ));
        }
        req.input
    }

    fn observe_document(
        &mut self,
        req: &mut RequestEvidence<'_>,
        action: Option<Action>,
    ) -> Option<u128> {
        let report = req.report.as_ref()?;
        // Kept even when the report is late or names a stale response.
        self.tampering.record(report);
        let status = self.page(report, req.id, req.now, req.ttl, action);
        req.input.hook = status.into();
        if status != "valid" {
            return None;
        }
        // A submission that disagrees with its own form also ends the old
        // display interval. Do not retire a different object's pending form.
        if let Some(selected) = req.fields.selection.as_deref()
            && let Some(page) = self.documents.get_mut(&report.page)
        {
            for target in &req.targets {
                if !selected.display.contains_key(&target.id) {
                    page.selections.remove(&target.id);
                }
            }
        }
        Some(report.page)
    }

    fn resolve_hints(&self, req: &mut RequestEvidence<'_>) {
        if req.targets.is_empty() {
            for &hint in &req.hints {
                if self.objects.contains_key(&hint.id) && !req.targets.contains(&hint) {
                    req.targets.push(hint);
                }
            }
            if !req.targets.is_empty()
                && matches!(req.input.action.as_str(), "entry" | "list" | "create")
            {
                req.input.action = if req.input.action == "list" {
                    "view"
                } else {
                    "unknown"
                }
                .into();
            }
        }
    }

    /// A request that operates no object is answered by the control that was
    /// clicked for it. A click for another action says nothing here. The
    /// report must be the newest of a known page. A list control it also names
    /// may be stale; that says nothing about the click.
    fn clicked_button(&self, report: Option<&Report>, input: &mut BusinessInput) {
        if input.targets.is_empty()
            && input.hook != "duplicate"
            && let Some(report) = report
            && self
                .documents
                .get(&report.page)
                .is_some_and(|document| document.seq == report.seq)
            && let Some(button) = report.button.as_ref()
            && button.action == input.action
        {
            input.button = Some(button.clone());
        }
    }

    pub(super) fn prepare(
        &mut self,
        mut req: RequestEvidence<'_>,
        capture: Option<&mut super::local::Capture>,
        audit: &mut super::FormAudit,
    ) -> BusinessInput {
        if self.generation == 0 {
            self.pending.clear();
            self.generation = req.id;
        }
        self.bootstrap = false;
        let now = req.now;
        self.pending.retain(|_, lease| lease.until > now);
        self.record_written(&req);
        // A best-effort guess, ahead of the refinements below: enough to
        // resolve a clicked control whose words name no action of their own
        // to the action the request it was sent with already names by route.
        let early_action = request_action(&req);
        let document = self.observe_document(&mut req, early_action);
        let matched = self.take_radio(&req);
        let editor_link = self.prepare_editor(&mut req);
        self.resolve_hints(&mut req);
        let navigation = self.navigate(&mut req, audit);
        let dependency = req
            .dependency
            .filter(|_| req.targets.is_empty() && !req.input.incomplete)
            .and_then(|file| Some((file, self.dependency_source(file, now)?)))
            .filter(|(_, source)| *source < req.id);
        if dependency.is_some() {
            req.input.action = "list".into();
            req.suppress = true;
        }
        self.name_offered(&mut req);
        let mut fields = std::mem::take(&mut req.fields);
        if let Some(signature) = fields.form.take()
            && (req.report.is_none() || document.is_some())
            && let Some(bound) = self.form(signature, document, now)
            && (req.input.action == "unknown" || req.input.action == bound.action().name())
        {
            req.input.action = bound.action().name().into();
            fields.form = Some(signature);
        }
        let action = request_action(&req);
        let mut checks = Vec::with_capacity(req.targets.len());
        req.input.gap = self.gap;
        let display = req.visit.as_ref().and_then(|v| v.display(&req.targets));
        for target in req.targets {
            let proof = self.lookup(target, action, &fields, document, now);
            req.input.incomplete |= proof.ambiguous || (self.gap && proof.right.is_none());
            let object = opaque(
                req.key,
                self.generation,
                display.unwrap_or(Target {
                    kind: proof.kind.or(target.kind),
                    ..target
                }),
            );
            let evidence = proof.describe(object, target.id, fields.spot(target));
            if evidence.conflict {
                req.input.hook = "conflict".into();
            }
            req.input.targets.push(evidence);
            checks.push((target, proof));
        }
        let ids: Vec<_> = checks.iter().map(|(target, _)| target.id).collect();
        let scripted = req.report.as_ref().is_some_and(|report| report.scripted);
        let page = req.report.as_ref().map(|report| report.page);
        self.tampering
            .apply(&mut req.input, &ids, action, page, scripted);
        self.clicked_button(req.report.as_ref(), &mut req.input);
        if let (Some(capture), Some(selected)) = (capture, fields.selection.as_deref()) {
            capture.input = Some(self.snapshot(req.key, selected, &checks, &req.input));
        }
        if let Some(name) = req.candidate {
            bind_declared_operation(&mut req.input, name);
        }
        if req.id == 0 || self.pending.len() >= IN_FLIGHT || self.pending.contains_key(&req.id) {
            req.input.incomplete = true;
            audit.pair = None;
            self.pending.remove(&req.id);
        } else {
            if req.input.action == "unknown" && req.input.hook == "missing" {
                audit.choice = matched;
            } else {
                audit.pair = None;
            }
            self.pending.insert(
                req.id,
                Lease {
                    navigation,
                    editor_link,
                    dependency,
                    until: now.saturating_add(LEASE_MS),
                    checks,
                    action,
                    fields,
                    document,
                    query: req.query,
                    sent: req.sent,
                    background: req.background,
                    prefetch: req.prefetch,
                    suppress: req.suppress,
                },
            );
        }
        req.input
    }

    fn page(
        &mut self,
        report: &Report,
        request: u128,
        now: u64,
        ttl: u64,
        action: Option<Action>,
    ) -> &'static str {
        if report.page >= request || report.page <= self.evicted_before {
            return "late";
        }
        // A login SPA may have loaded its shell while anonymous, and a page
        // passed on without a judgement taught nothing. Only an edge-validated
        // document can arrive here. Import no facts from it: every referenced
        // row must have an independent live session source.
        if !self.documents.contains_key(&report.page) {
            self.document(report.page, now.saturating_add(ttl));
        }
        let Some(page) = self.documents.get_mut(&report.page) else {
            return "mismatch";
        };
        if now >= page.expires || report.seq < page.seq {
            return "late";
        }
        if report.seq == page.seq {
            return "duplicate";
        }
        page.seq = report.seq;
        for &(id, digest) in &report.selections {
            if page.selections.len() >= OBJECTS && !page.selections.contains_key(&id) {
                // At the bound a pending display may lose its proof, never regain it.
                page.selections.clear();
            }
            let prior = page.selections.entry(id).or_insert((digest, report.seq));
            if prior.0 != digest {
                *prior = (digest, report.seq);
            }
        }
        // A clicked control whose words named no action still names the one
        // the request it was sent with resolved to, by that request's route.
        let synthesized: Vec<Item> = action
            .map(|action| {
                report
                    .unresolved
                    .iter()
                    .map(|click| Item {
                        source: click.source,
                        id: click.id,
                        action,
                        state: click.state,
                        tamper: click.tamper,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut status = "valid";
        for item in report.items.iter().chain(synthesized.iter()) {
            let Some(rows) = self.objects.get_mut(&item.id) else {
                status = "mismatch";
                continue;
            };
            let mut matches = rows.iter_mut().filter_map(|row| {
                let target = Target {
                    id: item.id,
                    kind: row.kind,
                };
                let detail = row.latest.request < item.source
                    && !row.latest.mixed
                    && !row.latest.prefetch
                    && page
                        .details
                        .get(&target)
                        .is_some_and(|d| d.0 == item.source);
                let place = if detail {
                    page.details.get(&target).and_then(|d| d.1)
                } else {
                    row.latest_place
                };
                let direct = (row.latest.request == item.source && !row.latest.mixed)
                    || row
                        .rights
                        .get(&item.action)
                        .is_some_and(|r| r.source.request == item.source && !r.source.mixed);
                (detail || direct).then_some((row, detail, place))
            });
            let Some((row, detail, place)) = matches.next() else {
                status = "mismatch";
                continue;
            };
            if matches.next().is_some() {
                status = "mismatch";
                continue;
            }
            let result = row.report(
                item,
                Ui {
                    document: report.page,
                    source: item.source,
                    seq: report.seq,
                    at: now,
                    control: item.state,
                    verified: false,
                },
                detail,
                place,
            );
            if result != "valid" {
                status = result;
            }
        }
        status
    }

    fn document(&mut self, id: u128, expires: u64) {
        self.documents.entry(id).or_insert(Document {
            seq: 0,
            expires,
            radio_revision: None,
            history: None,
            forms: None,
            selections: HashMap::new(),
            details: HashMap::new(),
        });
        if self.documents.len() > DOCUMENTS
            && let Some((old, doc)) = self.documents.pop_first()
        {
            if doc.radio_revision.is_some() {
                self.radio_gap_until = self.radio_gap_until.max(doc.expires);
            }
            if doc.history.is_some() {
                self.comparison.lost(doc.expires);
            }
            self.evicted_before = old.max(self.evicted_before);
        }
    }

    fn changed(&mut self, obs: &OriginEvidence, lease: Option<&Lease>) -> Option<bool> {
        let detail = lease.is_some_and(|r| {
            r.checks
                .iter()
                .any(|(target, _)| obs.envelope_ids.contains(&Some(target.id)))
        });
        let mut values = obs.identity.0;
        for (slot, hint) in values.iter_mut().zip(obs.envelope.0) {
            if slot.is_none() && !detail {
                *slot = hint;
            }
            *slot = slot.filter(|id| !lease.is_some_and(|r| r.sent.contains(id)));
        }
        // Check the complete envelope before mutating any claim. A late
        // contradictory identity cannot supply rows under today's identity.
        for (i, value) in values.iter().enumerate() {
            if value.is_some() && obs.id < self.claim_at[i] && self.identity.0[i] != *value {
                return None;
            }
        }
        let mut changed = false;
        for (i, value) in values.into_iter().enumerate() {
            if value.is_some() && obs.id >= self.claim_at[i] {
                self.claim_at[i] = obs.id;
                changed |= self.identity.0[i] != value;
                self.identity.0[i] = value;
            }
        }
        Some(changed)
    }

    pub(super) fn learn(&mut self, obs: &OriginEvidence) {
        let lease = self.pending.remove(&obs.id);
        if self.generation == 0 {
            self.pending.clear();
        }
        if (!self.bootstrap && lease.as_ref().is_none_or(|r| r.until <= obs.now))
            || obs.id < self.generation
        {
            return;
        }
        self.bootstrap = false;
        if let Body::Gap { option_list } = obs.body {
            if option_list {
                // An unreadable newer list could contain a withdrawal. A stale
                // or late list cannot restore permission across that gap.
                self.option_gap = self.option_gap.max(obs.id);
            }
            self.gap = true;
            return;
        }
        let Some(changed) = self.changed(obs, lease.as_ref()) else {
            return;
        };
        if changed || self.generation == 0 {
            let identity = std::mem::take(&mut self.identity);
            *self = Self {
                generation: obs.id,
                identity,
                claim_at: self.claim_at,
                policy: obs.policy.clone(),
                planted: std::mem::take(&mut self.planted),
                ..Self::default()
            };
        }
        let expires = obs.now.saturating_add(obs.ttl);
        if obs.body == Body::Html {
            self.document(obs.id, expires);
            if obs.navigation.menu.is_some() {
                if let Some(doc) = self.documents.get_mut(&obs.id) {
                    doc.history = obs.document;
                } else {
                    self.comparison.lost(expires);
                }
            }
            if let Some(menu) = &obs.radio {
                if let Some(doc) = self.documents.get_mut(&obs.id) {
                    doc.radio_revision = Some(menu.revision);
                } else {
                    self.radio_gap_until = self.radio_gap_until.max(expires);
                }
            }
        }
        let source = Source {
            request: obs.id,
            mixed: false,
            document: lease.as_ref().and_then(|r| r.document),
            acquired: obs.now,
            expires,
            position: 0,
            prefetch: obs.prefetch || lease.as_ref().is_some_and(|r| r.prefetch),
        };
        let restrict = obs.background || lease.as_ref().is_some_and(|r| r.suppress || r.background);
        let planted = std::mem::take(&mut self.planted);
        for row in obs.rows.iter().filter_map(|row| row.settle(&planted)) {
            let row = row.as_ref();
            let echo = row.echoed
                || lease
                    .as_ref()
                    .is_some_and(|r| r.sent.contains(&row.target.id));
            let source = Source {
                position: row.position,
                mixed: obs.mixed_ids.contains(&row.target.id),
                ..source
            };
            let mut target = row.target;
            if echo
                && let Some(lease) = &lease
                && let Some((bound, proof)) = lease.bound_row(target)
            {
                target = bound;
                if !restrict && !source.mixed && !source.prefetch {
                    self.remember_detail(obs, lease, target, &proof);
                }
            }
            let scope = target.kind.and_then(|hint| obs.scopes.get(&hint).copied());
            self.store(target, scope, row, source, restrict || echo);
        }
        self.planted = planted;
        self.bind_forms(obs, lease.as_ref(), source, restrict);
        self.learn_offers(obs, lease.as_ref(), source, restrict);
    }

    /// A view of a proven object lets this document explain its controls.
    fn remember_detail(
        &mut self,
        obs: &OriginEvidence,
        lease: &Lease,
        target: Target,
        proof: &Proof,
    ) {
        let page = if obs.body == Body::Html {
            Some(obs.id)
        } else {
            lease.document
        };
        if lease.action == Some(Action::View)
            && proof
                .right
                .is_some_and(|r| !r.prohibited() && !r.source.prefetch && r.source.live(obs.now))
            && let Some(doc) = page.and_then(|id| self.documents.get_mut(&id))
            && (doc.details.len() < OBJECTS || doc.details.contains_key(&target))
        {
            let detail = doc.details.entry(target).or_default();
            if obs.id >= detail.0 {
                *detail = (obs.id, lease.place(target.id));
            }
        }
    }

    fn store(
        &mut self,
        target: Target,
        scope: Option<Scope>,
        row: &Row,
        source: Source,
        restrict: bool,
    ) {
        if !self.objects.contains_key(&target.id) {
            if restrict || source.request < self.object_floor {
                return;
            }
            if self.objects.len() == OBJECTS {
                // Prefer losing a grant to losing a confirmed prohibition.
                let removable = self.order.iter().position(|id| {
                    self.objects.get(id).is_some_and(|rows| {
                        rows.iter()
                            .all(|r| !r.rights.values().any(|a| a.prohibited()))
                    })
                });
                self.gap = true;
                let Some(old) = removable.and_then(|i| self.order.remove(i)) else {
                    return;
                };
                self.objects.remove(&old);
                self.object_floor = self.object_floor.max(source.request);
            }
            self.order.push_back(target.id);
        }
        let rows = self.objects.entry(target.id).or_default();
        // Storage is keyed by the exact type. Inference at lookup time must
        // never mutate a different collection's provenance or permissions.
        if let Some(object) = rows.iter_mut().find(|r| r.kind == target.kind) {
            if !restrict && object.locate(row, source) {
                self.gap = true;
            }
            object.learn(row, source, restrict);
        } else if !restrict && rows.len() < KINDS {
            let mut object = Object {
                kind: target.kind,
                scope,
                first_observed: source.request,
                editor: 0,
                radio_request: 0,
                preview: None,
                withdrawn: BTreeMap::new(),
                latest: source,
                offers: None,
                observed_since: source.request,
                staged: Actions::new(),
                staged_fields: None,
                rights: BTreeMap::new(),
                write_fields: None,
                places: Vec::new(),
                latest_place: None,
                barred: Vec::new(),
            };
            object.locate(row, source);
            object.learn(row, source, false);
            rows.push(object);
        } else if !restrict {
            self.gap = true;
        }
    }
}

fn opaque(key: &crate::context::ContextKey, generation: u128, target: Target) -> String {
    let mut bytes = [0_u8; 48];
    bytes[..16].copy_from_slice(&generation.to_be_bytes());
    bytes[16..32].copy_from_slice(&target.id);
    if let Some(kind) = target.kind {
        bytes[32..].copy_from_slice(&kind);
    }
    label(&key.mac("business.object", &bytes))
}
