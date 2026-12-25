//! A document can explain a submission only while the same form is live.
//! Replacing a document removes controls which have disappeared from it.
use super::{Action, Object, RequestEvidence, Submitted, Target};
use super::{
    Control, Digest16, Evidence, HashMap, Lease, OriginEvidence, Permission, Proof, Right, Source,
    Ui,
};
use crate::business::html::{
    Binding,
    radio::{Menu, Selection},
    workflow::{Link, Offer},
};
use crate::context::request_text;
use xshield_core::context::business::BusinessInput;
use xshield_core::context::trace::{TraceFormChoice, TraceFormSubmission};

#[derive(Debug)]
pub(super) struct Preview {
    source: u128,
    selection: Selection,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Bound {
    binding: Binding,
    source: Source,
    interval: u128,
}

#[derive(Debug)]
pub(super) struct Page {
    pub(super) navigation: Option<Box<crate::business::html::navigation::Page>>,
    radio: Option<Box<Menu>>,
    editor: Option<Editor>,
    links: std::collections::HashSet<Link>,
    location: (Digest16, Option<Digest16>),
    controls: HashMap<Digest16, Bound>,
}

#[derive(Debug)]
struct Editor {
    offer: Offer,
    link: u128,
    grant: Right,
    source: Source,
}

impl Object {
    // A form is meaningful only after an independently readable link. A
    // replacement or withdrawal ends the join even within the same grant.
    pub(super) fn read_before(&self, document: u128, now: u64) -> Option<Right> {
        let view = self.live_view(document, now)?;
        (!self.latest.mixed && !view.source.mixed).then_some(view)
    }

    // Links can carry more information than a page report. Their caller
    // must still disambiguate every typed row against the exact index.
    pub(super) fn live_view(&self, document: u128, now: u64) -> Option<Right> {
        let view = *self.rights.get(&Action::View)?;
        (self.latest.request < document
            && self.latest.live(now)
            && !self.latest.prefetch
            && self.rights.values().all(|right| !right.prohibited())
            && view.permission == Some(Permission::Allow)
            && view.source.request < document
            && view.source.live(now)
            && !view.source.prefetch
            && view.ui.is_none_or(|u| u.control == Control::Enabled))
        .then_some(view)
    }

    // The edit page must be downstream of an independent, live edit grant.
    // Selecting a workflow state never relaxes a separate prohibition.
    fn editor_grant(&self, document: u128, now: u64) -> Option<Right> {
        let right = *self.rights.get(&Action::Edit)?;
        if self.editor != document
            || self.first_observed >= document
            || self.latest.request > document
            || self.latest.prefetch
            || self.latest.mixed
            || right.permission != Some(Permission::Allow)
            || right.source.request >= document
            || !right.source.live(now)
            || right.source.prefetch
            || right.source.mixed
            || right.ui.is_some_and(|ui| ui.control != Control::Enabled)
        {
            return None;
        }
        Some(right)
    }
}

impl Editor {
    fn issued(obs: &OriginEvidence, lease: &Lease, source: Source, row: &Object) -> Option<Self> {
        let offer = obs.workflow.as_ref()?;
        let [(target, proof)] = lease.checks.as_slice() else {
            return None;
        };
        if *target != offer.target
            || lease.query.is_some()
            || lease.action != Some(Action::Edit)
            || lease.document.is_some()
            || proof.ambiguous
            || proof.expired
            || source.prefetch
            || obs.mixed_ids.contains(&target.id)
        {
            return None;
        }
        let grant = row.editor_grant(source.request, obs.now)?;
        let link = lease.editor_link?;
        (Some(grant) == proof.right).then(|| Self {
            link,
            offer: offer.clone(),
            grant,
            source,
        })
    }
}

// Keep a recognition mark after replacement. It cannot supply a read proof.
#[derive(Debug, Default)]
pub(super) struct CardPaths {
    paths: std::collections::HashSet<[u8; 16]>,
    lost_kinds: Vec<[u8; 16]>,
}

impl CardPaths {
    fn remember(&mut self, page: &crate::business::html::navigation::Page) {
        for card in page.cards.iter().filter(|card| card.needs_marker) {
            if self.paths.len() < super::OBJECTS {
                self.paths.insert(card.path);
            } else if !self.paths.contains(&card.path)
                && let Some(kind) = card.target.kind
                && self.lost_kinds.len() <= super::KINDS
                && !self.lost_kinds.contains(&kind)
            {
                // The first overflow mark beyond the kind budget means we
                // can no longer localize the loss to specific collections.
                self.lost_kinds.push(kind);
            }
        }
    }
}

impl RequestEvidence<'_> {
    pub(super) fn bind_card(&mut self) {
        if let Some(card) = &self.card
            && let Some(visit) = &self.visit
            && !visit.post
            && visit.location.query.is_none()
            && visit.nested.is_none()
            && !self.input.incomplete
            && !self.prefetch
            && !self.background
            && self.input.action == "view"
            && let [target] = self.targets.as_slice()
            && target.id == card.target.id
            && self.candidate.is_none()
            && self.fields.form.is_none()
            && self.fields.workflow.is_none()
            && self.fields.selection.is_none()
        {
            self.fields.card = Some((visit.location.path, self.id, card.kind));
        }
    }
}

impl Evidence {
    pub(super) fn resolve_card(&self, req: &mut RequestEvidence<'_>) {
        let Some(card) = &req.card else { return };
        if self.card_paths.paths.contains(&card.path) {
            let mut target = card.target;
            if !self.objects.contains_key(&target.id) {
                target.kind = Some(card.kind);
            }
            req.push_target(target);
        } else if self.card_paths.lost_kinds.len() > super::KINDS
            || self.card_paths.lost_kinds.contains(&card.kind)
        {
            req.input.incomplete = true;
        }
    }

    // A detail can repeat the numeric row without mentioning the public
    // name. Like any other echo this may restrict, never renew, the grant.
    pub(super) fn card_echo(
        &self,
        fields: &Submitted,
        target: Target,
        proof: Proof,
        now: u64,
    ) -> Option<Target> {
        let (path, _, _) = fields.card?;
        if self.objects.contains_key(&target.id) {
            return None;
        }
        let target = Target {
            kind: proof.kind,
            ..target
        };
        self.navigation(proof.right?.source.request, now)?
            .cards
            .iter()
            .find(|c| c.target == target && c.path == path)
            .map(|c| c.owner)
    }

    // A permalink supplies a source for one front-channel GET. Never store
    // the alias as an object or copy the card's other rights to the URL.
    pub(super) fn card_read(
        &self,
        target: Target,
        path: [u8; 16],
        before: u128,
        now: u64,
    ) -> Option<Proof> {
        if before <= self.evicted_before {
            return None;
        }
        let mut owner = None;
        let mut source = None;
        for &id in self.documents.keys().rev() {
            if id < self.object_floor || self.gap.is_some_and(|last| id <= last) {
                break;
            }
            let Some(page) = self.navigation(id, now) else {
                continue;
            };
            for card in page.cards.iter().filter(|c| c.target.id == target.id) {
                if card.path != path
                    || card.target != target
                    || owner.is_some_and(|previous| previous != card.owner)
                {
                    return None;
                }
                owner = Some(card.owner);
                let row = self.single(card.owner)?;
                if row.latest.request == id {
                    if id >= before
                        || !row.latest.live(now)
                        || row.latest.mixed
                        || row.latest.prefetch
                        || row.scope.is_some()
                        || row.rights.values().any(|right| {
                            right.prohibited()
                                || right.ui.is_some_and(|ui| ui.control != Control::Enabled)
                        })
                    {
                        return None;
                    }
                    source = Some(row.latest);
                }
            }
        }
        let source = source?;
        Some(Proof {
            kind: target.kind,
            right: Some(Right {
                source,
                interval: source.request,
                permission: Some(Permission::Allow),
                ui: None,
            }),
            ..Proof::default()
        })
    }

    // The observation has no path into the rights map or model input. One
    // visit can explain at most one submission, even when it was incomplete.
    pub(super) fn take_radio(&mut self, req: &RequestEvidence<'_>) -> Option<TraceFormChoice> {
        let route = req.radio?;
        let target = route.target;
        let [row] = self.objects.get_mut(&target.id)?.as_mut_slice() else {
            return None;
        };
        if row.kind != target.kind || req.id <= row.radio_request {
            return None;
        }
        let prior = std::mem::replace(&mut row.radio_request, req.id);
        let preview = row.preview.take();
        let page = preview.as_ref().map_or(prior, |p| p.source);
        let post = req.posted.as_ref()?;
        if page <= self.evicted_before
            || req.targets.as_slice() != [target]
            || req.query.is_some()
            || req.background
            || req.prefetch
            || req.report.is_some()
        {
            return None;
        }
        row.read_before(page, req.now)?;
        let doc = self.documents.get(&page)?;
        if req.now >= doc.expires {
            return None;
        }
        let menu = doc.forms.as_ref()?.radio.as_ref()?;
        // Two current pages with the same revision cannot be distinguished
        // by a native POST. Do not attribute either one to the latest tab.
        if menu.route != route
            || req.now < self.radio_gap_until
            || self.documents.iter().any(|(&id, other)| {
                id != page && req.now < other.expires && other.radio_revision == Some(menu.revision)
            })
        {
            return None;
        }
        let selection = menu.selected(post)?;
        if post.preview {
            // A single background preview constrains the next submit. It
            // never supplies a menu, renews one, or proves a successful write.
            if preview.is_none() {
                row.preview = Some(Box::new(Preview {
                    source: page,
                    selection,
                }));
            }
            return None;
        }
        if preview
            .as_ref()
            .is_some_and(|p| p.selection != selection || self.pending.contains_key(&prior))
        {
            return None;
        }
        Some(TraceFormChoice {
            source: request_text(page)?,
            options: selection.count,
            selected: selection.index,
            submission: Some(TraceFormSubmission {
                previewed: preview.is_some(),
                hint: selection.hint,
                detail: selection.detail,
            }),
        })
    }

    fn radio_menu(&self, obs: &OriginEvidence, lease: &Lease) -> Option<Box<Menu>> {
        let menu = obs.radio.as_ref()?;
        let [(target, proof)] = lease.checks.as_slice() else {
            return None;
        };
        if menu.route.target != *target
            || lease.action != Some(Action::View)
            || lease.query.is_some()
            || lease.document.is_some()
            || proof.ambiguous
            || proof.expired
            || obs.mixed_ids.contains(&target.id)
        {
            return None;
        }
        let row = self.single(*target)?;
        (row.radio_request == obs.id && row.read_before(obs.id, obs.now)? == proof.right?)
            .then(|| Box::new(menu.clone()))
    }

    fn single(&self, target: Target) -> Option<&Object> {
        let [row] = self.objects.get(&target.id)?.as_slice() else {
            return None;
        };
        (row.kind == target.kind).then_some(row)
    }

    // The independent grant must advertise the exact path. If its link has
    // a return destination, require a subsequent bound detail page to have
    // supplied the plain link before the editor GET started.
    fn link_source(
        &self,
        grant: Right,
        target: Target,
        path: Digest16,
        before: u128,
        now: u64,
    ) -> Option<u128> {
        let id = grant.source.request;
        let first = self.documents.get(&id)?;
        let links = &first.forms.as_ref()?.links;
        if now >= first.expires {
            return None;
        }
        if links.contains(&Link::Exact(path)) {
            return Some(id);
        }
        if id >= before || !links.contains(&Link::ReturnToPage(path)) {
            return None;
        }
        self.documents
            .range(id..before)
            .rev()
            .find_map(|(&source, doc)| {
                (source > id
                    && now < doc.expires
                    && doc.details.get(&target) == Some(&source)
                    && doc.forms.as_ref()?.links.contains(&Link::Exact(path)))
                .then_some(source)
            })
    }

    fn linked(&self, editor: &Editor, now: u64) -> bool {
        self.link_source(
            editor.grant,
            editor.offer.target,
            editor.offer.path,
            editor.source.request,
            now,
        ) == Some(editor.link)
    }

    fn editor_for(&self, target: Target, now: u64) -> Option<(&Editor, &Object)> {
        let row = self.single(target)?;
        let doc = self.documents.get(&row.editor)?;
        let editor = doc.forms.as_ref()?.editor.as_ref()?;
        (editor.offer.target == target
            && editor.source.request == row.editor
            && now < doc.expires
            && editor.source.live(now)
            && self.linked(editor, now)
            && row.editor_grant(row.editor, now)? == editor.grant)
            .then_some((editor, row))
    }

    pub(super) fn dependency_source(
        &self,
        dep: super::super::html::Dependency,
        now: u64,
    ) -> Option<u128> {
        self.documents.iter().rev().find_map(|(&id, doc)| {
            let page = doc.forms.as_ref()?;
            (now < doc.expires
                && page.location == (dep.page, None)
                && page.links.contains(&dep.link))
            .then_some(id)
        })
    }

    pub(super) fn prepare_editor(&mut self, req: &mut RequestEvidence<'_>) -> Option<u128> {
        let Some((target, path)) = req.editor else {
            self.submit_editor(req);
            return None;
        };
        // Even a cancelled or unreadable refresh ends the previous form.
        for row in self
            .objects
            .get_mut(&target.id)?
            .iter_mut()
            .filter(|row| row.kind == target.kind)
        {
            row.editor = row.editor.max(req.id);
        }
        if req.input.incomplete
            || req.background
            || req.prefetch
            || req.query.is_some()
            || req.report.is_some()
        {
            return None;
        }
        let grant = self.single(target)?.editor_grant(req.id, req.now)?;
        self.link_source(grant, target, path, req.id, req.now)
    }

    fn submit_editor(&self, req: &mut RequestEvidence<'_>) {
        let Some(target) = req.form_target else {
            return;
        };
        let Some((editor, _)) = self.editor_for(target, req.now) else {
            return;
        };
        req.input.incomplete = true;
        let Some(post) = req.native.take() else {
            return;
        };
        if req.id <= editor.source.request
            || req.input.action != "edit"
            || req.candidate.is_some()
            || req.background
            || req.prefetch
            || req.input.hook != "missing"
            || !req.targets.contains(&post.target)
            || !editor.offer.covers(&post)
            || post.metadata.iter().any(|id| self.objects.contains_key(id))
            || req
                .targets
                .iter()
                .any(|other| *other != target && !post.metadata.contains(&other.id))
        {
            return;
        }
        // Use the closed decoding of the complete body only after validating
        // both ends. The general extractor's echo set remains in force.
        req.fields =
            Submitted::workflow(req.key, editor.source.request, post.selected, &post.fields);
        req.targets = vec![post.target];
        req.input = BusinessInput {
            action: "edit".into(),
            selected_state: Some(post.selected),
            fields: post.fields,
            ..BusinessInput::default()
        };
        req.suppress = true;
    }

    pub(super) fn workflow_proof(
        &self,
        workflow: &super::super::request::Workflow,
        target: Target,
        fields: &Submitted,
        now: u64,
    ) -> Option<Proof> {
        let (editor, row) = self.editor_for(target, now)?;
        let id = workflow.document;
        if editor.source.request != id {
            return None;
        }
        let mut proof = row.scoped_proof(target, Some(Action::Edit), fields, now, None);
        let right = proof.right.as_mut()?;
        if !right.prohibited() {
            for action in &workflow.restrictions {
                if let Some(limit) = row.rights.get(action) {
                    if limit.prohibited() {
                        return Some(row.proof(Some(*action), now));
                    }
                    if limit.ui.is_some_and(|ui| ui.control != Control::Enabled) {
                        return None;
                    }
                }
            }
            right.source = editor.source;
            right.interval = id;
            right.ui = None;
        }
        Some(proof)
    }

    pub(super) fn bind_forms(
        &mut self,
        obs: &OriginEvidence,
        lease: Option<&Lease>,
        source: Source,
        restrict: bool,
    ) {
        let Some(path) = obs.document else { return };
        let location = (path, lease.and_then(|l| l.query));
        let previous = self.documents.iter_mut().find(|(_, doc)| {
            doc.forms
                .as_ref()
                .is_some_and(|page| page.location == location)
        });
        let prior = match previous {
            Some((&id, _)) if id > obs.id => return,
            Some((_, page)) => page.forms.take(),
            None => None,
        };
        // A page fetched again without its prefetch or pagination parameter
        // can replace a particular row. Keep the other pages' unrelated rows.
        let refreshed = |id: &Digest16| {
            self.objects
                .get(id)
                .is_some_and(|rows| rows.len() == 1 && rows[0].latest.request == obs.id)
        };
        for (_, doc) in self.documents.range_mut(..obs.id) {
            if let Some(page) = &mut doc.forms
                && page.location.0 == path
            {
                page.controls
                    .retain(|_, old| !refreshed(&old.binding.object));
            }
        }
        let mut controls = HashMap::new();
        for &binding in &obs.forms {
            if restrict || !refreshed(&binding.object) {
                continue;
            }
            let interval = prior
                .as_ref()
                .and_then(|page| page.controls.get(&binding.signature))
                .filter(|old| {
                    old.binding == binding
                        && old.source.live(obs.now)
                        && old.source.prefetch == source.prefetch
                })
                .map_or(obs.id, |old| old.interval);
            if controls
                .insert(
                    binding.signature,
                    Bound {
                        binding,
                        source,
                        interval,
                    },
                )
                .is_some()
            {
                // Two indistinguishable submissions cannot identify a unique control.
                controls.clear();
                break;
            }
        }
        let editor = obs
            .workflow
            .as_ref()
            .filter(|_| !restrict)
            .and_then(|offer| Editor::issued(obs, lease?, source, self.single(offer.target)?))
            .filter(|editor| self.linked(editor, obs.now));
        let radio = lease
            .filter(|_| !restrict && !source.prefetch)
            .and_then(|l| self.radio_menu(obs, l));
        if let Some(doc) = self.documents.get_mut(&obs.id) {
            let navigation = lease
                .filter(|l| {
                    l.navigation
                        .as_ref()
                        .is_some_and(|n| (n.location.path, n.location.query) == location)
                        && !restrict
                        && !source.prefetch
                        && obs.navigation.complete
                })
                .map(|_| Box::new(obs.navigation.clone()));
            if let Some(page) = &navigation {
                self.card_paths.remember(page);
            }
            doc.forms = Some(Page {
                navigation,
                radio,
                editor,
                links: if restrict || source.prefetch {
                    std::collections::HashSet::new()
                } else {
                    obs.links.clone()
                },
                location,
                controls,
            });
        }
    }

    pub(super) fn form(
        &self,
        signature: Digest16,
        document: Option<u128>,
        now: u64,
    ) -> Option<Bound> {
        let mut matches = self
            .documents
            .iter()
            .filter(|(id, doc)| document.is_none_or(|page| page == **id) && now < doc.expires)
            .filter_map(|(_, doc)| doc.forms.as_ref()?.controls.get(&signature))
            .filter(|bound| bound.source.live(now));
        let found = *matches.next()?;
        let [object] = self.objects.get(&found.binding.object)?.as_slice() else {
            return None;
        };
        let action = found.binding.action;
        // A later independent grant of the same verb cannot restore an old
        // form. Keep a live prohibition visible for its exact submission.
        if matches.next().is_some()
            || object.first_observed > found.source.request
            || (object
                .withdrawn
                .get(&action)
                .is_some_and(|id| *id >= found.source.request)
                && !object
                    .rights
                    .get(&action)
                    .is_some_and(|right| right.prohibited()))
        {
            return None;
        }
        Some(found)
    }
}

impl Bound {
    pub(super) fn action(self) -> super::Action {
        self.binding.action
    }

    pub(super) fn apply(self, proof: &mut Proof) {
        let Some(prior) = proof.right else { return };
        if prior.prohibited() {
            return;
        }
        let mut source = self.source;
        let mut ui = prior.ui.filter(|ui| ui.source == source.request);
        if !self.binding.enabled {
            ui = Some(Ui {
                document: source.request,
                source: source.request,
                seq: 0,
                at: source.acquired,
                control: Control::Disabled,
            });
        }
        if ui.is_some_and(|u| u.control == Control::Enabled) {
            source.prefetch = false;
        }
        let interval = if prior.permission == Some(Permission::Allow) {
            self.interval.max(prior.interval)
        } else {
            self.interval
        };
        proof.expired = false;
        proof.right = Some(Right {
            source,
            interval,
            ui,
            permission: self.binding.enabled.then_some(Permission::Allow),
        });
    }
}
