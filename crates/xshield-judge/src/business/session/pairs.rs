//! An audit-only join for a single, linear revision comparison. It holds
//! neither a permission nor a model lease. Losing the join drops the annotation.
use super::{Evidence, RequestEvidence, Target, request_text};
use crate::business::html::navigation::{Location, Page};
use xshield_core::context::trace::TraceFormPair;

#[derive(Debug)]
pub(super) struct Reading {
    pub location: Location,
    source: Option<Box<Trail>>,
}

#[derive(Debug, Default)]
pub(super) struct Comparison {
    trail: Option<Trail>,
    last: u128,
    gap_until: u64,
}

impl Comparison {
    pub(super) fn lost(&mut self, expires: u64) {
        self.gap_until = self.gap_until.max(expires);
    }
}

#[derive(Debug, Clone, Copy)]
struct Trail {
    target: Target,
    resolved: Target,
    detail: Location,
    index: u128,
    read: u128,
    history: Option<(Location, u128)>,
    used: Option<(u128, u64)>,
}

impl Evidence {
    /// Qualify a single nested document by the same kind the origin link
    /// supplied. A matching directory or browser header alone never suffices.
    pub(super) fn navigate(
        &mut self,
        req: &mut RequestEvidence<'_>,
        audit: &mut super::super::FormAudit,
    ) -> Option<Reading> {
        // Resolve the document independently of the submitted positions.
        // An unsupported control must not change the model's object or proof.
        self.advance(req);
        let visit = req.visit.as_ref()?;
        let mut read = (!visit.post).then_some(Reading {
            location: visit.location,
            source: None,
        });
        if let Some(chain) = self.comparison.trail
            && let [requested] = req.targets.as_mut_slice()
            && *requested == chain.target
            && chain.resolved != chain.target
        {
            if let Some(read) = &mut read {
                read.source = Some(Box::new(chain));
            } else if chain.used.is_none_or(|(id, _)| id != req.id) || req.fields.form.is_some() {
                return None;
            }
            *requested = chain.resolved;
        }
        if visit.post {
            audit.pair = self.annotate(req);
        }
        read
    }

    pub(super) fn reading_current(&self, reading: &Reading, now: u64) -> bool {
        reading
            .source
            .as_deref()
            .is_none_or(|chain| self.links_current(chain, now))
    }

    fn links_current(&self, chain: &Trail, now: u64) -> bool {
        self.index(chain.target, chain.resolved, chain.detail, chain.read, now) == Some(chain.index)
            && chain.history.is_none_or(|(history, _)| {
                self.navigation(chain.read, now)
                    .is_some_and(|page| page.links.contains(&(history, None)))
            })
    }

    pub(super) fn navigation(&self, source: u128, now: u64) -> Option<&Page> {
        let doc = self.documents.get(&source)?;
        if source <= self.evicted_before || source < self.generation || now >= doc.expires {
            return None;
        }
        doc.forms.as_ref()?.navigation.as_deref()
    }

    fn index(
        &self,
        target: Target,
        resolved: Target,
        detail: Location,
        before: u128,
        now: u64,
    ) -> Option<u128> {
        let rows = self.objects.get(&resolved.id)?;
        let [row] = rows.as_slice() else {
            return self.sibling_index(target, resolved, detail, before, now);
        };
        let source = row.read_before(before, now)?.source.request;
        let page = self.navigation(source, now)?;
        if resolved.id != target.id {
            let named = page.named.iter().find(|n| n.target == resolved)?;
            if named.parent != target.id
                || resolved.id != detail.path
                || self.objects.contains_key(&target.id)
                || self.objects.contains_key(&named.name)
            {
                return None;
            }
        }
        (row.latest.request == source && page.links.iter().any(|(loc, _)| *loc == detail))
            .then_some(source)
    }

    // A shared directory is insufficient. Resolve the precise link only
    // when the same complete index independently supplied every view.
    fn sibling_index(
        &self,
        target: Target,
        resolved: Target,
        detail: Location,
        before: u128,
        now: u64,
    ) -> Option<u128> {
        if target.id != resolved.id || resolved.kind.is_none() {
            return None;
        }
        let rows = self.objects.get(&resolved.id)?;
        let source = rows
            .iter()
            .find(|r| r.kind == resolved.kind)?
            .latest
            .request;
        let page = self.navigation(source, now)?;
        if !page.links.contains(&(detail, Some(resolved))) {
            return None;
        }
        for row in rows {
            let view = row.live_view(before, now)?;
            let sibling = Target {
                kind: row.kind,
                ..resolved
            };
            if row.kind.is_none()
                || row.scope.is_some()
                || row.latest.request != source
                || view.source.request != source
                || !row.latest.mixed
                || !view.source.mixed
                || !page.links.iter().any(|(_, item)| *item == Some(sibling))
            {
                return None;
            }
        }
        Some(source)
    }

    // Resolve the document even when the form cannot be annotated. A
    // previously seen menu is not part of the current document's identity.
    fn arrived(&self, chain: &Trail, now: u64) -> Option<&Page> {
        let (_, source) = chain.history?;
        let (submitted, until) = chain.used?;
        if now >= until || submitted <= source || !self.links_current(chain, now) {
            return None;
        }
        self.navigation(source, now)
    }

    fn history_page(&self, chain: Trail, now: u64) -> Option<&Page> {
        let (history, source) = chain.history?;
        if now < self.comparison.gap_until
            || self.documents.iter().any(|(&id, page)| {
                id != source && page.history == Some(history.path) && page.expires > now
            })
        {
            return None;
        }
        self.arrived(&chain, now).filter(|page| page.menu.is_some())
    }

    fn advance(&mut self, request: &RequestEvidence<'_>) {
        // A second navigation or an unreadable submission for this object
        // interrupts the trail. An unrelated script or image does not.
        if request.visit.is_none()
            && self
                .comparison
                .trail
                .is_none_or(|chain| !request.targets.iter().any(|t| t.id == chain.target.id))
        {
            return;
        }
        let prior = self.comparison.trail.take();
        if request.id <= self.comparison.last {
            return;
        }
        self.comparison.last = request.id;
        self.comparison.trail = self.next_page(request, prior);
    }

    fn next_page(&self, request: &RequestEvidence<'_>, prior: Option<Trail>) -> Option<Trail> {
        let visit = request.visit.as_ref()?;
        let [target] = request.targets.as_slice() else {
            return None;
        };
        let location = visit.location;
        if location.query.is_none() {
            if request.input.action == "view" {
                let mut resolved = *target;
                if let Some(nested) = visit.nested.filter(|n| n.id == target.id) {
                    if let Some([row]) = self.objects.get(&location.path).map(Vec::as_slice) {
                        resolved = Target {
                            id: location.path,
                            kind: row.kind,
                        };
                    } else if self
                        .objects
                        .get(&target.id)
                        .is_some_and(|rows| rows.iter().any(|r| r.kind == nested.kind))
                    {
                        resolved = nested;
                    }
                }
                let index = self.index(*target, resolved, location, request.id, request.now)?;
                return Some(Trail {
                    target: *target,
                    resolved,
                    detail: location,
                    index,
                    read: request.id,
                    history: None,
                    used: None,
                });
            }
            return None;
        }
        let mut chain = prior?;
        if chain.detail.path != location.path || chain.target != *target || chain.used.is_some() {
            return None;
        }
        if !visit.post {
            if request.input.action != "view" || chain.history.is_some() {
                return None;
            }
            chain.history = Some((location, request.id));
            return self.links_current(&chain, request.now).then_some(chain);
        }
        if chain.history?.0 != location
            || request.input.action != "unknown"
            || request.candidate.is_some()
            || request.fields.form.is_some()
        {
            return None;
        }
        chain.used = Some((request.id, request.now.saturating_add(super::LEASE_MS)));
        self.arrived(&chain, request.now)?;
        Some(chain)
    }

    fn annotate(&self, request: &RequestEvidence<'_>) -> Option<TraceFormPair> {
        let visit = request.visit.as_ref()?;
        let chain = self.comparison.trail?;
        let (_, source) = chain.history?;
        if chain.used?.0 != request.id {
            return None;
        }
        let menu = self.history_page(chain, request.now)?.menu.as_ref()?;
        if Some(menu.query) != visit.location.query {
            return None;
        }
        let selection = menu.selected(visit.selection.as_deref()?)?;
        Some(TraceFormPair {
            view_source: request_text(chain.index)?,
            detail_source: request_text(chain.read)?,
            source: request_text(source)?,
            options: selection.options,
            current: selection.current,
            selected: selection.selected,
        })
    }

    /// A would-block exchange cancels the permission lease before forwarding.
    /// The independent audit reservation can only confirm an existing record.
    pub(crate) fn pair_current(&self, policy: &[u8], id: u128, now: u64) -> bool {
        self.accepts(policy)
            && self.comparison.trail.is_some_and(|chain| {
                chain.used.is_some_and(|(request, _)| request == id)
                    && self.history_page(chain, now).is_some()
            })
    }
}
