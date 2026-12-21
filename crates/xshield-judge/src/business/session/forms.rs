//! A document can explain a submission only while the same form is live.
//! Replacing a document removes controls which have disappeared from it.
use super::{
    Control, Digest16, Evidence, HashMap, Lease, OriginEvidence, Permission, Proof, Right, Source,
    Ui,
};
use crate::business::html::Binding;

#[derive(Debug, Clone, Copy)]
pub(super) struct Bound {
    binding: Binding,
    source: Source,
    interval: u128,
}

#[derive(Debug)]
pub(super) struct Page {
    location: (Digest16, Option<Digest16>),
    controls: HashMap<Digest16, Bound>,
}

impl Evidence {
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
        if let Some(doc) = self.documents.get_mut(&obs.id) {
            doc.forms = Some(Page { location, controls });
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
