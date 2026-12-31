//! Addresses offered by the pages of this session. An exact match explains the
//! objects in the request path. It never lifts an explicit prohibition.
use super::super::operation_name;
use super::{
    Action, Digest16, Evidence, Lease, OriginEvidence, Permission, Proof, RequestEvidence, Right,
    Source, Submitted, Target,
};

const OFFERED: usize = 4096;

#[derive(Debug)]
pub(super) struct Offered {
    source: Source,
    // First page of the uninterrupted offer.
    interval: u128,
    document: Option<Digest16>,
    fields: Option<Vec<Digest16>>,
    named: bool,
}

/// An offer built from a value the request itself sent proves nothing, unless
/// that value already had its own evidence.
fn independent(offer: &super::super::html::Offer, lease: Option<&Lease>, now: u64) -> bool {
    if lease.is_some_and(|lease| lease.sent.contains(&offer.address)) {
        return false;
    }
    offer.segments.iter().all(|segment| {
        let Some(lease) = lease else {
            return !segment.echoed;
        };
        let mut checks = lease
            .checks
            .iter()
            .filter(|(target, _)| target.id == segment.id)
            .peekable();
        if checks.peek().is_none() {
            return !segment.numbered || !(segment.echoed || lease.sent.contains(&segment.id));
        }
        checks.all(|(_, proof)| {
            !proof.expired
                && proof.right.is_some_and(|right| {
                    !right.prohibited() && !right.source.prefetch && right.source.live(now)
                })
        })
    })
}

impl Evidence {
    pub(super) fn learn_offers(
        &mut self,
        obs: &OriginEvidence,
        lease: Option<&Lease>,
        source: Source,
        restrict: bool,
    ) {
        if source.prefetch {
            return;
        }
        let mut prior = std::collections::HashMap::new();
        if obs.document.is_some() {
            // The page as it is now replaces every address it offered before.
            let stale: Vec<_> = self
                .offered
                .iter()
                .filter(|(_, o)| o.document == obs.document && o.source.request < obs.id)
                .map(|(address, _)| *address)
                .collect();
            for address in stale {
                prior.extend(self.offered.remove_entry(&address));
            }
        }
        for offer in &obs.offers {
            let old = prior
                .get(&offer.address)
                .or(self.offered.get(&offer.address));
            if old.is_some_and(|old| old.source.request >= obs.id) {
                continue;
            }
            let interval = old
                .filter(|old| old.source.live(obs.now))
                .map_or(obs.id, |old| old.interval);
            self.offered.remove(&offer.address);
            if !offer.open
                || self.planted.contains(offer.address)
                || restrict
                || !independent(offer, lease, obs.now)
            {
                continue;
            }
            if self.offered.len() >= OFFERED {
                self.offered.retain(|_, o| o.source.live(obs.now));
                let oldest = self.offered.iter().min_by_key(|(_, o)| o.source.request);
                if self.offered.len() >= OFFERED
                    && let Some(address) = oldest.map(|(address, _)| *address)
                {
                    self.offered.remove(&address);
                }
            }
            self.offered.insert(
                offer.address,
                Offered {
                    source,
                    interval,
                    document: obs.document,
                    fields: offer.fields.clone(),
                    named: offer.named,
                },
            );
        }
    }

    pub(super) fn record_written(&mut self, req: &RequestEvidence<'_>) {
        let mut planted = std::mem::take(&mut self.planted);
        planted.record(
            &req.written,
            |address| {
                self.offered
                    .get(&address)
                    .is_some_and(|o| o.source.live(req.now))
            },
            |target| self.knows(target),
        );
        self.planted = planted;
    }

    fn offer(&self, fields: &Submitted, now: u64) -> Option<&Offered> {
        if fields.workflow.is_some() || fields.selection.is_some() {
            return None;
        }
        self.offered
            .get(&fields.address?)
            .filter(|o| o.source.live(now) && fields.within(o.fields.as_deref()))
    }

    /// Name an operation whose route word the gateway does not know, once the
    /// origin's own form or button led to exactly this address.
    pub(super) fn name_offered(&self, req: &mut RequestEvidence<'_>) {
        let Some(offer) = self
            .offer(&req.fields, req.now)
            .filter(|_| req.word.is_some() && req.input.action == "unknown")
        else {
            return;
        };
        if req.candidate.is_some()
            || !req.targets.iter().all(|t| req.fields.in_path(*t))
            || (req.targets.is_empty() && offer.named)
        {
            return;
        }
        // The only thing missing was what the form does.
        req.input.incomplete = false;
        if req.targets.is_empty() {
            req.input.action = "create".into();
        } else if let Some(word) = req.word.take().filter(|word| operation_name(word)) {
            req.candidate = Some(word);
            req.input.action = "declared".into();
        } else {
            req.input.action = "edit".into();
        }
    }

    pub(super) fn offered_proof(
        &self,
        proof: &Proof,
        target: Target,
        action: Option<Action>,
        fields: &Submitted,
        now: u64,
    ) -> Proof {
        let settled = !proof.expired && proof.right.is_some_and(|right| right.permission.is_some());
        let Some(offer) = self
            .offer(fields, now)
            .filter(|_| !settled && fields.in_path(target))
        else {
            return *proof;
        };
        if self.barred(target, action, fields) {
            return *proof;
        }
        Proof {
            kind: target.kind,
            right: Some(Right {
                source: offer.source,
                interval: offer.interval,
                permission: Some(Permission::Allow),
                ui: proof
                    .right
                    .filter(|_| !proof.expired)
                    .and_then(|right| right.ui),
                place: None,
            }),
            ..Proof::default()
        }
    }

    /// Whether any row this identifier may stand for prohibits the operation.
    fn barred(&self, target: Target, action: Option<Action>, fields: &Submitted) -> bool {
        let place = fields.place(target);
        let applies = |known: Action| {
            Some(known) == action
                || known == Action::Edit && !matches!(action, Some(Action::View | Action::Delete))
        };
        self.objects.get(&target.id).is_some_and(|rows| {
            rows.iter()
                .filter(|row| {
                    row.kind.is_none() || target.kind.is_none_or(|hint| row.matches(hint))
                })
                .flat_map(|row| {
                    let current = row.rights.iter().map(|(action, right)| (*action, *right));
                    current.chain(row.barred.iter().copied())
                })
                .any(|(known, right)| {
                    right.prohibited()
                        && applies(known)
                        && !right
                            .place
                            .zip(place)
                            .is_some_and(|(shown, asked)| shown.conflicts(asked))
                })
        })
    }
}
