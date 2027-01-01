//! Addresses offered by the pages of this session. An exact match explains the
//! objects in the request path. It never lifts an explicit prohibition.
use super::super::html::Segment;
use super::super::reads::Beyond;
use super::super::served::Served;
use super::super::{FileAddress, operation_name};
use super::{
    Action, Digest16, Evidence, Files, Lease, OriginEvidence, Permission, Proof, RequestEvidence,
    Right, Source, Submitted, Target,
};

const OFFERED: usize = 4096;
/// Bounds the addresses that a page led to and that may do more than read.
const VISITED: usize = 1024;
/// Bounds what the links and forms of all pages send.
const SERVED: usize = 65_536;

#[derive(Debug)]
pub(super) struct Offered {
    source: Source,
    // First page of the uninterrupted offer.
    interval: u128,
    document: Option<Digest16>,
    fields: Option<Vec<Digest16>>,
    named: bool,
    pub list: bool,
    served: Vec<Served>,
}

/// An offer built from a value the request itself sent proves nothing, unless
/// that value already had its own evidence.
fn independent(offer: &super::super::html::Offer, lease: Option<&Lease>, now: u64) -> bool {
    !lease.is_some_and(|lease| lease.sent.contains(&offer.address))
        && explained(&offer.segments, lease, now)
}

fn explained(segments: &[Segment], lease: Option<&Lease>, now: u64) -> bool {
    segments.iter().all(|segment| {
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
            let made = |marks: &[Digest16], follows: &Beyond| {
                self.planted.contains(marks) || lease.is_some_and(|r| r.echo.made(marks, follows))
            };
            // Repeating an address takes nothing back.
            if offer.open
                && old.is_some_and(|old| old.source.live(obs.now))
                && lease.is_some_and(|r| {
                    r.sent.contains(&offer.address) || r.echo.made(&offer.marks, &offer.follows)
                })
            {
                let old = prior.remove_entry(&offer.address);
                self.offered.extend(old);
                continue;
            }
            let interval = old
                .filter(|old| old.source.live(obs.now))
                .map_or(obs.id, |old| old.interval);
            self.offered.remove(&offer.address);
            if !offer.open
                || made(&offer.marks, &offer.follows)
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
                    list: offer.list,
                    served: (offer.served.iter())
                        .filter(|served| {
                            !made(&served.marks, &served.follows)
                                && explained(&served.segments, lease, obs.now)
                        })
                        .cloned()
                        .collect(),
                },
            );
        }
        self.trim_served();
    }

    /// The oldest pages give way.
    fn trim_served(&mut self) {
        let size = |offer: &Offered| offer.served.iter().map(Served::len).sum::<usize>();
        let mut total: usize = self.offered.values().map(size).sum();
        while total > SERVED {
            let oldest = self.offered.values_mut().filter(|o| !o.served.is_empty());
            let Some(offer) = oldest.min_by_key(|offer| offer.source.request) else {
                return;
            };
            total -= size(offer);
            offer.served.clear();
        }
    }

    /// The page whose link or form sent exactly these parameters, if the
    /// origin itself put every one of these objects there.
    fn served(&self, fields: &Submitted, targets: &[Target], now: u64) -> Option<&Offered> {
        let offer = self.offered.get(&fields.sent.address?)?;
        let sends = |served: &&Served| served.sends(&fields.sent);
        let named = |served: &Served| targets.iter().all(|t| served.names(&fields.sent, *t));
        (offer.source.live(now) && offer.served.iter().filter(sends).any(named)).then_some(offer)
    }

    /// Files stay available after the page changes: it loads some of them late.
    pub(super) fn learn_files(
        &mut self,
        obs: &OriginEvidence,
        lease: Option<&Lease>,
        source: Source,
        restrict: bool,
    ) {
        if source.prefetch || restrict {
            return;
        }
        for file in &obs.files {
            if independent(file, lease, obs.now) {
                self.files
                    .insert(file.address, obs.id, obs.now, source.expires);
            }
        }
    }

    /// Whether the session itself wrote a link to this file.
    pub(crate) fn wrote(&self, at: &FileAddress) -> bool {
        self.planted.contains(&at.marks)
    }

    pub(crate) fn files(&self) -> &Files {
        &self.files
    }

    pub(crate) fn files_mut(&mut self) -> &mut Files {
        &mut self.files
    }

    /// Remember what this login wrote without having been shown it, for itself
    /// and, if the request may store it, for every login of the site.
    pub(super) fn record_written(
        &mut self,
        req: &mut RequestEvidence<'_>,
        audit: &mut crate::business::FormAudit,
    ) {
        let mut planted = std::mem::take(&mut self.planted);
        let now = req.now;
        let live = |at: Digest16| self.offered.get(&at).filter(|o| o.source.live(now));
        let given = |link: &super::super::planted::Address| {
            link.given(
                |address| live(address).is_some(),
                |sent| {
                    let offer = sent.address.and_then(live);
                    offer.is_some_and(|offer| offer.served.iter().any(|own| own.sends(sent)))
                },
                |file| self.files.named(file, now).is_some(),
                |target| self.knows(target),
            )
        };
        // The page that a browser comes from may well be this one.
        let own = req.fields.address;
        req.written
            .echo
            .settle(|link| given(link) || link.leads_to(own));
        let known = |id| self.knows(Target::untyped(id));
        let marks = planted.record(&req.written, given, known);
        if req.stores() {
            let known = |value: &Target| {
                let rows = self.objects.get(&value.id).map_or(&[][..], Vec::as_slice);
                rows.iter().filter_map(|row| row.kind).collect()
            };
            // A row whose kind the page did not say was shown all the same.
            let shown = |value: &Target| {
                let mut rows = self.objects.get(&value.id).into_iter().flatten();
                rows.any(|row| !row.aside && row.kind.is_none())
            };
            let numbers = self.known_numbers(req);
            let values = (req
                .values()
                .filter(|value| !shown(value) && !numbers.contains(value)))
            .map(|value| (value, known(&value)))
            .collect();
            audit.writes = crate::business::written::Writes::login(marks, values);
            // A login that went on would displace what others wrote.
            let full = !planted.share(0);
            req.input.incomplete |= full;
            req.input.reading.unread |= full;
        }
        self.planted = planted;
    }

    /// What the origin put into the link or form that was followed is not what
    /// the request says.
    pub(super) fn explain_words(&self, req: &mut RequestEvidence<'_>) {
        let sent = &req.fields.sent;
        if let Some(offer) = sent.address.and_then(|at| self.offered.get(&at))
            && offer.source.live(req.now)
            && let Some(own) = offer.served.iter().find(|own| own.sends(sent))
        {
            let fixed = |value| own.fixed.iter().any(|pair| pair.1 == value);
            req.written.echo.except(fixed);
        }
    }

    pub(in crate::business) fn count_written(&mut self, count: usize) {
        self.planted.share(count);
    }

    fn offer(&self, fields: &Submitted, now: u64) -> Option<&Offered> {
        if fields.workflow.is_some() || fields.selection.is_some() {
            return None;
        }
        self.offered
            .get(&fields.address?)
            .or_else(|| self.offered.get(&fields.document?))
            .filter(|o| o.source.live(now) && fields.within(o.fields.as_deref()))
            .filter(|_| !fields.sent.postback || self.served(fields, &[], now).is_some())
    }

    /// Whether the origin led this login to exactly this address.
    pub(super) fn leads_to(&self, req: &RequestEvidence<'_>) -> bool {
        self.offer(&req.fields, req.now).is_some()
    }

    /// The same, whatever parameters the request adds.
    pub(in crate::business) fn led_to_page(&self, req: &RequestEvidence<'_>) -> bool {
        let offer = req.fields.address.and_then(|at| self.offered.get(&at));
        offer.is_some_and(|offer| offer.source.live(req.now))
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

    /// The same for a form that holds its objects in its inputs, unless a
    /// closer look at that form has its own answer.
    pub(super) fn name_served(&self, req: &mut RequestEvidence<'_>) {
        let reads = req.fields.sent.reads;
        let known = req.input.action != "unknown";
        // `GET /admin/edit.php?type=page` selects nothing and only sounds like
        // a change, and `/patient/save.do` may save a new one.
        let misnamed =
            req.targets.is_empty() && matches!(req.input.action.as_str(), "edit" | "create");
        if known && !misnamed
            || req.candidate.is_some()
            || req.posted.is_some()
            || req.input.reading.unread
            || req.input.reading.sealed
            || self.served(&req.fields, &req.targets, req.now).is_none()
        {
            return;
        }
        req.input.incomplete = false;
        req.input.action = match (req.targets.is_empty(), reads) {
            (true, true) => "list",
            (true, false) => "create",
            _ => "edit",
        }
        .into();
    }

    /// A GET whose words or parameters may change something needs a page that
    /// leads to exactly this address, or the page's own code.
    pub(super) fn doubt_read(&mut self, req: &mut RequestEvidence<'_>) {
        let doubtful = req.fields.beyond.as_ref().filter(|b| b.doubtful());
        if !doubtful.is_some_and(|beyond| match req.input.action.as_str() {
            "view" => !req.targets.is_empty(),
            "list" | "entry" => beyond.command,
            _ => false,
        }) {
            return;
        }
        let at = req.fields.sent.address.map(|address| (address, req.query));
        let offer = if req.query.is_none() {
            self.offer(&req.fields, req.now)
        } else {
            let mut named = req.targets.clone();
            named.retain(|target| !req.fields.in_path(*target));
            self.served(&req.fields, &named, req.now)
        };
        if let (Some(at), Some(offer)) = (at, offer) {
            let until = offer.source.expires;
            if self.visited.len() >= VISITED {
                self.visited.retain(|_, until| *until > req.now);
            }
            if self.visited.len() < VISITED {
                self.visited.insert(at, until);
            }
        } else if at.is_none_or(|at| self.visited.get(&at).is_none_or(|until| *until <= req.now)) {
            req.input.action = "unknown".into();
        }
    }

    /// The right to edit a record says nothing about `PUT ../discharge`.
    pub(super) fn doubt_edit(&self, req: &mut RequestEvidence<'_>) {
        let Some(deed) = req.deed.take() else { return };
        let list = deed.list.filter(|_| !deed.behind);
        let listed = list.and_then(|list| self.offered.get(&list));
        let changes = matches!(req.input.action.as_str(), "edit" | "delete");
        if (deed.told || changes && !req.targets.is_empty())
            && !listed.is_some_and(|offer| offer.source.live(req.now))
        {
            // `{"op": "delete"}` beside `/discharge` may be all that it does.
            let told = Action::parse(&req.input.action).filter(|_| deed.told);
            req.fields.told = told.filter(|action| action.changes()).or(req.fields.told);
            req.input.action = "unknown".into();
        }
    }

    /// The list at this address, if this login was shown it.
    pub(super) fn shown_list(&self, req: &RequestEvidence<'_>) -> Option<&Offered> {
        let offer = req.listing.and_then(|list| self.offered.get(&list));
        offer.filter(|offer| offer.source.live(req.now))
    }

    /// A POST to a list that this login was shown creates a row there, if it
    /// selects no object, or only others that the new row refers to.
    /// `POST /resetPassword {"userId": 9}` names no such list.
    pub(super) fn name_creation(&self, req: &mut RequestEvidence<'_>) {
        let offer = self.shown_list(req);
        let listed = offer.is_some();
        let named = req.input.action == "create";
        if !(listed && req.word.is_some() && req.input.action == "unknown" || named)
            || req.candidate.is_some()
            || req.input.incomplete
        {
            return;
        }
        // The number that the new row is given is no object. One that was
        // returned before may be, and it does not need this exception.
        let targets = req.targets.clone();
        // A page called `/settings` is offered as well, and has no rows.
        let rows = offer.is_some_and(|offer| offer.list) || req.last.is_some();
        req.targets.retain(|target| {
            !(req.fields.numbers(*target)
                && (target.kind == req.fields.collection || self.unseen(*target)))
        });
        if named || req.targets.is_empty() && (rows || !targets.is_empty()) {
            req.input.action = "create".into();
            return;
        }
        if req.fields.last_word && offer.is_some_and(|offer| offer.list) {
            // `/system/user` is that list, and not an object called `user`.
            req.targets.clear();
        } else if !req.fields.only_refers(
            req.key,
            &req.targets,
            req.word.as_deref().unwrap_or_default(),
            offer.is_some_and(|offer| offer.list),
        ) {
            req.targets = targets;
            return;
        }
        req.input.action = "create".into();
    }

    /// Whether no list returned rows of the kind that a number is named for.
    fn unseen(&self, target: Target) -> bool {
        !self
            .objects
            .values()
            .flatten()
            .any(|row| !row.aside && target.kind.is_some_and(|kind| row.matches(kind)))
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
        let offer = self
            .offer(fields, now)
            .filter(|_| fields.in_path(target))
            .or_else(|| self.served(fields, &[target], now));
        let Some(offer) = offer.filter(|_| !settled) else {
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
