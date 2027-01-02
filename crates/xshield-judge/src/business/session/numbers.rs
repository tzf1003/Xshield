//! What this login was shown under the names of fields, such as `inpNo`, and
//! what that says about the numbers of a request (`business/numbers.rs`).
use std::collections::{HashMap, HashSet, VecDeque};

use super::lists::short;
use super::{Evidence, Lease, Right, Source, Submitted};
use crate::business::numbers::{ROWS, Response, Sent};
use crate::business::{Action, Digest16, OriginEvidence, RequestEvidence, Target};

/// Bounds the numbers of one login. The oldest go first. Of them it is only
/// known that they were shown.
const KEPT: usize = 8192;
const OLDER: usize = 65_536;

#[derive(Debug)]
struct Number {
    rows: Vec<Target>,
    many: bool,
    /// Only somebody who had not seen it put it there.
    doubted: bool,
    source: Source,
    /// The first of several responses that showed it without a break.
    since: u128,
}

#[derive(Debug, Default)]
pub(super) struct Numbers {
    shown: HashMap<Digest16, Number>,
    order: VecDeque<Digest16>,
    /// Those that had to go, and until when they count.
    older: HashMap<u64, u64>,
    /// The same values, whatever they were called.
    values: HashSet<u64>,
}

impl Numbers {
    fn get(&self, sent: &Sent, now: u64) -> Option<&Number> {
        let shown = self.shown.get(&sent.number?)?;
        shown.source.live(now).then_some(shown)
    }

    fn was_shown(&self, sent: &Sent, now: u64) -> bool {
        let older = sent.number.and_then(|id| self.older.get(&short(id)));
        older.is_some_and(|until| now < *until)
    }

    /// Learn from a response. What the request brought itself counts only in
    /// a row that the request did not name.
    fn learn(&mut self, response: &Response, source: Source, sent: impl Fn(&Digest16) -> bool) {
        if self.older.len() >= OLDER {
            self.older.retain(|_, until| source.acquired < *until);
        }
        for (number, shown) in &response.shown {
            let own = shown.rows.iter().any(|row| !sent(&row.id));
            if sent(&shown.value) && !own {
                continue;
            }
            // What only its author put there is as new as before.
            if !shown.doubted && self.values.len() < OLDER {
                self.values.insert(short(shown.value));
            }
            let mut next = Number {
                rows: shown.rows.clone(),
                many: shown.many,
                doubted: shown.doubted,
                source,
                since: source.request,
            };
            if let Some(prior) = self.shown.get(number) {
                let live = prior.source.live(source.acquired);
                if prior.source.request > source.request || live && !prior.doubted && next.doubted {
                    continue;
                }
                if live && prior.doubted == next.doubted {
                    next.since = prior.since;
                    next.many |= prior.many;
                    for row in &prior.rows {
                        if next.rows.contains(row) {
                            continue;
                        }
                        if next.rows.len() < ROWS {
                            next.rows.push(*row);
                        } else {
                            next.many = true;
                        }
                    }
                }
            } else {
                if self.shown.len() >= KEPT
                    && let Some(old) = self.order.pop_front()
                    && let Some(gone) = self.shown.remove(&old)
                    && !gone.doubted
                    && self.older.len() < OLDER
                {
                    self.older.insert(short(old), gone.source.expires);
                }
                self.order.push_back(*number);
            }
            self.shown.insert(*number, next);
        }
    }
}

impl Submitted {
    /// What fields called this target. `None` if an address names it as well.
    fn called(&self, target: Target) -> Option<impl Iterator<Item = &Sent>> {
        let mut named = (self.numbers.iter())
            .filter(move |sent| sent.target == target)
            .peekable();
        (!self.bare.contains(&target) && named.peek().is_some()).then_some(named)
    }
}

impl Evidence {
    pub(super) fn learn_numbers(
        &mut self,
        obs: &OriginEvidence,
        lease: Option<&Lease>,
        source: Source,
    ) {
        let sent = |id: &Digest16| lease.is_some_and(|lease| lease.sent.contains(id));
        self.numbers.learn(&obs.numbers, source, sent);
    }

    /// Whether this login was shown the number under this name, or the name
    /// tells the kind of a record that it was shown.
    fn explained(&self, sent: &Sent, now: u64) -> bool {
        let number = self.numbers.get(sent, now);
        number.is_some_and(|number| !number.doubted)
            || self.numbers.was_shown(sent, now)
            || sent.target.kind.is_some() && self.shows(sent.target, now)
    }

    /// What the login had not seen is new to it. A number that it was shown
    /// under the same name is not.
    pub(super) fn known_numbers(&self, req: &RequestEvidence<'_>) -> HashSet<Target> {
        let sent = req.fields.numbers.iter();
        sent.filter(|sent| self.explained(sent, req.now))
            .flat_map(|sent| {
                let plain = Target {
                    id: sent.plain,
                    ..sent.target
                };
                [sent.target, plain]
            })
            .collect()
    }

    /// Fields such as `inpNo` and `zyh` select records, but hold no `id`.
    pub(super) fn resolve_numbers(&self, req: &mut RequestEvidence<'_>) {
        let now = req.now;
        let collection = req.fields.collection;
        let reads = matches!(req.input.action.as_str(), "view" | "list" | "entry");
        // `PUT /patients/discharge` is not sure to be an edit.
        let sure = req.deed.is_none();
        if req.input.action == "create" && sure {
            // A new record brings its own number.
            return;
        }
        let sent = req.fields.numbers.clone();
        for own in sent.iter().filter(|sent| sent.named) {
            if !req.targets.contains(&own.target) || self.knows(own.target) {
                continue;
            }
            if let Some(row) = self.numbered(own, &req.fields, &[], now) {
                req.fields.requalify(own.target, row);
                req.targets.retain(|target| *target != row);
                for target in &mut req.targets {
                    if *target == own.target {
                        *target = row;
                    }
                }
            } else if self.numbers.get(own, now).is_some_and(|n| n.doubted) {
                // The origin showed it, if only because somebody had written it.
                req.fields.unsure.push(own.target);
            }
        }
        let operated = req.targets.iter().any(|target| {
            target.kind.is_none() || target.kind == collection || req.fields.in_path(*target)
        });
        let calls = req.fields.calls(&req.targets);
        // If the request does not say what it works on, its records do.
        let plain = req.targets.iter().filter(|target| target.kind.is_none());
        let shown: Vec<_> = (plain.filter_map(|target| self.objects.get(&target.id)))
            .flat_map(|rows| rows.iter().filter_map(|row| row.kind))
            .collect();
        let mut vague = req.fields.open.obscure;
        let mut unknown = req.fields.open.obscure;
        let mut found = Vec::new();
        for sent in sent.iter().filter(|sent| !sent.named) {
            if sent.action == Some(Action::Create) {
                continue;
            }
            // A GraphQL document can hold several operations, and the record of
            // one explains nothing that another one does.
            let apart = !sent.calls.is_empty();
            let operated = if apart {
                sent.calls.iter().any(|call| calls.contains(call))
            } else {
                operated
            };
            // `{"id": 7001, "zyh": "ZY0901"}` names a row twice, and the
            // application may go by either. Only a form that edits the row
            // gives it a new number.
            let edits =
                sent.action == Some(Action::Edit) || !apart && sure && req.input.action == "edit";
            let twice = operated && !reads && !edits;
            if self.explained(sent, now) {
                let row = || self.numbered(sent, &req.fields, &shown, now);
                if !reads && !operated && (sent.counted || sent.target.kind.is_some()) {
                    found.push((sent.target, row().unwrap_or(sent.target)));
                } else if twice
                    && sent.own
                    && let Some(row) = row()
                {
                    found.push((sent.target, row));
                }
            } else if sent.counted
                && (reads || !operated || twice && sent.own)
                && !self.numbers.values.contains(&short(sent.target.id))
                && !self.objects.contains_key(&sent.target.id)
            {
                req.fields.unsure.push(sent.target);
                found.push((sent.target, sent.target));
            } else {
                vague |= sent.does.narrows && sent.does.reads;
                unknown |= sent.does.selects;
            }
        }
        for (read, target) in found {
            let at = sent.iter().find(|sent| sent.target == read);
            let same = |own: &Target| {
                own.id == target.id && (own.kind.is_none() || own.kind == target.kind)
            };
            if target != read {
                // `orderNo` looked like an object, and is the number of a row.
                req.targets.retain(|own| *own != read);
            }
            if let Some(at) = at.filter(|_| !req.targets.iter().any(same)) {
                req.name_target(read, &at.at);
                req.fields.requalify(read, target);
                req.targets.push(target);
            }
        }
        if req.targets.is_empty() {
            if !reads
                && unknown
                && let Some(report) = &mut req.report
            {
                // No button of the page says whether this login was shown it.
                report.button = None;
            }
            if req.input.action == "view" && req.fields.open.listable && !vague {
                req.input.action = "list".into();
            }
        } else if matches!(req.input.action.as_str(), "list" | "entry") {
            req.input.action = "view".into();
        }
    }

    /// The only row that has the number, if the site numbers such rows by this
    /// column. `shown` are the kinds that count if the request names none.
    fn numbered(
        &self,
        sent: &Sent,
        fields: &Submitted,
        shown: &[Digest16],
        now: u64,
    ) -> Option<Target> {
        let number = self.numbers.get(sent, now)?;
        if !sent.own || number.doubted || number.many || fields.bare.contains(&sent.target) {
            return None;
        }
        let named = sent.target.kind.as_slice();
        let kinds = [&sent.kinds, named, shown];
        let kinds = kinds.into_iter().find(|kinds| !kinds.is_empty())?;
        let mut rows =
            (number.rows.iter()).filter(|row| row.kind.is_some_and(|kind| kinds.contains(&kind)));
        let row = rows.next()?;
        rows.next().is_none().then_some(*row)
    }

    /// The same field of a record showed this number to the login.
    pub(super) fn number_right(
        &self,
        target: Target,
        fields: &Submitted,
        now: u64,
    ) -> Option<Right> {
        let mut right: Option<Right> = None;
        for sent in fields.called(target)? {
            let number = self.numbers.get(sent, now).filter(|n| !n.doubted)?;
            let since = right.map_or(0, |right| right.interval).max(number.since);
            right = Some(Right {
                source: number.source,
                interval: since,
                permission: None,
                ui: None,
                place: None,
            });
        }
        right
    }

    /// Whether the origin gave this number to the row with this id.
    pub(super) fn has_number(&self, row: Digest16, sent: &Sent, now: u64) -> bool {
        let number = self.numbers.get(sent, now).filter(|n| !n.doubted);
        number.is_some_and(|number| number.rows.iter().any(|own| own.id == row))
    }

    /// Whether this row has every number by which the request calls the target.
    pub(super) fn row_has(
        &self,
        row: impl Fn(&Target) -> bool,
        target: Target,
        fields: &Submitted,
        now: u64,
    ) -> bool {
        fields.called(target).is_some_and(|mut called| {
            called.all(|sent| {
                let number = self.numbers.get(sent, now).filter(|n| !n.doubted);
                number.is_some_and(|number| number.rows.iter().any(&row))
            })
        })
    }
}
