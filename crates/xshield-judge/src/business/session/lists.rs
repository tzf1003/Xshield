//! The long part of long lists, such as a dictionary of 8,000 drugs. Every
//! login loads the same one, so the numbers are kept once for all of them. A
//! number becomes an ordinary object as soon as a request names it.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use super::{Evidence, Scope, Source};
use crate::business::origin::{Named, Row};
use crate::business::place::Place;
use crate::business::{Actions, Digest16, RequestEvidence, Target};

/// Rows of one response that are kept as objects of their own.
pub(super) const ROWS: usize = 1_000;
/// Lists of one login.
const LISTS: usize = 16;

/// The numbers of one list, sorted. Eight bytes of a keyed digest tell even
/// the rows of very long lists apart.
type Ids = Arc<[u64]>;

static SHARED: Mutex<Option<HashMap<Digest16, Weak<[u64]>>>> = Mutex::new(None);

#[derive(Debug)]
struct List {
    kind: Option<Digest16>,
    scope: Option<Scope>,
    place: Option<Place>,
    source: Source,
    ids: Ids,
}

#[derive(Debug, Default)]
pub(super) struct Lists(Vec<List>);

/// Rows of one response that say nothing but their number, by kind and place.
#[derive(Default)]
pub(super) struct Collected(Vec<Part>);

struct Part {
    kind: Option<Digest16>,
    scope: Option<Scope>,
    place: Option<Place>,
    ids: Vec<u64>,
}

impl Collected {
    /// Whether the row needs no object of its own.
    pub(super) fn take(&mut self, row: &Row, scope: Option<Scope>, source: Source) -> bool {
        let plain = source.position >= ROWS
            && !source.mixed
            && !source.prefetch
            && row.named == Named::Row
            && row.plain()
            && row.places.len() <= 1;
        if !plain {
            return false;
        }
        let (kind, place) = (row.target.kind, row.places.first().copied());
        let index = self
            .0
            .iter()
            .position(|part| (part.kind, part.place) == (kind, place))
            .or_else(|| {
                (self.0.len() < LISTS).then(|| {
                    self.0.push(Part {
                        kind,
                        scope,
                        place,
                        ids: Vec::new(),
                    });
                    self.0.len() - 1
                })
            });
        let Some(part) = index.and_then(|index| self.0.get_mut(index)) else {
            return false;
        };
        part.ids.push(short(row.target.id));
        true
    }
}

impl Lists {
    fn find(&self, target: Target) -> impl Iterator<Item = &List> {
        let id = short(target.id);
        self.0.iter().filter(move |list| {
            let kind = |hint| {
                list.kind.is_none_or(|kind| kind == hint)
                    || list.scope.is_some_and(|scope| scope.matches(hint))
            };
            target.kind.is_none_or(kind) && list.ids.binary_search(&id).is_ok()
        })
    }

    pub(super) fn contains(&self, target: Target) -> bool {
        self.find(target).next().is_some()
    }

    /// Returns whether an older list had to go.
    pub(super) fn add(&mut self, found: Collected, source: Source) -> bool {
        let mut dropped = false;
        for part in found.0 {
            let Part {
                kind,
                scope,
                place,
                mut ids,
            } = part;
            ids.sort_unstable();
            ids.dedup();
            let ids = shared(ids);
            // The same list again only lives longer.
            self.0.retain(|old| {
                old.source.expires > source.acquired
                    && !((old.kind, old.place) == (kind, place) && old.ids == ids)
            });
            if self.0.len() >= LISTS {
                self.0.remove(0);
                dropped = true;
            }
            self.0.push(List {
                kind,
                scope,
                place,
                source,
                ids,
            });
        }
        dropped
    }
}

impl Evidence {
    /// Keep what a request names as an ordinary object.
    pub(in crate::business) fn unpack(&mut self, req: &RequestEvidence<'_>) {
        if self.lists.0.is_empty() {
            return;
        }
        for target in req.targets.iter().chain(&req.hints) {
            let found: Vec<_> = (self.lists.find(*target))
                .map(|list| (list.kind, list.scope, list.place, list.source))
                .collect();
            for (kind, scope, place, source) in found {
                let target = Target { kind, ..*target };
                let known = self.objects.get(&target.id).is_some_and(|rows| {
                    rows.iter()
                        .any(|row| row.kind == kind && row.latest.request >= source.request)
                });
                if known {
                    continue;
                }
                let row = Row {
                    target,
                    actions: Actions::new(),
                    revoked: false,
                    write_fields: None,
                    position: source.position,
                    options: None,
                    echoed: false,
                    places: place.into_iter().collect(),
                    named: Named::Row,
                    links: Vec::new(),
                };
                // The floor only keeps out responses that may be forgotten.
                let floor = std::mem::take(&mut self.object_floor);
                self.store(target, scope, &row, source, false);
                self.object_floor = self.object_floor.max(floor);
            }
        }
    }
}

pub(super) fn short(id: Digest16) -> u64 {
    let (first, _) = id.split_at(8);
    first
        .iter()
        .fold(0, |sum, byte| sum << 8 | u64::from(*byte))
}

/// The one copy of these numbers.
fn shared(ids: Vec<u64>) -> Ids {
    use sha2::{Digest as _, Sha256};
    let mut hash = Sha256::new();
    for id in &ids {
        hash.update(id.to_be_bytes());
    }
    let mut key = Digest16::default();
    key.iter_mut()
        .zip(hash.finalize())
        .for_each(|(to, from)| *to = from);
    let mut all = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    let all = all.get_or_insert_default();
    if let Some(known) = all.get(&key).and_then(Weak::upgrade) {
        return known;
    }
    all.retain(|_, list| list.strong_count() > 0);
    let ids: Ids = ids.into();
    all.insert(key, Arc::downgrade(&ids));
    ids
}
