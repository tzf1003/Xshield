//! Short-lived, single-use proofs for anonymous follow-up requests.
use super::{
    ActionMode, ContextKey, DecisionRecord, Digest16, JevPort, Judge, Outcome, RequestFacts,
    SiteSpec, StateValue, Trace, TraceAction, VISITOR_SECONDS, Visitor, request_number,
    request_text,
};
use crate::actions::{Members, fields_match};
use serde_json::value::RawValue;
use std::sync::Arc;
use xshield_core::context::trace::TraceFlow;
use xshield_core::context::{ActionRule, Continuation, TraceSource};

const MAX: usize = 4;
const CHOICE_MS: u64 = 300_000;
const CREATION_MS: u64 = 30_000;

#[derive(Default, Debug)]
pub(crate) struct Flows {
    lists: Vec<ListBinding>,
    roots: Vec<Root>,
    pub(super) shadow: bool,
}

/// One rule's binding to a shared list record. Each rule keeps its own budget, eviction and expiry
/// while identical list payloads share one underlying allocation per visitor.
#[derive(Debug)]
struct ListBinding {
    rule: Digest16,
    list: Arc<ListRecord>,
}

#[derive(Debug)]
struct ListRecord {
    page: u128,
    authority: Digest16,
    source: u128,
    at: u64,
    values: Arc<[Digest16]>,
}

#[derive(Debug)]
struct Root {
    authority: Digest16,
    rule: Digest16,
    page: u128,
    source: u128,
    choice: Option<(u128, Digest16)>,
    expires: u64,
    created: Option<Digest16>,
    lease: Option<u128>,
    used: bool,
}

/// Appends `value`. Once its rule already holds `MAX` records, the rule's oldest record goes, so
/// each rule keeps its own budget and no other rule's records are evicted.
fn bounded_push<T, K: PartialEq>(items: &mut Vec<T>, value: T, rule_of: impl Fn(&T) -> K) {
    let rule = rule_of(&value);
    let held = items.iter().filter(|item| rule_of(item) == rule).count();
    if held >= MAX
        && let Some(oldest) = items.iter().position(|item| rule_of(item) == rule)
    {
        items.remove(oldest);
    }
    items.push(value);
}

fn field<'a>(mut body: &'a [u8], path: &str) -> Option<&'a [u8]> {
    for part in path.split('.') {
        let Members(members) = serde_json::from_slice(body).ok()?;
        body = members
            .into_iter()
            .find(|(name, _)| name == part)?
            .1
            .get()
            .as_bytes();
    }
    Some(body)
}

fn id(key: &ContextKey, body: &[u8], path: &str, purpose: &str) -> Option<Digest16> {
    let number = serde_json::from_slice::<u64>(field(body, path)?).ok()?;
    (1..=9_007_199_254_740_991)
        .contains(&number)
        .then(|| key.mac(purpose, &number.to_be_bytes()))
}

fn choices(key: &ContextKey, body: &[u8], path: &str) -> Option<Vec<Digest16>> {
    let (array, leaf) = path.split_once("[].")?;
    let rows = serde_json::from_slice::<Vec<&RawValue>>(field(body, array)?).ok()?;
    if !(1..=64).contains(&rows.len()) {
        return None;
    }
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        ids.push(id(key, row.get().as_bytes(), leaf, "flow-selection-u64")?);
    }
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    Some(ids)
}

fn clean(body: &[u8], depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match body.trim_ascii_start().first() {
        Some(b'{') => serde_json::from_slice::<Members<'_>>(body).is_ok_and(|members| {
            members.0.iter().all(|(name, raw)| {
                let lower = name.to_ascii_lowercase();
                (matches!(raw.get(), "null" | "\"\"")
                    || !["token", "session", "authorization", "authentication"]
                        .iter()
                        .any(|word| lower.contains(word)))
                    && clean(raw.get().as_bytes(), depth + 1)
            })
        }),
        Some(b'[') => serde_json::from_slice::<Vec<&RawValue>>(body).is_ok_and(|items| {
            items.len() <= 64
                && items
                    .iter()
                    .all(|item| clean(item.get().as_bytes(), depth + 1))
        }),
        _ => true,
    }
}

fn trace(next: &Continuation, stage: &str) -> TraceFlow {
    TraceFlow {
        stage: stage.into(),
        mode: next.mode,
        reason: "missing".into(),
        root: None,
        list: None,
        fields: std::iter::once(next.into.clone())
            .chain(next.selection.iter().map(|choice| choice.into.clone()))
            .collect(),
    }
}

impl Flows {
    fn prune_expired_lists(&mut self, now: u64) {
        self.lists
            .retain(|binding| now.saturating_sub(binding.list.at) < CHOICE_MS);
    }

    fn intern_list_values(&self, values: Vec<Digest16>) -> Arc<[Digest16]> {
        if let Some(existing) = self
            .lists
            .iter()
            .find(|binding| binding.list.values.as_ref() == values.as_slice())
        {
            return Arc::clone(&existing.list.values);
        }
        Arc::from(values)
    }

    fn push_list(&mut self, rule: Digest16, list: Arc<ListRecord>) {
        bounded_push(&mut self.lists, ListBinding { rule, list }, |item| {
            item.rule
        });
    }

    #[cfg(test)]
    pub(super) fn list_storage_stats(&self) -> (usize, usize, usize) {
        let mut records = std::collections::HashSet::new();
        let mut value_slices = std::collections::HashSet::new();
        for binding in &self.lists {
            records.insert(Arc::as_ptr(&binding.list) as usize);
            value_slices.insert(Arc::as_ptr(&binding.list.values).cast::<()>() as usize);
        }
        (self.lists.len(), records.len(), value_slices.len())
    }

    pub(super) fn close(&mut self, request: &str) {
        let id = request_number(request);
        self.roots.retain(|r| r.source != id);
        if let Some(root) = self.roots.iter_mut().find(|r| r.lease == Some(id)) {
            root.used = true;
        }
    }

    fn reserve(
        &mut self,
        key: &ContextKey,
        next: &Continuation,
        request: &RequestFacts<'_>,
        authority: Digest16,
        action: &mut TraceAction,
        now: u64,
    ) -> bool {
        let flow = action.flow.insert(trace(next, "successor"));
        let rule = key.mac("flow-rule", next.key.as_bytes());
        let Some(created) = id(key, request.body, &next.into, "flow-created-u64") else {
            "invalid_id".clone_into(&mut flow.reason);
            return false;
        };
        let selected = next
            .selection
            .as_ref()
            .and_then(|s| id(key, request.body, &s.into, "flow-selection-u64"));
        let mut candidates = self
            .roots
            .iter_mut()
            .filter(|root| root.authority == authority && root.rule == rule);
        let mut found = None;
        for root in &mut candidates {
            if root.created.is_none() {
                continue;
            }
            if root.created != Some(created) || root.choice.map(|(_, digest)| digest) != selected {
                "different_object".clone_into(&mut flow.reason);
                continue;
            }
            if root.expires <= now {
                "expired".clone_into(&mut flow.reason);
                continue;
            }
            if found.is_some() {
                "ambiguous".clone_into(&mut flow.reason);
                return false;
            }
            found = Some(root);
        }
        let Some(root) = found else { return false };
        flow.root = request_text(root.source);
        flow.list = root.choice.and_then(|(source, _)| request_text(source));
        action.page_source = request_text(root.page);
        let reason = if root.used {
            "used"
        } else if root.lease.is_some() {
            "busy"
        } else {
            if next.mode == ActionMode::Active {
                root.lease = Some(request_number(request.request_id));
            }
            "matched"
        };
        reason.clone_into(&mut flow.reason);
        reason == "matched"
    }

    pub(super) fn check(
        &mut self,
        action: &TraceAction,
        request: &str,
        now: u64,
        commit: bool,
    ) -> bool {
        let Some(flow) = action
            .flow
            .as_ref()
            .filter(|f| f.mode == ActionMode::Active)
        else {
            return true;
        };
        let Some(source) = flow.root.as_deref().map(request_number) else {
            return false;
        };
        if flow.stage == "create" {
            let Some(root) = self.roots.iter_mut().find(|root| {
                root.source == source
                    && root.expires > now
                    && root.created.is_none()
                    && root.lease.is_none()
            }) else {
                return false;
            };
            if commit {
                root.lease = Some(source);
            }
            return true;
        }
        let Some(root) = self.roots.iter_mut().find(|r| {
            r.source == source
                && r.lease == Some(request_number(request))
                && !r.used
                && r.expires > now
        }) else {
            return false;
        };
        root.used = commit;
        true
    }

    fn begin(
        &mut self,
        key: &ContextKey,
        next: &Continuation,
        request: &RequestFacts<'_>,
        authority: Digest16,
        action: &mut TraceAction,
        now: u64,
    ) {
        let flow = action.flow.insert(trace(next, "create"));
        flow.root = Some(request.request_id.to_owned());
        let Some(page) = action.page_source.as_deref().map(request_number) else {
            return;
        };
        let rule = key.mac("flow-rule", next.key.as_bytes());
        let mut expires = now.saturating_add(CREATION_MS);
        let choice = if let Some(selection) = &next.selection {
            self.prune_expired_lists(now);
            let selected = id(key, request.body, &selection.chosen, "flow-selection-u64");
            let Some(binding) = self.lists.iter().rev().find(|binding| {
                binding.rule == rule
                    && binding.list.page == page
                    && binding.list.authority == authority
                    && now.saturating_sub(binding.list.at) < CHOICE_MS
            }) else {
                "list_missing".clone_into(&mut flow.reason);
                return;
            };
            flow.list = request_text(binding.list.source);
            expires = expires.min(binding.list.at.saturating_add(CHOICE_MS));
            let Some(value) = selected.filter(|v| binding.list.values.binary_search(v).is_ok())
            else {
                "choice_missing".clone_into(&mut flow.reason);
                return;
            };
            Some((binding.list.source, value))
        } else {
            None
        };

        bounded_push(
            &mut self.roots,
            Root {
                authority,
                rule,
                page,
                source: request_number(request.request_id),
                choice,
                created: None,
                expires,
                lease: None,
                used: false,
            },
            |root| root.rule,
        );
        "pending".clone_into(&mut flow.reason);
    }
}

pub(super) fn prepare(
    session: &mut super::SessionContext,
    key: &ContextKey,
    next: &Continuation,
    request: &RequestFacts<'_>,
    authority: Digest16,
    action: &mut TraceAction,
    now: u64,
) -> bool {
    if action.key == next.key {
        return session
            .flows
            .reserve(key, next, request, authority, action, now)
            && session.pages.restore_sources(authority, now, action);
    }
    session
        .flows
        .begin(key, next, request, authority, action, now);
    next.mode == ActionMode::Preview
        || action
            .flow
            .as_ref()
            .is_some_and(|flow| flow.reason == "pending")
}

struct PreparedLists {
    unique_values: Vec<Option<Vec<Digest16>>>,
    pending: Vec<(Digest16, Digest16, usize)>,
}

fn prepare_lists(
    key: &ContextKey,
    config: &xshield_core::context::VisitorActions,
    path: &str,
    body: &[u8],
) -> PreparedLists {
    let mut by_path: Vec<(&str, Option<usize>)> = Vec::new();
    let mut unique_values: Vec<Option<Vec<Digest16>>> = Vec::new();
    let mut entry_digests: Vec<(&str, Digest16)> = Vec::new();
    let mut pending: Vec<(Digest16, Digest16, usize)> = Vec::new();

    for (parent, next) in config
        .rules
        .iter()
        .filter_map(|r| Some((r, r.continuation.as_ref()?)))
    {
        let Some(selection) = next.selection.as_ref().filter(|s| s.list == path) else {
            continue;
        };
        let values_idx = if let Some((_, cached)) = by_path
            .iter()
            .find(|(item_path, _)| *item_path == selection.items)
        {
            *cached
        } else {
            let idx = choices(key, body, &selection.items).map(|vals| {
                if let Some(pos) = unique_values
                    .iter()
                    .position(|existing| existing.as_ref() == Some(&vals))
                {
                    pos
                } else {
                    let pos = unique_values.len();
                    unique_values.push(Some(vals));
                    pos
                }
            });
            by_path.push((selection.items.as_str(), idx));
            idx
        };
        let Some(values_idx) = values_idx else {
            continue;
        };
        let entry = if let Some((_, digest)) = entry_digests
            .iter()
            .find(|(entry_path, _)| *entry_path == parent.from.entry)
        {
            *digest
        } else {
            let digest = key.mac("action-entry", parent.from.entry.as_bytes());
            entry_digests.push((parent.from.entry.as_str(), digest));
            digest
        };
        let rule = key.mac("flow-rule", next.key.as_bytes());
        pending.push((rule, entry, values_idx));
    }

    PreparedLists {
        unique_values,
        pending,
    }
}

impl<J: JevPort> Judge<J> {
    pub(super) fn flow_trace(
        &self,
        site: &SiteSpec,
        request: &RequestFacts<'_>,
        visitor: Visitor,
        record: &mut DecisionRecord,
        now: u64,
    ) {
        let Some(config) = site.visitor_actions() else {
            return;
        };
        let Some(authority) = visitor.authority.filter(|_| visitor.eligible) else {
            return;
        };
        let handle = self.site(site.name());
        let mut state = handle.lock();
        let Some(session) = state.store.existing(visitor.id, now) else {
            return;
        };
        if let Some((rule, next)) = config.successor(request.method, request.path) {
            if next.mode != ActionMode::Preview || request.credential.is_some() {
                return;
            }
            let mut action = action(rule, config.mode, Some(next), false);
            let reason = session.pages.inspect(
                authority,
                self.key.mac("action-entry", rule.from.entry.as_bytes()),
                now,
                &mut action,
            );
            action.reason = reason.into();
            if reason == "action_matched" {
                if !fields_match(request, &next.fields) {
                    action.reason = "shape_mismatch".into();
                } else if !session.flows.reserve(
                    &self.key,
                    next,
                    request,
                    authority,
                    &mut action,
                    now,
                ) || !session.pages.restore_sources(authority, now, &mut action)
                {
                    action.reason = "flow_missing".into();
                }
            }
            record.trace.visitor = Some(visitor.label());
            record.trace.action = Some(action);
        }
    }

    /// Called only on a complete, ordered, successful JSON response at the edge.
    pub fn publish_flow(
        &self,
        site: &SiteSpec,
        visitor: Visitor,
        record: &mut DecisionRecord,
        body: &[u8],
        now: u64,
    ) {
        let Some(authority) = visitor.authority.filter(|_| visitor.eligible) else {
            return;
        };
        let Some(config) = site.visitor_actions() else {
            return;
        };
        if body.len() > 65536
            || record.outcome != Outcome::Allowed
            || record.trace.partly_judged
            || !clean(body, 0)
        {
            return;
        }
        if record.method == "GET" {
            self.publish_lists(site, visitor, authority, record, body, now);
            return;
        }
        let source = request_number(&record.request_id);
        let handle = self.site(site.name());
        for (_, next) in config
            .rules
            .iter()
            .filter_map(|r| Some((r, r.continuation.as_ref()?)))
        {
            let rule = self.key.mac("flow-rule", next.key.as_bytes());
            if let Some(flow) = record
                .trace
                .action
                .as_mut()
                .and_then(|action| action.flow.as_mut())
                .filter(|flow| flow.stage == "create" && flow.reason == "pending")
            {
                let digest = id(&self.key, body, &next.created, "flow-created-u64");
                let mut state = handle.lock();
                let Some(session) = state
                    .store
                    .existing(visitor.id, now)
                    .filter(|s| s.age_seconds(now) < VISITOR_SECONDS)
                else {
                    return;
                };
                if let Some(root) = session.flows.roots.iter_mut().find(|r| {
                    r.source == source
                        && r.authority == authority
                        && r.rule == rule
                        && r.created.is_none()
                        && (next.mode == ActionMode::Preview || r.lease == Some(source))
                        && r.expires > now
                }) && request_text(root.page).is_some_and(|page| {
                    session.pages.recheck(authority, now, &page) == "action_matched"
                }) {
                    root.created = digest;
                    root.lease = None;
                    root.expires = now.saturating_add(CREATION_MS);
                    flow.reason = if digest.is_some() {
                        "created"
                    } else {
                        "invalid_id"
                    }
                    .into();
                }
            }
        }
    }

    fn publish_lists(
        &self,
        site: &SiteSpec,
        visitor: Visitor,
        authority: Digest16,
        record: &DecisionRecord,
        body: &[u8],
        now: u64,
    ) {
        let Some(config) = site.visitor_actions() else {
            return;
        };
        let mut prepared = prepare_lists(&self.key, config, &record.path, body);
        if prepared.pending.is_empty() {
            return;
        }

        let source = request_number(&record.request_id);
        let handle = self.site(site.name());
        let mut state = handle.lock();
        let Some(session) = state.store.existing(visitor.id, now) else {
            return;
        };
        session.flows.prune_expired_lists(now);

        let mut pages_by_entry: Vec<(Digest16, Option<u128>)> = Vec::new();
        let mut interned: Vec<Option<Arc<[Digest16]>>> = vec![None; prepared.unique_values.len()];
        let mut records: Vec<(u128, usize, Arc<ListRecord>)> = Vec::new();

        for (rule, entry, values_idx) in prepared.pending {
            let page = if let Some((_, cached)) =
                pages_by_entry.iter().find(|(digest, _)| *digest == entry)
            {
                *cached
            } else {
                let found = session.pages.select_page(authority, entry, now);
                pages_by_entry.push((entry, found));
                found
            };
            let Some(page) = page else {
                continue;
            };
            let list = if let Some((_, _, existing)) = records
                .iter()
                .find(|(p, idx, _)| *p == page && *idx == values_idx)
            {
                Arc::clone(existing)
            } else {
                let Some(slot) = interned.get_mut(values_idx) else {
                    continue;
                };
                let values = if let Some(shared) = slot {
                    Arc::clone(shared)
                } else {
                    let Some(raw) = prepared
                        .unique_values
                        .get_mut(values_idx)
                        .and_then(Option::take)
                    else {
                        continue;
                    };
                    let shared = session.flows.intern_list_values(raw);
                    *slot = Some(Arc::clone(&shared));
                    shared
                };
                let created = Arc::new(ListRecord {
                    authority,
                    page,
                    source,
                    at: now,
                    values,
                });
                records.push((page, values_idx, Arc::clone(&created)));
                created
            };
            session.flows.push_list(rule, list);
        }
    }

    #[cfg(test)]
    pub(super) fn flow_list_storage_stats(
        &self,
        site: &str,
        visitor: Visitor,
        now: u64,
    ) -> Option<(usize, usize, usize)> {
        self.site(site)
            .lock()
            .store
            .existing(visitor.id, now)
            .map(|session| session.flows.list_storage_stats())
    }

    /// Preserve a diagnostic lookup while retiring the old visitor for normal requests.
    pub fn retire_for_preview(&self, site: &str, visitor: Visitor, now: u64) {
        if let Some(session) = self.site(site).lock().store.existing(visitor.id, now) {
            session.flows.shadow = true;
        }
    }
}

pub(super) fn action(
    rule: &ActionRule,
    mode: ActionMode,
    next: Option<&Continuation>,
    credential: bool,
) -> TraceAction {
    TraceAction {
        key: next.map_or(&rule.key, |child| &child.key).clone(),
        mode: next.map_or(mode, |child| child.mode),
        reason: if credential {
            "unrecognized_credential"
        } else {
            "visitor_missing"
        }
        .into(),
        page_source: None,
        script_sources: Vec::new(),
        report: None,
        flow: next.map(|child| trace(child, "successor")),
    }
}

pub(super) fn bind(
    rule: &ActionRule,
    next: &Continuation,
    values: &mut [StateValue],
    trace: &mut Trace,
) -> bool {
    let Some(flow) = trace.action.as_ref().and_then(|action| action.flow.clone()) else {
        return false;
    };
    let mut sources = vec![(&next.into, &next.created, rule.key.clone(), flow.root)];
    if let Some(selected) = &next.selection {
        sources.push((
            &selected.into,
            &selected.items,
            format!("GET {}", selected.list),
            flow.list,
        ));
    }
    for (target, field, request, request_id) in sources {
        let at = format!("body.{target}");
        let Some(value) = values
            .iter_mut()
            .find(|v| v.at == at && v.attempt.is_none())
        else {
            return false;
        };
        let Some(shown) = trace
            .values
            .iter_mut()
            .find(|v| v.at == at && v.at_len.is_none())
        else {
            return false;
        };
        value.verified = true;
        value.seen_as = vec![format!("{field} @ {request}")];
        shown.seen = true;
        shown.verified = true;
        shown.sources = vec![TraceSource {
            field: field.clone(),
            request,
            request_id,
            at_millis: None,
            slot: None,
            object: None,
            object_from: None,
            tier: None,
            reliability: None,
        }];
    }
    true
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{CHOICE_MS, Digest16, Flows, ListRecord, MAX, bounded_push};

    fn digest(byte: u8) -> Digest16 {
        [byte; 16]
    }

    fn make_record(
        flows: &Flows,
        source: u128,
        at: u64,
        mut values: Vec<Digest16>,
    ) -> Arc<ListRecord> {
        values.sort_unstable();
        Arc::new(ListRecord {
            authority: digest(1),
            page: 10,
            source,
            at,
            values: flows.intern_list_values(values),
        })
    }

    #[test]
    fn each_rule_evicts_only_its_own_oldest_record() {
        let mut items = vec![('b', 0)];
        for n in 0..=MAX {
            bounded_push(&mut items, ('a', n), |item| item.0);
        }
        assert_eq!(items.iter().filter(|item| item.0 == 'a').count(), MAX);
        assert_eq!(items.first(), Some(&('b', 0)));
        assert!(!items.contains(&('a', 0)));
        assert_eq!(items.last(), Some(&('a', MAX)));
    }

    #[test]
    fn shared_list_values_are_stored_once_across_rules_and_rounds() {
        let mut flows = Flows::default();
        let rules: Vec<Digest16> = (0u8..32).map(digest).collect();

        // Round 1: 32 rules share one response record and one underlying digest slice.
        let round1 = make_record(&flows, 1, 500, vec![digest(5), digest(6)]);
        for &rule in &rules {
            flows.push_list(rule, Arc::clone(&round1));
        }
        drop(round1);
        assert_eq!(flows.list_storage_stats(), (32, 1, 1));

        // Round 2: same IDs in reversed order produce a new response record (new source/at)
        // while reusing the exact same underlying Arc<[Digest16]> allocation.
        let round2 = make_record(&flows, 2, 1_000, vec![digest(6), digest(5)]);
        for &rule in &rules {
            flows.push_list(rule, Arc::clone(&round2));
        }
        assert!(Arc::ptr_eq(&flows.lists[0].list.values, &round2.values));
        drop(round2);
        assert_eq!(flows.list_storage_stats(), (64, 2, 1));

        // Round 3: different list content allocates a distinct underlying slice.
        let round3 = make_record(&flows, 3, 1_500, vec![digest(7), digest(8)]);
        flows.push_list(rules[0], Arc::clone(&round3));
        assert!(!Arc::ptr_eq(&flows.lists[0].list.values, &round3.values));
        drop(round3);
        assert_eq!(flows.list_storage_stats(), (65, 3, 2));
    }

    #[test]
    fn eviction_expiration_and_update_preserve_other_rules_and_reclaim_on_last_drop() {
        let mut flows = Flows::default();
        let rule_a = digest(10);
        let rule_b = digest(20);
        let capacity = u8::try_from(MAX).unwrap();

        // 1) Eviction: Rule A and Rule B share one record/slice. Evicting Rule A leaves Rule B
        //    intact; evicting Rule B drops the final reference and reclaims both allocations.
        let initial = make_record(&flows, 1, 500, vec![digest(5), digest(6)]);
        let record_probe = Arc::downgrade(&initial);
        let slice_probe = Arc::downgrade(&initial.values);
        flows.push_list(rule_a, Arc::clone(&initial));
        flows.push_list(rule_b, initial);
        assert_eq!(record_probe.strong_count(), 2);
        assert_eq!(slice_probe.strong_count(), 1);

        for step in 0..capacity {
            let next = make_record(
                &flows,
                10 + u128::from(step),
                600 + u64::from(step),
                vec![digest(30 + step)],
            );
            flows.push_list(rule_a, next);
        }
        assert_eq!(flows.lists.iter().filter(|b| b.rule == rule_a).count(), MAX);
        assert_eq!(record_probe.strong_count(), 1);
        assert!(slice_probe.upgrade().is_some());
        assert!(
            flows
                .lists
                .iter()
                .any(|b| b.rule == rule_b && b.list.source == 1)
        );

        for step in 0..capacity {
            let next = make_record(
                &flows,
                20 + u128::from(step),
                700 + u64::from(step),
                vec![digest(50 + step)],
            );
            flows.push_list(rule_b, next);
        }
        assert!(record_probe.upgrade().is_none());
        assert!(slice_probe.upgrade().is_none());

        // 2) Expiration: Rule A and Rule B share the same values slice across different
        //    timestamps. Expiring Rule A keeps Rule B and the slice alive; expiring Rule B
        //    reclaims the slice completely.
        flows.lists.clear();
        let early = make_record(&flows, 30, 500, vec![digest(70), digest(71)]);
        let early_probe = Arc::downgrade(&early);
        let shared_probe = Arc::downgrade(&early.values);
        flows.push_list(rule_a, early);

        let late = make_record(&flows, 31, 100_000, vec![digest(71), digest(70)]);
        assert!(Arc::ptr_eq(&flows.lists[0].list.values, &late.values));
        flows.push_list(rule_b, late);
        assert_eq!(shared_probe.strong_count(), 2);

        flows.prune_expired_lists(500 + CHOICE_MS);
        assert!(early_probe.upgrade().is_none());
        assert_eq!(shared_probe.strong_count(), 1);
        assert_eq!(flows.lists.len(), 1);
        assert_eq!(flows.lists[0].rule, rule_b);

        flows.prune_expired_lists(100_000 + CHOICE_MS);
        assert!(flows.lists.is_empty());
        assert!(shared_probe.upgrade().is_none());

        // 3) Update: updating Rule A with a newer list does not alter Rule B's shared reference.
        let baseline = make_record(&flows, 40, 200_000, vec![digest(80), digest(81)]);
        let baseline_values = Arc::clone(&baseline.values);
        flows.push_list(rule_a, Arc::clone(&baseline));
        flows.push_list(rule_b, baseline);

        let replacement = make_record(&flows, 41, 200_500, vec![digest(90), digest(91)]);
        flows.push_list(rule_a, replacement);

        let latest_a = flows.lists.iter().rev().find(|b| b.rule == rule_a);
        let latest_b = flows.lists.iter().rev().find(|b| b.rule == rule_b);
        assert!(latest_a.is_some_and(|b| b.list.source == 41));
        assert!(latest_b.is_some_and(|b| {
            b.list.source == 40 && Arc::ptr_eq(&b.list.values, &baseline_values)
        }));
    }
}
