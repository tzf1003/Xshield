//! Short-lived, single-use proofs for anonymous follow-up requests.
use super::{
    ActionMode, ContextKey, DecisionRecord, Digest16, JevPort, Judge, Outcome, RequestFacts,
    SiteSpec, StateValue, Trace, TraceAction, VISITOR_SECONDS, Visitor, request_number,
    request_text,
};
use crate::actions::{Members, fields_match};
use serde_json::value::RawValue;
use xshield_core::context::trace::TraceFlow;
use xshield_core::context::{ActionRule, Continuation, TraceSource};

const MAX: usize = 4;
const CHOICE_MS: u64 = 300_000;
const CREATION_MS: u64 = 30_000;

#[derive(Default, Debug)]
pub(crate) struct Flows {
    lists: Vec<List>,
    roots: Vec<Root>,
    pub(super) shadow: bool,
}

#[derive(Debug)]
struct List {
    page: u128,
    authority: Digest16,
    rule: Digest16,
    source: u128,
    at: u64,
    values: Vec<Digest16>,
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
        let value = id(key, row.get().as_bytes(), leaf, "flow-selection-u64")?;
        if ids.contains(&value) {
            return None;
        }
        ids.push(value);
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
            let selected = id(key, request.body, &selection.chosen, "flow-selection-u64");
            let Some(list) = self.lists.iter().rev().find(|list| {
                list.rule == rule
                    && list.page == page
                    && list.authority == authority
                    && now.saturating_sub(list.at) < CHOICE_MS
            }) else {
                "list_missing".clone_into(&mut flow.reason);
                return;
            };
            flow.list = request_text(list.source);
            expires = expires.min(list.at.saturating_add(CHOICE_MS));
            let Some(value) = selected.filter(|v| list.values.contains(v)) else {
                "choice_missing".clone_into(&mut flow.reason);
                return;
            };
            Some((list.source, value))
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
        let source = request_number(&record.request_id);
        let handle = self.site(site.name());
        for (parent, next) in config
            .rules
            .iter()
            .filter_map(|r| Some((r, r.continuation.as_ref()?)))
        {
            let rule = self.key.mac("flow-rule", next.key.as_bytes());
            if record.method == "GET"
                && let Some(selection) = next.selection.as_ref().filter(|s| s.list == record.path)
            {
                if let Some(values) = choices(&self.key, body, &selection.items)
                    && let Some(session) = handle.lock().store.existing(visitor.id, now)
                    && let Some(page) = session.pages.select_page(
                        authority,
                        self.key.mac("action-entry", parent.from.entry.as_bytes()),
                        now,
                    )
                {
                    bounded_push(
                        &mut session.flows.lists,
                        List {
                            authority,
                            page,
                            rule,
                            source,
                            at: now,
                            values,
                        },
                        |list| list.rule,
                    );
                }
            } else if let Some(flow) = record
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
    use super::{MAX, bounded_push};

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
}
