//! A server-side permission snapshot is independent of the loose history of
//! values the model can see. Only an explicitly configured source can grant
//! access. Every refresh replaces the whole set for that source.
use std::collections::{HashMap, HashSet};

use xshield_core::context::authorization::{FlowStep, Rule, matches_key};
use xshield_core::context::config::is_plain_path;
use xshield_core::context::trace::TraceAuthorization;
use xshield_core::context::{IdentityRole, Resolved, SiteSpec, Trace};

use super::{
    ContextKey, DecisionPath, DecisionRecord, Digest16, JevPort, Judge, Observation, ResponseValue,
    SessionContext, Turn, Verdict, request_number, route_template,
};
use crate::values::{RESPONSE_VALUES_MAX, is_json_media};

const RIGHTS_MS: u64 = 300_000;
const PENDING_MS: u64 = 60_000;
const IN_FLIGHT: usize = 64;
const MAX_FLOWS: usize = 16;

#[derive(Debug)]
struct Snapshot {
    ids: HashSet<Digest16>,
    expires: u64,
    generation: u128,
}

#[derive(Debug)]
struct Flow {
    state: String,
    binding: Option<Digest16>,
    expires: u64,
}

#[derive(Debug)]
struct Reservation {
    expires: u64,
    sources: Vec<(String, u128)>,
    step: Option<FlowStep>,
    binding: Option<Digest16>,
}

/// Allocated only for sites that use the new policy. Limits apply across all
/// rules of one session, including simultaneous requests waiting on a model.
#[derive(Debug, Default)]
pub(crate) struct Permissions {
    policy: Vec<u8>,
    grants: HashMap<String, Snapshot>,
    flows: HashMap<String, Flow>,
    pending: HashMap<u128, Reservation>,
    latest: HashMap<String, u128>,
    latest_identity: [u128; 3],
}

fn index(role: IdentityRole) -> usize {
    match role {
        IdentityRole::User => 0,
        IdentityRole::Org => 1,
        IdentityRole::Role => 2,
    }
}

fn identities(site: &SiteSpec, method: &str, path: &str) -> Vec<IdentityRole> {
    if site.objects().slots().is_empty() {
        return Vec::new();
    }
    site.authorization_identities(&format!("{method} {}", route_template(path)))
        .to_vec()
}

/// Only a response used for authorization needs the stricter echo filter.
pub(super) fn protected_source(turn: &Turn<'_>) -> bool {
    let method = turn.request.method;
    let path = turn.resolved.logical_path();
    turn.spec.authorization().is_some()
        && (!turn.spec.authorization_sources(method, path).is_empty()
            || rule(turn).is_some_and(|r| r.flow.as_ref().is_some_and(|s| s.capture.is_some()))
            || !identities(turn.spec, method, path).is_empty())
}

impl Permissions {
    pub(super) fn finish_failed(&mut self, request_id: &str) {
        self.pending.remove(&request_number(request_id));
    }

    fn prune(&mut self, now: u64) {
        self.pending.retain(|_, held| held.expires > now);
        self.flows.retain(|_, f| f.expires > now);
        self.grants.retain(|_, s| s.expires > now);
    }

    fn valid(&self, id: u128, now: u64) -> bool {
        self.pending.get(&id).is_some_and(|held| {
            held.expires > now
                && held.sources.iter().all(|(slot, generation)| {
                    self.grants
                        .get(slot)
                        .is_some_and(|s| s.expires > now && *generation == s.generation)
                })
        })
    }
}

pub(super) fn rule<'a>(turn: &'a Turn<'_>) -> Option<&'a Rule> {
    matching_rule(turn.spec, turn.request.method, turn.resolved)
}

pub(super) fn matching_rule<'a>(
    site: &'a SiteSpec,
    method: &str,
    resolved: &Resolved,
) -> Option<&'a Rule> {
    site.authorization()?.find(method, resolved.entry_path()?)
}

fn deny(trace: &mut Trace, why: &str) -> Verdict {
    let result = trace
        .authorization
        .get_or_insert_with(TraceAuthorization::default);
    why.clone_into(&mut result.reason);
    result.high_risk |= result.rule.is_none();
    Verdict::Unsafe(DecisionPath::AuthorizationDenied)
}

fn json(kind: Option<&str>) -> bool {
    kind.and_then(|value| value.split(';').next())
        .is_some_and(|mime| is_json_media(&mime.trim().to_ascii_lowercase()))
}

/// Marks in file names that no server turns into a separator. A wide `？`, `．`
/// or `；` becomes one where the server normalises its paths.
const PUNCTUATION: &str = "（）【】《》〈〉「」『』、，。！“”‘’—–·";

/// Whether every server reads the path alike. A browser escapes the letters of
/// other scripts, spaces and brackets, as in `/uploads/%E5%BC%A0(1).pdf`. Any
/// other escape could hide a separator or a second spelling.
fn unambiguous(path: &str) -> bool {
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/-._~,%()@!+'".contains(&b))
    {
        return false;
    }
    let escapes = path.split('%').skip(1).all(|rest| {
        let byte = rest
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        byte.is_some_and(|byte| b" ()[]@!+'".contains(&byte) || !byte.is_ascii())
    });
    escapes
        && crate::values::percent_decode(path, false)
            .chars()
            .all(|c| c.is_ascii() || c.is_alphanumeric() || PUNCTUATION.contains(c))
}

/// Validate bounded input outside the site lock, before anonymous fast paths.
pub(super) fn preflight(turn: &Turn<'_>, trace: &mut Trace) -> Option<Verdict> {
    if !turn.spec.strict_entries() {
        return None;
    }
    let path = turn.resolved.logical_path();
    let request = turn.request;
    let policy = rule(turn);
    if let Some(rule) = policy {
        trace.authorization = Some(TraceAuthorization {
            rule: Some(rule.key.clone()),
            action: Some(rule.action.clone()),
            flow: rule.flow.as_ref().map(|step| step.name.clone()),
            high_risk: rule.high_risk(),
            ..TraceAuthorization::default()
        });
    }
    if turn.resolved.is_unknown()
        || !is_plain_path(path)
        || path.len() > xshield_core::context::trace::TRACE_PATH_BYTES_MAX
        || !unambiguous(path)
    {
        return Some(deny(trace, "path_ambiguous"));
    }
    if !request.method_overrides.is_empty()
        || turn.extracted.method_field_unread
        || !form_method(turn)
    {
        return Some(deny(trace, "method_conflict"));
    }
    if turn.function.as_ref().is_some_and(|view| view.attempt) {
        trace.function = turn.function.as_ref().and_then(super::FunctionView::trace);
        return Some(deny(trace, "role_denied"));
    }
    let Some(rule) = policy else {
        if !turn.entry
            && turn.spec.authorization().is_some_and(|p| {
                p.rules.iter().any(|r| {
                    r.key
                        .split_once(' ')
                        .is_some_and(|(method, _)| matches_key(&r.key, method, path))
                })
            })
        {
            return Some(deny(trace, "method_denied"));
        }
        return None;
    };
    if turn.session_id.is_none() {
        let _ = deny(trace, "user_missing");
        return Some(Verdict::Unsafe(DecisionPath::NoSession));
    }
    if turn.extracted.truncated || request.body_over_limit {
        return Some(deny(trace, "incomplete"));
    }
    if !rule.write_fields.is_empty()
        && (!json(request.content_type) || !rule.write_allowed(request.body))
    {
        return Some(deny(trace, "write_field_denied"));
    }
    let mut required = [
        rule.object.as_deref(),
        rule.tenant.as_deref(),
        rule.flow.as_ref().and_then(|s| s.bind.as_deref()),
    ]
    .into_iter()
    .flatten()
    .filter_map(|at| at.strip_prefix("body"))
    .peekable();
    if required.peek().is_some() {
        if !json(request.content_type) || !Rule::valid_document(request.body) {
            return Some(deny(trace, "incomplete"));
        }
        let Ok(document) = serde_json::from_slice::<serde_json::Value>(request.body) else {
            return Some(deny(trace, "incomplete"));
        };
        if !required.all(|path| complete(&document, path)) {
            return Some(deny(trace, "incomplete"));
        }
    }
    None
}

/// An explicit grant covers only its exact scalar. Other inputs, unplaced
/// fields, higher-tier restrictions and syntax-bearing values still go to the model.
pub(super) fn verified(rule: Option<&Rule>, at: &str, value: &str) -> bool {
    let Some(rule) = rule else {
        return false;
    };
    let position = rule.object.as_deref() == Some(at)
        || rule.tenant.as_deref() == Some(at)
        || rule
            .flow
            .as_ref()
            .is_some_and(|step| !step.from.is_empty() && step.bind.as_deref() == Some(at));
    position
        && !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// A flat list of scalars alone cannot prove that every member had an id.
// Walk the configured path, requiring a value at every array element.
fn complete(node: &serde_json::Value, path: &str) -> bool {
    if path.is_empty() {
        return node.is_u64()
            || node
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 128);
    }
    if let Some(rest) = path.strip_prefix("[]") {
        return node
            .as_array()
            .is_some_and(|items| !items.is_empty() && items.iter().all(|v| complete(v, rest)));
    }
    let path = path.strip_prefix('.').unwrap_or(path);
    let index = path.find(['.', '[']).unwrap_or(path.len());
    let (name, rest) = path.split_at(index);
    !name.is_empty() && node.get(name).is_some_and(|v| complete(v, rest))
}

fn at<'a>(turn: &'a Turn<'_>, position: &'a str) -> impl Iterator<Item = (&'a str, Digest16)> {
    turn.extracted
        .values
        .iter()
        .zip(turn.prepared_values)
        .filter(move |(value, _)| value.at == position)
        .map(|(value, p)| (value.value.as_str(), p.digest))
}

fn single<'a>(turn: &'a Turn<'_>, position: &'a str) -> Option<(&'a str, Digest16)> {
    let mut values = at(turn, position);
    let first = values.next()?;
    (!first.0.is_empty() && values.next().is_none()).then_some(first)
}

fn check_objects(
    turn: &Turn<'_>,
    rule: &Rule,
    rights: &Permissions,
    lease: &mut Reservation,
) -> bool {
    let Some(position) = rule.object.as_deref() else {
        return true;
    };
    let mut any = false;
    for (text, value) in at(turn, position) {
        if text.is_empty() || any && !position.contains("[]") {
            return false;
        }
        let Some((slot, generation)) = rule.sources.iter().find_map(|slot| {
            rights
                .grants
                .get(slot)
                .filter(|s| s.ids.contains(&value))
                .map(|s| (slot, s.generation))
        }) else {
            return false;
        };
        if !lease.sources.iter().any(|(held, _)| held == slot) {
            lease.sources.push((slot.clone(), generation));
        }
        any = true;
    }
    any
}

fn take_step(
    turn: &Turn<'_>,
    rights: &mut Permissions,
    lease: &mut Reservation,
) -> Result<(), &'static str> {
    let Some(step) = &lease.step else {
        return Ok(());
    };
    if rights
        .pending
        .values()
        .any(|other| other.step.as_ref().is_some_and(|s| s.name == step.name))
    {
        return Err("flow_busy");
    }
    let binding = step
        .bind
        .as_ref()
        .map(|at| single(turn, at).map(|v| v.1).ok_or("flow_binding"))
        .transpose()?;
    if step.from.is_empty() {
        if !rights.flows.contains_key(&step.name) && rights.flows.len() >= MAX_FLOWS {
            return Err("capacity");
        }
        lease.binding = binding;
    } else {
        let flow = rights
            .flows
            .get(&step.name)
            .filter(|s| step.from.contains(&s.state))
            .ok_or("flow_missing")?;
        if step.bind.is_some() && binding != flow.binding {
            return Err("flow_binding");
        }
        lease.binding = flow.binding;
        lease.expires = lease.expires.min(flow.expires);
    }
    // A failed or interrupted dispatch consumes this step. Only its matching
    // successful response may publish the next one.
    rights.flows.remove(&step.name);
    Ok(())
}

/// The lock covering the session protects checks and the one-time reservation.
pub(super) fn reserve(
    key: &ContextKey,
    turn: &Turn<'_>,
    active: Option<Digest16>,
    session: &mut SessionContext,
    trace: &mut Trace,
) -> Result<(), Verdict> {
    if turn.spec.authorization().is_none() {
        return Ok(());
    }
    let policy = rule(turn);
    if active.is_none() {
        return if policy.is_some() {
            Err(deny(trace, "user_missing"))
        } else {
            Ok(())
        };
    }
    let request = turn.request;
    let slots = turn
        .spec
        .authorization_sources(request.method, turn.resolved.logical_path());
    let identity = identities(turn.spec, request.method, turn.resolved.logical_path());
    if policy.is_none() && slots.is_empty() && identity.is_empty() {
        return Ok(());
    }
    if (policy.is_some() || identity.is_empty())
        && turn.spec.objects().declares_user_identity()
        && session.identity().user_digest().is_none()
    {
        return Err(deny(trace, "user_missing"));
    }
    if let Some(rule) = policy {
        if rule
            .role
            .as_deref()
            .is_some_and(|role| session.role() != Some(role))
        {
            return Err(deny(trace, "role_denied"));
        }
        if let Some(position) = &rule.tenant {
            let org = single(turn, position).map(|v| key.mac("identity.org", v.0.as_bytes()));
            if org.is_none() || org != session.identity().org_digest() {
                return Err(deny(trace, "tenant_denied"));
            }
        }
    }
    let rights = session.permissions.get_or_insert_with(|| {
        Box::new(Permissions {
            policy: turn.spec.policy_digest().to_vec(),
            ..Permissions::default()
        })
    });
    if rights.policy != turn.spec.policy_digest() {
        return Err(deny(trace, "revoked"));
    }
    let id = request_number(request.request_id);
    rights.prune(request.now_ms);
    if id == 0 || rights.pending.contains_key(&id) || rights.pending.len() >= IN_FLIGHT {
        return Err(deny(trace, "capacity"));
    }
    let mut lease = Reservation {
        expires: request.now_ms.saturating_add(PENDING_MS),
        sources: Vec::new(),
        step: policy.and_then(|r| r.flow.clone()),
        binding: None,
    };
    if let Some(rule) = policy {
        if !check_objects(turn, rule, rights, &mut lease) {
            return Err(deny(trace, "object_denied"));
        }
        if let Err(why) = take_step(turn, rights, &mut lease) {
            return Err(deny(trace, why));
        }
        if let Some(result) = &mut trace.authorization {
            result.source = lease.sources.first().map(|(slot, _)| slot.clone());
            result.reason = "matched".into();
        }
    }
    for slot in slots {
        rights.latest.insert(slot.to_owned(), id);
    }
    for role in identity {
        rights.latest_identity[index(role)] = id;
    }
    rights.pending.insert(id, lease);
    Ok(())
}

pub(super) fn cancel(turn: &Turn<'_>) {
    if turn.spec.authorization().is_some()
        && let Some(session) = turn.session_id
        && let Some(ctx) = turn.site.lock().store.existing(session, turn.current_ms())
        && let Some(permissions) = &mut ctx.permissions
    {
        permissions
            .pending
            .remove(&request_number(turn.request.request_id));
    }
}

pub(super) fn resolve(trace: &mut Trace, verdict: Verdict, partial: bool) -> Verdict {
    if trace.authorization.as_ref().is_some_and(|a| a.high_risk) {
        if matches!(verdict, Verdict::Unjudged(_) | Verdict::WouldRefuse) {
            return deny(trace, "model_unavailable");
        }
        if partial && matches!(verdict, Verdict::Safe(_)) {
            return deny(trace, "incomplete");
        }
    }
    verdict
}

/// Full, echo-filtered replacements are prepared before locking the session.
#[derive(Default)]
pub(super) struct Updates {
    pub(super) identity: Vec<IdentityRole>,
    snapshots: HashMap<String, HashSet<Digest16>>,
    captured: Option<Digest16>,
}

impl Updates {
    /// Reject obsolete identity observations before B1 can switch the session
    /// or the response can contribute a credential alias or a grant.
    pub(super) fn current(&self, session: &SessionContext, id: u128, now: u64) -> bool {
        self.identity.is_empty()
            || session.permissions.as_ref().is_some_and(|rights| {
                rights.valid(id, now)
                    && self
                        .identity
                        .iter()
                        .all(|&role| rights.latest_identity[index(role)] == id)
            })
    }

    pub(super) fn prepare(
        site: &SiteSpec,
        obs: &Observation<'_>,
        route: &Resolved,
        values: &[ResponseValue],
        digests: &[Digest16],
    ) -> Self {
        let mut next = Self::default();
        let Some(policy) = site.authorization() else {
            return next;
        };
        let path = route.logical_path();
        next.identity = identities(site, obs.method, path);
        let capture = policy
            .find(obs.method, path)
            .and_then(|rule| rule.flow.as_ref()?.capture.as_deref());
        let slots = site.authorization_sources(obs.method, path);
        if capture.is_none() && slots.is_empty() {
            return next;
        }
        let usable = obs.status != 206
            && obs.unread.is_none()
            && json(obs.content_type)
            && values.len() < RESPONSE_VALUES_MAX
            && Rule::valid_document(obs.body);
        let fields = |at: &str| {
            values
                .iter()
                .zip(digests)
                .filter(|(v, _)| v.at == at && !v.value.is_empty())
                .map(|(_, &digest)| digest)
                .collect::<Vec<_>>()
        };
        if usable
            && let Some(field) = capture
            && let [digest] = fields(field).as_slice()
        {
            next.captured = Some(*digest);
        }
        for slot in slots {
            if let Some((_, at)) = slot.rsplit_once(' ') {
                let ids = if usable {
                    fields(at).into_iter().collect()
                } else {
                    HashSet::new()
                };
                next.snapshots.insert(slot.to_owned(), ids);
            }
        }
        next
    }

    pub(super) fn publish(
        &self,
        session: &mut SessionContext,
        site: &SiteSpec,
        obs: &Observation<'_>,
        changed: bool,
        known: bool,
    ) {
        if site.authorization().is_none() {
            return;
        }
        let now = obs.now_ms;
        let id = request_number(obs.request_id);
        if !known {
            session.permissions = None;
        }
        let rights = session.permissions.get_or_insert_with(|| {
            Box::new(Permissions {
                policy: site.policy_digest().to_vec(),
                ..Permissions::default()
            })
        });
        if rights.policy != site.policy_digest() {
            return;
        }
        let valid = rights.valid(id, now);
        let lease = rights.pending.remove(&id);
        if changed {
            // A validated identity refresh can itself contain the new subject's
            // snapshot. Discard every prior grant, step and pending request,
            // keeping only the ordering evidence for this response's sources.
            rights.grants.clear();
            rights.flows.clear();
            rights.pending.clear();
            rights.latest.retain(|_, seen| *seen == id);
            rights.latest_identity = [0; 3];
        }
        if !(200..300).contains(&obs.status) || obs.status == 206 || known && !valid {
            return;
        }
        if !changed
            && let Some(held) = lease
            && let Some(step) = held.step
            && !step.to.is_empty()
            && (step.capture.is_none() || self.captured.is_some())
            && rights.flows.len() < MAX_FLOWS
        {
            let binding = if step.capture.is_some() {
                self.captured
            } else {
                held.binding
            };
            rights.flows.insert(
                step.name,
                Flow {
                    state: step.to,
                    binding,
                    expires: now.saturating_add(u64::from(step.ttl_seconds) * 1000),
                },
            );
        }
        if self.snapshots.is_empty() {
            return;
        }
        let mut total: usize = rights.grants.values().map(|s| s.ids.len()).sum();
        for (slot, ids) in &self.snapshots {
            if known && rights.latest.get(slot) != Some(&id) {
                continue;
            }
            // Refreshing an unchanged, live snapshot preserves existing dispatch
            // reservations. An expired snapshot may never be revived in place.
            if let Some(old) = rights.grants.get_mut(slot)
                && old.expires > now
                && old.ids == *ids
            {
                old.expires = now.saturating_add(RIGHTS_MS);
                continue;
            }
            if let Some(old) = rights.grants.remove(slot) {
                total = total.saturating_sub(old.ids.len());
            }
            if !ids.is_empty() && total + ids.len() <= RESPONSE_VALUES_MAX {
                total += ids.len();
                rights.grants.insert(
                    slot.clone(),
                    Snapshot {
                        ids: ids.clone(),
                        expires: now.saturating_add(RIGHTS_MS),
                        generation: id,
                    },
                );
            }
        }
    }
}

impl<J: JevPort> Judge<J> {
    /// Close a pending operation whose upstream exchange stopped before learning.
    /// No transition is published. Safe to call twice on a failed exchange.
    pub fn cancel_authorization(
        &self,
        site: &SiteSpec,
        credential: Option<&str>,
        request_id: &str,
        now_ms: u64,
    ) {
        let Some(credential) = credential.filter(|_| site.authorization().is_some()) else {
            return;
        };
        let key = self.session_key(site.policy_scope(), credential);
        let entry = self.site(site.name());
        let mut guard = entry.lock();
        if let Some(owner) = guard.store.owner_of(&key, now_ms)
            && let Some(ctx) = guard.store.existing(owner, now_ms)
            && let Some(rights) = &mut ctx.permissions
        {
            rights.finish_failed(request_id);
        }
    }

    /// Verify a live dispatch reservation after connecting. Only the gateway
    /// request id is used for correlation. Stored log fields grant no rights.
    #[must_use]
    pub fn recheck_authorization(
        &self,
        site: &SiteSpec,
        record: &DecisionRecord,
        credential: Option<&str>,
        now: u64,
    ) -> bool {
        let Some(value) = credential else {
            return false;
        };
        let key = self.session_key(site.policy_scope(), value);
        let site_entry = self.site(site.name());
        let mut guard = site_entry.lock();
        guard
            .store
            .owner_of(&key, now)
            .and_then(|id| guard.store.existing(id, now))
            .and_then(|session| session.permissions.as_deref())
            .is_some_and(|rights| {
                rights.policy == site.policy_digest()
                    && rights.valid(request_number(&record.request_id), now)
            })
    }

    /// Explicitly invalidate the current owner and all its aliases.
    pub fn revoke_credential(&self, site: &SiteSpec, credential: Option<&str>, now_ms: u64) {
        self.revoke_matching(site, credential, None, now_ms);
    }

    /// Revoke only the login that sent this request, including when a
    /// protected response cannot be delivered or learned.
    pub fn revoke_response(
        &self,
        site: &SiteSpec,
        credential: Option<&str>,
        bound: Option<Digest16>,
        request_id: &str,
        now_ms: u64,
    ) {
        self.revoke_matching(site, credential, Some((bound, request_id)), now_ms);
    }

    fn revoke_matching(
        &self,
        site: &SiteSpec,
        credential: Option<&str>,
        dispatch: Option<(Option<Digest16>, &str)>,
        now_ms: u64,
    ) {
        let Some(credential) = credential else {
            return;
        };
        let key = self.session_key(site.policy_scope(), credential);
        let entry = self.site(site.name());
        let mut guard = entry.lock();
        let Some(id) = guard.store.owner_of(&key, now_ms) else {
            return;
        };
        if let Some((bound, request_id)) = dispatch
            && !Self::response_matches(
                &mut guard.store,
                site,
                Some(id),
                bound,
                request_number(request_id),
                now_ms,
            )
        {
            return;
        }
        let before = guard.store.len();
        guard.store.remove_session(&id);
        self.sync_store(before, &mut guard.store);
    }
}

/// Whether a `_method` field, if there is one, says what the request does.
/// Rails and Laravel forms send `PATCH` or `DELETE` that way. A site with
/// rules per method cannot tell which of them the origin would follow.
fn form_method(turn: &Turn<'_>) -> bool {
    let mut fields = turn
        .extracted
        .values
        .iter()
        .filter(|v| matches!(v.at.as_str(), "query._method" | "body._method"));
    let Some(field) = fields.next() else {
        return true;
    };
    let ruled = turn
        .spec
        .authorization()
        .is_some_and(|policy| !policy.rules.is_empty());
    fields.next().is_none()
        && !ruled
        && turn.request.method == "POST"
        && field.at == "body._method"
        && ["put", "patch", "delete"]
            .iter()
            .any(|method| field.value.eq_ignore_ascii_case(method))
}

#[cfg(test)]
mod tests {
    use super::unambiguous;

    #[test]
    fn only_escaped_letters_and_spaces_leave_a_path_unambiguous() {
        for path in [
            "/a-b/1,2",
            "/uploads/%E5%BC%A0%20%e4%b8%89.pdf",
            "/uploads/a(1)@2+3!.pdf",
            "/uploads/a%281%29%5B2%5D%27.pdf",
            // Wide brackets, book title marks and a comma.
            "/uploads/%EF%BC%881%EF%BC%89%E3%80%8A%E3%80%8B%EF%BC%8C.pdf",
        ] {
            assert!(unambiguous(path), "{path}");
        }
        for path in [
            "/a%2Fb",
            "/%61dmin",
            "/a%252Fb",
            "/a%",
            "/a%5",
            "/a%+5",
            "/a%00",
            // Not UTF-8, a wide slash, and a control character.
            "/a%C0%AFb",
            "/a%EF%BC%8Fb",
            "/a%C2%85",
            "/a:b",
            "/a;b",
            "/a%3Bb",
            "/a%23b",
            "/a%26b",
            "/a%2f%28b",
            // A wide question mark, full stop and semicolon.
            "/a%EF%BC%9Fb",
            "/a%EF%BC%8Eb",
            "/a%EF%BC%9Bb",
        ] {
            assert!(!unambiguous(path), "{path}");
        }
    }
}
