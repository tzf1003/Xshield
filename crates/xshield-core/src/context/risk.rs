//! Attacker scoring, record only (docs/01 section 1.9). A refused request adds points to
//! the session it came from and to its client address. Nothing here blocks a request: the
//! score and whether a ban would have followed are written to the decision record.
//!
//! Only refusals the gateway can explain from its own evidence count as access violations.
//! Missing evidence never counts, and a ban needs at least one hard finding.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use serde::{Deserialize, Serialize};

use super::{
    business::Shown,
    log::{DecisionPath, DecisionRecord, Outcome},
    trace::{Attempt, SafetyVerdict},
};
use crate::path_template::position_template;

/// The score at which a ban would follow.
pub const RISK_THRESHOLD: u32 = 100;
const WRITE_POINTS: u32 = 20;
const READ_POINTS: u32 = 10;
const ATTACK_POINTS: u32 = 35;
/// A score halves in this long.
const HALF_LIFE_MS: u64 = 6 * 60 * 60 * 1000;
/// The same object and action count once in this long.
const OBJECT_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// Attacks on the same method and path count once in this long.
const ATTACK_WINDOW_MS: u64 = 10 * 60 * 1000;
/// A hard finding supports a ban for this long.
const HARD_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// After the gateway starts, or a release retires the sessions of a site, open pages ask
/// for objects the new context has not seen: they do not count for this long.
const GRACE_MS: u64 = 30 * 60 * 1000;
const SUBJECTS_MAX: usize = 20_000;
const SEEN_MAX: usize = 256;

/// Why a request added to a score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskKind {
    /// It named an object this login was never shown. Hard evidence.
    UnseenObject,
    /// It acted on an object the origin explicitly forbade. Hard evidence.
    Prohibited,
    /// It used an object only public responses showed where those are not accepted.
    PublicOnly,
    /// The model found an attack in its content.
    Attack,
}

/// What one request added to the scores of its session and client address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRisk {
    /// The distinct reasons this request counted for.
    pub kinds: Vec<RiskKind>,
    /// Points added by this request; 0 when everything in it was counted before.
    pub points: u32,
    /// The higher of the session score and the address score, after this request.
    pub score: u32,
    /// The score reached [`RISK_THRESHOLD`] with hard evidence: a ban would follow.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub would_ban: bool,
    /// The request's headers say a link or another site may have sent it, so nothing was
    /// added to any score. A script can send such headers too; this counts how many do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub excluded: bool,
}

/// The request headers that tell a page script from a navigation or another site.
#[derive(Debug, Clone, Copy, Default)]
pub struct Fetch<'a> {
    /// `Sec-Fetch-Site`.
    pub site: Option<&'a str>,
    /// `Sec-Fetch-Dest`.
    pub dest: Option<&'a str>,
    /// `Origin`.
    pub origin: Option<&'a str>,
    /// `Accept`.
    pub accept: Option<&'a str>,
    /// The `Host` the request named.
    pub host: &'a str,
    /// Whether the client spoke TLS to the gateway.
    pub tls: bool,
}

impl Fetch<'_> {
    /// Whether a refusal of this request may count. A link, an image or another site's form
    /// can make someone else's browser send a request, so those do not.
    fn countable(&self, method: &str, write: bool) -> bool {
        // A link or an image can only make a `GET` or `HEAD`, whatever that does.
        let get = matches!(method, "GET" | "HEAD");
        if let Some(site) = self.site {
            // A page script's `fetch` or XHR has an empty destination.
            return site == "same-origin" && (self.dest == Some("empty") || (write && !get));
        }
        if let Some(origin) = self.origin {
            let named = origin.split_once("://").map_or(origin, |(_, rest)| rest);
            if !named.eq_ignore_ascii_case(self.host) {
                return false;
            }
        }
        // Browsers send no `Sec-Fetch-*` over plain HTTP, so a read there may be a link.
        // Older browsers send none at all; their links and images ask for a page or a
        // picture.
        let navigation = get
            && self.accept.is_some_and(|accept| {
                accept.contains("text/html") || accept.trim_start().starts_with("image/")
            });
        !navigation && (write || self.tls)
    }
}

/// The group a client address is counted as: the address itself for IPv4, its `/64` for
/// IPv6, and the text as it is when it is no address.
#[must_use]
pub fn address_group(client: &str) -> Cow<'_, str> {
    match client
        .parse::<IpAddr>()
        .map(|address| address.to_canonical())
    {
        Ok(IpAddr::V4(address)) => Cow::Owned(address.to_string()),
        Ok(IpAddr::V6(address)) => {
            let [first, second, third, fourth, ..] = address.segments();
            Cow::Owned(format!("{first:x}:{second:x}:{third:x}:{fourth:x}::/64"))
        }
        Err(_) => Cow::Borrowed(client),
    }
}

#[derive(Debug)]
struct Finding {
    kind: RiskKind,
    points: u32,
    key: String,
    window_ms: u64,
}

impl Finding {
    fn hard(&self) -> bool {
        matches!(self.kind, RiskKind::UnseenObject | RiskKind::Prohibited)
    }
}

#[derive(Debug, Default)]
struct Subject {
    score: f64,
    at_ms: u64,
    hard_at_ms: Option<u64>,
    /// Finding key to the time until which it is not counted again.
    seen: HashMap<String, u64>,
}

impl Subject {
    #[allow(clippy::cast_precision_loss)] // ages are far below 2^52 milliseconds
    fn decay(&mut self, now_ms: u64) {
        let age = now_ms.saturating_sub(self.at_ms);
        self.score *= 0.5_f64.powf(age as f64 / HALF_LIFE_MS as f64);
        self.at_ms = self.at_ms.max(now_ms);
    }

    fn add(&mut self, findings: &[Finding], now_ms: u64) -> u32 {
        self.decay(now_ms);
        let mut added = 0;
        for finding in findings {
            if finding.hard() {
                self.hard_at_ms = Some(now_ms);
            }
            if self
                .seen
                .get(&finding.key)
                .is_some_and(|until| *until > now_ms)
            {
                continue;
            }
            if self.seen.len() >= SEEN_MAX {
                self.seen.retain(|_, until| *until > now_ms);
            }
            // What cannot be remembered would count again on every repeat.
            if self.seen.len() >= SEEN_MAX {
                continue;
            }
            self.seen
                .insert(finding.key.clone(), now_ms + finding.window_ms);
            added += finding.points;
        }
        self.score += f64::from(added);
        added
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // a small positive score
    fn rounded(&self) -> u32 {
        self.score.round().min(f64::from(u32::MAX)) as u32
    }

    fn would_ban(&self, now_ms: u64) -> bool {
        self.rounded() >= RISK_THRESHOLD
            && self
                .hard_at_ms
                .is_some_and(|at| now_ms.saturating_sub(at) < HARD_WINDOW_MS)
    }
}

/// The scores of one gateway process. A restart clears them.
#[derive(Debug, Default)]
pub struct RiskLedger {
    subjects: HashMap<String, Subject>,
    /// Session scope to when the gateway first judged a request in it.
    scopes: HashMap<String, u64>,
}

impl RiskLedger {
    /// Scores one judged request and writes what it added to `record.trace.risk`.
    ///
    /// `scope` names the set of sessions a release keeps (`SiteSpec::policy_scope`); it
    /// must be passed for every judged request, so the grace period starts when the
    /// sessions do. `inspected_attack` says the request inspector found an attack: that
    /// refusal asks no model, so the record holds no other sign of it yet.
    pub fn score(
        &mut self,
        record: &mut DecisionRecord,
        scope: &str,
        fetch: Fetch<'_>,
        inspected_attack: bool,
        now_ms: u64,
    ) {
        let since = if let Some(since) = self.scopes.get(scope) {
            *since
        } else {
            self.scopes.insert(scope.to_owned(), now_ms);
            now_ms
        };
        let write = is_write(record);
        let mut findings = findings(record, write, inspected_attack);
        if now_ms.saturating_sub(since) < GRACE_MS {
            findings.retain(|finding| finding.kind != RiskKind::UnseenObject);
        }
        if findings.is_empty() {
            return;
        }
        let mut named = HashSet::new();
        let kinds = findings
            .iter()
            .map(|finding| finding.kind)
            .filter(|kind| named.insert(*kind as u8))
            .collect();
        if !fetch.countable(&record.method, write) {
            record.trace.risk = Some(TraceRisk {
                kinds,
                points: 0,
                score: 0,
                would_ban: false,
                excluded: true,
            });
            return;
        }
        // Refusals a site only observes are expected to hold mistakes, so they are summed
        // apart and never add to the score on a site that enforces.
        let mode = if record.outcome == Outcome::WouldBlock {
            "observed:"
        } else {
            ""
        };
        let mut subjects = Vec::with_capacity(2);
        if !record.session.is_empty() {
            let site = record.site.as_deref().unwrap_or_default();
            subjects.push(format!("{mode}session:{site}:{}", record.session));
        }
        if !record.client.is_empty() {
            subjects.push(format!("{mode}address:{}", address_group(&record.client)));
        }
        let (mut points, mut highest, mut would_ban) = (0, 0, false);
        for name in subjects {
            self.make_room(&name, now_ms);
            let subject = self.subjects.entry(name).or_insert_with(|| Subject {
                at_ms: now_ms,
                ..Subject::default()
            });
            points = points.max(subject.add(&findings, now_ms));
            highest = highest.max(subject.rounded());
            would_ban |= subject.would_ban(now_ms);
        }
        record.trace.risk = Some(TraceRisk {
            kinds,
            points,
            score: highest,
            would_ban,
            excluded: false,
        });
    }

    /// Drops the lowest tenth of a full ledger at once, so that a stream of new
    /// identities does not scan all of it for each of them.
    fn make_room(&mut self, name: &str, now_ms: u64) {
        if self.subjects.len() < SUBJECTS_MAX || self.subjects.contains_key(name) {
            return;
        }
        let mut ranked: Vec<(f64, String)> = self
            .subjects
            .iter_mut()
            .map(|(name, subject)| {
                subject.decay(now_ms);
                (subject.score, name.clone())
            })
            .collect();
        let cut = SUBJECTS_MAX / 10;
        ranked.select_nth_unstable_by(cut, |a, b| a.0.total_cmp(&b.0));
        for (_, name) in &ranked[..cut] {
            self.subjects.remove(name);
        }
    }
}

/// Whether the request changes something. An action the gateway could not name counts as
/// a write unless its method only reads.
fn is_write(record: &DecisionRecord) -> bool {
    let reads = matches!(record.method.as_str(), "GET" | "HEAD" | "OPTIONS");
    match record.trace.business_ai.as_ref().map(|a| a.action.as_str()) {
        Some("view" | "list" | "entry") => false,
        Some("unknown" | "") | None => !reads,
        Some(_) => true,
    }
}

/// The option a model answer put the most weight on.
fn top(probabilities: &std::collections::BTreeMap<String, f64>) -> Option<&str> {
    probabilities
        .iter()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .map(|(option, _)| option.as_str())
}

fn findings(record: &DecisionRecord, write: bool, inspected_attack: bool) -> Vec<Finding> {
    // Only a refusal by the rules or the model counts: a failed or missing model answer,
    // a spent call limit and a missing login do not.
    if !matches!(record.outcome, Outcome::Blocked | Outcome::WouldBlock)
        || !matches!(
            record.decision_path,
            DecisionPath::AuthorizationDenied | DecisionPath::JevDeny
        )
    {
        return Vec::new();
    }
    let points = if write { WRITE_POINTS } else { READ_POINTS };
    let access = |kind, key: String| Finding {
        kind,
        points,
        key,
        window_ms: OBJECT_WINDOW_MS,
    };
    let mut found = Vec::new();
    // The same value refused by another operation is another finding.
    let operation = format!("{}:{}", record.method, position_template(&record.path));
    let audit = record.trace.business_ai.as_ref();
    let jev = record.jev.as_ref();
    if let Some(audit) = audit {
        if !record.session.is_empty() {
            for target in &audit.targets {
                let kind = match target.origin.as_str() {
                    "deny" | "revoked" => RiskKind::Prohibited,
                    // With part of the context unread, "never shown" is not known. A value
                    // shown only as another kind of object is no proof either: a request
                    // that names a field differently looks the same.
                    "absent" if !audit.partial && target.detail.shown == Shown::Never => {
                        RiskKind::UnseenObject
                    }
                    _ => continue,
                };
                found.push(access(
                    kind,
                    format!("object:{}:{}", target.object, audit.action),
                ));
            }
        }
    } else if record.decision_path == DecisionPath::JevDeny
        && jev.is_some_and(|row| top(&row.access) == Some("DENY"))
    {
        for value in &record.trace.values {
            if value.kind == "reference" && !value.inert && !value.seen {
                let at = value.slot.as_deref().unwrap_or(&value.at);
                found.push(access(
                    RiskKind::UnseenObject,
                    format!("value:{operation}:{at}:{}", value.value),
                ));
            }
        }
    }
    for value in &record.trace.values {
        if value.attempt == Some(Attempt::OverPrivilege) {
            found.push(access(
                RiskKind::PublicOnly,
                format!("public:{operation}:{}:{}", value.at, value.value),
            ));
        }
    }
    let attacked = inspected_attack
        || jev.is_some_and(|row| top(&row.attack) == Some("ATTACK"))
        || audit
            .and_then(|a| a.assessment)
            .is_some_and(|a| a.safety == SafetyVerdict::Attack);
    if attacked {
        found.push(Finding {
            kind: RiskKind::Attack,
            points: ATTACK_POINTS,
            key: format!("attack:{operation}"),
            window_ms: ATTACK_WINDOW_MS,
        });
    }
    found
}

#[cfg(test)]
mod tests;
