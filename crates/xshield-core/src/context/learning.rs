//! Evidence for learning the object map (the object-map design note, sections
//! 3 and 5).
//!
//! The gateway records where each request value sits (its position) and, for a
//! value an origin showed, the response position it came from. This module
//! turns decision records into votes, and the votes into a proposal or a
//! warning. Only the origin's own answers count: a request that went through
//! and whose origin answered 2xx is a use, and a use counts once per position,
//! session and UTC day. A refusal by Jev is a denial, and a denial stops any
//! proposal for the position.
//!
//! Nothing here stores anything or changes a site. The control plane keeps the
//! votes, and an administrator confirms a proposal before it reaches the map.

use std::collections::{BTreeMap, BTreeSet};

use crate::kind::is_id_like;
use crate::path_template::{function_template, is_plain_word};

use super::log::{DecisionPath, Outcome};
use super::objects::{KEY_MAX, ObjectMap, Reliability, Tier, valid_route_template};
use super::trace::{
    FINGERPRINT_SLOTS_MAX, FINGERPRINTS_PER_SLOT_MAX, RESPONSE_VALUES_MAX, Trace, TraceIdentity,
};

/// Days of evidence a position is judged on.
pub const WINDOW_DAYS: u64 = 7;
/// Days a position may go unseen before it is retired.
pub const RETIRE_DAYS: u64 = 30;
/// Days a retired position is kept after its last use before the learning pass forgets it.
pub const KEEP_RETIRED_DAYS: u64 = 90;
/// Votes a position needs before the rules may propose a kind for it.
pub const VOTES_MIN: u32 = 20;
/// Sessions a position needs before the rules may propose a kind for it.
pub const SESSIONS_MIN: u32 = 5;
/// Share of votes, in thousandths, that the response positions of one kind must hold.
pub const SHARE_PER_MILLE: u32 = 900;

const DAY_MILLIS: u64 = 86_400_000;

/// The thresholds a proposal or a warning is judged against. The defaults are
/// the ones the design gives; a site may raise or lower them later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// Votes needed.
    pub votes: u32,
    /// Sessions needed.
    pub sessions: u32,
    /// Share of votes, in thousandths, one kind's response positions must hold.
    pub share_per_mille: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            votes: VOTES_MIN,
            sessions: SESSIONS_MIN,
            share_per_mille: SHARE_PER_MILLE,
        }
    }
}

/// One use of a request position: the value went through, and the origin
/// answered 2xx.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Vote {
    /// The request position, `METHOD route location`.
    pub slot: String,
    /// The session that used the value.
    pub session: String,
    /// The UTC day of the use, counted from the epoch.
    pub day: u64,
    /// The response positions the value was shown at, as the record names them.
    pub from: Vec<String>,
    /// The user label the session showed, when it showed one. The acceptance judgement counts
    /// users with it, and only on a site that declares identities (docs/07 section 7.9.16).
    pub user: Option<String>,
    /// Whether the session showed the administrator role (docs/07 section 7.4.7).
    pub admin: bool,
}

/// One refusal by Jev of a request that used a position.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Denial {
    /// The request position, `METHOD route location`.
    pub slot: String,
    /// The session that was refused.
    pub session: String,
    /// The UTC day of the refusal, counted from the epoch.
    pub day: u64,
}

/// What one decision record says about the positions of its values.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Observed {
    /// Uses that count as votes.
    pub votes: Vec<Vote>,
    /// Refusals by Jev.
    pub denials: Vec<Denial>,
}

/// What the learning reads from one decision record: when it was judged, the
/// session, the status and the step that settled it, and its trace. The
/// control plane builds it from a decision log row.
#[derive(Debug, Clone)]
pub struct DecisionFacts {
    /// When the request reached the gateway, Unix milliseconds.
    pub at_millis: u64,
    /// The session label; empty when the decision had no session.
    pub session: String,
    /// The status returned to the client.
    pub status: Option<u16>,
    /// The step that settled the decision.
    pub decision_path: DecisionPath,
    /// What the gateway did.
    pub outcome: Outcome,
    /// The trace, with the position of each value and of the source it came from.
    pub trace: Trace,
    /// The request method, as the gateway received it.
    pub method: String,
    /// The path the request is counted by: its logical path when the site routes it by a header or a
    /// body, its path otherwise (`COALESCE(logical_path, path)` in the decision log).
    pub path: String,
    /// The client address the request came from.
    pub client: String,
}

/// Reads one decision record. A request counts as a use when it went through
/// (`allowed`, not an observe-mode `would_block`) and the origin answered 2xx.
/// A value without a position, and a value the gateway did not judge, counts
/// for nothing. A use without a session casts no vote, since anonymous uses
/// cannot be told apart.
#[must_use]
pub fn observe(record: &DecisionFacts) -> Observed {
    let day = record.at_millis / DAY_MILLIS;
    let used = answered_and_allowed(record);
    let refused = record.decision_path == DecisionPath::JevDeny;
    let mut observed = Observed::default();
    for value in &record.trace.values {
        if value.inert {
            continue;
        }
        let Some(slot) = &value.slot else {
            continue;
        };
        if used && !record.session.is_empty() {
            let from = value
                .sources
                .iter()
                .filter_map(|source| source.slot.clone())
                .collect();
            observed.votes.push(Vote {
                slot: slot.clone(),
                session: record.session.clone(),
                day,
                from,
                user: user_label(record).map(str::to_owned),
                admin: is_admin(record),
            });
        }
        if refused {
            observed.denials.push(Denial {
                slot: slot.clone(),
                session: record.session.clone(),
                day,
            });
        }
    }
    observed
}

/// The evidence of one request position: its votes and denials, one of each
/// per session and day at most.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// What each (session, day) vote keeps: the response positions it was shown at, and who used it.
    votes: BTreeMap<(String, u64), Used>,
    /// The (session, day) pairs that were refused.
    denials: BTreeSet<(String, u64)>,
}

/// What the window keeps of one vote: the response positions it was shown at, and who used it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Used {
    from: Vec<String>,
    user: Option<String>,
    admin: bool,
}

impl Evidence {
    /// Adds a vote. A second vote from the same session on the same day changes nothing.
    pub fn add_vote(&mut self, vote: Vote) {
        self.votes.entry((vote.session, vote.day)).or_insert(Used {
            from: vote.from,
            user: vote.user,
            admin: vote.admin,
        });
    }

    /// Adds a denial. A session refused twice on one day counts once.
    pub fn add_denial(&mut self, denial: Denial) {
        self.denials.insert((denial.session, denial.day));
    }

    /// The number of votes.
    #[must_use]
    pub fn votes(&self) -> u32 {
        saturating_count(self.votes.len())
    }

    /// The number of distinct sessions that voted.
    #[must_use]
    pub fn sessions(&self) -> u32 {
        let sessions: BTreeSet<&str> = self
            .votes
            .keys()
            .map(|(session, _)| session.as_str())
            .collect();
        saturating_count(sessions.len())
    }

    /// The number of refusals.
    #[must_use]
    pub fn denials(&self) -> u32 {
        saturating_count(self.denials.len())
    }

    /// How many votes each kind of object holds, by the kinds the map confirms for
    /// their response positions. A vote counts toward a kind only when every one of
    /// its positions the map names has that kind. A vote whose positions disagree,
    /// or that no position of the map names, counts toward no kind (it still counts
    /// in `votes`).
    #[must_use]
    pub fn kinds<'a>(&'a self, map: &'a ObjectMap) -> BTreeMap<&'a str, u32> {
        let mut kinds = BTreeMap::new();
        for used in self.votes.values() {
            let mut named = used
                .from
                .iter()
                .filter_map(|position| map.class_of(position));
            let Some(first) = named.next() else {
                continue;
            };
            if named.all(|class| class == first) {
                *kinds.entry(first).or_insert(0) += 1;
            }
        }
        kinds
    }

    /// The response positions the votes were shown at, most votes first, ties by key.
    #[must_use]
    pub fn flows(&self) -> Vec<FlowShare> {
        let mut counts: BTreeMap<&str, (u32, BTreeSet<&str>)> = BTreeMap::new();
        for ((session, _), used) in &self.votes {
            for position in used.from.iter().collect::<BTreeSet<&String>>() {
                let entry = counts.entry(position.as_str()).or_default();
                entry.0 = entry.0.saturating_add(1);
                entry.1.insert(session.as_str());
            }
        }
        let mut flows: Vec<FlowShare> = counts
            .into_iter()
            .map(|(from, (votes, sessions))| FlowShare {
                from: from.to_owned(),
                votes,
                sessions: saturating_count(sessions.len()),
            })
            .collect();
        flows.sort_by(|left, right| {
            right
                .votes
                .cmp(&left.votes)
                .then_with(|| left.from.cmp(&right.from))
        });
        flows
    }

    /// The most recent day with a vote, when there is one.
    #[must_use]
    pub fn last_day(&self) -> Option<u64> {
        self.votes.keys().map(|(_, day)| *day).max()
    }

    /// The sessions that showed the administrator role on a vote in the window.
    #[must_use]
    pub fn admin_sessions(&self) -> BTreeSet<String> {
        self.votes
            .iter()
            .filter(|(_, used)| used.admin)
            .map(|((session, _), _)| session.clone())
            .collect()
    }

    /// The sessions refused at this position in the window.
    #[must_use]
    pub fn refused_sessions(&self) -> BTreeSet<&str> {
        self.denials
            .iter()
            .map(|(session, _)| session.as_str())
            .collect()
    }
}

/// One response position a vote was shown at, with the votes and sessions it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowShare {
    /// The response position, `METHOD route location`.
    pub from: String,
    /// The votes whose value was shown at it.
    pub votes: u32,
    /// The distinct sessions among them.
    pub sessions: u32,
}

/// A kind the rules propose for a request position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// The kind of object, a class id of the map.
    pub class: String,
    /// The votes the proposal rests on.
    pub votes: u32,
    /// The sessions the proposal rests on.
    pub sessions: u32,
    /// The share of votes whose response position is of `class`, in thousandths.
    pub share_per_mille: u32,
}

/// The kind the rules propose for a request position, when they can tell it.
///
/// A proposal needs the thresholds met and no refusal in the window. Then one
/// kind, counted from the response positions the map confirms, must hold the
/// share of votes. Votes whose response position the map does not confirm
/// count toward the total but toward no kind. When no kind qualifies, the rules
/// cannot tell and the position goes to the agent. The evidence must be pruned
/// to the window first (`Evidence::prune`): this function does not drop old votes.
#[must_use]
pub fn propose(evidence: &Evidence, map: &ObjectMap, thresholds: Thresholds) -> Option<Proposal> {
    let votes = evidence.votes();
    if votes < thresholds.votes
        || evidence.sessions() < thresholds.sessions
        || evidence.denials() > 0
    {
        return None;
    }
    let (class, count) = evidence
        .kinds(map)
        .into_iter()
        .max_by_key(|(_, count)| *count)?;
    if !meets_share(count, votes, thresholds.share_per_mille) {
        return None;
    }
    Some(Proposal {
        class: class.to_owned(),
        votes,
        sessions: evidence.sessions(),
        share_per_mille: share_of(count, votes),
    })
}

/// The kind the rules propose for a response position, from the uses of the values it was shown at (LQ-4a,
/// the mirror of `propose` for the other side of a flow).
///
/// `votes` are the window's votes whose response positions include `position` (`Vote::from`). Each names the
/// request position that used the value and the session and day of the use. A use counts toward the total,
/// and toward a kind when its request position has a confirmed kind; a use whose request has no kind counts
/// toward the total only, as `propose` counts it. A use is left out altogether when another source of the same
/// value is declared with the request's kind: that source explains the value, so this position says nothing
/// about it. One session counts once a day, and a day whose uses disagree about the kind counts toward the
/// total only.
///
/// The position must be undeclared, and its field must read like an identifier: `results[].id` may be proposed,
/// a page number or a count may not, since one of those can match a kind by chance. The thresholds and the
/// share are the site's (`Thresholds`). The evidence must be the window's (the store reads it that way).
#[must_use]
pub fn propose_source(
    position: &str,
    votes: &[Vote],
    map: &ObjectMap,
    thresholds: Thresholds,
) -> Option<Proposal> {
    if map.declared_class_of(position).is_some() || !is_id_like(field_of(position)) {
        return None;
    }
    // Per (session, day): the kind the day's uses hold, `None` when they hold none or disagree.
    let mut uses: BTreeMap<(&str, u64), Option<&str>> = BTreeMap::new();
    for vote in votes {
        if !vote.from.iter().any(|from| from.as_str() == position) {
            continue;
        }
        let kind = map.class_of(&vote.slot);
        let explained = kind.is_some_and(|kind| {
            vote.from
                .iter()
                .any(|from| from.as_str() != position && map.class_of(from) == Some(kind))
        });
        if explained {
            continue;
        }
        uses.entry((vote.session.as_str(), vote.day))
            .and_modify(|seen| {
                if *seen != kind {
                    *seen = None;
                }
            })
            .or_insert(kind);
    }
    let total = saturating_count(uses.len());
    let sessions: BTreeSet<&str> = uses.keys().map(|(session, _)| *session).collect();
    let sessions = saturating_count(sessions.len());
    if total < thresholds.votes || sessions < thresholds.sessions {
        return None;
    }
    let mut kinds: BTreeMap<&str, u32> = BTreeMap::new();
    for kind in uses.values().copied().flatten() {
        *kinds.entry(kind).or_insert(0) += 1;
    }
    let (class, count) = kinds.into_iter().max_by_key(|(_, count)| *count)?;
    if !meets_share(count, total, thresholds.share_per_mille) {
        return None;
    }
    Some(Proposal {
        class: class.to_owned(),
        votes: total,
        sessions,
        share_per_mille: share_of(count, total),
    })
}

/// The field a response position names: the last dotted part of its location, so `id` for
/// `GET /api/search results[].id`.
fn field_of(position: &str) -> &str {
    let location = position
        .rsplit_once(' ')
        .map_or(position, |(_, location)| location);
    location
        .rsplit_once('.')
        .map_or(location, |(_, field)| field)
}

/// Whether the evidence of a confirmed position points at another kind: one
/// other kind holds the share of the votes on its own. Votes split across several
/// other kinds do not add up to a conflict. A confirmed position that the rules no
/// longer support should be suspended rather than trusted. The evidence must be
/// pruned to the window first (`Evidence::prune`).
#[must_use]
pub fn contradicts(
    confirmed: &str,
    evidence: &Evidence,
    map: &ObjectMap,
    thresholds: Thresholds,
) -> bool {
    contradicting_kind(confirmed, evidence, map, thresholds).is_some()
}

/// The other kind that [`contradicts`] finds, with its share of the votes in thousandths. When several
/// other kinds hold the share, the one with the most votes. `None` when none does, or when the evidence is
/// short of the thresholds. The learning task names this kind in the note of an automatic pause.
#[must_use]
pub fn contradicting_kind<'a>(
    confirmed: &str,
    evidence: &'a Evidence,
    map: &'a ObjectMap,
    thresholds: Thresholds,
) -> Option<(&'a str, u32)> {
    let votes = evidence.votes();
    if votes < thresholds.votes || evidence.sessions() < thresholds.sessions {
        return None;
    }
    evidence
        .kinds(map)
        .into_iter()
        .filter(|(kind, count)| {
            *kind != confirmed && meets_share(*count, votes, thresholds.share_per_mille)
        })
        .max_by_key(|(_, count)| *count)
        .map(|(kind, count)| (kind, share_of(count, votes)))
}

/// The share of votes, in thousandths, whose response position the map gives
/// `kind`. Zero when there are no votes.
#[must_use]
pub fn kind_share(evidence: &Evidence, map: &ObjectMap, kind: &str) -> u32 {
    let count = evidence.kinds(map).get(kind).copied().unwrap_or(0);
    share_of(count, evidence.votes())
}

/// The UTC day a time in milliseconds falls on, counted from the epoch.
#[must_use]
pub fn day_of(at_millis: u64) -> u64 {
    at_millis / DAY_MILLIS
}

fn meets_share(count: u32, votes: u32, share_per_mille: u32) -> bool {
    votes > 0 && u64::from(count) * 1_000 >= u64::from(votes) * u64::from(share_per_mille)
}

fn share_of(count: u32, votes: u32) -> u32 {
    let share = u64::from(count) * 1_000 / u64::from(votes.max(1));
    u32::try_from(share).unwrap_or(u32::MAX)
}

fn saturating_count(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// A response position is `self` when at most this share of its values, in thousandths,
/// is seen by two units or more: its units see nearly disjoint objects.
pub const SELF_SHARE_MAX_PER_MILLE: u32 = 10;
/// A request position rarely sends public values when at most this share of its judged
/// votes, in thousandths, came from public positions only.
pub const RARE_PUBLIC_PER_MILLE: u32 = 10;
/// A request position commonly sends public values when at least this share of its
/// judged votes, in thousandths, came from public positions only.
pub const COMMON_PUBLIC_PER_MILLE: u32 = 200;
/// Agreement, in thousandths, a `high` tier needs from nearly every value.
const HIGH_AGREEMENT_PER_MILLE: u32 = 980;
/// A `public` position is `high` without that agreement when at most this share of its units, in thousandths,
/// holds a value only it saw (docs/07 section 7.9.16). Additions and removals in the window leave such values on
/// a few units; a list of private entries that mostly belong to everyone leaves them on nearly every unit.
const SINGLE_HOLDERS_MAX_PER_MILLE: u32 = 100;
/// A site that declares an organisation identity needs values from at least this many organisations before a
/// response position is judged `public` or `org`: with one organisation the two cannot be told apart.
pub const ORG_MIN: u32 = 2;
/// An `org` position shares at most this share of its single-organisation values with another organisation,
/// in thousandths.
pub const ORG_CROSS_SHARE_MAX_PER_MILLE: u32 = 10;
/// Two units of one organisation share a position when the values both kept overlap by at least this share of the
/// longer list, in thousandths: one public value mixed into two department lists does not make them one list,
/// and a list that is a superset of the other with as many private entries again does not either.
pub const ORG_PAIR_OVERLAP_MIN_PER_MILLE: u32 = 900;
/// An `org` position needs at least this share of the pairs of units of each organisation with two units or more
/// to share it, in thousandths: a list shared by a department only is not `org`. A separate constant from the
/// overlap a pair needs ([`ORG_PAIR_OVERLAP_MIN_PER_MILLE`]); both are 900 now and tuned apart.
pub const ORG_PAIR_SHARE_MIN_PER_MILLE: u32 = 900;
/// A unit with fewer kept fingerprints than this takes part in the pair comparison neither as a pair nor in
/// the values it counts (`intra_org_values`): an almost empty list overlaps with every list in full, and ten of
/// them would carry four department units over the line. Such a unit still counts in the denominator of
/// [`ORG_PARTICIPATION_MIN_PER_MILLE`].
pub const ORG_PAIR_FINGERPRINTS_MIN: usize = 3;
/// An organisation needs at least this share of its units, in thousandths, to take part in the pair comparison
/// at a position, or its share there is zero. The units of the organisation are the ones seen anywhere on the
/// site in the window (see [`TierEvidence::org_units`]), not only the ones at the position: a department list
/// that three doctors of a twelve-doctor organisation opened is the same list in every pair, and says nothing
/// about the organisation. At 900 a dominant department of 7 of 8 units fails and 8 of 8 passes.
pub const ORG_PARTICIPATION_MIN_PER_MILLE: u32 = 900;
/// At most this share of the units, in thousandths, may be without an organisation for an `org` judgement.
pub const ORG_UNKNOWN_MAX_PER_MILLE: u32 = 100;
/// At least this share of the values, in thousandths, must be decided for an `org` judgement: shared across
/// organisations, or seen by one organisation and proved unseen by the others. Without it, values that the other
/// organisations' records cannot prove unseen drop out of the shares, and twenty of them decide the position.
pub const ORG_COVERAGE_MIN_PER_MILLE: u32 = 500;
/// At most this many units of one organisation are compared pair by pair at one position, so the cost of the
/// comparison stays bounded. The units kept are the first by their label, the keyed hash of the unit
/// ([`SeenUnit::label`]) in byte order, which does not depend on the order of the traffic or on the lists the
/// units saw.
pub const ORG_PAIR_UNITS_MAX: usize = 200;

/// What the control plane counted at one response position. The units are the user
/// identities the site declares, or the sessions when it declares none. A value is one
/// fingerprint: the same value fingerprints alike in every record, so counting the units
/// that saw a fingerprint counts the units that saw the value.
///
/// The records keep at most eight fingerprints per position, the smallest. A value that a
/// unit's list did not keep may still have been seen by another unit, so a value seen by one
/// unit is evidence of `self` only when no other unit's record at the position was full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResponseStats {
    /// Whether the units are user identities rather than sessions.
    pub identified: bool,
    /// Non-admin units that got a 2xx carrying values at the position.
    pub units: u32,
    /// Distinct fingerprints those units saw at the position, however many units saw each.
    pub values: u32,
    /// Of `values`, the ones two or more units saw. Such a count is real sharing.
    pub shared: u32,
    /// Of `values`, the ones exactly one unit saw while every other unit's records at the
    /// position were complete, so no other unit could have seen them unkept.
    pub complete_single: u32,
    /// Non-admin units holding at least one value only they saw at the position, whether or not their record
    /// was complete. `judge_tier` lets a `public` position be `high` when these are few.
    pub single_holders: u32,
    /// Admin units that got a 2xx at the position.
    pub admin_units: u32,
    /// Non-admin units refused at the position (no 2xx).
    pub refused_units: u32,
    /// Whether the site declares an organisation identity. When it does not, the fields below stay zero and the
    /// position is judged as before.
    pub org_declared: bool,
    /// Distinct organisations whose units saw values at the position.
    pub orgs: u32,
    /// Units without an organisation: none shown, or more than one on a day.
    pub unknown_org_units: u32,
    /// Of `values`, the ones units of two organisations or more saw.
    pub cross_org_shared: u32,
    /// Of `values`, the ones only units of one organisation saw (no unit without an organisation saw them), while
    /// every unit outside that organisation proves it did not see them: its records are complete, or the value is
    /// below the largest fingerprint they kept (see [`SeenUnit::proven_below`]).
    pub complete_single_org: u32,
    /// Organisations with two units or more at the position.
    pub multi_user_orgs: u32,
    /// Distinct (organisation, value) pairs of the organisations with two units or more, over the units that
    /// take part in the pair comparison (see `overlap_of`): zero for an organisation that abstains.
    pub intra_org_values: u32,
    /// How much the units of one organisation share the position, in thousandths, of the organisation that shares
    /// it least among those with two units or more. Of an organisation, it is the share of the pairs of its units
    /// that share: a pair shares when the values both kept overlap by [`ORG_PAIR_OVERLAP_MIN_PER_MILLE`] of the
    /// longer list. The minimum, not the sum, so that a large organisation sharing everything cannot hide a
    /// small one whose lists are per department.
    pub intra_org_min_per_mille: u32,
}

impl ResponseStats {
    /// The share, in thousandths, of the values only one organisation saw that another organisation saw as well.
    #[must_use]
    pub fn cross_org_per_mille(&self) -> u32 {
        share_of(
            self.cross_org_shared,
            self.cross_org_shared
                .saturating_add(self.complete_single_org),
        )
    }

    /// The share of the pairs of units that share the position, of the organisation that shares it least (see
    /// [`ResponseStats::intra_org_min_per_mille`]). A list the whole organisation sees shares in every pair; a
    /// list of one department shares only inside it.
    #[must_use]
    pub fn intra_org_per_mille(&self) -> u32 {
        self.intra_org_min_per_mille
    }
}

/// The tier the rules give a response position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierJudgement {
    /// Whose objects the position shows.
    pub tier: Tier,
    /// How sure the rules are.
    pub reliability: Reliability,
    /// The share of values, in thousandths, that agree with the tier: the shared ones for
    /// `public`, the unshared ones for `self`. Zero for `admin`, which the refusals decide.
    pub agreement_per_mille: u32,
}

/// The tier the rules give a response position, when they can tell it and the answer is
/// reliable enough to propose.
///
/// `admin`: only admin units get values back, and the non-admin units that tried were
/// refused. `public`: the non-admin units share nearly all their values, or a few of them
/// hold values only they saw (see [`few_single_holders`]). `self`: they share nearly none.
/// Anything between is left to the learning agent. Too little evidence gives no judgement.
///
/// A site that declares an organisation identity is judged by organisation (docs/07 section 7.9.16).
/// `self` is judged as before and wins over `org`. With fewer than [`ORG_MIN`] organisations the rules
/// cannot tell `public` from `org`, so they judge neither. With more, `public` needs the values to be
/// shared across organisations, and `org` needs them to be shared within an organisation and by almost
/// no other organisation.
///
/// Without identities the units are sessions, and one user's sessions look like several
/// users, so the reliability drops one step. A judgement that drops below `medium` is not
/// returned.
#[must_use]
pub fn judge_tier(stats: &ResponseStats, thresholds: Thresholds) -> Option<TierJudgement> {
    if stats.admin_units > 0 && stats.units == 0 && stats.refused_units >= thresholds.sessions {
        let strong = stats.refused_units >= doubled(thresholds.sessions);
        let reliability = grade(strong, stats.identified)?;
        return Some(TierJudgement {
            tier: Tier::Admin,
            reliability,
            agreement_per_mille: 0,
        });
    }
    if stats.units < thresholds.sessions {
        return None;
    }
    let (tier, agreement) = if stats.org_declared {
        judge_org_site(stats, thresholds)?
    } else {
        match public_agreement(stats, thresholds) {
            Some(agreement) => (Tier::Public, agreement),
            None => (Tier::Own, own_agreement(stats, thresholds)?),
        }
    };
    let strong = stats.units >= doubled(thresholds.sessions)
        && match tier {
            Tier::Org => {
                stats.multi_user_orgs >= 2
                    && agreement >= HIGH_AGREEMENT_PER_MILLE
                    && stats.intra_org_per_mille() >= HIGH_AGREEMENT_PER_MILLE
            }
            Tier::Public => agreement >= HIGH_AGREEMENT_PER_MILLE || few_single_holders(stats),
            _ => agreement >= HIGH_AGREEMENT_PER_MILLE,
        };
    let reliability = grade(strong, stats.identified)?;
    Some(TierJudgement {
        tier,
        reliability,
        agreement_per_mille: agreement,
    })
}

/// The tier and its agreement at a position of a site that declares an organisation identity.
fn judge_org_site(stats: &ResponseStats, thresholds: Thresholds) -> Option<(Tier, u32)> {
    if let Some(agreement) = own_agreement(stats, thresholds) {
        return Some((Tier::Own, agreement));
    }
    if stats.orgs < ORG_MIN {
        return None;
    }
    if stats.values >= thresholds.votes {
        let shared = share_of(stats.cross_org_shared, stats.values);
        if shared >= thresholds.share_per_mille {
            return Some((Tier::Public, shared));
        }
    }
    let cross = stats.cross_org_per_mille();
    let isolated =
        stats.complete_single_org >= thresholds.votes && cross <= ORG_CROSS_SHARE_MAX_PER_MILLE;
    let shared_within = stats.multi_user_orgs >= 1
        && stats.intra_org_values >= thresholds.votes
        && stats.intra_org_per_mille() >= ORG_PAIR_SHARE_MIN_PER_MILLE;
    let known = u64::from(stats.unknown_org_units) * 1_000
        <= u64::from(stats.units) * u64::from(ORG_UNKNOWN_MAX_PER_MILLE);
    let decided = u64::from(
        stats
            .complete_single_org
            .saturating_add(stats.cross_org_shared),
    ) * 1_000
        >= u64::from(stats.values) * u64::from(ORG_COVERAGE_MIN_PER_MILLE);
    (isolated && shared_within && known && decided).then(|| (Tier::Org, 1_000 - cross))
}

/// Whether at most `SINGLE_HOLDERS_MAX_PER_MILLE` of the units, in thousandths, hold a value only they saw. A
/// public list that a few units changed in the window has such values on those units only; a list where every
/// unit keeps some private entries has them on all of them, and stays `medium`.
fn few_single_holders(stats: &ResponseStats) -> bool {
    u64::from(stats.single_holders) * 1_000
        <= u64::from(stats.units) * u64::from(SINGLE_HOLDERS_MAX_PER_MILLE)
}

/// The agreement of `public`: the share of values, in thousandths, that two or more units
/// saw, when the position has enough values and the share reaches the threshold. Values
/// seen by one unit only, which may have been kept off other lists, dilute the share on
/// purpose: they are not counted for `public`.
fn public_agreement(stats: &ResponseStats, thresholds: Thresholds) -> Option<u32> {
    if stats.values < thresholds.votes {
        return None;
    }
    let shared = share_of(stats.shared, stats.values);
    (shared >= thresholds.share_per_mille).then_some(shared)
}

/// The agreement of `self`: the share, in thousandths, of the values the rules can decide
/// (those two or more units saw, and those one unit saw with complete records around them)
/// that nobody else saw. Needs enough complete single-unit values, and at most the self
/// share of the decided ones shared.
fn own_agreement(stats: &ResponseStats, thresholds: Thresholds) -> Option<u32> {
    if stats.complete_single < thresholds.votes {
        return None;
    }
    let decided = stats.shared.saturating_add(stats.complete_single);
    let shared = share_of(stats.shared, decided);
    (shared <= SELF_SHARE_MAX_PER_MILLE).then_some(1_000 - shared)
}

/// What the rules give a request position: whether normal traffic sends values from public
/// positions to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptJudgement {
    /// `false`: normal traffic rarely sends public values here. `true`: it commonly does.
    pub accepts_public: bool,
    /// How sure the rules are.
    pub reliability: Reliability,
    /// The votes judged: those with a response position of a known tier, or one awaiting its kind's confirmation.
    pub votes: u32,
    /// The distinct units among them: users where the site declares identities, sessions otherwise.
    pub sessions: u32,
    /// The share of judged votes, in thousandths, whose values came from public positions only.
    pub public_per_mille: u32,
}

/// What the rules know of a response position that a vote's values were shown at, when they judge whether a
/// request position accepts public sources ([`judge_accepts_public`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTier {
    /// The position has a tier: the one its configuration gives, or else the one the rules give it in this pass
    /// and no administrator has dismissed.
    Known(Tier),
    /// The position awaits an administrator's confirmation of its kind (docs/07 section 7.9.21), so its tier is
    /// not judged yet.
    Pending,
    /// The position has neither a tier nor a kind awaiting confirmation.
    Unknown,
}

/// The votes a request position's judgement counts, sorted by where their values came from (see
/// [`judge_accepts_public`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PublicVotes {
    /// The votes judged.
    votes: u32,
    /// Of `votes`, the ones whose values came from public positions and no other.
    public: u32,
    /// Of `votes`, the ones with a value at a position awaiting its kind and none from a non-public position.
    pending: u32,
    /// The distinct units among the judged votes: users where the site declares identities, sessions otherwise.
    sessions: u32,
}

/// Sorts the votes of a request position by where their values came from. A vote is judged when one of its
/// response positions has a tier or awaits its kind's confirmation. Its kind: non-public when one of its tiered
/// positions is not `public`; pending when none is non-public and one awaits its kind; public when its tiered
/// positions are all `public` and none awaits. A vote shown only at unknown positions is left out. Votes of the
/// sessions in `admin_sessions` are left out: an admin's use of public objects says nothing about ordinary users.
/// So are votes of sessions refused at the position, since a refused session is what the judge is there to stop.
///
/// With identities (`identified`) the units are the users: the sessions of one user count once, and a vote that
/// shows no user counts by its session.
fn public_votes(
    evidence: &Evidence,
    source_of: impl Fn(&str) -> SourceTier,
    admin_sessions: &BTreeSet<String>,
    identified: bool,
) -> PublicVotes {
    let refused = evidence.refused_sessions();
    let mut tally = PublicVotes::default();
    let mut unit_keys = BTreeSet::new();
    for ((session, _), used) in &evidence.votes {
        if admin_sessions.contains(session) || refused.contains(session.as_str()) {
            continue;
        }
        let mut tiered = false;
        let mut non_public = false;
        let mut awaiting = false;
        for position in &used.from {
            match source_of(position.as_str()) {
                SourceTier::Known(Tier::Public) => tiered = true,
                SourceTier::Known(_) => non_public = true,
                SourceTier::Pending => awaiting = true,
                SourceTier::Unknown => {}
            }
        }
        // A non-public position settles the vote, so it is neither public nor pending.
        let (is_public, is_pending) = match (non_public, awaiting, tiered) {
            (true, _, _) => (false, false),
            (false, true, _) => (false, true),
            (false, false, true) => (true, false),
            (false, false, false) => continue,
        };
        tally.votes = tally.votes.saturating_add(1);
        tally.public = tally.public.saturating_add(u32::from(is_public));
        tally.pending = tally.pending.saturating_add(u32::from(is_pending));
        unit_keys.insert(match (identified, &used.user) {
            (true, Some(user)) => (true, user.as_str()),
            _ => (false, session.as_str()),
        });
    }
    tally.sessions = saturating_count(unit_keys.len());
    tally
}

/// Whether a request position accepts public sources, from its votes and what the rules know of the response
/// positions the votes were shown at ([`SourceTier`]).
///
/// A vote is judged and sorted as [`public_votes`] sorts it. A pending vote may turn out public or not, so the
/// conclusion is the worst case for each: no acceptance unless public votes alone reach `COMMON_PUBLIC_PER_MILLE`,
/// and no refusal unless public and pending votes together stay within `RARE_PUBLIC_PER_MILLE`. The margin of
/// `high` is worked out the same way. Without pending votes this is the judgement the shares alone give. A share
/// between the two lines gives no judgement; [`undecided_public_share`] reports the part of it that no pending vote
/// can move.
///
/// With identities (`identified`) the units are the users, and the reliability drops one step without them.
#[must_use]
pub fn judge_accepts_public(
    evidence: &Evidence,
    source_of: impl Fn(&str) -> SourceTier,
    admin_sessions: &BTreeSet<String>,
    identified: bool,
    thresholds: Thresholds,
) -> Option<AcceptJudgement> {
    let PublicVotes {
        votes,
        public,
        pending,
        sessions,
    } = public_votes(evidence, source_of, admin_sessions, identified);
    if votes < thresholds.votes || sessions < thresholds.sessions {
        return None;
    }
    let public_per_mille = share_of(public, votes);
    let refusal_share = share_of(public.saturating_add(pending), votes);
    let (accepts_public, margin) = if refusal_share <= RARE_PUBLIC_PER_MILLE {
        (false, doubled(refusal_share) <= RARE_PUBLIC_PER_MILLE)
    } else if public_per_mille >= COMMON_PUBLIC_PER_MILLE {
        (true, public_per_mille >= doubled(COMMON_PUBLIC_PER_MILLE))
    } else {
        return None;
    };
    let strong =
        margin && votes >= doubled(thresholds.votes) && sessions >= doubled(thresholds.sessions);
    let reliability = grade(strong, identified)?;
    Some(AcceptJudgement {
        accepts_public,
        reliability,
        votes,
        sessions,
        public_per_mille,
    })
}

/// The shares of a request position whose acceptance the rules leave open (docs/07 section 7.9.16): the public
/// share, and the share of votes that wait on a position's kind, both in thousandths of the judged votes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndecidedShare {
    /// The votes judged, as [`AcceptJudgement::votes`].
    pub votes: u32,
    /// The distinct units among them, as [`AcceptJudgement::sessions`].
    pub sessions: u32,
    /// The share of judged votes whose values came from public positions only.
    pub public_per_mille: u32,
    /// The share of judged votes with a value at a position still awaiting its kind.
    pub pending_per_mille: u32,
}

/// The share of a request position that [`judge_accepts_public`] leaves open, for the administrator to decide
/// (docs/07 section 7.9.16, LQ-9). It is reported only when the pending votes cannot change the outcome: the public
/// votes alone are above `RARE_PUBLIC_PER_MILLE`, so no refusal can follow, and the public and pending votes together
/// stay below `COMMON_PUBLIC_PER_MILLE`, so no acceptance can follow. A position whose votes wait on a kind's
/// confirmation is not reported: the confirmation settles it, or moves it into this band. None where the rules give
/// an answer, and where the votes are too few to judge at all. Only the shares decide this, not the reliability.
#[must_use]
pub fn undecided_public_share(
    evidence: &Evidence,
    source_of: impl Fn(&str) -> SourceTier,
    admin_sessions: &BTreeSet<String>,
    identified: bool,
    thresholds: Thresholds,
) -> Option<UndecidedShare> {
    let PublicVotes {
        votes,
        public,
        pending,
        sessions,
    } = public_votes(evidence, source_of, admin_sessions, identified);
    if votes < thresholds.votes || sessions < thresholds.sessions {
        return None;
    }
    let public_per_mille = share_of(public, votes);
    let public_or_pending_per_mille = share_of(public.saturating_add(pending), votes);
    if public_per_mille <= RARE_PUBLIC_PER_MILLE
        || public_or_pending_per_mille >= COMMON_PUBLIC_PER_MILLE
    {
        return None;
    }
    Some(UndecidedShare {
        votes,
        sessions,
        public_per_mille,
        pending_per_mille: share_of(pending, votes),
    })
}

/// The reliability of a judgement: `high` when the evidence is strong, `medium` when it only
/// meets the thresholds. Without identities, one step lower. `None` for `low`, which is
/// never proposed.
fn grade(strong: bool, identified: bool) -> Option<Reliability> {
    let base = if strong {
        Reliability::High
    } else {
        Reliability::Medium
    };
    let reliability = match (base, identified) {
        (Reliability::High, false) => Reliability::Medium,
        (Reliability::Medium, false) | (Reliability::Low, _) => Reliability::Low,
        (level, true) => level,
    };
    (reliability != Reliability::Low).then_some(reliability)
}

fn doubled(count: u32) -> u32 {
    count.saturating_mul(2)
}

#[cfg(test)]
mod source_tests {
    use super::*;
    use crate::context::ObjectMap;

    /// The response position a patient's search results are shown at.
    const SEARCH: &str = "GET /api/search results[].id";
    /// Request positions of a patient and of a prescription, both declared.
    const PATIENT_USE: &str = "GET /patients/{id} path[1]";
    const PRESCRIPTION_USE: &str = "GET /prescriptions/{id} path[1]";
    /// A request position the map does not declare.
    const UNKNOWN_USE: &str = "GET /files/{id} path[1]";
    /// Declared response positions of the two kinds.
    const PATIENTS: &str = "GET /api/patients patients[].id";
    const PRESCRIPTIONS: &str = "GET /api/prescriptions prescriptions[].id";

    /// The map of the two kinds, with `search` declared as well when it is given.
    fn map_with(search: Option<serde_json::Value>) -> ObjectMap {
        let mut slots = vec![
            serde_json::json!({"key": PATIENT_USE, "class": "patient", "source": "admin"}),
            serde_json::json!({"key": PRESCRIPTION_USE, "class": "prescription", "source": "admin"}),
            serde_json::json!({"key": PATIENTS, "class": "patient", "source": "admin"}),
            serde_json::json!({"key": PRESCRIPTIONS, "class": "prescription", "source": "admin"}),
        ];
        slots.extend(search);
        let value = serde_json::json!({
            "classes": [{"id": "patient", "name": "患者"}, {"id": "prescription", "name": "处方"}],
            "slots": slots,
        });
        serde_json::from_value(value).expect("test map")
    }

    /// `count` uses of `request` by `sessions` sessions named `tag` and a number, each use on its own
    /// day from `first_day` on, whose values were shown at `from`.
    fn uses(
        tag: &str,
        request: &str,
        count: u64,
        sessions: u64,
        first_day: u64,
        from: &[&str],
    ) -> Vec<Vote> {
        (0..count)
            .map(|index| Vote {
                slot: request.to_owned(),
                session: format!("{tag}{}", index % sessions),
                day: first_day + index,
                from: from.iter().map(|position| (*position).to_owned()).collect(),
                user: None,
                admin: false,
            })
            .collect()
    }

    /// The class, votes and share the proposal of `position` gives, when there is one.
    fn judged(position: &str, votes: &[Vote], map: &ObjectMap) -> Option<(String, u32, u32)> {
        propose_source(position, votes, map, Thresholds::default())
            .map(|proposal| (proposal.class, proposal.votes, proposal.share_per_mille))
    }

    fn patient(votes: u32, share: u32) -> (String, u32, u32) {
        ("patient".to_owned(), votes, share)
    }

    #[test]
    fn values_that_patient_uses_show_are_proposed_as_patients() {
        let votes = uses("a", PATIENT_USE, 20, 5, 1, &[SEARCH]);
        assert_eq!(
            judged(SEARCH, &votes, &map_with(None)),
            Some(patient(20, 1_000))
        );
    }

    #[test]
    fn the_site_thresholds_are_the_votes_and_sessions_needed() {
        let map = map_with(None);
        assert_eq!(
            judged(SEARCH, &uses("a", PATIENT_USE, 19, 5, 1, &[SEARCH]), &map),
            None
        );
        assert_eq!(
            judged(SEARCH, &uses("a", PATIENT_USE, 20, 4, 1, &[SEARCH]), &map),
            None
        );
        let lower = Thresholds {
            votes: 10,
            sessions: 2,
            share_per_mille: SHARE_PER_MILLE,
        };
        let votes = uses("a", PATIENT_USE, 10, 2, 1, &[SEARCH]);
        assert!(propose_source(SEARCH, &votes, &map, lower).is_some());
    }

    #[test]
    fn nine_tenths_of_the_votes_must_point_at_one_kind() {
        let map = map_with(None);
        let mut ninety = uses("a", PATIENT_USE, 18, 5, 1, &[SEARCH]);
        ninety.extend(uses("b", PRESCRIPTION_USE, 2, 2, 100, &[SEARCH]));
        assert_eq!(judged(SEARCH, &ninety, &map), Some(patient(20, 900)));
        let mut eighty_five = uses("a", PATIENT_USE, 17, 5, 1, &[SEARCH]);
        eighty_five.extend(uses("b", PRESCRIPTION_USE, 3, 3, 100, &[SEARCH]));
        assert_eq!(judged(SEARCH, &eighty_five, &map), None);
    }

    #[test]
    fn a_use_a_declared_source_of_its_kind_explains_does_not_count() {
        let map = map_with(None);
        let explained = uses("a", PATIENT_USE, 20, 5, 1, &[SEARCH, PATIENTS]);
        assert_eq!(judged(SEARCH, &explained, &map), None);
        // Ten explained uses leave ten, which is below the twenty the site needs.
        let mut partly = uses("a", PATIENT_USE, 10, 5, 1, &[SEARCH, PATIENTS]);
        partly.extend(uses("b", PATIENT_USE, 10, 5, 100, &[SEARCH]));
        assert_eq!(judged(SEARCH, &partly, &map), None);
    }

    #[test]
    fn a_declared_source_of_another_kind_does_not_explain_the_use() {
        let votes = uses("a", PATIENT_USE, 20, 5, 1, &[SEARCH, PRESCRIPTIONS]);
        assert_eq!(
            judged(SEARCH, &votes, &map_with(None)),
            Some(patient(20, 1_000))
        );
    }

    #[test]
    fn a_use_whose_request_has_no_kind_counts_toward_the_total_only() {
        let map = map_with(None);
        let unknown = uses("a", UNKNOWN_USE, 20, 5, 1, &[SEARCH]);
        assert_eq!(judged(SEARCH, &unknown, &map), None);
        let mut mostly = uses("a", PATIENT_USE, 18, 5, 1, &[SEARCH]);
        mostly.extend(uses("b", UNKNOWN_USE, 2, 2, 100, &[SEARCH]));
        assert_eq!(judged(SEARCH, &mostly, &map), Some(patient(20, 900)));
    }

    #[test]
    fn a_day_whose_uses_disagree_counts_toward_the_total_only() {
        let map = map_with(None);
        // Session `m` uses both kinds on day 0: that day is a vote for no kind.
        let mut votes = uses("a", PATIENT_USE, 19, 5, 1, &[SEARCH]);
        votes.push(Vote {
            slot: PATIENT_USE.to_owned(),
            session: "m".to_owned(),
            day: 0,
            from: vec![SEARCH.to_owned()],
            user: None,
            admin: false,
        });
        votes.push(Vote {
            slot: PRESCRIPTION_USE.to_owned(),
            session: "m".to_owned(),
            day: 0,
            from: vec![SEARCH.to_owned()],
            user: None,
            admin: false,
        });
        assert_eq!(judged(SEARCH, &votes, &map), Some(patient(20, 950)));
    }

    #[test]
    fn one_session_counts_once_a_day() {
        let votes: Vec<Vote> = (0..20)
            .map(|index| Vote {
                slot: PATIENT_USE.to_owned(),
                session: format!("s{}", index % 5),
                day: 0,
                from: vec![SEARCH.to_owned()],
                user: None,
                admin: false,
            })
            .collect();
        assert_eq!(judged(SEARCH, &votes, &map_with(None)), None);
    }

    #[test]
    fn a_field_that_does_not_read_like_an_identifier_is_never_proposed() {
        let map = map_with(None);
        for field in ["GET /api/search page", "GET /api/search results[].count"] {
            let votes = uses("a", PATIENT_USE, 20, 5, 1, &[field]);
            assert_eq!(judged(field, &votes, &map), None, "{field}");
        }
    }

    #[test]
    fn a_declared_or_paused_position_is_not_proposed() {
        let votes = uses("a", PATIENT_USE, 20, 5, 1, &[SEARCH]);
        let declared = serde_json::json!({"key": SEARCH, "class": "patient", "source": "rule"});
        let paused = serde_json::json!({"key": SEARCH, "class": "patient", "source": "rule", "paused": true});
        assert_eq!(judged(SEARCH, &votes, &map_with(Some(declared))), None);
        assert_eq!(judged(SEARCH, &votes, &map_with(Some(paused))), None);
    }

    #[test]
    fn a_vote_that_does_not_show_the_value_at_the_position_is_not_its_evidence() {
        let votes = uses("a", PATIENT_USE, 20, 5, 1, &[PATIENTS]);
        assert_eq!(judged(SEARCH, &votes, &map_with(None)), None);
    }

    #[test]
    fn the_field_is_the_last_dotted_part_of_the_location() {
        assert_eq!(field_of("GET /api/search results[].id"), "id");
        assert_eq!(field_of("GET /api/search results[].meta.id"), "id");
        assert_eq!(field_of("GET /api/search id"), "id");
        assert_eq!(field_of("GET /doctor/{id} path[1]"), "path[1]");
    }
}

#[cfg(test)]
mod tier_tests {
    use super::*;
    use std::collections::BTreeSet;

    const PATIENTS: &str = "GET /api/patients [].id";
    const SEARCH: &str = "GET /api/search [].id";
    const DELETE: &str = "DELETE /api/patients/{id} path[1]";

    fn thresholds() -> Thresholds {
        Thresholds::default()
    }

    /// A response position that awaits its kind's confirmation, so its tier is not judged yet.
    const AWAITING: &str = "GET /api/search results[].id";

    fn tiers(key: &str) -> SourceTier {
        match key {
            PATIENTS => SourceTier::Known(Tier::Own),
            SEARCH => SourceTier::Known(Tier::Public),
            _ => SourceTier::Unknown,
        }
    }

    /// [`tiers`], with `AWAITING` pending.
    fn awaiting(key: &str) -> SourceTier {
        match key {
            AWAITING => SourceTier::Pending,
            other => tiers(other),
        }
    }

    /// [`awaiting`], once the administrator has confirmed `AWAITING` as public.
    fn resolved_public(key: &str) -> SourceTier {
        match key {
            AWAITING => SourceTier::Known(Tier::Public),
            other => tiers(other),
        }
    }

    /// Stats for `units` non-admin identities that saw `values` values, `shared` of them
    /// by two units or more.
    fn stats(units: u32, values: u32, shared: u32) -> ResponseStats {
        ResponseStats {
            identified: true,
            units,
            values,
            shared,
            ..ResponseStats::default()
        }
    }

    /// Stats for `units` identities whose `values` values were each seen by one unit only,
    /// with complete records around them.
    fn own_stats(units: u32, values: u32) -> ResponseStats {
        ResponseStats {
            identified: true,
            units,
            values,
            complete_single: values,
            ..ResponseStats::default()
        }
    }

    #[test]
    fn single_unit_values_count_for_self_only_when_records_were_complete() {
        // Thirty values seen by one unit each, but another unit's full record may have
        // kept some of them back: no evidence either way.
        let truncated = ResponseStats {
            identified: true,
            units: 10,
            values: 30,
            complete_single: 0,
            ..ResponseStats::default()
        };
        assert_eq!(judge_tier(&truncated, thresholds()), None);
    }

    #[test]
    fn sharing_among_the_decided_values_blocks_self() {
        // One value of 31 decided values is seen by two units: 32 per mille, above the
        // self limit, and far below the public share.
        let shared_one = ResponseStats {
            identified: true,
            units: 10,
            values: 31,
            shared: 1,
            complete_single: 30,
            ..ResponseStats::default()
        };
        assert_eq!(judge_tier(&shared_one, thresholds()), None);
    }

    #[test]
    fn values_all_seen_by_many_identities_are_public_and_high() {
        let judged = judge_tier(&stats(12, 40, 40), thresholds()).unwrap();
        assert_eq!(judged.tier, Tier::Public);
        assert_eq!(judged.reliability, Reliability::High);
        assert_eq!(judged.agreement_per_mille, 1_000);
    }

    #[test]
    fn sessions_instead_of_identities_drop_reliability_one_step() {
        let mut unidentified = stats(12, 40, 40);
        unidentified.identified = false;
        let judged = judge_tier(&unidentified, thresholds()).unwrap();
        assert_eq!(judged.tier, Tier::Public);
        assert_eq!(judged.reliability, Reliability::Medium);
    }

    #[test]
    fn disjoint_units_are_self_and_high_only_with_enough_units() {
        let few = judge_tier(&own_stats(6, 30), thresholds()).unwrap();
        assert_eq!(few.tier, Tier::Own);
        assert_eq!(few.reliability, Reliability::Medium);
        let many = judge_tier(&own_stats(10, 30), thresholds()).unwrap();
        assert_eq!(many.reliability, Reliability::High);
        assert_eq!(many.agreement_per_mille, 1_000);
    }

    #[test]
    fn a_mixed_share_is_left_to_the_agent() {
        // Half the values shared: neither public nor self, and org needs the organisation.
        assert_eq!(judge_tier(&stats(8, 40, 20), thresholds()), None);
    }

    #[test]
    fn too_little_evidence_gives_no_tier() {
        assert_eq!(judge_tier(&stats(4, 40, 40), thresholds()), None);
        assert_eq!(judge_tier(&stats(12, 10, 10), thresholds()), None);
    }

    #[test]
    fn a_weak_judgement_without_identities_is_not_returned() {
        let mut weak = own_stats(6, 30);
        weak.identified = false;
        assert_eq!(judge_tier(&weak, thresholds()), None);
    }

    #[test]
    fn a_public_list_that_one_unit_changed_is_high_below_the_agreement() {
        // 137 of 141 values shared (971 per mille, below the agreement `high` needs), and the four values
        // only one unit saw all sit on that one of 48 units.
        let changed = ResponseStats {
            identified: true,
            units: 48,
            values: 141,
            shared: 137,
            single_holders: 1,
            ..ResponseStats::default()
        };
        let judged = judge_tier(&changed, thresholds()).unwrap();
        assert_eq!(
            (judged.tier, judged.reliability, judged.agreement_per_mille),
            (Tier::Public, Reliability::High, 971)
        );
    }

    #[test]
    fn a_public_list_with_a_private_value_on_every_unit_stays_medium() {
        // 380 of 400 values shared (950 per mille), and each of the 20 units holds one of the 20 values
        // only it saw: the single holders are all of them.
        let mixed = ResponseStats {
            identified: true,
            units: 20,
            values: 400,
            shared: 380,
            single_holders: 20,
            ..ResponseStats::default()
        };
        let judged = judge_tier(&mixed, thresholds()).unwrap();
        assert_eq!(
            (judged.tier, judged.reliability, judged.agreement_per_mille),
            (Tier::Public, Reliability::Medium, 950)
        );
    }

    #[test]
    fn a_tenth_of_the_units_holding_single_values_is_still_few() {
        let at_limit = ResponseStats {
            identified: true,
            units: 100,
            values: 300,
            shared: 290,
            single_holders: 10,
            ..ResponseStats::default()
        };
        assert_eq!(
            judge_tier(&at_limit, thresholds()).map(|judged| judged.reliability),
            Some(Reliability::High)
        );
        let over = ResponseStats {
            single_holders: 11,
            ..at_limit
        };
        assert_eq!(
            judge_tier(&over, thresholds()).map(|judged| judged.reliability),
            Some(Reliability::Medium)
        );
    }

    #[test]
    fn a_public_list_below_the_share_is_not_proposed_however_few_single_holders() {
        // 850 per mille shared: below the public share, and with no complete single values, no self either.
        let below = ResponseStats {
            identified: true,
            units: 48,
            values: 100,
            shared: 85,
            single_holders: 0,
            ..ResponseStats::default()
        };
        assert_eq!(judge_tier(&below, thresholds()), None);
    }

    #[test]
    fn a_public_list_with_too_few_units_stays_medium_however_few_single_holders() {
        // Nine units is below the twice the sessions `high` needs.
        let few = ResponseStats {
            identified: true,
            units: 9,
            values: 40,
            shared: 39,
            single_holders: 0,
            ..ResponseStats::default()
        };
        let judged = judge_tier(&few, thresholds()).unwrap();
        assert_eq!(
            (judged.tier, judged.reliability),
            (Tier::Public, Reliability::Medium)
        );
    }

    #[test]
    fn only_admin_units_get_values_back_and_the_others_are_refused() {
        let admin = ResponseStats {
            identified: true,
            admin_units: 1,
            refused_units: 5,
            ..ResponseStats::default()
        };
        let judged = judge_tier(&admin, thresholds()).unwrap();
        assert_eq!(judged.tier, Tier::Admin);
        assert_eq!(judged.reliability, Reliability::Medium);

        let strong = ResponseStats {
            refused_units: 10,
            ..admin
        };
        assert_eq!(
            judge_tier(&strong, thresholds()).map(|judged| judged.reliability),
            Some(Reliability::High)
        );
    }

    #[test]
    fn admin_values_seen_by_ordinary_units_are_not_admin() {
        let shared_with_admin = ResponseStats {
            admin_units: 1,
            refused_units: 10,
            units: 1,
            values: 1,
            ..ResponseStats::default()
        };
        assert_eq!(judge_tier(&shared_with_admin, thresholds()), None);
    }

    /// Votes for `DELETE` from `sessions` sessions: each vote shows its value at `from`, and
    /// the sessions, days and votes are spread so that none collapses into another.
    fn uses(count: u64, sessions: u64, from: impl Fn(u64) -> Vec<&'static str>) -> Evidence {
        let mut evidence = Evidence::default();
        for index in 0..count {
            evidence.add_vote(Vote {
                slot: DELETE.to_owned(),
                session: format!("s{}", index % sessions),
                day: index / sessions,
                from: from(index).into_iter().map(str::to_owned).collect(),
                user: None,
                admin: false,
            });
        }
        evidence
    }

    fn no_admins() -> BTreeSet<String> {
        BTreeSet::new()
    }

    #[test]
    fn a_request_that_only_takes_own_values_rarely_takes_public_ones() {
        let evidence = uses(40, 10, |_| vec![PATIENTS]);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.reliability, Reliability::High);
        assert_eq!(judged.public_per_mille, 0);
    }

    #[test]
    fn a_request_that_mostly_takes_public_values_accepts_them() {
        let evidence = uses(40, 10, |_| vec![SEARCH]);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert!(judged.accepts_public);
        assert_eq!(judged.public_per_mille, 1_000);
        assert_eq!(judged.reliability, Reliability::High);
    }

    #[test]
    fn a_middle_share_gives_no_acceptance() {
        // 4 of 40 judged votes (100 per mille) took public values: neither rare nor common.
        let evidence = uses(40, 10, |index| {
            if index < 4 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        assert_eq!(
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn a_middle_share_is_undecided_and_the_share_is_reported() {
        // 4 of 40 judged votes (100 per mille) took public values: neither rare nor common, so no judgement, and the
        // share is what the administrator is shown.
        let evidence = uses(40, 10, |index| {
            if index < 4 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        let share =
            undecided_public_share(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert_eq!(share.votes, 40);
        assert_eq!(share.sessions, 10);
        assert_eq!(share.public_per_mille, 100);
        assert_eq!(share.pending_per_mille, 0);
    }

    #[test]
    fn a_share_the_rules_settle_is_not_undecided() {
        let rare = uses(40, 10, |_| vec![PATIENTS]);
        assert_eq!(
            undecided_public_share(&rare, tiers, &no_admins(), true, thresholds()),
            None
        );
        let common = uses(40, 10, |_| vec![SEARCH]);
        assert_eq!(
            undecided_public_share(&common, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn a_middle_share_over_too_few_votes_is_not_reported() {
        let evidence = uses(4, 2, |index| {
            if index == 0 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        assert_eq!(
            undecided_public_share(&evidence, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn a_share_the_pending_votes_could_still_move_is_not_reported() {
        // The 198 votes of the pending test above: all 21 wait on their kind, the rest are the own values. While they
        // wait, no public vote is counted, and the share is pending only: 106 per mille could still turn into an
        // acceptance or a refusal, so it is not reported (the position of the first learning round in the lab).
        let evidence = uses(198, 10, |index| {
            if index < 21 {
                vec![AWAITING]
            } else {
                vec![PATIENTS]
            }
        });
        assert_eq!(
            undecided_public_share(&evidence, awaiting, &no_admins(), true, thresholds()),
            None
        );
        // Once they are settled as public, the share is public and nothing is left to move: it is reported.
        let settled =
            undecided_public_share(&evidence, resolved_public, &no_admins(), true, thresholds())
                .unwrap();
        assert_eq!(
            (settled.public_per_mille, settled.pending_per_mille),
            (106, 0)
        );
    }

    #[test]
    fn a_share_is_reported_only_where_no_pending_vote_can_settle_it() {
        // 50 public and 56 pending of 1000 votes: the public share is above the refusal line, and public and pending
        // together stay below the acceptance line, so the pending votes cannot change the outcome. Reported.
        let reported = uses(1_000, 10, |index| {
            if index < 50 {
                vec![SEARCH]
            } else if index < 106 {
                vec![AWAITING]
            } else {
                vec![PATIENTS]
            }
        });
        let share =
            undecided_public_share(&reported, awaiting, &no_admins(), true, thresholds()).unwrap();
        assert_eq!((share.public_per_mille, share.pending_per_mille), (50, 56));
        // 100 public and 150 pending: 150 pending votes that turn out public would make it an acceptance. Not reported.
        let could_accept = uses(1_000, 10, |index| {
            if index < 100 {
                vec![SEARCH]
            } else if index < 250 {
                vec![AWAITING]
            } else {
                vec![PATIENTS]
            }
        });
        assert_eq!(
            undecided_public_share(&could_accept, awaiting, &no_admins(), true, thresholds()),
            None
        );
        // Exactly 10 per mille public is a refusal the rules give, not a share left open.
        let refused = uses(1_000, 10, |index| {
            if index < 10 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        assert_eq!(
            undecided_public_share(&refused, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn a_middle_share_is_reported_whatever_reliability_the_rules_could_give() {
        // Without identities the rules grade one step lower, and this evidence gives them no judgement at all. The
        // share is still open, since only the shares decide it.
        let evidence = uses(40, 10, |index| {
            if index < 4 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        assert!(
            undecided_public_share(&evidence, tiers, &no_admins(), false, thresholds()).is_some()
        );
    }

    #[test]
    fn a_vote_mixing_own_and_public_values_is_not_public() {
        let evidence = uses(40, 10, |_| vec![SEARCH, PATIENTS]);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.public_per_mille, 0);
    }

    #[test]
    fn an_admin_session_taking_public_values_does_not_count() {
        // Sessions s0 and s1 are admins and take public values; the rest take their own.
        let evidence = uses(40, 10, |index| {
            if index % 10 < 2 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        let admins: BTreeSet<String> = ["s0", "s1"].iter().map(|s| (*s).to_owned()).collect();
        let judged = judge_accepts_public(&evidence, tiers, &admins, true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.sessions, 8);
        assert_eq!(judged.public_per_mille, 0);
    }

    #[test]
    fn a_refused_session_taking_public_values_does_not_count() {
        // Sessions s0 and s1 take public values, but Jev refused them at this position.
        let mut evidence = uses(40, 10, |index| {
            if index % 10 < 2 {
                vec![SEARCH]
            } else {
                vec![PATIENTS]
            }
        });
        for session in ["s0", "s1"] {
            evidence.add_denial(Denial {
                slot: DELETE.to_owned(),
                session: session.to_owned(),
                day: 0,
            });
        }
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.sessions, 8);
        assert_eq!(judged.public_per_mille, 0);
    }

    #[test]
    fn values_of_unknown_tier_are_not_judged() {
        let evidence = uses(40, 10, |_| vec!["GET /unknown [].id"]);
        assert_eq!(
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn without_identities_the_acceptance_drops_one_step() {
        let evidence = uses(40, 10, |_| vec![PATIENTS]);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), false, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.reliability, Reliability::Medium);
    }

    #[test]
    fn pending_votes_block_the_conclusion_the_settled_ones_would_give() {
        // 198 votes: 21 show a value at a position awaiting its kind, 177 show own values only. With the pending
        // ones unknown the public share is 0 and the position refuses; with them pending, all 21 could be public,
        // a share of 106 per mille, which gives no conclusion. Settled as public, the share is still 106.
        let evidence = uses(198, 10, |index| {
            if index < 21 {
                vec![AWAITING]
            } else {
                vec![PATIENTS]
            }
        });
        let unknown = |key: &str| match key {
            AWAITING => SourceTier::Unknown,
            other => tiers(other),
        };
        let before = judge_accepts_public(&evidence, unknown, &no_admins(), true, thresholds());
        assert_eq!(before.map(|judged| judged.accepts_public), Some(false));
        assert_eq!(
            judge_accepts_public(&evidence, awaiting, &no_admins(), true, thresholds()),
            None
        );
        assert_eq!(
            judge_accepts_public(&evidence, resolved_public, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn a_vote_with_a_non_public_source_is_not_pending() {
        // Each vote shows a pending position and an own one: the own one settles it as not public.
        let evidence = uses(40, 10, |_| vec![AWAITING, PATIENTS]);
        let judged =
            judge_accepts_public(&evidence, awaiting, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!((judged.votes, judged.public_per_mille), (40, 0));
        assert_eq!(judged.reliability, Reliability::High);
    }

    #[test]
    fn a_vote_with_a_public_and_a_pending_source_is_pending_not_public() {
        // Were these votes public, their share would accept: pending, they give no conclusion yet.
        let evidence = uses(40, 10, |_| vec![SEARCH, AWAITING]);
        assert_eq!(
            judge_accepts_public(&evidence, awaiting, &no_admins(), true, thresholds()),
            None
        );
        let judged =
            judge_accepts_public(&evidence, resolved_public, &no_admins(), true, thresholds())
                .unwrap();
        assert!(judged.accepts_public);
        assert_eq!(judged.public_per_mille, 1_000);
    }

    #[test]
    fn a_refusal_holds_when_every_pending_vote_is_public() {
        // 1000 votes, 5 of them pending: were all five public, that is 5 per mille, still rarely public.
        let evidence = uses(1_000, 20, |index| {
            if index < 5 {
                vec![AWAITING]
            } else {
                vec![PATIENTS]
            }
        });
        let judged =
            judge_accepts_public(&evidence, awaiting, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(
            (judged.votes, judged.public_per_mille, judged.reliability),
            (1_000, 0, Reliability::High)
        );
    }

    /// Votes for `DELETE` from `sessions` sessions, each shown at `from`, where session `s<k>` belongs
    /// to the user `u<k % users>`. Spread as `uses` spreads them.
    fn identified_uses(count: u64, sessions: u64, users: u64, from: &str) -> Evidence {
        let mut evidence = Evidence::default();
        for index in 0..count {
            let session = index % sessions;
            evidence.add_vote(Vote {
                slot: DELETE.to_owned(),
                session: format!("s{session}"),
                day: index / sessions,
                from: vec![from.to_owned()],
                user: Some(format!("u{}", session % users)),
                admin: false,
            });
        }
        evidence
    }

    #[test]
    fn with_identities_the_sessions_of_each_user_count_once() {
        // Forty votes from twenty sessions of ten users: ten units, enough for high.
        let evidence = identified_uses(40, 20, 10, PATIENTS);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()).unwrap();
        assert!(!judged.accepts_public);
        assert_eq!(judged.sessions, 10);
        assert_eq!(judged.reliability, Reliability::High);
    }

    #[test]
    fn the_sessions_of_one_user_are_one_unit() {
        // Forty votes from twenty sessions of one user: one unit, below the five the thresholds need.
        let evidence = identified_uses(40, 20, 1, PATIENTS);
        assert_eq!(
            judge_accepts_public(&evidence, tiers, &no_admins(), true, thresholds()),
            None
        );
    }

    #[test]
    fn without_identities_the_same_votes_count_by_session_and_drop_a_step() {
        let evidence = identified_uses(40, 20, 1, PATIENTS);
        let judged =
            judge_accepts_public(&evidence, tiers, &no_admins(), false, thresholds()).unwrap();
        assert_eq!(judged.sessions, 20);
        assert_eq!(judged.reliability, Reliability::Medium);
    }

    #[test]
    fn an_administrator_session_on_an_identified_site_is_left_out() {
        // Sessions s0 to s9 are the administrator's: their twenty votes are left out, and the
        // other twenty count from ten users, one medium judgement.
        let evidence = identified_uses(40, 20, 10, PATIENTS);
        let admins: BTreeSet<String> = (0..10).map(|index| format!("s{index}")).collect();
        let judged = judge_accepts_public(&evidence, tiers, &admins, true, thresholds()).unwrap();
        assert_eq!((judged.votes, judged.sessions), (20, 10));
        assert_eq!(judged.reliability, Reliability::Medium);
    }

    #[test]
    fn the_administrator_sessions_are_those_that_showed_the_role() {
        let mut evidence = uses(4, 2, |_| vec![PATIENTS]);
        evidence.add_vote(Vote {
            slot: DELETE.to_owned(),
            session: "boss".to_owned(),
            day: 9,
            from: vec![PATIENTS.to_owned()],
            user: Some("u9".to_owned()),
            admin: true,
        });
        assert_eq!(
            evidence.admin_sessions(),
            BTreeSet::from(["boss".to_owned()])
        );
    }
}

/// Most fingerprints a unit's evidence keeps at one response position on one UTC day. The smallest
/// are kept. A unit whose values went past this is incomplete there, see [`TierFact::Seen`].
pub const UNIT_FINGERPRINTS_MAX: usize = 64;

/// The role label an administrator's session shows (`trace.session.identity.role`).
pub const ADMIN_ROLE: &str = "admin";

/// What one decision record says about the response positions it showed, for the tier evidence
/// (docs/07 section 7.9.16). A unit is the user the session showed when the site declares user
/// identities, and the session otherwise. Only the origin's own answers count, as for uses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum TierFact {
    /// A non-admin unit got a 2xx carrying values at a response position. `fingerprints` are the
    /// values it saw there. `complete` is false when the record kept only the smallest values of
    /// the position, so the unit may have seen more.
    Seen {
        /// The response position, `METHOD route location`.
        slot: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
        /// The fingerprints the record kept at the position.
        fingerprints: Vec<String>,
        /// Whether the record kept every value the position showed.
        complete: bool,
        /// The organisation the session showed, when the site declares an organisation identity and the
        /// session showed one.
        org: Option<String>,
        /// The largest fingerprint the record kept, when the record kept only the smallest values: it proves the
        /// unit did not see a value below it that the record does not hold. `Some("")` when the record proves
        /// nothing, because the response showed more values than were read. `None` when the record kept every
        /// value.
        proven_below: Option<String>,
    },
    /// An admin unit got a 2xx carrying values at a response position.
    Admin {
        /// The response position.
        slot: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
    /// A non-admin unit was refused a request on a route: `METHOD route`, the prefix that the
    /// route's response positions share.
    Refused {
        /// The route, `METHOD route`.
        route: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
    /// The record kept fewer positions than the response showed, so the unit may have seen a
    /// position the record did not keep. It is incomplete at every position that day.
    Capped {
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
}

/// Whether the origin answered 2xx and the gateway let the answer through. A use counts by this test,
/// and so does a response's evidence.
#[must_use]
fn answered_and_allowed(record: &DecisionFacts) -> bool {
    record.outcome == Outcome::Allowed
        && record
            .status
            .is_some_and(|status| (200..300).contains(&status))
        && matches!(
            record.decision_path,
            DecisionPath::FastAllow | DecisionPath::CachedAllow | DecisionPath::JevAllow
        )
}

/// Whether Jev refused the record's request, or the origin answered 401 or 403. Both the tier evidence and
/// the function evidence count a refusal this way.
fn was_refused(record: &DecisionFacts) -> bool {
    record.decision_path == DecisionPath::JevDeny || matches!(record.status, Some(401 | 403))
}

/// Whether the request went through and the origin answered 200 to 399 (docs/07 section 7.9.19). Unlike
/// [`answered_and_allowed`], a redirect counts: a form that answers with one went through. The step that let
/// the request through must be a fast allow, a cached allow or Jev's allow.
fn went_through(record: &DecisionFacts) -> bool {
    record.outcome == Outcome::Allowed
        && record
            .status
            .is_some_and(|status| (200..400).contains(&status))
        && matches!(
            record.decision_path,
            DecisionPath::FastAllow | DecisionPath::CachedAllow | DecisionPath::JevAllow
        )
}

/// Whether the record's session is an administrator's, by the role it showed.
fn is_admin(record: &DecisionFacts) -> bool {
    identity_of(record).and_then(|identity| identity.role.as_deref()) == Some(ADMIN_ROLE)
}

/// The identity a record's session showed, when it showed one.
fn identity_of(record: &DecisionFacts) -> Option<&TraceIdentity> {
    record
        .trace
        .session
        .as_ref()
        .and_then(|session| session.identity.as_ref())
}

/// The user label the record's session showed, when it showed one.
fn user_label(record: &DecisionFacts) -> Option<&str> {
    identity_of(record)
        .and_then(|identity| identity.user.as_deref())
        .filter(|user| !user.is_empty())
}

/// The unit a record counts as: the user, when the site declares user identities, and the session
/// otherwise. `None` when there is nothing to count: an anonymous session, or a site with users where
/// the session has shown none.
fn unit_of(record: &DecisionFacts, identified: bool) -> Option<&str> {
    if identified {
        user_label(record)
    } else {
        Some(record.session.as_str()).filter(|session| !session.is_empty())
    }
}

/// The `METHOD route` a response position key starts with: `GET /api/patients` for
/// `GET /api/patients [].id`. `None` for a key without a route.
#[must_use]
pub fn route_prefix(slot: &str) -> Option<String> {
    let mut parts = slot.splitn(3, ' ');
    let method = parts.next()?;
    let route = parts.next()?;
    (!method.is_empty() && !route.is_empty()).then(|| format!("{method} {route}"))
}

/// The organisation label the record's session showed, when it showed one.
fn org_label(record: &DecisionFacts) -> Option<&str> {
    identity_of(record)
        .and_then(|identity| identity.org.as_deref())
        .filter(|org| !org.is_empty())
}

/// The tier facts of one decision record. `identified` says whether the site declares user identity
/// positions, and `org_declared` whether it declares an organisation identity, which makes each fact carry
/// the organisation the session showed. A record of an anonymous session, or of a site with users where the
/// session showed no user, yields nothing.
#[must_use]
pub fn observe_tiers(
    record: &DecisionFacts,
    identified: bool,
    org_declared: bool,
) -> Vec<TierFact> {
    let Some(unit) = unit_of(record, identified).map(str::to_owned) else {
        return Vec::new();
    };
    let day = record.at_millis / DAY_MILLIS;
    let admin = is_admin(record);
    let org = org_declared
        .then(|| org_label(record).map(str::to_owned))
        .flatten();
    let mut facts = Vec::new();
    if answered_and_allowed(record)
        && let Some(response) = &record.trace.response
    {
        // A response with more values than were read shows the first ones only: nothing below the smallest
        // fingerprints proves that a value is absent.
        let partial = response.values >= RESPONSE_VALUES_MAX;
        for (slot, digests) in &response.fingerprints {
            if digests.is_empty() {
                continue;
            }
            if admin {
                facts.push(TierFact::Admin {
                    slot: slot.clone(),
                    unit: unit.clone(),
                    day,
                });
            } else {
                facts.push(TierFact::Seen {
                    slot: slot.clone(),
                    unit: unit.clone(),
                    day,
                    fingerprints: digests.clone(),
                    complete: digests.len() < FINGERPRINTS_PER_SLOT_MAX,
                    org: org.clone(),
                    proven_below: if partial {
                        Some(String::new())
                    } else if digests.len() < FINGERPRINTS_PER_SLOT_MAX {
                        None
                    } else {
                        digests.iter().max().cloned()
                    },
                });
            }
        }
        if !admin && response.fingerprints.len() >= FINGERPRINT_SLOTS_MAX {
            facts.push(TierFact::Capped {
                unit: unit.clone(),
                day,
            });
        }
    }
    if was_refused(record)
        && !admin
        && let Some(route) = record
            .trace
            .values
            .iter()
            .find_map(|value| value.slot.as_deref())
            .and_then(route_prefix)
    {
        facts.push(TierFact::Refused { route, unit, day });
    }
    facts
}

/// One non-admin unit's evidence at one response position over the window: the fingerprints it saw
/// there, and whether every record of it kept all the values the position showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenUnit {
    /// The unit's label: the keyed hash of the user or session, as stored. It orders the units of a large
    /// organisation for the pair comparison, see [`ORG_PAIR_UNITS_MAX`].
    pub label: String,
    /// The fingerprints the unit saw at the position, over the window.
    pub fingerprints: Vec<String>,
    /// Whether none of its records at the position was cut to the smallest values.
    pub complete: bool,
    /// The organisation the unit showed at the position, when it showed one. A unit that showed two on one
    /// day, or none, has `None`.
    pub org: Option<String>,
    /// How far the unit's records prove what it did not see, for the organisation judgement. A value that is
    /// not in `fingerprints` and is below this was not seen by the unit: a record that kept the smallest
    /// values holds every value below its largest. It is the smallest such bound of the unit's records, so
    /// a value below it is absent from every one of them. `None` when every record kept all its values.
    /// `Some("")` proves nothing, and so does a unit one of whose records was capped.
    pub proven_below: Option<String>,
}

/// Whether a proof bound proves `fingerprint` unseen: no bound proves everything, and a bound proves the
/// values below it.
fn bound_proves(bound: Option<&str>, fingerprint: &str) -> bool {
    bound.is_none_or(|bound| fingerprint < bound)
}

/// The weaker of two proof bounds: the one that proves fewer values.
fn weaker<'a>(a: Option<&'a str>, b: Option<&'a str>) -> Option<&'a str> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(bound), None) | (None, Some(bound)) => Some(bound),
        (None, None) => None,
    }
}

/// The tier evidence of one response position over the window, as the control plane reads it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TierEvidence {
    /// The non-admin units that saw values at the position.
    pub seen: Vec<SeenUnit>,
    /// The admin units that got a 2xx carrying values at the position.
    pub admin_units: u32,
    /// The non-admin units refused a request on the position's route.
    pub refused_units: u32,
    /// For each valid organisation, how many different units the site showed under it anywhere in the window:
    /// the denominator of [`ORG_PARTICIPATION_MIN_PER_MILLE`]. An organisation missing from it counts the units
    /// that hold values at the position, which never loosens the check.
    pub org_units: BTreeMap<String, u32>,
}

/// The counts [`judge_tier`] reads, from the evidence of one response position. `org_declared` says whether the
/// site declares an organisation identity, which adds the counts by organisation.
#[must_use]
pub fn response_stats(
    evidence: &TierEvidence,
    identified: bool,
    org_declared: bool,
) -> ResponseStats {
    let mut holders: BTreeMap<&str, u32> = BTreeMap::new();
    for unit in &evidence.seen {
        for fingerprint in &unit.fingerprints {
            *holders.entry(fingerprint.as_str()).or_default() += 1;
        }
    }
    let incomplete = evidence.seen.iter().filter(|unit| !unit.complete).count();
    let mut complete_single = 0_u32;
    for unit in &evidence.seen {
        // Every other unit's records must be complete, so none of them could have seen this unit's
        // single values without the record keeping them.
        let others_incomplete = incomplete - usize::from(!unit.complete);
        if others_incomplete == 0 {
            let single = unit
                .fingerprints
                .iter()
                .filter(|fingerprint| holders.get(fingerprint.as_str()) == Some(&1))
                .count();
            complete_single = complete_single.saturating_add(saturating_count(single));
        }
    }
    let single_holders = evidence
        .seen
        .iter()
        .filter(|unit| {
            unit.fingerprints
                .iter()
                .any(|fingerprint| holders.get(fingerprint.as_str()) == Some(&1))
        })
        .count();
    let by_org = if org_declared {
        org_stats(&evidence.seen, &evidence.org_units)
    } else {
        ResponseStats::default()
    };
    ResponseStats {
        identified,
        units: saturating_count(evidence.seen.len()),
        values: saturating_count(holders.len()),
        shared: saturating_count(holders.values().filter(|count| **count >= 2).count()),
        complete_single,
        single_holders: saturating_count(single_holders),
        admin_units: evidence.admin_units,
        refused_units: evidence.refused_units,
        org_declared,
        ..by_org
    }
}

/// The organisation a unit showed, when it showed one.
fn org_of(unit: &SeenUnit) -> Option<&str> {
    unit.org.as_deref().filter(|org| !org.is_empty())
}

/// The weakest proof bound among the units of a group: the bound of the unit that proves the fewest values.
fn weakest_bound<'a>(group: &[&'a SeenUnit]) -> Option<&'a str> {
    group.iter().fold(None, |bound, unit| {
        weaker(bound, unit.proven_below.as_deref())
    })
}

/// The distinct values of the units of one organisation that take part in the comparison, and the share of the
/// pairs of its units, in thousandths, that share the position (docs/design-records/designs/org-tier-learning.md
/// section 2.3 (2)). `group` is the units of the organisation that hold values at the position and `org_units`
/// the units the site showed under it anywhere in the window.
///
/// 1. The organisation abstains, with a share of zero, when any unit of it was cut (not `complete`): a cut unit
///    keeps only its smallest fingerprints, and the smallest of two long department lists can be the same few
///    organisation-wide values, so the overlap of what was kept can exceed the real one. Leaving the cut units
///    out instead would let the whole lists of one department carry the organisation.
/// 2. A unit with fewer than [`ORG_PAIR_FINGERPRINTS_MIN`] values takes part in no pair and counts no value. The
///    units that take part must be [`ORG_PARTICIPATION_MIN_PER_MILLE`] of `org_units` (or of `group` when that
///    is larger) and at least two, or the share is zero. Counted before the cut to
///    [`ORG_PAIR_UNITS_MAX`] units, which are the first by label in byte order, so that the units compared do
///    not depend on the lists they saw.
/// 3. A pair shares when `|A ∩ B|` is [`ORG_PAIR_OVERLAP_MIN_PER_MILLE`] of the longer of the two lists.
/// 4. The share is the sharing pairs of all pairs, rounded down.
///
/// Units without an organisation are in no group and not in `org_units`: they count against the position
/// through [`ORG_UNKNOWN_MAX_PER_MILLE`] of all units, not in the denominator of this share.
fn overlap_of(group: &[&SeenUnit], org_units: usize) -> (usize, u32) {
    if group.iter().any(|unit| !unit.complete) {
        return (0, 0);
    }
    let mut units: Vec<&SeenUnit> = group
        .iter()
        .copied()
        .filter(|unit| unit.fingerprints.len() >= ORG_PAIR_FINGERPRINTS_MIN)
        .collect();
    let denominator = org_units.max(group.len());
    if units.len() < 2
        || units.len() * 1_000
            < denominator * usize::try_from(ORG_PARTICIPATION_MIN_PER_MILLE).unwrap_or(1_000)
    {
        return (0, 0);
    }
    if units.len() > ORG_PAIR_UNITS_MAX {
        units.sort_by(|a, b| a.label.as_bytes().cmp(b.label.as_bytes()));
        units.truncate(ORG_PAIR_UNITS_MAX);
    }
    let values: BTreeSet<&str> = units
        .iter()
        .flat_map(|unit| unit.fingerprints.iter().map(String::as_str))
        .collect();
    let mut pairs = 0_usize;
    let mut sharing = 0_usize;
    for (index, first) in units.iter().enumerate() {
        let held: BTreeSet<&str> = first.fingerprints.iter().map(String::as_str).collect();
        for second in &units[index + 1..] {
            pairs += 1;
            let longer = held.len().max(second.fingerprints.len());
            let common = second
                .fingerprints
                .iter()
                .filter(|fingerprint| held.contains(fingerprint.as_str()))
                .count();
            if common * 1_000
                >= longer * usize::try_from(ORG_PAIR_OVERLAP_MIN_PER_MILLE).unwrap_or(1_000)
            {
                sharing += 1;
            }
        }
    }
    let share = u32::try_from(sharing * 1_000 / pairs.max(1)).unwrap_or(1_000);
    (values.len(), share)
}

/// The counts by organisation of the units at one response position. Only the organisation fields are set.
fn org_stats(units: &[SeenUnit], org_units: &BTreeMap<String, u32>) -> ResponseStats {
    // The units of each organisation, and the units without one.
    let mut by_org: BTreeMap<&str, Vec<&SeenUnit>> = BTreeMap::new();
    let mut unknown: Vec<&SeenUnit> = Vec::new();
    for unit in units {
        match org_of(unit) {
            Some(org) => by_org.entry(org).or_default().push(unit),
            None => unknown.push(unit),
        }
    }
    // Per value: the organisations whose units held it, and whether a unit without an organisation did.
    let mut holders: BTreeMap<&str, (BTreeSet<&str>, bool)> = BTreeMap::new();
    for unit in units {
        for fingerprint in &unit.fingerprints {
            let entry = holders.entry(fingerprint.as_str()).or_default();
            match org_of(unit) {
                Some(org) => {
                    entry.0.insert(org);
                }
                None => entry.1 = true,
            }
        }
    }
    // What the units outside an organisation prove about the values it alone saw: the weakest bound among them.
    // The bounds of the organisations and of the unknown units are sorted, so that the weakest outside one
    // organisation is the first of the first two entries that is not its own.
    let mut bounds: Vec<(Option<&str>, Option<&str>)> = by_org
        .iter()
        .map(|(org, group)| (Some(*org), weakest_bound(group)))
        .collect();
    if !unknown.is_empty() {
        bounds.push((None, weakest_bound(&unknown)));
    }
    // `None` as a bound proves everything, so it sorts last.
    bounds.sort_by(|a, b| match (a.1, b.1) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
    let outside = |org: &str| {
        bounds
            .iter()
            .find(|(owner, _)| *owner != Some(org))
            .map(|(_, bound)| *bound)
    };
    let mut cross_org_shared = 0_usize;
    let mut complete_single_org = 0_usize;
    for (fingerprint, (orgs, unknown_holder)) in &holders {
        if orgs.len() >= 2 {
            cross_org_shared += 1;
        } else if let (1, false, Some(org)) = (orgs.len(), *unknown_holder, orgs.iter().next())
            // No unit outside the organisation held it, so each of them must prove it did not see it.
            && outside(org).is_none_or(|bound| bound_proves(bound, fingerprint))
        {
            complete_single_org += 1;
        }
    }
    let mut multi_user_orgs = 0_usize;
    let mut intra_org_values = 0_usize;
    let mut intra_org_min_per_mille = 1_000_u32;
    for (org, group) in by_org.iter().filter(|(_, group)| group.len() >= 2) {
        multi_user_orgs += 1;
        let known = org_units
            .get(*org)
            .map_or(0, |count| usize::try_from(*count).unwrap_or(usize::MAX));
        let (values, share) = overlap_of(group, known);
        intra_org_values += values;
        intra_org_min_per_mille = intra_org_min_per_mille.min(share);
    }
    if multi_user_orgs == 0 {
        intra_org_min_per_mille = 0;
    }
    ResponseStats {
        orgs: saturating_count(by_org.len()),
        unknown_org_units: saturating_count(unknown.len()),
        cross_org_shared: saturating_count(cross_org_shared),
        complete_single_org: saturating_count(complete_single_org),
        multi_user_orgs: saturating_count(multi_user_orgs),
        intra_org_values: saturating_count(intra_org_values),
        intra_org_min_per_mille,
        ..ResponseStats::default()
    }
}

/// One request's function evidence (docs/07 section 7.9.19). A function is a method and a route template,
/// see [`function_key`]. A unit is the user the session showed when the site declares user identities, and
/// the session otherwise, as the tier evidence counts it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum FunctionFact {
    /// An ordinary unit used the function.
    Used {
        /// The function key, `METHOD template`.
        function: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
    /// A unit without an identity used the function: a session that showed no user on a site that declares
    /// users, or a request without a session, counted by its client address.
    Anonymous {
        /// The function key, `METHOD template`.
        function: String,
        /// `s:` and the session label, or `a:` and the client address.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
    /// An administrator's unit used the function.
    Admin {
        /// The function key, `METHOD template`.
        function: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
    /// An ordinary unit was refused the function.
    Refused {
        /// The function key, `METHOD template`.
        function: String,
        /// The unit.
        unit: String,
        /// The UTC day of the record.
        day: u64,
    },
}

/// The function key of a request: `METHOD template`, for example `GET /api/patients/{id}`. `HEAD` counts as
/// `GET`. `None` for a method that is not three to seven upper-case ASCII letters, for `OPTIONS` (a preflight
/// is no function), for a path [`function_template`] cannot name, and for a key longer than [`KEY_MAX`] bytes.
#[must_use]
pub fn function_key(method: &str, path: &str) -> Option<String> {
    let method = match method {
        "HEAD" => "GET",
        "OPTIONS" => return None,
        other => other,
    };
    let letters =
        (3..=7).contains(&method.len()) && method.bytes().all(|byte| byte.is_ascii_uppercase());
    if !letters {
        return None;
    }
    let key = format!("{method} {}", function_template(path)?);
    (key.len() <= KEY_MAX).then_some(key)
}

/// The unit of a request that counts with no identity: its session, or its client address when it has no
/// session (`s:` or `a:`). `None` when it has neither.
fn anonymous_unit(record: &DecisionFacts) -> Option<String> {
    if !record.session.is_empty() {
        Some(format!("s:{}", record.session))
    } else if !record.client.is_empty() {
        Some(format!("a:{}", record.client))
    } else {
        None
    }
}

/// The function facts of one decision record (docs/07 section 7.9.19): none, one, or, for an administrator's
/// request on an entry, two. Each fact is one unit's use or refusal of one function.
///
/// A request that went through (see [`went_through`]) is a use. A request Jev refused, or that the origin
/// refused with 401 or 403, is a refusal. A bypassed request is no fact. The unit is the one
/// [`observe_tiers`] counts, with one addition: a unit that shows no identity is kept apart as anonymous,
/// since the rules must tell that ordinary units were around. `identified` says whether the site declares
/// user identity positions.
///
/// On an entry, a request that went through counts as an ordinary use whoever made it, so an entry is never
/// proposed as an administrator function. A refused request on an entry is no fact. An administrator's request on
/// an entry also counts as an administrator use: the unit is then left out of the site's ordinary units
/// (`site_ordinary_units`), so an administrator who only logged in is no bystander. Same for the administrator's
/// session with no identity: its requests count as anonymous, so the first requests of an administrator whose user
/// is not yet declared do not propose the function.
#[must_use]
pub fn observe_functions(record: &DecisionFacts, identified: bool) -> Vec<FunctionFact> {
    if record.trace.bypass.is_some() {
        return Vec::new();
    }
    let Some(function) = function_key(&record.method, &record.path) else {
        return Vec::new();
    };
    let day = record.at_millis / DAY_MILLIS;
    let on_entry = record.trace.entry.is_some();
    let primary = unit_of(record, identified).map(str::to_owned);
    if went_through(record) {
        return match primary {
            Some(unit) if is_admin(record) && !on_entry => vec![FunctionFact::Admin {
                function,
                unit,
                day,
            }],
            // On an entry the administrator is also an ordinary use, which keeps the entry out of the proposals.
            Some(unit) if is_admin(record) => vec![
                FunctionFact::Used {
                    function: function.clone(),
                    unit: unit.clone(),
                    day,
                },
                FunctionFact::Admin {
                    function,
                    unit,
                    day,
                },
            ],
            Some(unit) => vec![FunctionFact::Used {
                function,
                unit,
                day,
            }],
            None => anonymous_unit(record)
                .map(|unit| FunctionFact::Anonymous {
                    function,
                    unit,
                    day,
                })
                .into_iter()
                .collect(),
        };
    }
    if was_refused(record) && !on_entry && !is_admin(record) {
        return primary
            .map(|unit| FunctionFact::Refused {
                function,
                unit,
                day,
            })
            .into_iter()
            .collect();
    }
    Vec::new()
}

/// A function key the learning counts, with the distinct units that used it over the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionUse {
    /// The function key, `METHOD template`.
    pub key: String,
    /// The distinct units that used it.
    pub units: u32,
}

/// Light siblings that are values, not route words (`is_plain_word`), at least this many, make the segment
/// they differ at `{id}` (docs/07 section 7.9.19).
pub const MERGE_IDS_MIN: usize = 10;
/// Light siblings that are route words, at least this many, make the segment they differ at `{name}`. It is
/// far above [`MERGE_IDS_MIN`]: route words such as `users` and `orders` contain no digit either, and a
/// small site has not yet reached the units to tell them from names.
pub const MERGE_WORDS_MIN: usize = 50;
/// Function keys one learning pass analyzes at most, the units used most first.
pub const FUNCTION_KEYS_MAX: usize = 20_000;

/// The segment a merged value becomes: `{id}` covers a value and no route word (docs/07 section 7.9.18).
const MERGED_ID: &str = "{id}";
/// The segment a merged route word becomes: `{name}` covers any segment, so it is the wider placeholder.
const MERGED_NAME: &str = "{name}";

/// A function key as the merge works on it.
struct Merging<'a> {
    /// The key as the decision records name it.
    key: &'a str,
    /// The method.
    method: &'a str,
    /// The segments of the template, as merged so far.
    segments: Vec<String>,
    /// The units that used the key.
    units: u32,
    /// Whether the key is kept as it is: a key under a named route, or one that is no function key.
    held: bool,
}

/// The segments of a path, without the empty ones its slashes leave.
fn segments_of(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// Maps each function key to the key its evidence is counted under: itself, or the key it merges into
/// (docs/07 section 7.9.19). The result has an entry for every distinct key of `uses`.
///
/// Segments merge level by level, from the first one. At a level, the keys sharing a method and the segments
/// already decided before it form a group. In a group, each value of the segment at the level, other than a
/// placeholder (`{id}` or `{name}`), is a child, weighed by the most units any of its keys used. A child
/// lighter than `thresholds.sessions` is light. When at least [`MERGE_IDS_MIN`] light children are values,
/// not route words (`is_plain_word`), every one of them becomes `{id}` at that level. When at least
/// [`MERGE_WORDS_MIN`] light children are route words, every one of them becomes `{name}`. A heavy child is
/// a function of its own and stays.
///
/// A key whose leading segments are the segments of one of `named_under` (the stems of the site's route
/// paths, without the trailing slash) is kept as it is, and takes part in no step: its segments below a
/// route are names of functions, and merging them would name functions no one used. A named stem with no
/// segment, the stem of a catch-all route, therefore keeps every key.
///
/// The result does not depend on the order of `uses`. A key listed twice keeps its larger count.
#[must_use]
pub fn merge_functions(
    uses: &[FunctionUse],
    thresholds: Thresholds,
    named_under: &[String],
) -> BTreeMap<String, String> {
    let mut distinct: BTreeMap<&str, u32> = BTreeMap::new();
    for function in uses {
        let units = distinct.entry(function.key.as_str()).or_default();
        *units = (*units).max(function.units);
    }
    let named: Vec<Vec<&str>> = named_under.iter().map(|stem| segments_of(stem)).collect();
    let mut keys: Vec<Merging<'_>> = distinct
        .iter()
        .map(|(&key, &units)| {
            let Some((method, template)) = key
                .split_once(' ')
                .filter(|(_, template)| template.starts_with('/'))
            else {
                return Merging {
                    key,
                    method: "",
                    segments: Vec::new(),
                    units,
                    held: true,
                };
            };
            let segments = segments_of(template);
            let held = named.iter().any(|stem| {
                stem.iter()
                    .enumerate()
                    .all(|(index, name)| segments.get(index) == Some(name))
            });
            Merging {
                key,
                method,
                segments: segments
                    .iter()
                    .map(|segment| (*segment).to_owned())
                    .collect(),
                units,
                held,
            }
        })
        .collect();
    let depth_max = keys.iter().map(|key| key.segments.len()).max().unwrap_or(0);
    for depth in 0..depth_max {
        for (index, placeholder) in merged_at(&keys, depth, thresholds) {
            placeholder.clone_into(&mut keys[index].segments[depth]);
        }
    }
    keys.iter()
        .map(|key| {
            let rebuilt = if key.held {
                key.key.to_owned()
            } else {
                format!("{} /{}", key.method, key.segments.join("/"))
            };
            (key.key.to_owned(), rebuilt)
        })
        .collect()
}

/// The keys whose segment at `depth` becomes a placeholder at that level, each with its placeholder: the members
/// of every group whose light children are numerous enough, as [`merge_functions`] describes.
fn merged_at(
    keys: &[Merging<'_>],
    depth: usize,
    thresholds: Thresholds,
) -> Vec<(usize, &'static str)> {
    let mut groups: BTreeMap<(&str, Vec<&str>), Vec<usize>> = BTreeMap::new();
    for (index, key) in keys.iter().enumerate() {
        if key.held || key.segments.len() <= depth {
            continue;
        }
        let prefix: Vec<&str> = key.segments[..depth].iter().map(String::as_str).collect();
        groups.entry((key.method, prefix)).or_default().push(index);
    }
    let mut merged = Vec::new();
    for members in groups.values() {
        let mut weights: BTreeMap<&str, u32> = BTreeMap::new();
        for &index in members {
            let value = keys[index].segments[depth].as_str();
            if value != MERGED_ID && value != MERGED_NAME {
                let weight = weights.entry(value).or_default();
                *weight = (*weight).max(keys[index].units);
            }
        }
        let light: Vec<&str> = weights
            .iter()
            .filter(|(_, weight)| **weight < thresholds.sessions)
            .map(|(value, _)| *value)
            .collect();
        let (values, words): (Vec<&str>, Vec<&str>) =
            light.into_iter().partition(|value| !is_plain_word(value));
        let mut chosen: BTreeMap<&str, &'static str> = BTreeMap::new();
        if values.len() >= MERGE_IDS_MIN {
            chosen.extend(values.into_iter().map(|value| (value, MERGED_ID)));
        }
        if words.len() >= MERGE_WORDS_MIN {
            chosen.extend(words.into_iter().map(|value| (value, MERGED_NAME)));
        }
        merged.extend(members.iter().filter_map(|&index| {
            chosen
                .get(keys[index].segments[depth].as_str())
                .map(|&placeholder| (index, placeholder))
        }));
    }
    merged
}

/// The evidence of one function over the window, as the control plane reads it (docs/07 section 7.9.19).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FunctionEvidence {
    /// The distinct ordinary units that used the function, the units of the function and of the anonymous
    /// uses counted together.
    pub ordinary_units: u32,
    /// The distinct administrator units that used the function.
    pub admin_units: u32,
    /// The UTC days an administrator used the function.
    pub admin_days: u32,
    /// The distinct ordinary units refused the function.
    pub refused_units: u32,
    /// The last UTC day of any of the evidence.
    pub last_day: u64,
}

/// Whether a function only administrators use is proposed as an administrator function, and how sure the rules
/// are; `None` when it is not proposed (docs/07 section 7.9.19).
///
/// The function needs an administrator unit, and no ordinary unit and no anonymous unit may have used it. That
/// absence must not be for want of ordinary units: the larger of the refusals of the function and the site's
/// ordinary units must reach `thresholds.sessions`. The evidence is strong when that support reaches twice the
/// sessions and the administrators used the function on two days. The grade is [`grade`]'s: high for a strong
/// judgement on a site that declares user identities, medium otherwise, and none when that is lower than
/// medium, so a site without identities is never proposed high.
#[must_use]
pub fn judge_function(
    evidence: &FunctionEvidence,
    site_ordinary_units: u32,
    identified: bool,
    thresholds: Thresholds,
) -> Option<Reliability> {
    if evidence.admin_units == 0 || evidence.ordinary_units != 0 {
        return None;
    }
    let support = evidence.refused_units.max(site_ordinary_units);
    if support < thresholds.sessions {
        return None;
    }
    let strong = support >= doubled(thresholds.sessions) && evidence.admin_days >= 2;
    grade(strong, identified)
}

/// A request body over this many bytes does not fit one call to Jev: the state of one call is
/// `STATE_BYTES_MAX`, 8 KiB (docs/02 section 2.4). Bodies are counted against it.
pub const BODY_OVER_BYTES: u64 = 8 * 1024;

/// Fewest bodies a route must show in the window before its body size is learned
/// (docs/02 section 2.4). A route with fewer keeps the rule of batch 9.
pub const BODY_SAMPLES_MIN: u64 = 300;

/// The request bodies one route showed on one day: how many were counted, and how many of them were
/// over `BODY_OVER_BYTES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyTally {
    /// Bodies counted.
    pub bodies: u64,
    /// Bodies over `BODY_OVER_BYTES`.
    pub oversized: u64,
}

/// Whether a route is usually small: it shows at least `BODY_SAMPLES_MIN` bodies, and fewer than
/// half of them are over `BODY_OVER_BYTES`. A tie counts as large.
#[must_use]
pub fn usually_small(bodies: u64, oversized: u64) -> bool {
    bodies >= BODY_SAMPLES_MIN && oversized.saturating_mul(2) < bodies
}

/// The route a body is counted under: the function template of its path, without the method, so a
/// method the window has not seen yet still shares its route's size. `None` when the path has no
/// valid route template.
#[must_use]
pub fn body_route_key(path: &str) -> Option<String> {
    let template = function_template(path)?;
    (template.len() <= KEY_MAX && valid_route_template(&template)).then_some(template)
}

/// The tallies one batch of decisions adds, by route and day. A decision counts when its body was
/// judged whole and the request went through as a normal allow: not a bypass, not an empty body,
/// not refused, not forwarded unjudged, not an observe-mode would-block, and not partly judged
/// (docs/02 section 2.4). A flood of refused or partly judged bodies cannot move a route's size.
#[must_use]
pub fn tally_bodies(records: &[DecisionFacts]) -> BTreeMap<(String, u64), BodyTally> {
    let mut tallies: BTreeMap<(String, u64), BodyTally> = BTreeMap::new();
    for record in records {
        if record.trace.bypass.is_some()
            || record.trace.body_bytes == 0
            || record.trace.partly_judged
            || record.outcome != Outcome::Allowed
        {
            continue;
        }
        let Some(route) = body_route_key(&record.path) else {
            continue;
        };
        let tally = tallies
            .entry((route, day_of(record.at_millis)))
            .or_default();
        tally.bodies = tally.bodies.saturating_add(1);
        if record.trace.body_bytes > BODY_OVER_BYTES {
            tally.oversized = tally.oversized.saturating_add(1);
        }
    }
    tallies
}

#[cfg(test)]
mod body_tests {
    use super::*;

    const DAY: u64 = 86_400_000;

    fn record(path: &str, body_bytes: u64, outcome: Outcome) -> DecisionFacts {
        DecisionFacts {
            at_millis: 3 * DAY + 1_000,
            session: String::new(),
            status: Some(200),
            decision_path: DecisionPath::JevAllow,
            outcome,
            trace: Trace {
                body_bytes,
                ..Trace::default()
            },
            method: "POST".to_owned(),
            path: path.to_owned(),
            client: "10.0.0.1".to_owned(),
        }
    }

    #[test]
    fn usually_small_needs_samples_and_a_small_majority() {
        assert!(!usually_small(299, 0));
        assert!(usually_small(300, 0));
        assert!(!usually_small(300, 150), "a tie counts as large");
        assert!(usually_small(300, 149));
        assert!(!usually_small(0, 0));
    }

    #[test]
    fn body_route_key_is_the_template_without_method_or_matrix_params() {
        assert_eq!(
            body_route_key("/api/survey").as_deref(),
            Some("/api/survey")
        );
        assert_eq!(
            body_route_key("/api/survey;x=1").as_deref(),
            Some("/api/survey")
        );
        assert_eq!(
            body_route_key("/api/patients/42/records").as_deref(),
            Some("/api/patients/{id}/records")
        );
    }

    #[test]
    fn tally_counts_only_normal_allows_by_route_and_day() {
        let mut bypassed = record("/api/survey", 9_000, Outcome::Allowed);
        bypassed.trace.bypass = Some("tenant".to_owned());
        let mut partly_judged = record("/api/survey", 9_000, Outcome::Allowed);
        partly_judged.trace.partly_judged = true;
        let records = vec![
            record("/api/survey", 100, Outcome::Allowed),
            record("/api/survey", 9_000, Outcome::Allowed),
            record("/api/survey", 9_000, Outcome::WouldBlock),
            record("/api/survey", 9_000, Outcome::Blocked),
            record("/api/survey", 9_000, Outcome::Unjudged),
            record("/api/survey", 0, Outcome::Allowed),
            partly_judged,
            bypassed,
        ];
        let tallies = tally_bodies(&records);
        assert_eq!(
            tallies.get(&("/api/survey".to_owned(), 3)),
            Some(&BodyTally {
                bodies: 2,
                oversized: 1
            })
        );
        assert_eq!(tallies.len(), 1);
    }

    #[test]
    fn huge_bodies_not_judged_whole_cannot_flip_a_small_route() {
        let huge = BODY_OVER_BYTES * 25;
        let mut records: Vec<DecisionFacts> = (0..BODY_SAMPLES_MIN)
            .map(|_| record("/api/survey", 100, Outcome::Allowed))
            .collect();
        for _ in 0..1_000 {
            let mut partly_judged = record("/api/survey", huge, Outcome::Allowed);
            partly_judged.trace.partly_judged = true;
            records.push(partly_judged);
            records.push(record("/api/survey", huge, Outcome::Blocked));
            records.push(record("/api/survey", huge, Outcome::WouldBlock));
        }
        let tallies = tally_bodies(&records);
        let tally = tallies.get(&("/api/survey".to_owned(), 3)).copied();
        assert_eq!(
            tally,
            Some(BodyTally {
                bodies: BODY_SAMPLES_MIN,
                oversized: 0
            })
        );
        assert!(tally.is_some_and(|tally| usually_small(tally.bodies, tally.oversized)));
    }

    #[test]
    fn a_body_of_exactly_the_budget_is_not_oversized() {
        let records = vec![
            record("/api/survey", BODY_OVER_BYTES, Outcome::Allowed),
            record("/api/survey", BODY_OVER_BYTES + 1, Outcome::Allowed),
        ];
        let tallies = tally_bodies(&records);
        assert_eq!(
            tallies.get(&("/api/survey".to_owned(), 3)),
            Some(&BodyTally {
                bodies: 2,
                oversized: 1
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ObjectMap;

    const DAY: u64 = 86_400_000;

    fn map() -> ObjectMap {
        serde_json::from_str::<ObjectMap>(
            r#"{
                "classes": [{"id": "doctor", "name": "医生"}, {"id": "document", "name": "文档"}],
                "slots": [
                    {"key": "GET /api/appointments [].doc_id", "class": "doctor", "source": "rule"},
                    {"key": "GET /api/docs [].id", "class": "document", "source": "admin"}
                ]
            }"#,
        )
        .unwrap()
    }

    fn vote(session: &str, day: u64, from: Option<&str>) -> Vote {
        Vote {
            slot: "GET /doctor/{id} path[1]".to_owned(),
            session: session.to_owned(),
            day,
            from: from.map(str::to_owned).into_iter().collect(),
            user: None,
            admin: false,
        }
    }

    /// Evidence with `count` votes from `sessions` sessions, all from `from`.
    fn evidence(count: u32, sessions: u32, from: Option<&str>) -> Evidence {
        let mut evidence = Evidence::default();
        for index in 0..count {
            evidence.add_vote(vote(
                &format!("s{}", index % sessions),
                u64::from(index),
                from,
            ));
        }
        evidence
    }

    #[test]
    fn a_vote_counts_once_per_session_and_day() {
        let mut evidence = Evidence::default();
        evidence.add_vote(vote("a", 1, Some("GET /api/appointments [].doc_id")));
        evidence.add_vote(vote("a", 1, None));
        evidence.add_vote(vote("a", 2, None));
        evidence.add_vote(vote("b", 1, None));
        assert_eq!(evidence.votes(), 3);
        assert_eq!(evidence.sessions(), 2);
        // The first vote of the day keeps its response position.
        assert_eq!(evidence.kinds(&map()).get("doctor"), Some(&1));
        assert_eq!(evidence.last_day(), Some(2));
    }

    #[test]
    fn a_refusal_counts_once_per_session_and_day() {
        let mut evidence = Evidence::default();
        for _ in 0..3 {
            evidence.add_denial(Denial {
                slot: "GET /doctor/{id} path[1]".to_owned(),
                session: "a".to_owned(),
                day: 1,
            });
        }
        assert_eq!(evidence.denials(), 1);
    }

    #[test]
    fn a_proposal_needs_the_thresholds_and_no_refusal() {
        let map = map();
        let from = Some("GET /api/appointments [].doc_id");
        let thresholds = Thresholds::default();
        // Exactly at the thresholds, all from a doctor position: proposed.
        let proposal = propose(&evidence(20, 5, from), &map, thresholds).unwrap();
        assert_eq!(proposal.class, "doctor");
        assert_eq!(proposal.votes, 20);
        assert_eq!(proposal.sessions, 5);
        assert_eq!(proposal.share_per_mille, 1_000);
        // One vote short, or one session short: not yet.
        assert!(propose(&evidence(19, 5, from), &map, thresholds).is_none());
        assert!(propose(&evidence(20, 4, from), &map, thresholds).is_none());
        // A single refusal in the window stops the proposal.
        let mut refused = evidence(20, 5, from);
        refused.add_denial(Denial {
            slot: "GET /doctor/{id} path[1]".to_owned(),
            session: "s1".to_owned(),
            day: 3,
        });
        assert!(propose(&refused, &map, thresholds).is_none());
    }

    #[test]
    fn a_proposal_needs_ninety_per_cent_from_one_confirmed_kind() {
        let map = map();
        let doctor = Some("GET /api/appointments [].doc_id");
        let mut mixed = evidence(18, 5, doctor);
        // 18 of 20 is exactly 90 per cent.
        for index in 0..2 {
            mixed.add_vote(vote(
                &format!("x{index}"),
                50 + index,
                Some("GET /api/other [].id"),
            ));
        }
        assert_eq!(
            propose(&mixed, &map, Thresholds::default())
                .unwrap()
                .share_per_mille,
            900
        );
        // 17 of 20 is 85 per cent: the rules cannot tell.
        let mut unclear = evidence(17, 5, doctor);
        for index in 0..3 {
            unclear.add_vote(vote(
                &format!("y{index}"),
                60 + index,
                Some("GET /api/other [].id"),
            ));
        }
        assert!(propose(&unclear, &map, Thresholds::default()).is_none());
    }

    #[test]
    fn votes_without_a_mapped_source_count_toward_no_kind() {
        let map = map();
        // Every vote came from a position the map does not confirm, or from none.
        let unmapped = evidence(20, 5, Some("GET /api/other [].id"));
        assert!(propose(&unmapped, &map, Thresholds::default()).is_none());
        let unseen = evidence(20, 5, None);
        assert!(propose(&unseen, &map, Thresholds::default()).is_none());
    }

    #[test]
    fn a_confirmed_kind_that_the_flow_contradicts_is_reported() {
        let map = map();
        let documents = Some("GET /api/docs [].id");
        let flow = evidence(20, 5, documents);
        // Confirmed as a doctor, but the value now comes from documents: contradicted.
        assert!(contradicts("doctor", &flow, &map, Thresholds::default()));
        // Confirmed as a document: the flow agrees.
        assert!(!contradicts("document", &flow, &map, Thresholds::default()));
        // Too little evidence says nothing.
        assert!(!contradicts(
            "doctor",
            &evidence(10, 5, documents),
            &map,
            Thresholds::default()
        ));
    }

    #[test]
    fn a_split_flow_is_not_a_contradiction() {
        let map = serde_json::from_str::<ObjectMap>(
            r#"{
                "classes": [{"id": "doctor", "name": "医生"}, {"id": "document", "name": "文档"}, {"id": "patient", "name": "患者"}],
                "slots": [
                    {"key": "GET /api/appointments [].doc_id", "class": "doctor", "source": "rule"},
                    {"key": "GET /api/docs [].id", "class": "document", "source": "admin"},
                    {"key": "GET /api/patients [].id", "class": "patient", "source": "admin"}
                ]
            }"#,
        )
        .unwrap();
        // Confirmed as a doctor. Half the votes come from documents and half from
        // patients: neither other kind holds the share on its own.
        let mut split = Evidence::default();
        for index in 0..20_u32 {
            let from = if index % 2 == 0 {
                "GET /api/docs [].id"
            } else {
                "GET /api/patients [].id"
            };
            split.add_vote(vote(
                &format!("s{}", index % 5),
                u64::from(index),
                Some(from),
            ));
        }
        assert!(!contradicts("doctor", &split, &map, Thresholds::default()));

        // Nine in ten from documents holds the share: that kind contradicts it.
        let mut documents = Evidence::default();
        for index in 0..20_u32 {
            let from = if index < 18 {
                "GET /api/docs [].id"
            } else {
                "GET /api/patients [].id"
            };
            documents.add_vote(vote(
                &format!("s{}", index % 5),
                u64::from(index),
                Some(from),
            ));
        }
        assert!(contradicts(
            "doctor",
            &documents,
            &map,
            Thresholds::default()
        ));
    }

    #[test]
    fn a_vote_counts_toward_a_kind_only_when_its_mapped_positions_agree() {
        let map = map();
        let mut evidence = Evidence::default();
        // Shown at a document and at a doctor position: the positions disagree.
        evidence.add_vote(Vote {
            slot: "GET /doctor/{id} path[1]".to_owned(),
            session: "a".to_owned(),
            day: 1,
            from: vec![
                "GET /api/docs [].id".to_owned(),
                "GET /api/appointments [].doc_id".to_owned(),
            ],
            user: None,
            admin: false,
        });
        assert_eq!(evidence.votes(), 1);
        assert!(evidence.kinds(&map).is_empty());
        // Shown at a doctor position and at one the map does not name: a doctor.
        evidence.add_vote(Vote {
            slot: "GET /doctor/{id} path[1]".to_owned(),
            session: "b".to_owned(),
            day: 2,
            from: vec![
                "GET /api/other [].id".to_owned(),
                "GET /api/appointments [].doc_id".to_owned(),
            ],
            user: None,
            admin: false,
        });
        assert_eq!(evidence.kinds(&map).get("doctor"), Some(&1));
    }

    #[test]
    fn an_anonymous_use_casts_no_vote_but_a_refusal_still_counts() {
        let mut anonymous = record(DecisionPath::FastAllow, Outcome::Allowed, Some(200));
        anonymous.session = String::new();
        assert!(observe(&anonymous).votes.is_empty());

        let mut refused = record(DecisionPath::JevDeny, Outcome::Blocked, Some(403));
        refused.session = String::new();
        assert_eq!(observe(&refused).denials.len(), 1);
    }

    #[test]
    fn the_kind_share_counts_the_votes_from_positions_of_that_kind() {
        let map = map();
        let mut mixed = evidence(18, 5, Some("GET /api/appointments [].doc_id"));
        for index in 0..2 {
            mixed.add_vote(vote(
                &format!("x{index}"),
                50 + index,
                Some("GET /api/docs [].id"),
            ));
        }
        assert_eq!(kind_share(&mixed, &map, "doctor"), 900);
        assert_eq!(kind_share(&mixed, &map, "document"), 100);
        assert_eq!(kind_share(&Evidence::default(), &map, "doctor"), 0);
    }

    #[test]
    fn a_record_becomes_votes_only_when_the_origin_answered_2xx() {
        let allowed = record(DecisionPath::FastAllow, Outcome::Allowed, Some(200));
        let observed = observe(&allowed);
        assert_eq!(observed.votes.len(), 1);
        assert_eq!(observed.votes[0].session, "alice");
        assert_eq!(observed.votes[0].day, 3);
        assert_eq!(
            observed.votes[0].from,
            vec!["GET /api/appointments [].doc_id".to_owned()]
        );
        assert!(observed.denials.is_empty());

        // An origin error, a block, a would-block and a bypass are not uses.
        for (path, outcome, status) in [
            (DecisionPath::FastAllow, Outcome::Allowed, Some(404)),
            (DecisionPath::FastAllow, Outcome::Blocked, Some(200)),
            (DecisionPath::FastAllow, Outcome::WouldBlock, Some(200)),
            (DecisionPath::Bypass, Outcome::Allowed, Some(200)),
        ] {
            assert!(observe(&record(path, outcome, status)).votes.is_empty());
        }
    }

    #[test]
    fn a_jev_refusal_is_a_denial_even_in_observe_mode() {
        let refused = record(DecisionPath::JevDeny, Outcome::WouldBlock, Some(200));
        let observed = observe(&refused);
        assert!(observed.votes.is_empty());
        assert_eq!(observed.denials.len(), 1);
        assert_eq!(observed.denials[0].slot, "GET /doctor/{id} path[1]");
    }

    #[test]
    fn values_without_a_position_or_judged_inert_count_for_nothing() {
        let mut no_slot = record(DecisionPath::FastAllow, Outcome::Allowed, Some(200));
        no_slot.trace.values[0].slot = None;
        assert!(observe(&no_slot).votes.is_empty());
        let mut inert = record(DecisionPath::FastAllow, Outcome::Allowed, Some(200));
        inert.trace.values[0].inert = true;
        assert!(observe(&inert).votes.is_empty());
    }

    #[test]
    fn days_are_utc_days_from_the_epoch() {
        assert_eq!(day_of(0), 0);
        assert_eq!(day_of(DAY - 1), 0);
        assert_eq!(day_of(3 * DAY + 5), 3);
    }

    /// A decision record with one value at `GET /doctor/{id} path[1]`, shown by
    /// `GET /api/appointments` at `[].doc_id`, on day 3.
    fn record(path: DecisionPath, outcome: Outcome, status: Option<u16>) -> DecisionFacts {
        let trace = serde_json::json!({
            "v": 1,
            "values_truncated": false,
            "values": [{
                "at": "path[1]",
                "value": "7",
                "kind": "reference",
                "inert": false,
                "seen": true,
                "verified": true,
                "slot": "GET /doctor/{id} path[1]",
                "sources": [{
                    "field": "doc_id",
                    "request": "GET /api/appointments",
                    "slot": "GET /api/appointments [].doc_id"
                }]
            }],
            "timing": {"judge_ms": 1}
        });
        DecisionFacts {
            at_millis: 3 * DAY + 1_000,
            session: "alice".to_owned(),
            status,
            decision_path: path,
            outcome,
            trace: serde_json::from_value(trace).unwrap(),
            method: "GET".to_owned(),
            path: "/doctor/7".to_owned(),
            client: "10.0.0.1".to_owned(),
        }
    }
}

#[cfg(test)]
mod tier_evidence_tests {
    use super::*;
    use serde_json::{Value, json};

    fn facts(
        session: &str,
        identity: &Value,
        status: Option<u16>,
        path: DecisionPath,
        response: Option<Value>,
    ) -> DecisionFacts {
        let mut trace = json!({
            "v": 1,
            "values_truncated": false,
            "values": [{
                "at": "path[1]", "value": "7", "kind": "reference", "inert": false,
                "seen": true, "verified": true, "slot": "GET /api/patients path[1]", "sources": []
            }],
            "timing": {"judge_ms": 1},
            "session": {"age_seconds": 1, "known_values": 0, "identity": identity}
        });
        if let Some(response) = response {
            trace["response"] = response;
        }
        DecisionFacts {
            at_millis: 2 * DAY_MILLIS + 5,
            session: session.to_owned(),
            status,
            decision_path: path,
            outcome: Outcome::Allowed,
            trace: serde_json::from_value(trace).expect("a trace this build reads"),
            method: "GET".to_owned(),
            path: "/api/patients/7".to_owned(),
            client: "10.0.0.1".to_owned(),
        }
    }

    #[test]
    fn a_vote_keeps_the_user_and_the_role_its_session_showed() {
        let admin = facts(
            "s1",
            &json!({"user": "0123456789abcdef", "role": "admin"}),
            Some(200),
            DecisionPath::FastAllow,
            None,
        );
        let admin_vote = &observe(&admin).votes[0];
        assert_eq!(admin_vote.user.as_deref(), Some("0123456789abcdef"));
        assert!(admin_vote.admin);
        let doctor = facts(
            "s2",
            &json!({"user": "fedcba9876543210"}),
            Some(200),
            DecisionPath::JevAllow,
            None,
        );
        let doctor_vote = &observe(&doctor).votes[0];
        assert_eq!(doctor_vote.user.as_deref(), Some("fedcba9876543210"));
        assert!(!doctor_vote.admin);
        // A session that showed no identity keeps neither.
        let anonymous = facts("s3", &Value::Null, Some(200), DecisionPath::FastAllow, None);
        let anonymous_vote = &observe(&anonymous).votes[0];
        assert_eq!(anonymous_vote.user, None);
        assert!(!anonymous_vote.admin);
    }

    fn answer(positions: &[(&str, &[&str])]) -> Value {
        let fingerprints: serde_json::Map<String, Value> = positions
            .iter()
            .map(|(slot, digests)| ((*slot).to_owned(), json!(digests)))
            .collect();
        json!({
            "content_type": "application/json", "bytes": 1, "observed": "json", "values": 1,
            "new_values": 0, "fields": [], "entry_passed": false, "after_would_block": false,
            "fingerprints": fingerprints
        })
    }

    fn unit(fingerprints: &[&str], complete: bool) -> SeenUnit {
        SeenUnit {
            label: String::new(),
            fingerprints: fingerprints
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
            complete,
            org: None,
            proven_below: (!complete).then(String::new),
        }
    }

    #[test]
    fn a_unit_holding_a_value_only_it_saw_is_a_single_holder() {
        // Unit a holds x and y, unit b holds y and z, unit c holds y only: x and z are seen by one unit each, y
        // by three. Units a and b hold a single value; c does not.
        let evidence = TierEvidence {
            seen: vec![
                unit(&["x", "y"], true),
                unit(&["y", "z"], true),
                unit(&["y"], true),
            ],
            admin_units: 0,
            refused_units: 0,
            org_units: BTreeMap::new(),
        };
        let stats = response_stats(&evidence, true, false);
        assert_eq!(
            (
                stats.units,
                stats.values,
                stats.shared,
                stats.single_holders
            ),
            (3, 3, 1, 2)
        );
    }

    #[test]
    fn an_ordinary_units_2xx_with_values_is_seen_with_its_fingerprints() {
        let record = facts(
            "s1",
            &json!(null),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[("GET /api/patients [].id", &["a1", "b2"][..])])),
        );
        assert_eq!(
            observe_tiers(&record, false, false),
            vec![TierFact::Seen {
                slot: "GET /api/patients [].id".to_owned(),
                unit: "s1".to_owned(),
                day: 2,
                fingerprints: vec!["a1".to_owned(), "b2".to_owned()],
                complete: true,
                org: None,
                proven_below: None,
            }]
        );
    }

    #[test]
    fn a_record_that_kept_the_maximum_is_incomplete_at_its_position() {
        let digests = ["01", "02", "03", "04", "05", "06", "07", "08"];
        let record = facts(
            "s1",
            &json!(null),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[("GET /api/patients [].id", &digests[..])])),
        );
        assert!(matches!(
            &observe_tiers(&record, false, false)[..],
            [TierFact::Seen {
                complete: false,
                ..
            }]
        ));
    }

    #[test]
    fn a_site_with_users_counts_the_user_and_skips_a_session_that_showed_none() {
        let response = || Some(answer(&[("GET /api/patients [].id", &["a1"][..])]));
        let shown = facts(
            "s1",
            &json!({"user": "u1"}),
            Some(200),
            DecisionPath::FastAllow,
            response(),
        );
        let unnamed = facts(
            "s2",
            &json!(null),
            Some(200),
            DecisionPath::FastAllow,
            response(),
        );
        assert!(matches!(
            &observe_tiers(&shown, true, false)[..],
            [TierFact::Seen { unit, .. }] if unit == "u1"
        ));
        assert!(observe_tiers(&unnamed, true, false).is_empty());
        assert!(matches!(
            &observe_tiers(&shown, false, false)[..],
            [TierFact::Seen { unit, .. }] if unit == "s1"
        ));
    }

    #[test]
    fn an_admin_gets_admin_facts_and_no_seen_ones() {
        let record = facts(
            "s9",
            &json!({"user": "a1", "role": "admin"}),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[("GET /api/patients [].id", &["a1"][..])])),
        );
        assert_eq!(
            observe_tiers(&record, true, false),
            vec![TierFact::Admin {
                slot: "GET /api/patients [].id".to_owned(),
                unit: "a1".to_owned(),
                day: 2,
            }]
        );
    }

    #[test]
    fn a_refusal_names_the_route_of_its_request() {
        let denied = facts(
            "s1",
            &json!({"user": "u1"}),
            Some(403),
            DecisionPath::JevDeny,
            None,
        );
        assert_eq!(
            observe_tiers(&denied, true, false),
            vec![TierFact::Refused {
                route: "GET /api/patients".to_owned(),
                unit: "u1".to_owned(),
                day: 2,
            }]
        );
        let origin = facts(
            "s1",
            &json!({"user": "u1"}),
            Some(403),
            DecisionPath::FastAllow,
            None,
        );
        assert!(matches!(
            &observe_tiers(&origin, true, false)[..],
            [TierFact::Refused { .. }]
        ));
    }

    #[test]
    fn a_response_showing_the_maximum_positions_marks_the_unit_capped() {
        let names: Vec<String> = (0..FINGERPRINT_SLOTS_MAX)
            .map(|index| format!("GET /api/patients [].f{index}"))
            .collect();
        let positions: Vec<(&str, &[&str])> = names
            .iter()
            .map(|name| (name.as_str(), &["a1"][..]))
            .collect();
        let record = facts(
            "s1",
            &json!(null),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&positions)),
        );
        assert!(
            observe_tiers(&record, false, false)
                .iter()
                .any(|fact| matches!(fact, TierFact::Capped { .. }))
        );
    }

    #[test]
    fn a_route_is_its_method_and_path() {
        assert_eq!(
            route_prefix("GET /api/patients [].id").as_deref(),
            Some("GET /api/patients")
        );
        assert_eq!(
            route_prefix("DELETE /api/patients/{id} path[1]").as_deref(),
            Some("DELETE /api/patients/{id}")
        );
        assert_eq!(route_prefix("GET"), None);
    }

    #[test]
    fn a_single_value_counts_only_when_every_other_unit_is_complete() {
        let evidence = TierEvidence {
            seen: vec![unit(&["a"], true), unit(&["b"], true), unit(&["c"], false)],
            admin_units: 0,
            refused_units: 0,
            org_units: BTreeMap::new(),
        };
        let stats = response_stats(&evidence, true, false);
        assert_eq!(
            (
                stats.units,
                stats.values,
                stats.shared,
                stats.complete_single
            ),
            (3, 3, 0, 1)
        );
    }

    #[test]
    fn a_shared_value_is_one_two_or_more_units_saw() {
        let evidence = TierEvidence {
            seen: vec![unit(&["a", "b"], true), unit(&["b", "c"], true)],
            admin_units: 1,
            refused_units: 2,
            org_units: BTreeMap::new(),
        };
        let stats = response_stats(&evidence, false, false);
        assert_eq!(
            (
                stats.units,
                stats.values,
                stats.shared,
                stats.complete_single,
                stats.admin_units,
                stats.refused_units
            ),
            (2, 3, 1, 2, 1, 2)
        );
    }

    #[test]
    fn disjoint_units_judge_self_and_units_sharing_one_set_judge_public() {
        let own = TierEvidence {
            seen: (0..12)
                .map(|index| SeenUnit {
                    label: String::new(),
                    fingerprints: vec![format!("{index:02}a"), format!("{index:02}b")],
                    complete: true,
                    org: None,
                    proven_below: None,
                })
                .collect(),
            admin_units: 0,
            refused_units: 0,
            org_units: BTreeMap::new(),
        };
        let judged =
            judge_tier(&response_stats(&own, true, false), Thresholds::default()).expect("judged");
        assert_eq!(
            (judged.tier, judged.reliability),
            (Tier::Own, Reliability::High)
        );

        let shared: Vec<String> = (0..30).map(|index| format!("s{index:02}")).collect();
        let public = TierEvidence {
            seen: (0..10)
                .map(|_| SeenUnit {
                    label: String::new(),
                    fingerprints: shared.clone(),
                    complete: true,
                    org: None,
                    proven_below: None,
                })
                .collect(),
            admin_units: 0,
            refused_units: 0,
            org_units: BTreeMap::new(),
        };
        let judged = judge_tier(&response_stats(&public, true, false), Thresholds::default())
            .expect("judged");
        assert_eq!(
            (judged.tier, judged.reliability),
            (Tier::Public, Reliability::High)
        );
    }

    // The organisation judgement (docs/design-records/designs/org-tier-learning.md).

    /// A unit of `org` that kept `values` in full.
    fn org_unit(org: &str, values: &[String]) -> SeenUnit {
        SeenUnit {
            label: String::new(),
            fingerprints: values.to_vec(),
            complete: true,
            org: Some(org.to_owned()),
            proven_below: None,
        }
    }

    /// A unit of `org` whose record kept the smallest `values` of a longer list: the largest it kept bounds
    /// what the record proves.
    fn cut_unit(org: &str, values: &[String]) -> SeenUnit {
        SeenUnit {
            label: String::new(),
            fingerprints: values.to_vec(),
            complete: false,
            org: Some(org.to_owned()),
            proven_below: values.iter().max().cloned(),
        }
    }

    fn list(prefix: &str, from: usize, to: usize) -> Vec<String> {
        (from..to)
            .map(|index| format!("{prefix}{index:03}"))
            .collect()
    }

    fn evidence(seen: Vec<SeenUnit>) -> TierEvidence {
        TierEvidence {
            seen,
            admin_units: 0,
            refused_units: 0,
            org_units: BTreeMap::new(),
        }
    }

    fn judged(seen: Vec<SeenUnit>, identified: bool) -> Option<TierJudgement> {
        judge_tier(
            &response_stats(&evidence(seen), identified, true),
            Thresholds::default(),
        )
    }

    /// `orgs` organisations of `users` units each, every unit of an organisation holding the organisation's list.
    fn whole_org_lists(orgs: usize, users: usize, values: usize) -> Vec<SeenUnit> {
        (0..orgs)
            .flat_map(|org| {
                let name = format!("O{org}");
                let values = list(&format!("{org}"), 0, values);
                (0..users).map(move |_| org_unit(&name, &values))
            })
            .collect()
    }

    #[test]
    fn two_organisations_sharing_inside_and_not_across_judge_org_high() {
        let judgement = judged(whole_org_lists(2, 6, 24), true).expect("judged");
        assert_eq!(
            (
                judgement.tier,
                judgement.reliability,
                judgement.agreement_per_mille
            ),
            (Tier::Org, Reliability::High, 1_000)
        );
        let stats = response_stats(&evidence(whole_org_lists(2, 6, 24)), true, true);
        assert_eq!(
            (
                stats.orgs,
                stats.multi_user_orgs,
                stats.cross_org_shared,
                stats.complete_single_org
            ),
            (2, 2, 0, 48)
        );
        assert_eq!(stats.intra_org_per_mille(), 1_000);
    }

    #[test]
    fn the_same_evidence_without_an_organisation_identity_is_the_old_judgement() {
        // The site declares no organisation: the units are judged as before, and the lists no unit shares with
        // another organisation stay unjudged (a few holders each), as they did.
        let seen: Vec<SeenUnit> = whole_org_lists(2, 6, 24)
            .into_iter()
            .map(|unit| SeenUnit { org: None, ..unit })
            .collect();
        let stats = response_stats(&evidence(seen), true, false);
        assert!(!stats.org_declared);
        assert_eq!(
            (
                stats.orgs,
                stats.complete_single_org,
                stats.cross_org_shared
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_list_every_unit_saw_judges_public_not_org_across_organisations() {
        let shared = list("p", 0, 40);
        let seen = (0..12)
            .map(|index| org_unit(if index % 2 == 0 { "O0" } else { "O1" }, &shared))
            .collect();
        let judgement = judged(seen, true).expect("judged");
        assert_eq!(judgement.tier, Tier::Public);
    }

    #[test]
    fn a_public_list_with_a_few_private_values_still_judges_public_at_950_per_mille() {
        let mut seen: Vec<SeenUnit> = (0..12)
            .map(|index| org_unit(if index % 2 == 0 { "O0" } else { "O1" }, &list("p", 0, 38)))
            .collect();
        // Two values each held by one unit only: 38 of 40 values are shared, 950 per mille.
        seen[0].fingerprints.push("x1".to_owned());
        seen[1].fingerprints.push("x2".to_owned());
        assert_eq!(judged(seen, true).expect("judged").tier, Tier::Public);
    }

    #[test]
    fn units_with_lists_of_their_own_judge_self_before_the_organisation() {
        let seen = (0..12)
            .map(|index| {
                org_unit(
                    if index % 2 == 0 { "O0" } else { "O1" },
                    &list(&format!("u{index:02}"), 0, 3),
                )
            })
            .collect();
        assert_eq!(judged(seen, true).expect("judged").tier, Tier::Own);
    }

    #[test]
    fn a_list_each_department_sees_is_not_an_organisation_list() {
        // Three departments of two units in each of two organisations, each department with a list of its own.
        let mut seen = Vec::new();
        for org in 0..2 {
            for department in 0..3 {
                let values = list(&format!("{org}{department}"), 0, 10);
                for _ in 0..2 {
                    seen.push(org_unit(&format!("O{org}"), &values));
                }
            }
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        // Nothing is shared across organisations, but only the three pairs of a department of the fifteen of the
        // organisation overlap.
        assert_eq!((stats.cross_org_shared, stats.complete_single_org), (0, 60));
        assert_eq!(stats.intra_org_per_mille(), 200);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_dominant_department_does_not_make_its_list_an_organisation_list() {
        // One department holds four of an organisation's six units: more than half of them see its list.
        let mut seen = Vec::new();
        for org in 0..2 {
            let big = list(&format!("{org}a"), 0, 14);
            let small = list(&format!("{org}b"), 0, 10);
            for _ in 0..4 {
                seen.push(org_unit(&format!("O{org}"), &big));
            }
            for _ in 0..2 {
                seen.push(org_unit(&format!("O{org}"), &small));
            }
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        // Six pairs inside the big department and one in the small one, of fifteen.
        assert_eq!(stats.intra_org_per_mille(), 466);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn one_public_value_in_each_department_list_does_not_join_the_departments() {
        // Every department list also holds one value of the whole organisation: two lists of eleven values that
        // share one are 91 per mille alike, not shared.
        let mut seen = Vec::new();
        for org in 0..2 {
            let common = list(&format!("{org}c"), 0, 1);
            for department in 0..3 {
                let mut values = list(&format!("{org}{department}"), 0, 10);
                values.extend(common.clone());
                for _ in 0..2 {
                    seen.push(org_unit(&format!("O{org}"), &values));
                }
            }
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 200);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn units_with_almost_empty_lists_do_not_carry_the_departments_over_the_line() {
        // A hundred units saw only the one value of the whole organisation, which every department list holds too.
        // They overlap with every unit in full, so counted they would put four department units at 924 per mille
        // (4950 of 5356 pairs). They take part in no pair, and four of 104 units are far below the participation.
        let common = list("c", 0, 1);
        let mut seen: Vec<SeenUnit> = (0..100).map(|_| org_unit("O0", &common)).collect();
        for department in 0..4 {
            let mut values = list(&format!("d{department}"), 0, 19);
            values.extend(common.clone());
            seen.push(org_unit("O0", &values));
        }
        seen.extend((0..4).map(|_| org_unit("O1", &list("1", 0, 24))));
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 0);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_unit_with_three_values_takes_part_and_one_with_two_does_not() {
        // Ten units: nine saw the same three values. The tenth saw two other ones, so it takes part in no pair and
        // takes nothing from the nine (9 of 10 is exactly the participation); with three values it would take part
        // and share with none: 36 of 45 pairs, 800 per mille.
        let nine = |tenth: Vec<String>| {
            let mut seen: Vec<SeenUnit> =
                (0..9).map(|_| org_unit("O0", &list("a", 0, 3))).collect();
            seen.push(org_unit("O0", &tenth));
            response_stats(&evidence(seen), true, true)
        };
        let two = nine(list("t", 0, 2));
        assert_eq!(
            (two.intra_org_per_mille(), two.intra_org_values),
            (1_000, 3)
        );
        let three = nine(list("t", 0, 3));
        assert_eq!(
            (three.intra_org_per_mille(), three.intra_org_values),
            (800, 6)
        );
    }

    #[test]
    fn a_single_participant_makes_no_pair() {
        // Only one unit of the organisation keeps three values: no pair to judge, so no share.
        let seen = vec![
            org_unit("O0", &list("a", 0, 24)),
            org_unit("O0", &list("n", 0, 2)),
            org_unit("O1", &list("b", 0, 24)),
            org_unit("O1", &list("b", 0, 24)),
        ];
        assert_eq!(
            response_stats(&evidence(seen), true, true).intra_org_per_mille(),
            0
        );
    }

    /// The stats of `seen` when the site showed `org_units` units under the organisations named.
    fn stats_over(seen: Vec<SeenUnit>, org_units: &[(&str, u32)]) -> ResponseStats {
        let evidence = TierEvidence {
            org_units: org_units
                .iter()
                .map(|(org, units)| ((*org).to_owned(), *units))
                .collect(),
            ..evidence(seen)
        };
        response_stats(&evidence, true, true)
    }

    /// The share of one organisation of two units, one holding `first` and the other `second`.
    fn pair_of_lists(first: &[String], second: &[String]) -> u32 {
        let seen = vec![org_unit("O0", first), org_unit("O0", second)];
        response_stats(&evidence(seen), true, true).intra_org_per_mille()
    }

    #[test]
    fn a_pair_is_judged_by_the_longer_list_so_a_private_superset_does_not_share() {
        // 20 values against a superset of 22 share (20/22 = 909 per mille), against one of 23 they do not
        // (20/23 = 869): the denominator is the longer list.
        let base = list("a", 0, 20);
        let superset = |extra: usize| -> Vec<String> {
            base.iter().cloned().chain(list("p", 0, extra)).collect()
        };
        assert_eq!(pair_of_lists(&base, &superset(2)), 1_000);
        assert_eq!(pair_of_lists(&base, &superset(3)), 0);
        // The same at the boundary of two lists of 20 sharing 18 and 17 values.
        let alike = |common: usize| -> Vec<String> {
            list("a", 0, common)
                .into_iter()
                .chain(list("z", 0, 20 - common))
                .collect()
        };
        assert_eq!(pair_of_lists(&base, &alike(18)), 1_000);
        assert_eq!(pair_of_lists(&base, &alike(17)), 0);
    }

    #[test]
    fn six_units_where_one_has_a_private_half_are_not_an_organisation_list() {
        // Five units saw the same 14 values, the sixth those and 14 private ones: its five pairs overlap by 14/28,
        // and 10 of 15 pairs is 666 per mille. Taking the shorter list in the denominator it was 1000.
        let organisation = |name: &str| {
            let mut seen: Vec<SeenUnit> =
                (0..5).map(|_| org_unit(name, &list(name, 0, 14))).collect();
            let mut private = list(name, 0, 14);
            private.extend(list(&format!("{name}p"), 0, 14));
            seen.push(org_unit(name, &private));
            seen
        };
        let mut seen = organisation("a");
        seen.extend(organisation("b"));
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 666);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn an_organisation_that_few_units_opened_the_position_of_is_not_shared() {
        // The same 28 values in every unit that opened the position, but of the organisation's units on the site
        // only these did: 3 of 30 is far below the participation of 900 per mille.
        let opened = |count: usize, known: u32| {
            let seen: Vec<SeenUnit> = (0..count)
                .map(|_| org_unit("O0", &list("a", 0, 28)))
                .chain((0..count).map(|_| org_unit("O1", &list("b", 0, 28))))
                .collect();
            stats_over(seen, &[("O0", known), ("O1", known)]).intra_org_per_mille()
        };
        assert_eq!(opened(3, 30), 0);
        // 27 of 30 is exactly 900 per mille and passes, 26 of 30 (866) does not.
        assert_eq!(opened(27, 30), 1_000);
        assert_eq!(opened(26, 30), 0);
    }

    #[test]
    fn a_dominant_department_is_not_the_organisation() {
        // Eight active units per organisation, six of one department opened the list and the other two were seen
        // only elsewhere: 6 of 8 is 750, 7 of 8 is 875, and only 8 of 8 passes.
        let opened = |count: usize| {
            let seen: Vec<SeenUnit> = (0..count)
                .map(|_| org_unit("O0", &list("a", 0, 14)))
                .chain((0..count).map(|_| org_unit("O1", &list("b", 0, 14))))
                .collect();
            stats_over(seen, &[("O0", 8), ("O1", 8)]).intra_org_per_mille()
        };
        assert_eq!((opened(6), opened(7), opened(8)), (0, 0, 1_000));
    }

    #[test]
    fn an_organisation_the_site_did_not_count_is_judged_by_the_units_at_the_position() {
        // No `org_units` entry: the units that hold values at the position are the denominator, so it never
        // loosens the participation, but nothing is missing either.
        let seen: Vec<SeenUnit> = (0..3)
            .map(|_| org_unit("O0", &list("a", 0, 14)))
            .chain((0..3).map(|_| org_unit("O1", &list("b", 0, 14))))
            .collect();
        assert_eq!(stats_over(seen.clone(), &[]).intra_org_per_mille(), 1_000);
        // An entry smaller than the units at the position does not shrink the denominator.
        assert_eq!(
            stats_over(seen, &[("O0", 1), ("O1", 1)]).intra_org_per_mille(),
            1_000
        );
    }

    #[test]
    fn the_participation_is_counted_before_the_cut_to_the_first_two_hundred_units() {
        // 250 units saw the same list and 50 saw two values: 250 of 300 is 833 per mille. The 200 units kept
        // by label are a larger share of themselves, but the share is counted before the cut.
        let mut seen: Vec<SeenUnit> = (0..250)
            .map(|index| labelled(index, "O0", &list("a", 0, 24)))
            .collect();
        seen.extend((250..300).map(|index| labelled(index, "O0", &list("n", 0, 2))));
        seen.extend((0..6).map(|index| labelled(index, "O1", &list("x", 0, 24))));
        let stats = response_stats(&evidence(seen), true, true);
        assert_eq!(stats.intra_org_per_mille(), 0);
    }

    #[test]
    fn one_cut_unit_makes_its_organisation_abstain_whatever_the_others_hold() {
        // Five units saw the same whole list of 14 values, the sixth a cut list: the organisation abstains and the
        // five are not judged without it.
        let whole = list("a", 0, 14);
        let mut seen: Vec<SeenUnit> = (0..5).map(|_| org_unit("O0", &whole)).collect();
        seen.push(cut_unit("O0", &list("a", 0, 8)));
        seen.extend((0..6).map(|_| org_unit("O1", &list("b", 0, 24))));
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.multi_user_orgs, 2);
        assert_eq!(stats.intra_org_per_mille(), 0);
        assert_eq!(stats.intra_org_values, 24);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn two_whole_department_lists_and_cut_ones_do_not_make_an_organisation_list() {
        // Per organisation: two units saw the same whole 14-value list of a department, four saw lists of their
        // own, cut to the smallest eight. Leaving the cut units out leaves one pair that shares in full.
        let mut seen = Vec::new();
        for org in ["O0", "O1"] {
            seen.extend((0..2).map(|_| org_unit(org, &list(org, 0, 14))));
            seen.extend((0..4).map(|index| cut_unit(org, &list(&format!("{org}u{index}"), 0, 8))));
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(
            (stats.intra_org_per_mille(), stats.intra_org_values),
            (0, 0)
        );
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn one_organisation_that_abstains_stops_the_position_though_the_other_qualifies() {
        let mut seen: Vec<SeenUnit> = (0..6).map(|_| org_unit("O0", &list("a", 0, 24))).collect();
        seen.extend((0..5).map(|_| org_unit("O1", &list("b", 0, 24))));
        let sound = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(sound.intra_org_per_mille(), 1_000);
        seen.push(cut_unit("O1", &list("b", 0, 8)));
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 0);
        assert_eq!(judged(seen, true), None);
    }

    /// `org_unit` with a label.
    fn labelled(label: usize, org: &str, values: &[String]) -> SeenUnit {
        SeenUnit {
            label: format!("{label:05}"),
            ..org_unit(org, values)
        }
    }

    /// 300 units of one organisation: every sixth saw list `b`, the others list `a`, so that the units sorted first
    /// by label hold the same mix whichever list is named which.
    fn mixed_lists(a: &str, b: &str) -> Vec<SeenUnit> {
        let mut seen: Vec<SeenUnit> = (0..ORG_PAIR_UNITS_MAX + 100)
            .map(|index| {
                let list = list(if index % 6 == 0 { b } else { a }, 0, 24);
                labelled(index, "O0", &list)
            })
            .collect();
        seen.extend((0..6).map(|index| labelled(index, "O1", &list("x", 0, 24))));
        seen
    }

    #[test]
    fn a_large_organisation_is_cut_by_unit_label_and_not_by_the_lists_it_saw() {
        // 250 units saw list `a` and 50 list `b`: 721 per mille of all the pairs share, so the position is not `org`.
        // The first 200 by label hold 166 of the one and 34 of the other: 716 per mille, whichever of the two
        // lists sorts first by value. Cut by the lists, the 200 would all hold the one that sorts first: 1000.
        let first = response_stats(&evidence(mixed_lists("a", "b")), true, true);
        let swapped = response_stats(&evidence(mixed_lists("b", "a")), true, true);
        assert_eq!(first.intra_org_per_mille(), 716);
        assert_eq!(swapped.intra_org_per_mille(), 716);
        assert_eq!(judged(mixed_lists("a", "b"), true), None);
        assert_eq!(judged(mixed_lists("b", "a"), true), None);
    }

    #[test]
    fn the_units_compared_do_not_depend_on_the_order_the_units_come_in() {
        let mut seen = mixed_lists("a", "b");
        seen.reverse();
        assert_eq!(
            response_stats(&evidence(seen), true, true).intra_org_per_mille(),
            716
        );
    }

    #[test]
    fn the_values_of_units_that_take_no_part_are_not_counted() {
        // Ten units share 24 values; one more saw two values, which take part in no pair (10 of 11 is 909).
        let mut seen: Vec<SeenUnit> = (0..10).map(|_| org_unit("O0", &list("a", 0, 24))).collect();
        seen.push(org_unit("O0", &list("n", 0, 2)));
        seen.extend((0..2).map(|_| org_unit("O1", &list("b", 0, 24))));
        let stats = response_stats(&evidence(seen), true, true);
        assert_eq!(stats.multi_user_orgs, 2);
        // O0: 24 values of the units that take part; O1: 24.
        assert_eq!(stats.intra_org_values, 48);
    }

    #[test]
    fn cut_department_lists_that_share_their_smallest_values_are_not_an_organisation_list() {
        // Each department list is the 8 values of the whole organisation and 100 of the department's own, and
        // the shared ones are the smallest, so every record kept exactly them: every pair overlaps in full.
        let shared = list("a", 0, 8);
        let cut: Vec<SeenUnit> = (0..6)
            .map(|index| labelled(index, "O0", &shared))
            .map(|unit| SeenUnit {
                complete: false,
                proven_below: unit.fingerprints.last().cloned(),
                ..unit
            })
            .chain((0..6).map(|index| {
                let other = list("b", 0, 8);
                SeenUnit {
                    complete: false,
                    proven_below: other.last().cloned(),
                    ..labelled(index, "O1", &other)
                }
            }))
            .collect();
        let stats = response_stats(&evidence(cut.clone()), true, true);
        // Cut units take part in no pair: no organisation list is learnt from them, and no value is counted.
        assert_eq!((stats.multi_user_orgs, stats.intra_org_values), (2, 0));
        assert_eq!(stats.intra_org_per_mille(), 0);
        assert_eq!(judged(cut, true), None);
        // The same lists, whole: they would be one list.
        let whole: Vec<SeenUnit> = (0..6)
            .map(|index| labelled(index, "O0", &shared))
            .chain((0..6).map(|index| labelled(index, "O1", &list("b", 0, 8))))
            .collect();
        let stats = response_stats(&evidence(whole), true, true);
        assert_eq!(stats.intra_org_per_mille(), 1_000);
    }

    #[test]
    fn an_organisation_with_one_whole_unit_among_cut_ones_shares_nothing() {
        let shared = list("a", 0, 8);
        let mut seen: Vec<SeenUnit> = (0..5)
            .map(|index| SeenUnit {
                complete: false,
                proven_below: shared.last().cloned(),
                ..labelled(index, "O0", &shared)
            })
            .collect();
        seen.push(labelled(5, "O0", &list("a", 0, 24)));
        seen.extend((0..2).map(|index| labelled(index, "O1", &list("b", 0, 24))));
        let stats = response_stats(&evidence(seen), true, true);
        // O0 has one unit that takes part: no pair, so it shares nothing, and the organisations are judged by the
        // one that shares least.
        assert_eq!(stats.intra_org_per_mille(), 0);
    }

    #[test]
    fn a_unit_with_three_values_takes_part_and_one_participating_unit_shares_nothing() {
        let three = list("a", 0, 3);
        let both: Vec<SeenUnit> = (0..2).map(|_| org_unit("O0", &three)).collect();
        assert_eq!(
            response_stats(&evidence(both), true, true).intra_org_per_mille(),
            1_000
        );
        let one_of_two = vec![org_unit("O0", &three), org_unit("O0", &list("b", 0, 2))];
        assert_eq!(
            response_stats(&evidence(one_of_two), true, true).intra_org_per_mille(),
            0
        );
    }

    #[test]
    fn a_large_organisation_sharing_everything_does_not_hide_a_small_one_split_by_department() {
        // 30 units of one organisation hold its list (435 pairs, all shared). Six of the other hold three
        // department lists of two: three of fifteen pairs. Summed, 438 of 450 pairs, 973 per mille.
        let mut seen: Vec<SeenUnit> = (0..30).map(|_| org_unit("O0", &list("0", 0, 24))).collect();
        for department in 0..3 {
            let values = list(&format!("1{department}"), 0, 10);
            for _ in 0..2 {
                seen.push(org_unit("O1", &values));
            }
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 200);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn two_lists_overlapping_by_nine_tenths_of_the_longer_one_share() {
        // Ten values against ten: nine of the ten alike is 900 per mille, which shares; eight is 800, which does not.
        let a: Vec<SeenUnit> = (0..2).map(|_| org_unit("O0", &list("a", 0, 10))).collect();
        let mut near = a.clone();
        near[1].fingerprints = list("a", 0, 9).into_iter().chain(list("z", 0, 1)).collect();
        assert_eq!(
            response_stats(&evidence(near.clone()), true, true).intra_org_per_mille(),
            1_000
        );
        near[1].fingerprints = list("a", 0, 8).into_iter().chain(list("z", 0, 2)).collect();
        assert_eq!(
            response_stats(&evidence(near), true, true).intra_org_per_mille(),
            0
        );
    }

    #[test]
    fn a_pair_shares_at_nine_tenths_of_the_longer_list_exactly() {
        let pair = |common: usize| {
            let first = list("a", 0, 20);
            let second: Vec<String> = list("a", 0, common)
                .into_iter()
                .chain(list("z", 0, 20 - common))
                .collect();
            let seen = vec![org_unit("O0", &first), org_unit("O0", &second)];
            response_stats(&evidence(seen), true, true).intra_org_per_mille()
        };
        // 18 of 20 is 900 per mille and shares, 17 of 20 does not.
        assert_eq!((pair(18), pair(17)), (1_000, 0));
    }

    #[test]
    fn one_unit_in_twenty_that_shares_nothing_still_passes_but_one_in_nineteen_does_not() {
        let organisation = |users: usize| {
            let mut seen: Vec<SeenUnit> = (1..users)
                .map(|_| org_unit("O0", &list("a", 0, 20)))
                .collect();
            seen.push(org_unit("O0", &list("odd", 0, 20)));
            response_stats(&evidence(seen), true, true).intra_org_per_mille()
        };
        // C(19,2) = 171 of 190 pairs is 900 per mille, C(18,2) = 153 of 171 is 894.
        assert_eq!((organisation(20), organisation(19)), (900, 894));
    }

    #[test]
    fn values_the_others_cannot_prove_unseen_do_not_let_twenty_decide_the_position() {
        // Organisation O0 holds 20 values below everything O1 kept and 50 above it; O1's record kept the smallest
        // eight of a longer list. The 50 cannot be proved unseen by O1, so only 28 of 78 values are decided.
        let mut seen = Vec::new();
        let mut mine = list("a", 0, 20);
        mine.extend(list("z", 0, 50));
        for _ in 0..6 {
            seen.push(org_unit("O0", &mine));
            seen.push(cut_unit("O1", &list("b", 0, 8)));
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!((stats.complete_single_org, stats.values), (28, 78));
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_large_organisation_is_compared_on_its_first_units_only() {
        let mut seen: Vec<SeenUnit> = (0..ORG_PAIR_UNITS_MAX + 50)
            .map(|_| org_unit("O0", &list("a", 0, 24)))
            .collect();
        seen.extend((0..6).map(|_| org_unit("O1", &list("b", 0, 24))));
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.intra_org_per_mille(), 1_000);
        assert_eq!(judged(seen, true).expect("judged").tier, Tier::Org);
    }

    #[test]
    fn a_single_organisation_is_not_judged_by_organisation() {
        // One organisation: nothing tells its list from a public one, so the list is not proposed.
        assert_eq!(judged(whole_org_lists(1, 12, 24), true), None);
    }

    #[test]
    fn a_partly_shared_list_between_organisations_is_not_judged() {
        // 20 values of 60 in both organisations: 333 per mille shared across them.
        let mut seen = whole_org_lists(2, 6, 40);
        for unit in &mut seen {
            unit.fingerprints.extend(list("c", 0, 20));
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!(stats.cross_org_shared, 20);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_list_without_an_organisation_identity_user_is_at_most_medium() {
        // The site declares no user identity: the sessions are the units, and the judgement is capped.
        let judgement = judged(whole_org_lists(2, 6, 24), false).expect("judged");
        assert_eq!(
            (judgement.tier, judgement.reliability),
            (Tier::Org, Reliability::Medium)
        );
    }

    #[test]
    fn many_units_without_an_organisation_keep_the_list_unjudged() {
        let mut seen = whole_org_lists(2, 6, 24);
        for unit in seen.iter_mut().take(2) {
            unit.org = None;
        }
        // Two of twelve units, 167 per mille, show no organisation.
        assert_eq!(judged(seen.clone(), true), None);
        seen[2].org = None;
        assert_eq!(
            response_stats(&evidence(seen), true, true).unknown_org_units,
            3
        );
    }

    #[test]
    fn a_single_unit_organisation_has_no_intra_sharing_to_judge() {
        let seen = whole_org_lists(2, 1, 40);
        let stats = response_stats(&evidence(seen.clone()), true, true);
        assert_eq!((stats.multi_user_orgs, stats.intra_org_per_mille()), (0, 0));
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_list_longer_than_a_record_keeps_proves_its_values_but_the_organisations_abstain() {
        // Each unit's record kept only the eight smallest values of its organisation's list. Three organisations
        // and a unit each: the kept values lie below every other organisation's largest kept value.
        let mut seen = Vec::new();
        for org in 0..3 {
            let kept: Vec<String> = (0..8)
                .map(|index| format!("{:03}", index * 3 + org))
                .collect();
            for _ in 0..3 {
                seen.push(cut_unit(&format!("O{org}"), &kept));
            }
        }
        let stats = response_stats(&evidence(seen.clone()), true, true);
        // A kept value counts when it is below the largest value every other organisation kept.
        let expected: u32 = (0..3)
            .map(|org| {
                u32::try_from(
                    (0..8)
                        .filter(|index| {
                            (0..3).filter(|other| *other != org).all(|other| {
                                format!("{:03}", index * 3 + org) < format!("{:03}", 7 * 3 + other)
                            })
                        })
                        .count(),
                )
                .expect("a few values")
            })
            .sum();
        assert_eq!(stats.complete_single_org, expected);
        assert_eq!(stats.cross_org_shared, 0);
        assert!(expected >= 20, "{expected}");
        // The values are proved, but the units of every organisation were cut: each abstains, so the position
        // is not `org` (the known limitation of docs/design-records/designs/org-tier-learning.md 2.3 (2)).
        assert_eq!(stats.multi_user_orgs, 3);
        assert_eq!(stats.intra_org_per_mille(), 0);
        assert_eq!(judged(seen, true), None);
    }

    #[test]
    fn a_value_above_the_largest_another_organisation_kept_does_not_count() {
        // Organisation B kept only its smallest values, up to 021: that proves nothing about a value above it.
        let a = vec!["010".to_owned(), "020".to_owned(), "030".to_owned()];
        let b = vec!["011".to_owned(), "021".to_owned()];
        let seen = vec![
            org_unit("A", &a),
            org_unit("A", &a),
            cut_unit("B", &b),
            cut_unit("B", &b),
        ];
        let stats = response_stats(&evidence(seen), true, true);
        // A's 010 and 020 are below B's bound 021; 030 is not. B's values are held by B units only, and A is
        // complete, so both of B's count.
        assert_eq!(stats.complete_single_org, 2 + 2);
    }

    #[test]
    fn the_bound_of_the_units_outside_an_organisation_is_the_smallest_of_theirs() {
        // Two units of B cut at 020 and 030 on different days: what B proves is what the weaker, 020, proves.
        let a = vec!["010".to_owned(), "025".to_owned()];
        let b1 = vec!["011".to_owned(), "020".to_owned()];
        let b2 = vec!["012".to_owned(), "030".to_owned()];
        let seen = vec![
            org_unit("A", &a),
            org_unit("A", &a),
            cut_unit("B", &b1),
            cut_unit("B", &b2),
        ];
        let stats = response_stats(&evidence(seen), true, true);
        // A: 010 counts (below 020), 025 does not (a 030-bound unit alone would have let it count).
        // B: 011, 012, 020, 030 count: A is complete.
        assert_eq!(stats.complete_single_org, 1 + 4);
    }

    #[test]
    fn a_unit_that_proves_nothing_blocks_every_value_of_another_organisation() {
        let a = list("a", 0, 10);
        let capped = SeenUnit {
            proven_below: Some(String::new()),
            ..cut_unit("B", &list("b", 0, 3))
        };
        let seen = vec![org_unit("A", &a), org_unit("A", &a), capped.clone(), capped];
        let stats = response_stats(&evidence(seen), true, true);
        // Only B's three values count; none of A's 10 can be proven unseen by B.
        assert_eq!(stats.complete_single_org, 3);
    }

    #[test]
    fn an_organisation_label_is_taken_from_the_session_only_when_the_site_declares_it() {
        let record = facts(
            "s1",
            &json!({"org": "O1"}),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[(
                "GET /api/org/patients [].id",
                &["a1", "b2"][..],
            )])),
        );
        let seen = |facts: Vec<TierFact>| match facts.into_iter().next() {
            Some(TierFact::Seen {
                org, proven_below, ..
            }) => (org, proven_below),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            seen(observe_tiers(&record, false, true)),
            (Some("O1".to_owned()), None)
        );
        assert_eq!(seen(observe_tiers(&record, false, false)), (None, None));
    }

    #[test]
    fn a_record_that_kept_the_maximum_proves_the_values_below_its_largest() {
        let digests = ["01", "02", "03", "04", "05", "06", "07", "08"];
        let record = facts(
            "s1",
            &json!({"org": "O1"}),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[("GET /api/org/patients [].id", &digests[..])])),
        );
        assert!(matches!(
            &observe_tiers(&record, false, true)[..],
            [TierFact::Seen { proven_below: Some(bound), complete: false, .. }] if bound == "08"
        ));
    }

    #[test]
    fn a_response_with_more_values_than_were_read_proves_nothing() {
        let mut response = answer(&[("GET /api/org/patients [].id", &["01", "02"][..])]);
        response["values"] = json!(RESPONSE_VALUES_MAX);
        let record = facts(
            "s1",
            &json!({"org": "O1"}),
            Some(200),
            DecisionPath::FastAllow,
            Some(response),
        );
        assert!(matches!(
            &observe_tiers(&record, false, true)[..],
            [TierFact::Seen { proven_below: Some(bound), .. }] if bound.is_empty()
        ));
    }

    #[test]
    fn an_administrator_with_an_organisation_is_still_an_admin_fact() {
        let record = facts(
            "s1",
            &json!({"org": "O1", "role": "admin"}),
            Some(200),
            DecisionPath::FastAllow,
            Some(answer(&[("GET /api/org/patients [].id", &["01"][..])])),
        );
        assert!(matches!(
            &observe_tiers(&record, false, true)[..],
            [TierFact::Admin { .. }]
        ));
    }
}

#[cfg(test)]
mod function_tests {
    use super::*;
    use serde_json::json;

    /// A decision record of `method path` on day 4, made by session `s1` from `10.0.0.9`, with no
    /// identity and no entry.
    fn record(
        method: &str,
        path: &str,
        decision_path: DecisionPath,
        outcome: Outcome,
        status: Option<u16>,
    ) -> DecisionFacts {
        DecisionFacts {
            at_millis: 4 * DAY_MILLIS + 1_000,
            session: "s1".to_owned(),
            status,
            decision_path,
            outcome,
            trace: serde_json::from_value(json!({
                "v": 1,
                "values_truncated": false,
                "values": [],
                "timing": {"judge_ms": 1}
            }))
            .expect("a trace this build reads"),
            method: method.to_owned(),
            path: path.to_owned(),
            client: "10.0.0.9".to_owned(),
        }
    }

    /// `GET /api/patients/7` allowed by a fast allow and answered 200.
    fn used_record() -> DecisionFacts {
        record(
            "GET",
            "/api/patients/7",
            DecisionPath::FastAllow,
            Outcome::Allowed,
            Some(200),
        )
    }

    /// The record as session `session` shows it, with `user` and `role` as its identity where given.
    fn signed_in(
        mut facts: DecisionFacts,
        session: &str,
        user: Option<&str>,
        role: Option<&str>,
    ) -> DecisionFacts {
        facts.session = session.to_owned();
        facts.trace.session = Some(
            serde_json::from_value(json!({
                "age_seconds": 1,
                "known_values": 0,
                "identity": {"user": user, "role": role}
            }))
            .expect("a session this build reads"),
        );
        facts
    }

    fn use_of(key: impl Into<String>, units: u32) -> FunctionUse {
        FunctionUse {
            key: key.into(),
            units,
        }
    }

    /// A distinct name of three letters for `index`, so no name holds a digit.
    fn word(index: usize) -> String {
        (0..3_u32)
            .map(|place| {
                let digit = (index / 26_usize.pow(place)) % 26;
                char::from(b'a' + u8::try_from(digit).unwrap_or(0))
            })
            .collect()
    }

    #[test]
    fn a_function_key_is_the_method_and_the_template() {
        assert_eq!(
            function_key("DELETE", "/api/patients/8").as_deref(),
            Some("DELETE /api/patients/{id}")
        );
        assert_eq!(
            function_key("HEAD", "/api/patients/8").as_deref(),
            Some("GET /api/patients/{id}")
        );
        assert_eq!(function_key("GET", "/").as_deref(), Some("GET /"));
        for method in ["OPTIONS", "get", "PROPFINDX1", "ABCDEFGH", "GE", ""] {
            assert_eq!(
                function_key(method, "/api/patients/8"),
                None,
                "method {method:?}"
            );
        }
        // Seven words of 32 bytes make a key of 235 bytes; eight make one of 268, past the 256 bytes.
        let seven = vec!["a".repeat(32); 7];
        assert_eq!(
            function_key("GET", &format!("/{}", seven.join("/"))).map(|key| key.len()),
            Some(235)
        );
        let eight = vec!["a".repeat(32); 8];
        assert_eq!(function_key("GET", &format!("/{}", eight.join("/"))), None);
    }

    #[test]
    fn an_ordinary_units_2xx_or_3xx_is_a_use() {
        for status in [200, 302] {
            let facts = record(
                "GET",
                "/api/patients/7",
                DecisionPath::FastAllow,
                Outcome::Allowed,
                Some(status),
            );
            assert!(
                matches!(
                    observe_functions(&facts, false).as_slice(),
                    [FunctionFact::Used { .. }]
                ),
                "status {status}"
            );
        }
        for status in [500, 404] {
            let facts = record(
                "GET",
                "/api/patients/7",
                DecisionPath::FastAllow,
                Outcome::Allowed,
                Some(status),
            );
            assert!(
                observe_functions(&facts, false).is_empty(),
                "status {status}"
            );
        }
        // Neither a would-block nor a block is a use, even when the origin answered 200.
        let would_block = record(
            "GET",
            "/api/patients/7",
            DecisionPath::JevAllow,
            Outcome::WouldBlock,
            Some(200),
        );
        assert!(observe_functions(&would_block, false).is_empty());
        let blocked = record(
            "GET",
            "/api/patients/7",
            DecisionPath::JevAllow,
            Outcome::Blocked,
            Some(200),
        );
        assert!(observe_functions(&blocked, false).is_empty());
    }

    #[test]
    fn an_admin_off_an_entry_is_an_admin_use_and_on_an_entry_an_ordinary_one() {
        let admin = signed_in(used_record(), "s2", Some("root"), Some(ADMIN_ROLE));
        assert_eq!(
            observe_functions(&admin, true),
            vec![FunctionFact::Admin {
                function: "GET /api/patients/{id}".to_owned(),
                unit: "root".to_owned(),
                day: 4,
            }]
        );
        // On an entry the administrator is also an ordinary use, and the administrator fact keeps the unit out of
        // the bystanders.
        let mut on_entry = admin;
        on_entry.trace.entry = Some("/login".to_owned());
        assert_eq!(
            observe_functions(&on_entry, true),
            vec![
                FunctionFact::Used {
                    function: "GET /api/patients/{id}".to_owned(),
                    unit: "root".to_owned(),
                    day: 4,
                },
                FunctionFact::Admin {
                    function: "GET /api/patients/{id}".to_owned(),
                    unit: "root".to_owned(),
                    day: 4,
                },
            ]
        );
    }

    #[test]
    fn a_session_without_a_user_on_a_site_with_users_is_anonymous() {
        let facts = signed_in(used_record(), "s9", None, Some(ADMIN_ROLE));
        assert_eq!(
            observe_functions(&facts, true),
            vec![FunctionFact::Anonymous {
                function: "GET /api/patients/{id}".to_owned(),
                unit: "s:s9".to_owned(),
                day: 4,
            }]
        );
    }

    #[test]
    fn a_request_without_a_session_counts_its_client_address() {
        let mut facts = used_record();
        facts.session.clear();
        assert_eq!(
            observe_functions(&facts, false),
            vec![FunctionFact::Anonymous {
                function: "GET /api/patients/{id}".to_owned(),
                unit: "a:10.0.0.9".to_owned(),
                day: 4,
            }]
        );
        facts.client.clear();
        assert!(observe_functions(&facts, false).is_empty());
    }

    #[test]
    fn a_refusal_counts_for_an_ordinary_unit_off_an_entry() {
        let jev_deny = record(
            "DELETE",
            "/api/patients/7",
            DecisionPath::JevDeny,
            Outcome::Blocked,
            Some(403),
        );
        assert_eq!(
            observe_functions(&jev_deny, false),
            vec![FunctionFact::Refused {
                function: "DELETE /api/patients/{id}".to_owned(),
                unit: "s1".to_owned(),
                day: 4,
            }]
        );
        for status in [401, 403] {
            let refused = record(
                "GET",
                "/api/patients/7",
                DecisionPath::FastAllow,
                Outcome::Allowed,
                Some(status),
            );
            assert!(
                matches!(
                    observe_functions(&refused, false).as_slice(),
                    [FunctionFact::Refused { .. }]
                ),
                "status {status}"
            );
        }
        // An administrator's refusal, a refusal on an entry, and a refusal of a unit that shows no user
        // count for nothing.
        let admin = signed_in(jev_deny.clone(), "s2", Some("root"), Some(ADMIN_ROLE));
        assert!(observe_functions(&admin, true).is_empty());
        let mut on_entry = jev_deny.clone();
        on_entry.trace.entry = Some("/login".to_owned());
        assert!(observe_functions(&on_entry, false).is_empty());
        let anonymous = signed_in(jev_deny, "s3", None, None);
        assert!(observe_functions(&anonymous, true).is_empty());
    }

    #[test]
    fn a_bypassed_request_is_no_function_fact() {
        let mut facts = used_record();
        facts.trace.bypass = Some("/static".to_owned());
        assert!(observe_functions(&facts, false).is_empty());
    }

    #[test]
    fn ten_light_siblings_with_digits_become_an_id() {
        let mut uses: Vec<FunctionUse> = (0..12)
            .map(|index| use_of(format!("GET /products/PT-70{index:02}"), 1))
            .collect();
        uses.push(use_of("GET /products/featured", 30));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for index in 0..12 {
            assert_eq!(
                merged[&format!("GET /products/PT-70{index:02}")],
                "GET /products/{id}"
            );
        }
        assert_eq!(merged["GET /products/featured"], "GET /products/featured");

        let nine: Vec<FunctionUse> = uses.iter().take(9).cloned().collect();
        let merged = merge_functions(&nine, Thresholds::default(), &[]);
        for function in &nine {
            assert_eq!(merged[&function.key], function.key);
        }
    }

    #[test]
    fn fifty_word_children_merge_into_a_name() {
        let few: Vec<FunctionUse> = (0..49)
            .map(|index| use_of(format!("GET /api/{}", word(index)), 1))
            .collect();
        let merged = merge_functions(&few, Thresholds::default(), &[]);
        for function in &few {
            assert_eq!(merged[&function.key], function.key);
        }

        let mut many: Vec<FunctionUse> = (0..50)
            .map(|index| use_of(format!("GET /u/{}", word(index)), 1))
            .collect();
        many.push(use_of("GET /u/settings", 30));
        let merged = merge_functions(&many, Thresholds::default(), &[]);
        for function in many.iter().take(50) {
            assert_eq!(merged[&function.key], "GET /u/{name}");
        }
        assert_eq!(merged["GET /u/settings"], "GET /u/settings");
    }

    #[test]
    fn words_and_ids_at_one_level_merge_apart() {
        let mut uses: Vec<FunctionUse> = (0..10)
            .map(|index| use_of(format!("GET /products/PT-70{index:02}"), 1))
            .collect();
        uses.extend((0..50).map(|index| use_of(format!("GET /products/{}", word(index)), 1)));
        uses.push(use_of("GET /products/featured", 30));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for index in 0..10 {
            assert_eq!(
                merged[&format!("GET /products/PT-70{index:02}")],
                "GET /products/{id}"
            );
        }
        for index in 0..50 {
            assert_eq!(
                merged[&format!("GET /products/{}", word(index))],
                "GET /products/{name}"
            );
        }
        assert_eq!(merged["GET /products/featured"], "GET /products/featured");
    }

    #[test]
    fn a_route_word_among_ids_stays_a_function() {
        let mut uses: Vec<FunctionUse> = (0..10)
            .map(|index| use_of(format!("GET /api/patients/PT-70{index:02}"), 1))
            .collect();
        uses.push(use_of("GET /api/patients/export-all", 1));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for index in 0..10 {
            assert_eq!(
                merged[&format!("GET /api/patients/PT-70{index:02}")],
                "GET /api/patients/{id}"
            );
        }
        assert_eq!(
            merged["GET /api/patients/export-all"],
            "GET /api/patients/export-all"
        );
    }

    #[test]
    fn a_heavy_sibling_is_left_alone() {
        let mut uses: Vec<FunctionUse> = (0..12)
            .map(|index| use_of(format!("GET /products/PT-70{index:02}"), 1))
            .collect();
        uses.push(use_of("GET /products/PT-1", 5));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for index in 0..12 {
            assert_eq!(
                merged[&format!("GET /products/PT-70{index:02}")],
                "GET /products/{id}"
            );
        }
        assert_eq!(merged["GET /products/PT-1"], "GET /products/PT-1");
    }

    #[test]
    fn segments_merge_level_by_level() {
        let mut uses = Vec::new();
        for user in 0..60 {
            for post in 0..2 {
                uses.push(use_of(
                    format!("GET /u/{}/posts/post-{user}-{post}", word(user)),
                    1,
                ));
            }
        }
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for function in &uses {
            assert_eq!(merged[&function.key], "GET /u/{name}/posts/{id}");
        }
    }

    #[test]
    fn siblings_join_an_id_that_is_already_there() {
        let mut uses: Vec<FunctionUse> = (0..12)
            .map(|index| use_of(format!("GET /orders/ORD-{index}"), 1))
            .collect();
        uses.push(use_of("GET /orders/{id}", 30));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for index in 0..12 {
            assert_eq!(
                merged[&format!("GET /orders/ORD-{index}")],
                "GET /orders/{id}"
            );
        }
        assert_eq!(merged["GET /orders/{id}"], "GET /orders/{id}");
    }

    #[test]
    fn methods_do_not_merge_with_each_other() {
        let mut uses: Vec<FunctionUse> = (0..6)
            .map(|index| use_of(format!("GET /x/A{index}"), 1))
            .collect();
        uses.extend((0..6).map(|index| use_of(format!("POST /x/B{index}"), 1)));
        let merged = merge_functions(&uses, Thresholds::default(), &[]);
        for function in &uses {
            assert_eq!(merged[&function.key], function.key);
        }
    }

    #[test]
    fn functions_under_a_named_route_are_never_merged() {
        let uses: Vec<FunctionUse> = (0..12)
            .map(|index| use_of(format!("POST /rpc/v2.users.{index}"), 1))
            .collect();
        let named = vec!["/rpc".to_owned()];
        let held = merge_functions(&uses, Thresholds::default(), &named);
        for function in &uses {
            assert_eq!(held[&function.key], function.key);
        }
        let open = merge_functions(&uses, Thresholds::default(), &[]);
        for function in &uses {
            assert_eq!(open[&function.key], "POST /rpc/{id}");
        }
    }

    #[test]
    fn merging_is_stable() {
        let mut uses: Vec<FunctionUse> = (0..12)
            .map(|index| use_of(format!("GET /products/PT-70{index:02}"), 1))
            .collect();
        uses.extend((0..50).map(|index| use_of(format!("GET /products/{}", word(index)), 1)));
        uses.push(use_of("GET /products/featured", 30));
        let thresholds = Thresholds::default();
        let once = merge_functions(&uses, thresholds, &[]);
        // Merging the merged keys again, each counted with the most units its originals used, changes nothing.
        let mut units_of_merged: BTreeMap<String, u32> = BTreeMap::new();
        for function in &uses {
            let units = units_of_merged
                .entry(once[&function.key].clone())
                .or_default();
            *units = (*units).max(function.units);
        }
        let again: Vec<FunctionUse> = units_of_merged
            .iter()
            .map(|(key, units)| use_of(key.clone(), *units))
            .collect();
        let twice = merge_functions(&again, thresholds, &[]);
        for key in units_of_merged.keys() {
            assert_eq!(&twice[key], key);
        }
        // The order of the input does not matter.
        let mut reversed = uses.clone();
        reversed.reverse();
        assert_eq!(merge_functions(&reversed, thresholds, &[]), once);
    }

    fn evidence(ordinary: u32, admins: u32, admin_days: u32, refused: u32) -> FunctionEvidence {
        FunctionEvidence {
            ordinary_units: ordinary,
            admin_units: admins,
            admin_days,
            refused_units: refused,
            last_day: 4,
        }
    }

    #[test]
    fn a_function_only_admins_use_is_proposed_when_ordinary_users_are_around() {
        let thresholds = Thresholds::default();
        let admin_only = evidence(0, 1, 2, 0);
        assert_eq!(
            judge_function(&admin_only, 10, true, thresholds),
            Some(Reliability::High)
        );
        assert_eq!(
            judge_function(&admin_only, 5, true, thresholds),
            Some(Reliability::Medium)
        );
        assert_eq!(judge_function(&admin_only, 4, true, thresholds), None);
    }

    #[test]
    fn refusals_count_as_much_as_bystanders() {
        assert_eq!(
            judge_function(&evidence(0, 1, 2, 10), 0, true, Thresholds::default()),
            Some(Reliability::High)
        );
    }

    #[test]
    fn one_ordinary_use_stops_the_proposal() {
        assert_eq!(
            judge_function(&evidence(1, 1, 2, 0), 10, true, Thresholds::default()),
            None
        );
    }

    #[test]
    fn one_day_of_admin_use_is_not_high() {
        assert_eq!(
            judge_function(&evidence(0, 1, 1, 0), 10, true, Thresholds::default()),
            Some(Reliability::Medium)
        );
    }

    #[test]
    fn without_identities_a_function_is_never_high() {
        let thresholds = Thresholds::default();
        assert_eq!(
            judge_function(&evidence(0, 1, 2, 0), 10, false, thresholds),
            Some(Reliability::Medium)
        );
        assert_eq!(
            judge_function(&evidence(0, 1, 1, 0), 5, false, thresholds),
            None
        );
    }
}
