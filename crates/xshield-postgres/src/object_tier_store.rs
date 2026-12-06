//! Response evidence of the object-map learning (docs/07 section 7.9.16): what each unit saw at
//! each response position, by UTC day, which the tier rules read. `migrations/0010_object_tiers.sql`
//! defines the table, and only the control plane writes it.
//!
//! A row is written per unit, position and day, and each write names the site's generation, as the
//! other learning writes do. Values are never kept as text: a fingerprint is a keyed hash that the
//! gateway computed, and the rows keep only the smallest of them per unit and day.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use xshield_core::context::learning::{
    SeenUnit, TierEvidence, TierFact, UNIT_FINGERPRINTS_MAX, route_prefix,
};

use crate::object_learning_store::LearningStoreError;

/// Rows per INSERT statement, as the evidence writes count them.
const TIER_CHUNK: usize = 1_000;

/// What the rules read of one response position over the window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TierRead {
    /// The evidence of the position.
    pub evidence: TierEvidence,
    /// The last UTC day with a value a unit saw at the position, zero when none.
    pub last_day: u64,
}

/// One row a batch writes: its kind, position or route, unit and day, with the smallest values it saw.
#[derive(Debug)]
struct TierRow {
    kind: &'static str,
    slot: String,
    unit: String,
    day: i64,
    fingerprints: Vec<String>,
    complete: bool,
    org: Option<String>,
    proven_below: Option<String>,
}

/// The organisation the facts of one group showed: none yet, one (or none), or two that differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupOrg<'a> {
    Unset,
    One(Option<&'a str>),
    Mixed,
}

impl<'a> GroupOrg<'a> {
    fn merge(self, org: Option<&'a str>) -> Self {
        match self {
            Self::Unset => Self::One(org),
            Self::One(seen) if seen == org => self,
            Self::One(_) | Self::Mixed => Self::Mixed,
        }
    }
}

/// What a batch merged for one kind, position or route, unit and day.
#[derive(Debug)]
struct Merged<'a> {
    /// The values seen.
    values: BTreeSet<&'a str>,
    /// Whether every fact kept all its values.
    whole: bool,
    /// The organisation the facts showed.
    org: GroupOrg<'a>,
    /// The weakest proof bound of the facts: the smallest, `None` when none had one.
    bound: Option<&'a str>,
}

/// The merged facts of a batch, keyed by kind, position or route, unit and day.
type TierGroups<'a> = BTreeMap<(&'static str, &'a str, &'a str, u64), Merged<'a>>;

/// The parts of one fact the batch merges on.
struct FactParts<'a> {
    kind: &'static str,
    slot: &'a str,
    unit: &'a str,
    day: u64,
    digests: &'a [String],
    complete: bool,
    org: Option<&'a str>,
    bound: Option<&'a str>,
}

fn parts_of(fact: &TierFact) -> FactParts<'_> {
    let plain = |kind, slot, unit, day, complete| FactParts {
        kind,
        slot,
        unit,
        day,
        digests: &[],
        complete,
        org: None,
        bound: None,
    };
    match fact {
        TierFact::Seen {
            slot,
            unit,
            day,
            fingerprints,
            complete,
            org,
            proven_below,
        } => FactParts {
            kind: "seen",
            slot,
            unit,
            day: *day,
            digests: fingerprints,
            complete: *complete,
            org: org.as_deref(),
            // A cut record that names no bound proves nothing, as a stored one does.
            bound: proven_below
                .as_deref()
                .or_else(|| (!*complete).then_some("")),
        },
        TierFact::Admin { slot, unit, day } => plain("admin", slot, unit, *day, true),
        TierFact::Refused { route, unit, day } => plain("refused", route, unit, *day, true),
        TierFact::Capped { unit, day } => plain("capped", "", unit, *day, false),
    }
}

/// The weaker of two proof bounds: the smaller, and a missing one proves everything.
fn weaker_bound<'a>(a: Option<&'a str>, b: Option<&'a str>) -> Option<&'a str> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Merges the facts of a batch by kind, position or route, unit and day.
fn group_facts(facts: &[TierFact]) -> TierGroups<'_> {
    let mut grouped: TierGroups<'_> = BTreeMap::new();
    for fact in facts {
        let parts = parts_of(fact);
        let merged = grouped
            .entry((parts.kind, parts.slot, parts.unit, parts.day))
            .or_insert_with(|| Merged {
                values: BTreeSet::new(),
                whole: true,
                org: GroupOrg::Unset,
                bound: None,
            });
        merged
            .values
            .extend(parts.digests.iter().map(String::as_str));
        merged.whole &= parts.complete;
        merged.org = merged.org.merge(parts.org);
        merged.bound = weaker_bound(merged.bound, parts.bound);
    }
    grouped
}

/// The row a merged group writes.
fn row_of((kind, slot, unit, day): (&'static str, &str, &str, u64), merged: Merged<'_>) -> TierRow {
    let Merged {
        values,
        whole,
        org,
        bound,
    } = merged;
    // The row keeps the smallest values only: it proves nothing above the largest it keeps. A row of exactly
    // `UNIT_FINGERPRINTS_MAX` values keeps them all and stays complete, but already proves no more than that
    // largest one, as the merge in `write_chunk` does: the more conservative reading of the boundary.
    let cut = values
        .iter()
        .nth(UNIT_FINGERPRINTS_MAX.saturating_sub(1))
        .copied();
    let bound = weaker_bound(bound, cut);
    let seen = kind == "seen";
    TierRow {
        kind,
        slot: slot.to_owned(),
        unit: unit.to_owned(),
        day: day_i64(day),
        complete: whole && values.len() <= UNIT_FINGERPRINTS_MAX,
        org: match org {
            GroupOrg::One(org) if seen => org.map(str::to_owned),
            GroupOrg::Mixed if seen => Some(String::new()),
            _ => None,
        },
        proven_below: if seen { bound.map(str::to_owned) } else { None },
        fingerprints: if seen {
            values
                .iter()
                .take(UNIT_FINGERPRINTS_MAX)
                .map(|value| (*value).to_owned())
                .collect()
        } else {
            Vec::new()
        },
    }
}

/// Writes one chunk of rows, merging into the rows already there.
async fn write_chunk(
    pool: &PgPool,
    site: &str,
    generation: DateTime<Utc>,
    chunk: &[TierRow],
) -> Result<(), LearningStoreError> {
    let cap = i64::try_from(UNIT_FINGERPRINTS_MAX).unwrap_or(i64::MAX);
    // One row per tuple, as the evidence writes do: a text[] column is one value per row.
    let mut builder = QueryBuilder::<Postgres>::new(
        "INSERT INTO object_response_evidence
             (site, kind, slot, unit, day, fingerprints, complete, org_label, proven_below)
         SELECT site, kind, slot, unit, day, fingerprints, complete, org_label, proven_below FROM (",
    );
    builder.push_values(chunk, |mut values, row| {
        values.push_bind(site);
        values.push_unseparated("::text");
        values.push_bind(row.kind);
        values.push_unseparated("::text");
        values.push_bind(row.slot.as_str());
        values.push_unseparated("::text");
        values.push_bind(row.unit.as_str());
        values.push_unseparated("::text");
        values.push_bind(row.day);
        values.push_unseparated("::bigint");
        values.push_bind(row.fingerprints.clone());
        values.push_unseparated("::text[]");
        values.push_bind(row.complete);
        values.push_unseparated("::boolean");
        values.push_bind(row.org.clone());
        values.push_unseparated("::text");
        values.push_bind(row.proven_below.clone());
        values.push_unseparated("::text");
    });
    // The rows land only while the site still has the configuration of this generation.
    builder.push(
        ") AS v(site, kind, slot, unit, day, fingerprints, complete, org_label, proven_below)
         WHERE EXISTS (SELECT 1 FROM site_configs WHERE name = ",
    );
    builder.push_bind(site);
    builder.push(" AND created_at = ");
    builder.push_bind(generation);
    builder.push(
        " FOR SHARE)
         ON CONFLICT (site, kind, slot, unit, day) DO UPDATE SET
             fingerprints = ARRAY(SELECT f FROM (SELECT DISTINCT f COLLATE \"C\" AS f FROM unnest(
                 object_response_evidence.fingerprints || EXCLUDED.fingerprints) AS f) AS u
                 ORDER BY f LIMIT ",
    );
    builder.push_bind(cap);
    builder.push(
        "),
             complete = object_response_evidence.complete AND EXCLUDED.complete AND cardinality(
                 ARRAY(SELECT DISTINCT f FROM unnest(
                     object_response_evidence.fingerprints || EXCLUDED.fingerprints) AS f)) <= ",
    );
    builder.push_bind(cap);
    // Two writes that showed different organisations leave the unit's organisation unknown. The row proves
    // what the weakest of its records proves, and nothing above the largest value it keeps.
    builder.push(
        ",
             org_label = CASE WHEN object_response_evidence.org_label IS NOT DISTINCT FROM EXCLUDED.org_label
                 THEN object_response_evidence.org_label ELSE '' END,
             proven_below = LEAST(
                 object_response_evidence.proven_below COLLATE \"C\", EXCLUDED.proven_below COLLATE \"C\",
                 (SELECT f COLLATE \"C\" FROM (SELECT DISTINCT f FROM unnest(
                     object_response_evidence.fingerprints || EXCLUDED.fingerprints) AS f) AS u
                  ORDER BY f COLLATE \"C\" OFFSET ",
    );
    builder.push_bind(cap - 1);
    builder.push(" LIMIT 1))");
    builder.build().execute(pool).await?;
    Ok(())
}

/// Records the tier facts of a batch of the site's `generation`. Facts of one kind, position, unit and
/// day are merged before they are written: their values union, and a unit that any of them cut stays
/// incomplete. Recording the same facts again is harmless. Rows of a generation the site no longer has
/// are dropped.
///
/// # Errors
/// Returns [`LearningStoreError`] on a database failure.
pub async fn record_tier_facts(
    pool: &PgPool,
    site: &str,
    generation: DateTime<Utc>,
    facts: &[TierFact],
) -> Result<(), LearningStoreError> {
    let rows: Vec<TierRow> = group_facts(facts)
        .into_iter()
        .map(|(key, merged)| row_of(key, merged))
        .collect();
    for chunk in rows.chunks(TIER_CHUNK) {
        write_chunk(pool, site, generation, chunk).await?;
    }
    Ok(())
}

/// What a unit's records at one position show over the window.
struct Window {
    values: BTreeSet<String>,
    whole: bool,
    /// The organisation of the first row, once there is one.
    org: Option<String>,
    started: bool,
    mixed: bool,
    bound: Option<String>,
}

impl Window {
    fn new() -> Self {
        Self {
            values: BTreeSet::new(),
            whole: true,
            org: None,
            started: false,
            mixed: false,
            bound: None,
        }
    }

    /// Takes in one stored row of the unit.
    fn take(&mut self, row: &sqlx::postgres::PgRow) -> Result<(), sqlx::Error> {
        let fingerprints: Vec<String> = row.try_get("fingerprints")?;
        let complete: bool = row.try_get("complete")?;
        let org: Option<String> = row.try_get("org_label")?;
        let bound: Option<String> = row.try_get("proven_below")?;
        // A row that was cut and names no bound proves nothing, as the migration makes the old ones.
        let bound = bound.or_else(|| (!complete).then(String::new));
        self.values.extend(fingerprints);
        self.whole &= complete;
        // A row that showed no organisation, or two, makes the unit's organisation unknown.
        let org = org.filter(|org| !org.is_empty());
        if self.started {
            self.mixed |= self.org != org;
        } else {
            self.started = true;
            self.org = org;
        }
        self.bound = match (self.bound.take(), bound) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Ok(())
    }

    /// The unit the window shows, `capped` when the unit's records were cut before they were written.
    fn into_unit(self, label: String, capped: bool) -> SeenUnit {
        let Self {
            values,
            whole,
            org,
            started: _,
            mixed,
            bound,
        } = self;
        let mut complete = whole && !capped;
        // A unit one of whose records kept fewer positions than the response showed proves nothing.
        let mut bound = if capped { Some(String::new()) } else { bound };
        let mut fingerprints: Vec<String> = values.into_iter().collect();
        if fingerprints.len() >= UNIT_FINGERPRINTS_MAX {
            // It proves nothing above the largest value it keeps; one with more is also cut, and incomplete.
            if fingerprints.len() > UNIT_FINGERPRINTS_MAX {
                fingerprints.truncate(UNIT_FINGERPRINTS_MAX);
                complete = false;
            }
            let largest = fingerprints.last().cloned();
            bound = match (bound, largest) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
        if !complete && bound.is_none() {
            bound = Some(String::new());
        }
        SeenUnit {
            label,
            fingerprints,
            complete,
            org: if mixed { None } else { org },
            proven_below: bound,
        }
    }
}

/// The units of `rows` per position or route.
fn units_of_pairs(
    rows: &[sqlx::postgres::PgRow],
) -> Result<BTreeMap<String, BTreeSet<String>>, sqlx::Error> {
    let mut by_slot: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        let slot: String = row.try_get("slot")?;
        let unit: String = row.try_get("unit")?;
        by_slot.entry(slot).or_default().insert(unit);
    }
    Ok(by_slot)
}

/// Reads the tier evidence of the given response positions from `oldest_day` on, and the refusals of
/// their routes. A unit counts as incomplete at a position when any of its records kept only the
/// smallest values, when it kept more values than [`UNIT_FINGERPRINTS_MAX`] over the window, or when
/// one of its records kept fewer positions than the response showed.
///
/// # Errors
/// Returns [`LearningStoreError`] on a database failure, or when a stored row does not decode.
pub async fn load_tier_evidence(
    pool: &PgPool,
    site: &str,
    slots: &[String],
    oldest_day: u64,
) -> Result<BTreeMap<String, TierRead>, LearningStoreError> {
    let mut reads: BTreeMap<String, TierRead> = slots
        .iter()
        .map(|slot| (slot.clone(), TierRead::default()))
        .collect();
    if slots.is_empty() {
        return Ok(reads);
    }
    let oldest = day_i64(oldest_day);
    let routes: Vec<String> = slots
        .iter()
        .filter_map(|slot| route_prefix(slot))
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    let capped: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT unit FROM object_response_evidence
         WHERE site = $1 AND kind = 'capped' AND day >= $2",
    )
    .bind(site)
    .bind(oldest)
    .fetch_all(pool)
    .await?;
    let capped: BTreeSet<String> = capped.into_iter().collect();
    let seen = sqlx::query(
        "SELECT slot, unit, day, fingerprints, complete, org_label, proven_below FROM object_response_evidence
         WHERE site = $1 AND kind = 'seen' AND day >= $2 AND slot = ANY($3::text[])",
    )
    .bind(site)
    .bind(oldest)
    .bind(slots.to_vec())
    .fetch_all(pool)
    .await?;
    let admin = sqlx::query(
        "SELECT slot, unit FROM object_response_evidence
         WHERE site = $1 AND kind = 'admin' AND day >= $2 AND slot = ANY($3::text[])",
    )
    .bind(site)
    .bind(oldest)
    .bind(slots.to_vec())
    .fetch_all(pool)
    .await?;
    let refused = sqlx::query(
        "SELECT slot, unit FROM object_response_evidence
         WHERE site = $1 AND kind = 'refused' AND day >= $2 AND slot = ANY($3::text[])",
    )
    .bind(site)
    .bind(oldest)
    .bind(routes)
    .fetch_all(pool)
    .await?;

    // Per position and unit: the values seen over the window, whether every record kept them all, the
    // organisation the records showed, and how far the records prove what the unit did not see.
    let mut per_unit: BTreeMap<(String, String), Window> = BTreeMap::new();
    for row in &seen {
        let slot: String = row.try_get("slot")?;
        let unit: String = row.try_get("unit")?;
        let day: i64 = row.try_get("day")?;
        per_unit
            .entry((slot.clone(), unit))
            .or_insert_with(Window::new)
            .take(row)?;
        let read = reads.entry(slot).or_default();
        read.last_day = read.last_day.max(u64::try_from(day).unwrap_or(0));
    }
    for ((slot, unit), window) in per_unit {
        let cut = capped.contains(&unit);
        reads
            .entry(slot)
            .or_default()
            .evidence
            .seen
            .push(window.into_unit(unit, cut));
    }

    let admins = units_of_pairs(&admin)?;
    let refusals = units_of_pairs(&refused)?;
    let org_units = org_units_of(pool, site, oldest).await?;
    for (slot, read) in &mut reads {
        read.evidence.org_units.clone_from(&org_units);
        if let Some(units) = admins.get(slot) {
            read.evidence.admin_units = saturating_u32(units.len());
        }
        if let Some(units) = route_prefix(slot).and_then(|route| refusals.get(&route)) {
            read.evidence.refused_units = saturating_u32(units.len());
        }
    }
    Ok(reads)
}

/// How many distinct units each organisation had anywhere in the site's tier evidence from `oldest` on:
/// the denominator of the share of an organisation's units that take part in the pair comparison. One read
/// per learning pass. A unit that showed two organisations on different days counts in both, which only makes
/// the denominator larger.
async fn org_units_of(
    pool: &PgPool,
    site: &str,
    oldest: i64,
) -> Result<BTreeMap<String, u32>, LearningStoreError> {
    let rows = sqlx::query(
        "SELECT org_label, count(DISTINCT unit) AS units FROM object_response_evidence
         WHERE site = $1 AND kind = 'seen' AND day >= $2 AND org_label IS NOT NULL AND org_label <> ''
         GROUP BY org_label",
    )
    .bind(site)
    .bind(oldest)
    .fetch_all(pool)
    .await?;
    let mut units = BTreeMap::new();
    for row in &rows {
        let org: String = row.try_get("org_label")?;
        let count: i64 = row.try_get("units")?;
        units.insert(
            org,
            saturating_u32(usize::try_from(count).unwrap_or(usize::MAX)),
        );
    }
    Ok(units)
}

/// Deletes the tier evidence of the site older than `oldest_day`. Returns the rows deleted.
///
/// # Errors
/// Returns [`LearningStoreError`] on a database failure.
pub async fn prune_tier_evidence(
    pool: &PgPool,
    site: &str,
    oldest_day: u64,
) -> Result<u64, LearningStoreError> {
    let result = sqlx::query("DELETE FROM object_response_evidence WHERE site = $1 AND day < $2")
        .bind(site)
        .bind(day_i64(oldest_day))
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// A day counted from the epoch as the column stores it. A value out of range saturates, which
/// no real day reaches.
fn day_i64(day: u64) -> i64 {
    i64::try_from(day).unwrap_or(i64::MAX)
}

/// A count as the evidence keeps it. A count too large for it saturates.
fn saturating_u32(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    // These storage-layer tests need a reachable PostgreSQL instance. They run when
    // `XSHIELD_TEST_DATABASE_URL` is set (scripts/test_postgres.sh does that after applying
    // `migrations/`).

    use std::sync::atomic::{AtomicU64, Ordering};

    use chrono::Utc;

    use super::*;

    /// The response position the tests read.
    const SLOT: &str = "GET /api/search [].id";
    /// The route the position belongs to.
    const ROUTE: &str = "GET /api/search";
    const DAY: u64 = 20_000;

    fn unique_site(prefix: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!("{prefix}_{}", COUNTER.fetch_add(1, Ordering::Relaxed))
    }

    async fn connect_test_pool() -> PgPool {
        let url = std::env::var("XSHIELD_TEST_DATABASE_URL").expect("XSHIELD_TEST_DATABASE_URL");
        PgPool::connect(&url).await.expect("connect")
    }

    /// Creates the configuration row a write looks for, and returns its generation.
    async fn with_site(pool: &PgPool, site: &str) -> DateTime<Utc> {
        sqlx::query_scalar(
            "INSERT INTO site_configs (name, spec, version) VALUES ($1, '{}'::jsonb, 1)
             RETURNING created_at",
        )
        .bind(site)
        .fetch_one(pool)
        .await
        .expect("create the site row")
    }

    /// A unit's record that showed `fingerprints` at the position on `DAY`.
    fn seen(unit: &str, fingerprints: &[&str], complete: bool) -> TierFact {
        seen_in(unit, fingerprints, complete, None, None)
    }

    /// As [`seen`], with the organisation the record showed and the bound it proves its absences to.
    fn seen_in(
        unit: &str,
        fingerprints: &[&str],
        complete: bool,
        org: Option<&str>,
        proven_below: Option<&str>,
    ) -> TierFact {
        TierFact::Seen {
            slot: SLOT.to_owned(),
            unit: unit.to_owned(),
            day: DAY,
            fingerprints: fingerprints
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
            complete,
            org: org.map(str::to_owned),
            proven_below: proven_below.map(str::to_owned),
        }
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn the_records_of_a_unit_union_and_a_cut_record_leaves_it_incomplete() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_evidence");
        let generation = with_site(&pool, &site).await;
        let facts = vec![
            seen("s1", &["a", "b"], true),
            seen("s1", &["b", "c"], true),
            // A record that kept only the smallest values of the position.
            seen("s2", &["a"], false),
            TierFact::Admin {
                slot: SLOT.to_owned(),
                unit: "root".to_owned(),
                day: DAY,
            },
            TierFact::Refused {
                route: ROUTE.to_owned(),
                unit: "s3".to_owned(),
                day: DAY,
            },
        ];
        record_tier_facts(&pool, &site, generation, &facts)
            .await
            .expect("record the facts");
        // Recording the same facts again changes nothing.
        record_tier_facts(&pool, &site, generation, &facts)
            .await
            .expect("record them again");

        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let read = &reads[SLOT];
        assert_eq!(read.last_day, DAY);
        assert_eq!(read.evidence.admin_units, 1);
        assert_eq!(read.evidence.refused_units, 1);
        assert_eq!(
            read.evidence.seen,
            vec![
                SeenUnit {
                    label: "s1".to_owned(),
                    fingerprints: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                    complete: true,
                    org: None,
                    proven_below: None,
                },
                SeenUnit {
                    label: "s2".to_owned(),
                    fingerprints: vec!["a".to_owned()],
                    complete: false,
                    // A cut record that names no bound proves nothing.
                    org: None,
                    proven_below: Some(String::new()),
                },
            ]
        );

        let pruned = prune_tier_evidence(&pool, &site, DAY + 1)
            .await
            .expect("prune the evidence");
        assert_eq!(
            pruned, 4,
            "the two seen units, the admin unit and the refusal"
        );
        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        assert!(reads[SLOT].evidence.seen.is_empty());
        assert_eq!(reads[SLOT].last_day, 0);
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn a_capped_unit_is_incomplete_and_a_dropped_generation_records_nothing() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_capped");
        let generation = with_site(&pool, &site).await;
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[
                seen("s4", &["x"], true),
                // The record showed more positions than it kept: the unit may have seen this one.
                TierFact::Capped {
                    unit: "s4".to_owned(),
                    day: DAY,
                },
            ],
        )
        .await
        .expect("record the facts");
        // A write names the generation it read: a site created in its place gets none.
        record_tier_facts(&pool, &site, Utc::now(), &[seen("s5", &["z"], true)])
            .await
            .expect("a stale write is dropped, not refused");

        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let units = &reads[SLOT].evidence.seen;
        assert_eq!(units.len(), 1, "the dropped generation's unit is not kept");
        assert!(
            !units[0].complete,
            "a capped unit is incomplete at every position"
        );
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn a_unit_keeps_its_organisation_until_a_record_shows_another() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_org");
        let generation = with_site(&pool, &site).await;
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[
                seen_in("same", &["a"], true, Some("o1"), None),
                seen_in("same", &["b"], true, Some("o1"), None),
                seen_in("moved", &["a"], true, Some("o1"), None),
                seen_in("moved", &["b"], true, Some("o2"), None),
                seen_in("blank", &["a"], true, None, None),
            ],
        )
        .await
        .expect("record the facts");
        // The same unit across two batches: the second batch differs in organisation.
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen_in("later", &["a"], true, Some("o1"), None)],
        )
        .await
        .expect("record the first batch");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen_in("later", &["c"], true, Some("o2"), None)],
        )
        .await
        .expect("record the second batch");

        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let orgs: Vec<Option<String>> = reads[SLOT]
            .evidence
            .seen
            .iter()
            .map(|unit| unit.org.clone())
            .collect();
        let count =
            |wanted: Option<&str>| orgs.iter().filter(|org| org.as_deref() == wanted).count();
        assert_eq!(count(Some("o1")), 1, "only the unit that never changed");
        assert_eq!(count(None), 3, "moved, blank and later are unknown");
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn each_organisation_counts_its_distinct_units_over_the_window() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_org_units");
        let generation = with_site(&pool, &site).await;
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[
                seen_in("u1", &["a", "b", "c"], true, Some("o1"), None),
                seen_in("u1", &["d"], false, Some("o1"), Some("")),
                seen_in("u2", &["a"], true, Some("o1"), None),
                seen_in("u3", &["a"], true, Some("o2"), None),
                // No organisation, and a unit that showed two on one day: counted in neither.
                seen_in("blank", &["a"], true, None, None),
                seen_in("moved", &["a"], true, Some("o1"), None),
                seen_in("moved", &["a"], true, Some("o2"), None),
            ],
        )
        .await
        .expect("record the facts");

        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let expected: BTreeMap<String, u32> = [("o1".to_owned(), 2), ("o2".to_owned(), 1)].into();
        assert_eq!(reads[SLOT].evidence.org_units, expected);
        let none = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY + 1)
            .await
            .expect("load a later window");
        assert!(none[SLOT].evidence.org_units.is_empty());
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn a_cut_unit_proves_its_absences_only_up_to_the_smallest_bound() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_bound");
        let generation = with_site(&pool, &site).await;
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[
                // Two records of one unit, the second cut lower: the unit proves up to the lower bound.
                seen_in("s1", &["a", "m"], false, Some("o1"), Some("m")),
                seen_in("s1", &["b", "f"], false, Some("o1"), Some("f")),
                seen_in("s2", &["a"], true, Some("o1"), None),
            ],
        )
        .await
        .expect("record the facts");
        // The same row again, with a bound that is higher: it does not loosen the stored one.
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen_in("s1", &["b", "z"], false, Some("o1"), Some("z"))],
        )
        .await
        .expect("record a looser bound");

        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let cut = reads[SLOT]
            .evidence
            .seen
            .iter()
            .find(|unit| !unit.complete)
            .expect("the cut unit");
        assert_eq!(cut.proven_below.as_deref(), Some("f"));
        let whole = reads[SLOT]
            .evidence
            .seen
            .iter()
            .find(|unit| unit.complete)
            .expect("the whole unit");
        assert_eq!(whole.proven_below, None);
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn bounds_are_compared_by_bytes_whatever_the_database_collation() {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_collate");
        let generation = with_site(&pool, &site).await;
        // Byte order puts "B" before "a"; a linguistic collation puts "a" before "B".
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen_in("s1", &["B"], false, Some("o1"), Some("a"))],
        )
        .await
        .expect("record the first bound");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen_in("s1", &["B"], false, Some("o1"), Some("B"))],
        )
        .await
        .expect("record the lower bound");
        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        assert_eq!(
            reads[SLOT].evidence.seen[0].proven_below.as_deref(),
            Some("B")
        );
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn a_row_of_exactly_the_most_values_proves_up_to_its_largest_whether_written_whole_or_merged()
     {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_boundary");
        let generation = with_site(&pool, &site).await;
        let values: Vec<String> = (0..UNIT_FINGERPRINTS_MAX)
            .map(|index| format!("v{index:03}"))
            .collect();
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let largest = values.last().cloned();
        // One record of exactly the most values; and the same values as two records written one after the other.
        record_tier_facts(&pool, &site, generation, &[seen("whole", &refs, true)])
            .await
            .expect("record the whole row");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen("merged", &refs[..40], true)],
        )
        .await
        .expect("record the first half");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen("merged", &refs[24..], true)],
        )
        .await
        .expect("record the second half");
        // One value fewer: the row keeps every value and proves every absence.
        record_tier_facts(&pool, &site, generation, &[seen("fewer", &refs[1..], true)])
            .await
            .expect("record the row of one value fewer");
        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        let unit = |label: &str| {
            reads[SLOT]
                .evidence
                .seen
                .iter()
                .find(|unit| unit.label == label)
                .cloned()
                .expect("the unit")
        };
        for label in ["whole", "merged"] {
            let unit = unit(label);
            assert_eq!(unit.fingerprints.len(), UNIT_FINGERPRINTS_MAX, "{label}");
            assert!(unit.complete, "{label} keeps every value");
            assert_eq!(unit.proven_below, largest, "{label}");
        }
        assert_eq!(unit("fewer").proven_below, None);
    }

    #[tokio::test]
    #[ignore = "requires a reachable PostgreSQL database (XSHIELD_TEST_DATABASE_URL)"]
    async fn a_row_of_one_value_more_keeps_the_smallest_and_proves_up_to_the_64th_whole_or_merged()
    {
        let pool = connect_test_pool().await;
        let site = unique_site("tier_overflow");
        let generation = with_site(&pool, &site).await;
        let values: Vec<String> = (0..=UNIT_FINGERPRINTS_MAX)
            .map(|index| format!("v{index:03}"))
            .collect();
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        // One record of one value more than the most, and the same 65 values as two overlapping records. The
        // unit keeps its smallest values and is cut, so it is incomplete.
        record_tier_facts(&pool, &site, generation, &[seen("whole", &refs, true)])
            .await
            .expect("record the whole row");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen("merged", &refs[..40], true)],
        )
        .await
        .expect("record the first half");
        record_tier_facts(
            &pool,
            &site,
            generation,
            &[seen("merged", &refs[24..], true)],
        )
        .await
        .expect("record the second half");
        let reads = load_tier_evidence(&pool, &site, &[SLOT.to_owned()], DAY)
            .await
            .expect("load the evidence");
        for label in ["whole", "merged"] {
            let unit = reads[SLOT]
                .evidence
                .seen
                .iter()
                .find(|unit| unit.label == label)
                .expect("the unit");
            assert_eq!(
                unit.fingerprints,
                values[..UNIT_FINGERPRINTS_MAX].to_vec(),
                "{label} keeps the smallest {UNIT_FINGERPRINTS_MAX} values"
            );
            assert!(!unit.complete, "{label} is cut, so it is incomplete");
            // It proves absences only below the 64th smallest value, which is the bound.
            assert_eq!(
                unit.proven_below.as_deref(),
                Some(values[UNIT_FINGERPRINTS_MAX - 1].as_str()),
                "{label}"
            );
        }
    }
}
