use super::*;
use crate::context::business::{TargetDetail, TargetEvidence};
use crate::context::log::JevRecord;
use crate::context::trace::{TraceBusinessAi, TraceValue};

const HOUR: u64 = 60 * 60 * 1000;
/// Past the grace period of a scope first seen at 0.
const LATER: u64 = GRACE_MS;

fn script() -> Fetch<'static> {
    Fetch {
        site: Some("same-origin"),
        dest: Some("empty"),
        origin: None,
        accept: None,
        host: "app.test",
        tls: true,
    }
}

fn row(method: &str, action: &str, origin: &str, object: &str) -> DecisionRecord {
    let mut record: DecisionRecord = serde_json::from_value(serde_json::json!({
        "at_millis": 0, "request_id": "req_1", "site": "emr", "client": "203.0.113.9",
        "session": "s1", "method": method, "path": "/patients/7", "status": 403,
        "decision_path": "authorization_denied", "outcome": "blocked", "jev": null,
    }))
    .unwrap();
    record.trace.business_ai = Some(TraceBusinessAi {
        action: action.into(),
        targets: vec![TargetEvidence {
            object: object.into(),
            origin: origin.into(),
            ..TargetEvidence::default()
        }],
        ..TraceBusinessAi::default()
    });
    record
}

/// A ledger whose `emr` sessions started at 0.
fn ledger() -> RiskLedger {
    let mut ledger = RiskLedger::default();
    ledger.score(
        &mut row("GET", "view", "allow", "o0"),
        "emr",
        script(),
        false,
        0,
    );
    ledger
}

fn scored(ledger: &mut RiskLedger, mut record: DecisionRecord, at: u64) -> Option<TraceRisk> {
    ledger.score(&mut record, "emr", script(), false, at);
    record.trace.risk
}

#[test]
fn writes_to_unseen_objects_reach_the_threshold() {
    let mut ledger = ledger();
    for n in 1..5 {
        let risk = scored(
            &mut ledger,
            row("DELETE", "delete", "absent", &format!("o{n}")),
            LATER,
        )
        .unwrap();
        assert_eq!(
            (risk.points, risk.score, risk.would_ban),
            (20, n * 20, false)
        );
    }
    let risk = scored(&mut ledger, row("DELETE", "delete", "absent", "o5"), LATER).unwrap();
    assert_eq!(risk.kinds, [RiskKind::UnseenObject]);
    assert_eq!((risk.score, risk.would_ban), (100, true));
}

#[test]
fn a_value_shown_as_another_kind_does_not_count() {
    let mut ledger = ledger();
    let mut record = row("DELETE", "delete", "absent", "o1");
    record.trace.business_ai.as_mut().unwrap().targets[0].detail = TargetDetail {
        shown: Shown::OtherKind,
        ..TargetDetail::default()
    };
    assert_eq!(scored(&mut ledger, record, LATER), None);
}

#[test]
fn an_object_counts_once_and_a_score_halves() {
    let mut ledger = ledger();
    let delete = || row("DELETE", "delete", "deny", "o1");
    assert_eq!(scored(&mut ledger, delete(), LATER).unwrap().points, 20);
    let again = scored(&mut ledger, delete(), LATER).unwrap();
    assert_eq!((again.points, again.score), (0, 20));
    let later = scored(&mut ledger, delete(), LATER + 6 * HOUR).unwrap();
    assert_eq!((later.points, later.score), (0, 10));
}

#[test]
fn missing_evidence_and_unfinished_context_do_not_count() {
    let mut ledger = ledger();
    for origin in ["unknown", "expired", "prefetch", "allow"] {
        assert_eq!(
            scored(&mut ledger, row("DELETE", "delete", origin, "o1"), LATER),
            None,
            "{origin}"
        );
    }
    let mut unread = row("DELETE", "delete", "absent", "o1");
    unread.trace.business_ai.as_mut().unwrap().partial = true;
    assert_eq!(scored(&mut ledger, unread, LATER), None);
    let mut unavailable = row("DELETE", "delete", "absent", "o1");
    unavailable.decision_path = DecisionPath::JevUnavailable;
    assert_eq!(scored(&mut ledger, unavailable, LATER), None);
}

#[test]
fn unseen_objects_do_not_count_while_sessions_are_new() {
    let mut ledger = ledger();
    assert_eq!(
        scored(
            &mut ledger,
            row("DELETE", "delete", "absent", "o1"),
            LATER - 1
        ),
        None
    );
    // The origin said no in this context, so that counts at once.
    assert!(scored(&mut ledger, row("DELETE", "delete", "deny", "o1"), 1).is_some());
    assert!(scored(&mut ledger, row("DELETE", "delete", "absent", "o2"), LATER).is_some());
}

#[test]
fn a_model_attack_alone_never_bans() {
    let mut ledger = ledger();
    let attack = |path: &str| {
        let mut record = row("GET", "view", "allow", "o1");
        record.path = path.into();
        record.decision_path = DecisionPath::JevDeny;
        record.jev = Some(JevRecord {
            attack: [("ATTACK".to_owned(), 0.9), ("BENIGN".to_owned(), 0.1)].into(),
            ..JevRecord::default()
        });
        record
    };
    assert_eq!(scored(&mut ledger, attack("/a"), LATER).unwrap().score, 35);
    assert_eq!(scored(&mut ledger, attack("/a"), LATER).unwrap().points, 0);
    scored(&mut ledger, attack("/b"), LATER);
    let third = scored(&mut ledger, attack("/c"), LATER).unwrap();
    assert_eq!((third.score, third.would_ban), (105, false));
    // One hard finding on top is enough.
    let hard = scored(&mut ledger, row("GET", "view", "deny", "o9"), LATER).unwrap();
    assert!(hard.would_ban);
}

#[test]
fn an_excluded_request_is_recorded_but_adds_nothing() {
    let mut ledger = ledger();
    let cross = Fetch {
        site: Some("cross-site"),
        ..script()
    };
    let mut record = row("DELETE", "delete", "deny", "o1");
    ledger.score(&mut record, "emr", cross, false, LATER);
    let risk = record.trace.risk.unwrap();
    assert_eq!((risk.excluded, risk.points, risk.score), (true, 0, 0));
    assert_eq!(risk.kinds, [RiskKind::Prohibited]);
    let next = scored(&mut ledger, row("DELETE", "delete", "deny", "o1"), LATER).unwrap();
    assert_eq!((next.points, next.score), (20, 20));
}

#[test]
fn observed_refusals_do_not_add_to_enforced_scores() {
    let mut ledger = ledger();
    let mut observed = row("DELETE", "delete", "deny", "o1");
    observed.outcome = Outcome::WouldBlock;
    assert_eq!(scored(&mut ledger, observed, LATER).unwrap().score, 20);
    let enforced = scored(&mut ledger, row("DELETE", "delete", "deny", "o2"), LATER).unwrap();
    assert_eq!(enforced.score, 20);
}

#[test]
fn an_attack_the_inspector_found_counts() {
    let mut ledger = ledger();
    let mut record = row("GET", "view", "allow", "o1");
    ledger.score(&mut record, "emr", script(), true, LATER);
    let risk = record.trace.risk.unwrap();
    assert_eq!((risk.points, risk.kinds), (35, vec![RiskKind::Attack]));
}

#[test]
fn a_full_memory_of_findings_stops_adding() {
    let mut ledger = ledger();
    let delete = |n: usize| row("DELETE", "delete", "deny", &format!("o{n}"));
    for n in 1..=SEEN_MAX {
        assert_eq!(scored(&mut ledger, delete(n), LATER).unwrap().points, 20);
    }
    let over = || delete(SEEN_MAX + 1);
    assert_eq!(scored(&mut ledger, over(), LATER).unwrap().points, 0);
    assert_eq!(scored(&mut ledger, over(), LATER).unwrap().points, 0);
}

#[test]
fn another_operation_on_the_same_value_counts_again() {
    let mut ledger = ledger();
    let refused = |method: &str| {
        let mut record = row(method, "edit", "allow", "o1");
        let value: TraceValue = serde_json::from_value(serde_json::json!({
            "at": "query.id", "key": "id", "value": "7", "kind": "reference",
            "inert": false, "seen": true, "verified": false, "sources": [],
            "attempt": "over_privilege",
        }))
        .unwrap();
        record.trace.values = vec![value];
        record
    };
    assert_eq!(
        scored(&mut ledger, refused("PUT"), LATER).unwrap().points,
        20
    );
    assert_eq!(
        scored(&mut ledger, refused("DELETE"), LATER)
            .unwrap()
            .points,
        20
    );
    assert_eq!(
        scored(&mut ledger, refused("DELETE"), LATER)
            .unwrap()
            .points,
        0
    );
}

#[test]
fn a_full_ledger_drops_its_lowest_tenth() {
    let mut ledger = ledger();
    for n in 0..SUBJECTS_MAX {
        let mut record = row("DELETE", "delete", "deny", "o1");
        record.session = format!("s{n}");
        record.client = String::new();
        ledger.score(&mut record, "emr", script(), false, LATER);
    }
    assert_eq!(ledger.subjects.len(), SUBJECTS_MAX);
    let mut record = row("DELETE", "delete", "deny", "o1");
    record.session = "new".into();
    scored(&mut ledger, record, LATER);
    // Room for the tenth, less the session and the address just added.
    assert_eq!(ledger.subjects.len(), SUBJECTS_MAX - SUBJECTS_MAX / 10 + 2);
}

#[test]
fn an_address_keeps_the_score_a_new_login_loses() {
    let mut ledger = ledger();
    scored(&mut ledger, row("DELETE", "delete", "deny", "o1"), LATER);
    let mut record = row("DELETE", "delete", "deny", "o2");
    record.session = "s2".into();
    assert_eq!(scored(&mut ledger, record, LATER).unwrap().score, 40);
}

#[test]
fn a_link_an_image_or_another_site_does_not_count() {
    let countable = |fetch: Fetch<'_>, write| fetch.countable("GET", write);
    let page = script();
    assert!(countable(page, false));
    assert!(countable(page, true));
    for dest in ["document", "image"] {
        let fetch = Fetch {
            dest: Some(dest),
            ..page
        };
        assert!(!countable(fetch, false), "{dest}");
        assert!(!countable(fetch, true), "{dest}");
        assert!(fetch.countable("POST", true), "{dest}");
    }
    for site in ["cross-site", "same-site", "none"] {
        let fetch = Fetch {
            site: Some(site),
            ..page
        };
        assert!(!countable(fetch, true), "{site}");
    }
    // No Sec-Fetch headers: not a browser over TLS, possibly a browser over plain HTTP.
    let bare = Fetch {
        site: None,
        dest: None,
        ..page
    };
    assert!(countable(bare, false));
    for accept in ["text/html,application/xhtml+xml", "image/avif,*/*"] {
        let link = Fetch {
            accept: Some(accept),
            ..bare
        };
        assert!(!countable(link, false), "{accept}");
        assert!(!countable(link, true), "{accept}");
        assert!(link.countable("POST", true), "{accept}");
    }
    let plain = Fetch { tls: false, ..bare };
    assert!(!countable(plain, false));
    assert!(countable(plain, true));
    let other = Fetch {
        origin: Some("http://evil.test"),
        ..plain
    };
    assert!(!countable(other, true));
    let own = Fetch {
        origin: Some("http://app.test"),
        ..plain
    };
    assert!(countable(own, true));
}

#[test]
fn a_path_only_site_counts_an_unseen_reference_the_model_refused() {
    let mut ledger = ledger();
    let mut record = row("GET", "view", "allow", "o1");
    record.trace.business_ai = None;
    record.decision_path = DecisionPath::JevDeny;
    record.jev = Some(JevRecord {
        access: [("DENY".to_owned(), 0.9)].into(),
        ..JevRecord::default()
    });
    record.trace.values = vec![
        serde_json::from_value::<TraceValue>(serde_json::json!({
            "at": "path[1]", "key": null, "value": "7", "kind": "reference",
            "inert": false, "seen": false, "verified": false, "sources": [],
        }))
        .unwrap(),
    ];
    let risk = scored(&mut ledger, record, LATER).unwrap();
    assert_eq!(
        (risk.points, risk.kinds),
        (10, vec![RiskKind::UnseenObject])
    );
}

#[test]
fn addresses_group_by_source() {
    assert_eq!(address_group("2001:db8:1:2:3::4"), "2001:db8:1:2::/64");
    assert_eq!(address_group("::ffff:203.0.113.9"), "203.0.113.9");
}
