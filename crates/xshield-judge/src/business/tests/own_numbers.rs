//! A login's own hand-typed business number (`own_code` in `business/origin.rs`,
//! `Shown.own` in `business/numbers.rs`), and how long a login remembers what
//! it was shown (`business/session/numbers.rs`).
use super::*;
use std::fmt::Write as _;

fn lab() -> Lab {
    Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    }
}

fn allowed(input: &BusinessInput) -> bool {
    !input.targets.is_empty()
        && input
            .targets
            .iter()
            .all(|t| !matches!(t.origin.as_str(), "absent" | "expired" | "deny" | "revoked"))
}

#[test]
fn a_hand_typed_number_of_the_records_own_kind_is_confirmed_once_shown() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":7001,"patientNo":"ZY0901"}]"#);
    // A new patient, with its own patientNo typed in by the person who created it.
    lab.request(
        2,
        "POST",
        "/patients",
        r#"{"action":"create","patientNo":"ZY0101"}"#,
        None,
    );
    lab.fetch(3, "/patients", r#"[{"id":9001,"patientNo":"ZY0101"}]"#);
    let by_address = lab.request(4, "GET", "/patients/ZY0101", "", None);
    assert!(allowed(&by_address), "{by_address:?}");
    let by_query = lab.request(5, "GET", "/patients?patientNo=ZY0101", "", None);
    assert!(allowed(&by_query), "{by_query:?}");
}

#[test]
fn a_hand_typed_reference_to_another_kind_stays_ambiguous_not_a_hard_denial() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":7001,"patientNo":"ZY0901"}]"#);
    // A new appointment, whose patientNo field names a patient, not itself.
    lab.request(
        2,
        "POST",
        "/appointments",
        r#"{"action":"create","patientNo":"ZY0101"}"#,
        None,
    );
    lab.fetch(3, "/appointments", r#"[{"id":5001,"patientNo":"ZY0101"}]"#);
    // Refused either way it is opened, but never as a confirmed violation: the
    // name alone cannot settle whose number this is, so it is not hard evidence.
    let by_address = lab.request(4, "GET", "/patients/ZY0101", "", None);
    assert!(!allowed(&by_address), "{by_address:?}");
    assert!(!confirmed_denial(&by_address), "{by_address:?}");
    let by_query = lab.request(5, "GET", "/patients?patientNo=ZY0101", "", None);
    assert!(!allowed(&by_query), "{by_query:?}");
    assert!(by_query.incomplete, "{by_query:?}");
    assert!(!confirmed_denial(&by_query), "{by_query:?}");
}

#[test]
fn a_hand_typed_reference_by_address_or_by_its_own_name_is_refused_either_way() {
    let mut lab = lab();
    lab.fetch(1, "/orders", r#"[{"id":7001,"orderNo":"OR0901"}]"#);
    // A return, created with hand-typed references to an order it is not.
    lab.request(
        2,
        "POST",
        "/returns",
        r#"{"action":"create","originalOrderNo":"OR0101","parentOrderNo":"OR0102"}"#,
        None,
    );
    lab.fetch(
        3,
        "/returns",
        r#"[{"id":6001,"originalOrderNo":"OR0101","parentOrderNo":"OR0102"}]"#,
    );
    for (field, number) in [
        ("originalOrderNo", "OR0101"),
        ("orderNo", "OR0101"),
        ("parentOrderNo", "OR0102"),
        ("orderNo", "OR0102"),
    ] {
        let by_address = lab.request(10, "GET", &format!("/orders/{number}"), "", None);
        assert!(!allowed(&by_address), "{field}={number}: {by_address:?}");
        let by_field = lab.request(11, "GET", &format!("/orders?{field}={number}"), "", None);
        assert!(!allowed(&by_field), "{field}={number}: {by_field:?}");
    }
}

#[test]
fn a_reference_the_origin_gives_on_its_own_is_allowed() {
    let mut lab = lab();
    // Nobody hand-typed "OR0101" this time: the origin alone says an order
    // carries it as a reference field.
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":7002,"orderNo":"OR0201","originalOrderNo":"OR0101"}]"#,
    );
    let confirmed = lab.request(2, "GET", "/orders?originalOrderNo=OR0101", "", None);
    assert!(allowed(&confirmed), "{confirmed:?}");
}

#[test]
fn a_reference_seen_before_the_rows_own_number_is_upgraded_once_shown() {
    let mut lab = lab();
    // "OR0101" first appears only as a reference inside another order's row.
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":9001,"orderNo":"OR0901","originalOrderNo":"OR0101"}]"#,
    );
    // Now the referenced order's own row is shown.
    lab.fetch(2, "/orders", r#"[{"id":9002,"orderNo":"OR0101"}]"#);
    let after = lab.request(3, "GET", "/orders?orderNo=OR0101", "", None);
    assert!(allowed(&after), "{after:?}");
}

#[test]
fn a_row_shown_first_is_not_downgraded_by_a_later_reference() {
    let mut lab = lab();
    lab.fetch(1, "/orders", r#"[{"id":9002,"orderNo":"OR0101"}]"#);
    let before = lab.request(2, "GET", "/orders?orderNo=OR0101", "", None);
    assert!(allowed(&before), "{before:?}");
    lab.fetch(
        3,
        "/orders",
        r#"[{"id":9001,"orderNo":"OR0901","originalOrderNo":"OR0101"}]"#,
    );
    let after = lab.request(4, "GET", "/orders?orderNo=OR0101", "", None);
    assert!(allowed(&after), "{after:?}");
}

#[test]
fn a_hand_typed_number_with_hundreds_of_others_in_front_is_still_refused() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":7001,"patientNo":"ZY0901"}]"#);
    let mut fields = String::new();
    for i in 0..600 {
        let _ = write!(fields, r#""n{i}":{i},"#);
    }
    lab.request(
        2,
        "POST",
        "/appointments",
        &format!(r#"{{"action":"create",{fields}"patientNo":"ZY0101"}}"#),
        None,
    );
    lab.fetch(
        3,
        "/appointments",
        &format!(r#"[{{"id":5001,{fields}"patientNo":"ZY0101"}}]"#),
    );
    let by_query = lab.request(4, "GET", "/patients?patientNo=ZY0101", "", None);
    assert!(!allowed(&by_query), "{by_query:?}");
}

#[test]
fn numbers_shown_long_ago_are_still_honoured_until_they_age_out() {
    let mut lab = lab();
    // The first page of a long list: its numbers must stay good after many more
    // pages push them out of the small window that is kept in full. `zyh` (not
    // an own-code-shaped name) never becomes its own aliased object, so this
    // exercises only the number-shown window, not the separate (and separately
    // bounded) id bookkeeping a genuinely new row would also consume.
    // Three distinct, same-length, six-digit values in one response teach the
    // site that `zyh` numbers patients (a shorter digit run, or one that
    // differs in length from its neighbours, would not be learned as one).
    lab.fetch(
        1,
        "/patients",
        r#"[{"id":7001,"zyh":"ZY-999999"},{"id":7090,"zyh":"ZY-700001"},{"id":7091,"zyh":"ZY-700002"}]"#,
    );
    for page in 0..9_000u32 {
        let id = 7_002 + page % 8;
        lab.fetch(
            2 + u128::from(page),
            "/patients",
            &format!(r#"[{{"id":{id},"zyh":"ZY-{page:06}"}}]"#),
        );
    }
    // A read-only query filter never settles on one object either way, by
    // design; acting on a row (here, by its id) is what confirms whether a
    // number named beside it is one this login was genuinely shown.
    let never_shown_list = lab.request(9001, "GET", "/patients?zyh=ZY-888888", "", None);
    assert!(!allowed(&never_shown_list), "{never_shown_list:?}");
    let first_page = lab.request(
        9000,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY-999999"}"#,
        None,
    );
    assert!(allowed(&first_page), "{first_page:?}");
    let never_shown_detail = lab.request(
        9002,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY-888888"}"#,
        None,
    );
    assert!(!allowed(&never_shown_detail), "{never_shown_detail:?}");
    // Past its grace period even the first page's number is refused again.
    lab.now += 10 * MINUTE;
    let expired = lab.request(
        9003,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY-999999"}"#,
        None,
    );
    assert!(!allowed(&expired), "{expired:?}");
}

#[test]
fn a_graphql_document_touching_two_kinds_settles_both_rows_own_numbers() {
    let mut lab = lab();
    // A new patient and a new order, each created with a hand-typed number of
    // its own kind.
    lab.request(
        1,
        "POST",
        "/patients",
        r#"{"action":"create","patientNo":"ZY0101"}"#,
        None,
    );
    lab.fetch(2, "/patients", r#"[{"id":9001,"patientNo":"ZY0101"}]"#);
    lab.request(
        3,
        "POST",
        "/orders",
        r#"{"action":"create","orderNo":"OR0101"}"#,
        None,
    );
    lab.fetch(4, "/orders", r#"[{"id":8001,"orderNo":"OR0101"}]"#);
    // One document names both kinds: the patient by id, the order by nothing
    // but its own hand-typed number. The request, taken as a whole, gives a
    // single fallback collection for every bare number it carries, so this
    // checks that it does not pick the patient's kind for the order's number
    // (or the reverse, whichever the document lists first).
    let query = "mutation($pid: ID!) { \
        patient(id: $pid) { ok } \
        order(orderNo: \"OR0101\") { ok } \
    }";
    let body = serde_json::json!({
        "query": query,
        "variables": {"pid": "9001"},
    });
    let input = lab.request(5, "POST", "/graphql", &body.to_string(), None);
    assert_eq!(input.targets.len(), 2, "{:?}", input.targets);
    assert!(
        input
            .targets
            .iter()
            .all(|t| !matches!(t.origin.as_str(), "absent" | "expired" | "deny" | "revoked")),
        "{:?}",
        input.targets
    );
}

#[test]
fn a_hand_typed_number_evicted_from_the_window_does_not_get_a_grace_period() {
    let mut lab = lab();
    lab.fetch(
        1,
        "/patients",
        r#"[{"id":7090,"zyh":"ZY-T01"},{"id":7091,"zyh":"ZY-T02"},{"id":7092,"zyh":"ZY-T03"}]"#,
    );
    // A hand-typed, never-origin-confirmed number, pushed out of the small window
    // the same way a genuinely shown one would be.
    lab.request(
        2,
        "POST",
        "/appointments",
        r#"{"action":"create","zyh":"ZY-WRITTEN"}"#,
        None,
    );
    lab.fetch(3, "/appointments", r#"[{"id":5001,"zyh":"ZY-WRITTEN"}]"#);
    for page in 0..9_000u32 {
        let id = 7_002 + page % 8;
        lab.fetch(
            4 + u128::from(page),
            "/patients",
            &format!(r#"[{{"id":{id},"zyh":"ZY-{page:06}"}}]"#),
        );
    }
    let by_query = lab.request(9000, "GET", "/patients?zyh=ZY-WRITTEN", "", None);
    assert!(!allowed(&by_query), "{by_query:?}");
    let by_address = lab.request(9001, "GET", "/patients/ZY-WRITTEN", "", None);
    assert!(!allowed(&by_address), "{by_address:?}");
}
