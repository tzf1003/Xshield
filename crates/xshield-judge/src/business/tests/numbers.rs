//! A row named by its own number, such as `zyh`, besides or instead of its id
//! (`session/numbers.rs`, `business/request/embedded.rs`).
use super::*;

fn lab() -> Lab {
    Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    }
}

/// Teaches the site that `zyh` numbers patients, and shows three rows under it,
/// 7001 and 7002 with their own `zyh`, both already shown.
fn taught(lab: &mut Lab) {
    lab.fetch(
        1,
        "/patients",
        r#"[{"id":7001,"zyh":"ZY0901","patientNo":"ZY0901","canDischarge":true},
            {"id":7002,"zyh":"ZY0902","patientNo":"ZY0902","canDischarge":false},
            {"id":7003,"zyh":"ZY0903","patientNo":"ZY0903","canDischarge":true}]"#,
    );
}

#[test]
fn a_rows_own_number_beside_its_id_is_the_same_row() {
    let mut lab = lab();
    taught(&mut lab);
    let input = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY0901"}"#,
        None,
    );
    assert_eq!(input.targets.len(), 1, "{:?}", input.targets);
}

#[test]
fn another_rows_own_number_is_judged_as_that_row_not_the_path() {
    let mut lab = lab();
    taught(&mut lab);
    let input = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY0902"}"#,
        None,
    );
    assert_eq!(input.targets.len(), 2, "{:?}", input.targets);
    assert_ne!(
        input.targets[0].object, input.targets[1].object,
        "the second number names a different row than the path"
    );
}

#[test]
fn a_number_never_shown_to_this_login_is_not_settled_by_the_path() {
    let mut lab = lab();
    taught(&mut lab);
    let input = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","zyh":"ZY9999"}"#,
        None,
    );
    assert_eq!(input.targets.len(), 2, "{:?}", input.targets);
    assert_eq!(input.targets[1].origin, "absent");
}

#[test]
fn editing_the_row_may_give_it_a_brand_new_number() {
    let mut lab = lab();
    taught(&mut lab);
    let input = lab.request(
        2,
        "PUT",
        "/patients/7001",
        r#"{"action":"edit","zyh":"ZY9999"}"#,
        None,
    );
    assert_eq!(input.targets.len(), 1, "{:?}", input.targets);
}

#[test]
fn the_same_three_cases_through_a_json_string_embedded_in_a_field() {
    let mut lab = lab();
    taught(&mut lab);
    let own = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","note":"{\"zyh\":\"ZY0901\"}"}"#,
        None,
    );
    assert_eq!(own.targets.len(), 1, "{:?}", own.targets);
    let other = lab.request(
        3,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","note":"{\"zyh\":\"ZY0902\"}"}"#,
        None,
    );
    assert_eq!(other.targets.len(), 2, "{:?}", other.targets);
    assert_ne!(other.targets[0].object, other.targets[1].object);
    let never = lab.request(
        4,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","note":"{\"zyh\":\"ZY9999\"}"}"#,
        None,
    );
    assert_eq!(never.targets.len(), 2, "{:?}", never.targets);
    assert_eq!(never.targets[1].origin, "absent");
}

#[test]
fn the_same_three_cases_through_a_graphql_body() {
    let mut lab = lab();
    taught(&mut lab);
    let query = "mutation ($id: ID!) { patient(id: $id, zyh: \"N\") { ok } }";
    let own = lab.request(
        2,
        "POST",
        "/graphql",
        &serde_json::json!({"query": query.replace('N', "ZY0901"), "variables": {"id": "7001"}})
            .to_string(),
        None,
    );
    assert!(
        own.targets.iter().all(|t| t.origin != "absent"),
        "{:?}",
        own.targets
    );
    let other = lab.request(
        3,
        "POST",
        "/graphql",
        &serde_json::json!({"query": query.replace('N', "ZY0902"), "variables": {"id": "7001"}})
            .to_string(),
        None,
    );
    assert_eq!(other.targets.len(), 2, "{:?}", other.targets);
    assert_ne!(other.targets[0].object, other.targets[1].object);
    let never = lab.request(
        4,
        "POST",
        "/graphql",
        &serde_json::json!({"query": query.replace('N', "ZY9999"), "variables": {"id": "7001"}})
            .to_string(),
        None,
    );
    assert_eq!(never.targets.len(), 2, "{:?}", never.targets);
}

#[test]
fn the_same_three_cases_through_a_graphql_variable() {
    let mut lab = lab();
    taught(&mut lab);
    let query = "mutation ($id: ID!, $zyh: String!) { patient(id: $id, zyh: $zyh) { ok } }";
    let body = |zyh: &str| {
        serde_json::json!({"query": query, "variables": {"id": "7001", "zyh": zyh}}).to_string()
    };
    let own = lab.request(2, "POST", "/graphql", &body("ZY0901"), None);
    assert!(
        own.targets.iter().all(|t| t.origin != "absent"),
        "{:?}",
        own.targets
    );
    let other = lab.request(3, "POST", "/graphql", &body("ZY0902"), None);
    assert_eq!(other.targets.len(), 2, "{:?}", other.targets);
    assert_ne!(other.targets[0].object, other.targets[1].object);
    let never = lab.request(4, "POST", "/graphql", &body("ZY9999"), None);
    assert_eq!(never.targets.len(), 2, "{:?}", never.targets);
}

#[test]
fn graphql_paging_and_unlearned_columns_never_count_as_a_number() {
    let mut lab = lab();
    taught(&mut lab);
    for query in [
        "query { patients(first: 10, limit: 5) { id } }",
        "query { patients(doctorsOnCall: 3) { id } }",
    ] {
        let input = lab.request(
            2,
            "POST",
            "/graphql",
            &serde_json::json!({"query": query}).to_string(),
            None,
        );
        assert!(input.targets.is_empty(), "{query}: {:?}", input.targets);
    }
}

#[test]
fn a_shown_number_embedded_in_a_json_string_field_is_allowed() {
    let mut lab = lab();
    taught(&mut lab);
    let input = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        r#"{"action":"discharge","note":"{\"patientNo\":\"ZY0901\"}"}"#,
        None,
    );
    // Before the fix, `patientNo` was bare (no name of its own selected it),
    // so it always needed its own authorization, however well the number was
    // explained. It now settles to its row like any other named field, so no
    // entry is left unexplained (`origin: "absent"`).
    assert!(
        input.targets.iter().all(|t| t.origin != "absent"),
        "{:?}",
        input.targets
    );
}

#[test]
fn a_long_name_shaped_like_an_id_is_still_a_record_and_one_shaped_like_an_amount_is_not() {
    let mut lab = lab();
    taught(&mut lab);
    let long_id = format!("x{}PatientId", "a".repeat(600));
    let own = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        &serde_json::json!({"action": "discharge", long_id.clone(): "7001"}).to_string(),
        None,
    );
    assert_eq!(own.targets.len(), 1, "{:?}", own.targets);
    let other = lab.request(
        3,
        "PATCH",
        "/patients/7001",
        &serde_json::json!({"action": "discharge", long_id: "7002"}).to_string(),
        None,
    );
    assert_eq!(other.targets.len(), 2, "{:?}", other.targets);

    let long_amount = format!("x{}_paid", "a".repeat(600));
    let input = lab.request(
        4,
        "PATCH",
        "/patients/7001",
        &serde_json::json!({"action": "discharge", long_amount: 7002}).to_string(),
        None,
    );
    assert_eq!(
        input.targets.len(),
        1,
        "an amount-shaped field never names a row: {:?}",
        input.targets
    );
}

#[test]
fn a_value_whose_embedded_numbers_pass_one_mebibyte_is_not_read_in_full() {
    use std::fmt::Write;
    let mut lab = lab();
    taught(&mut lab);
    let mut fields = String::new();
    for i in 0..20_000 {
        if i > 0 {
            fields.push(',');
        }
        let _ = write!(fields, r#""f{i}":{i}"#);
    }
    let note = format!(r#"{{"zyh":"ZY0901",{fields}}}"#);
    let input = lab.request(
        2,
        "PATCH",
        "/patients/7001",
        &serde_json::json!({"action": "discharge", "note": note}).to_string(),
        None,
    );
    assert_eq!(input.targets.len(), 1, "{:?}", input.targets);
}

#[test]
fn a_condition_under_names_as_long_as_a_request_is_not_read_and_says_so() {
    let mut lab = lab();
    let long = "k".repeat(2_000);
    let body = format!(r#"{{"where":{{"{long}":{{"id":{{"in":[901]}}}}}}}}"#);
    let input = lab.request(1, "POST", "/orders/search", &body, None);
    assert!(input.incomplete);
    let body = r#"{"where":{"buyer":{"id":{"in":[901]}}}}"#;
    let input = lab.request(2, "POST", "/orders/search", body, None);
    assert!(!input.incomplete, "{input:?}");
    // An object number under a long name is still checked.
    let body = format!(r#"{{"{long}":{{"patientId":901}}}}"#);
    let input = lab.request(3, "POST", "/patients/discharge", &body, None);
    assert_eq!(input.targets.len(), 1, "{:?}", input.targets);
}

#[test]
fn two_long_positions_that_start_alike_stay_two() {
    // Their operations would otherwise vouch for each other's numbers.
    let mut lab = lab();
    taught(&mut lab);
    let long = "k".repeat(2_000);
    let documents = |first: &str, second: &str| {
        format!(
            r#"{{"{long}{first}":{{"query":"mutation {{ discharge(id: 7001) {{ ok }} }}"}},"{long}{second}":{{"query":"mutation {{ discharge(zyh: \"ZY0999\") {{ ok }} }}"}}}}"#
        )
    };
    let input = lab.request(2, "POST", "/graphql", &documents("a", "b"), None);
    assert_eq!(input.targets.len(), 2, "{:?}", input.targets);
}

/// Discharges the patients that the rows of a large table name, as a login that
/// was just shown the list.
fn discharge(rows: impl Iterator<Item = String>) -> BusinessInput {
    let mut lab = lab();
    taught(&mut lab);
    let rows = rows.collect::<Vec<_>>().join(",");
    let body = format!(r#"{{"action":"discharge","rows":[{rows}]}}"#);
    lab.request(2, "POST", "/patients/discharge", &body, None)
}

fn allowed(input: &BusinessInput) -> bool {
    !input.incomplete && input.targets.iter().all(|target| target.origin == "allow")
}

#[test]
fn a_number_behind_thousands_of_amounts_is_still_compared() {
    let amounts = |number: &str| {
        let rows = (0..5_000).map(|i| format!(r#"{{"quantity":{i},"amount":{i}}}"#));
        rows.chain([format!(r#"{{"zyh":"{number}"}}"#)])
    };
    let input = discharge(amounts("ZY0901"));
    assert!(allowed(&input), "{input:?}");
    let input = discharge(amounts("ZY0999"));
    assert!(!allowed(&input), "{input:?}");
}

#[test]
fn a_number_repeated_in_thousands_of_rows_counts_once() {
    let own = |last: &str| {
        let rows = (0..5_000).map(|i| format!(r#"{{"zyh":"ZY090{}"}}"#, 1 + i % 2 * 2));
        rows.chain([format!(r#"{{"zyh":"{last}"}}"#)])
    };
    let input = discharge(own("ZY0901"));
    assert!(allowed(&input), "{input:?}");
    let input = discharge(own("ZY0999"));
    assert!(!allowed(&input), "{input:?}");
}

#[test]
fn numbers_beyond_the_limit_count_as_unread_only_under_a_column() {
    let row = |number: &str| format!(r#"{{"zyh":"{number}"}}"#);
    // A number that was shown, so many others under a hundred names that number
    // no rows, and what comes after them.
    let rows = |others: usize, last: Option<&str>| {
        let first = [row("ZY0901")].into_iter();
        let others = (0..others).map(|i| format!(r#"{{"f{}":{i}}}"#, i % 100));
        first.chain(others).chain(last.map(row))
    };
    let input = discharge(rows(5_000, None));
    assert!(allowed(&input), "{input:?}");
    for others in [600, 5_000] {
        let input = discharge(rows(others, Some("ZY0999")));
        assert!(!allowed(&input), "{others}: {input:?}");
    }
    let input = discharge(rows(600, Some("ZY0903")));
    assert!(allowed(&input), "{input:?}");
    // Beyond the limit even a number that was shown went uncompared.
    let input = discharge(rows(5_000, Some("ZY0903")));
    assert!(input.incomplete, "{input:?}");
    // More different numbers of the column than are compared.
    let many = (0..5_000).map(|i| row(&format!("Z{i:05}")));
    let input = discharge(many);
    assert!(input.incomplete, "{input:?}");
}
