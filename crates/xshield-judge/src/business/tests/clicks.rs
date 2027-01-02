//! The control that a user clicked explains the request that follows.
use super::*;
use xshield_core::context::business::{PageButton, Shown, Tamper};

fn lab() -> Lab {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2, "/patients", r#"[{"id":101},{"id":102}]"#);
    lab
}

fn click(seq: u32, id: &str, action: &str, state: &str) -> PageReport {
    let mut page = report(1, seq, 2, id, state);
    page.items[0].action = action.into();
    page.items[0].clicked = true;
    page
}

fn button(seq: u32, action: &str, state: &str) -> PageReport {
    PageReport {
        items: Vec::new(),
        button: Some(PageButton {
            action: action.into(),
            state: state.into(),
            ..PageButton::default()
        }),
        ..click(seq, "101", "edit", state)
    }
}

#[test]
fn a_control_explains_a_request_whose_action_has_no_name() {
    let post =
        |path, page: &PageReport| lab().request(3, "POST", path, r#"{"id":101}"#, Some(page));
    for action in ["unknown", "approve"] {
        let input = post("/patients/shoufei", &click(1, "101", action, "enabled"));
        assert!(input.clicked && !input.incomplete, "{action}");
        assert_eq!(input.action, "unknown");
        assert_eq!(input.targets[0].page, "enabled");
        assert!(input.targets[0].source.is_some());
    }
    for (case, path, page) in [
        (
            "grey",
            "/patients/shoufei",
            click(1, "101", "unknown", "disabled"),
        ),
        (
            "another row",
            "/patients/shoufei",
            click(1, "102", "unknown", "enabled"),
        ),
        (
            "a row nobody was shown",
            "/patients/shoufei",
            click(1, "999", "unknown", "enabled"),
        ),
        (
            "another action",
            "/patients/101/delete",
            click(1, "101", "edit", "enabled"),
        ),
        (
            "no row",
            "/patients/shoufei",
            button(1, "unknown", "enabled"),
        ),
    ] {
        let input = post(path, &page);
        assert!(!input.clicked, "{case}");
        assert_ne!(input.targets[0].page, "enabled", "{case}");
    }
}

#[test]
fn an_unrecognized_action_still_carries_its_controls_own_tamper_mark() {
    let mut page = click(1, "101", "unknown", "enabled");
    page.items[0].tamper = Some(Tamper::DomEdit);
    let input = lab().request(3, "POST", "/patients/shoufei", r#"{"id":101}"#, Some(&page));
    assert_eq!(input.action, "unknown");
    assert_eq!(input.targets[0].tamper, Some(Tamper::DomEdit));
}

#[test]
fn a_control_forced_usable_once_still_marks_a_later_clean_click_of_it() {
    let mut lab = lab();
    let mut first = click(1, "101", "unknown", "enabled");
    first.items[0].tamper = Some(Tamper::DomEdit);
    let blocked = lab.request(
        3,
        "POST",
        "/patients/shoufei",
        r#"{"id":101}"#,
        Some(&first),
    );
    assert_eq!(blocked.targets[0].tamper, Some(Tamper::DomEdit));
    // The second click carries no mark of its own: the page script did not see
    // this one change, but the button was never put back.
    let second = click(2, "101", "unknown", "enabled");
    let input = lab.request(
        4,
        "POST",
        "/patients/shoufei",
        r#"{"id":101}"#,
        Some(&second),
    );
    assert_eq!(input.action, "unknown");
    assert_eq!(input.targets[0].tamper, Some(Tamper::DomEdit));
}

#[test]
fn a_control_without_a_known_word_serves_a_known_action() {
    for (state, id) in [("enabled", 101), ("disabled", 101), ("enabled", 102)] {
        let page = click(1, "101", "unknown", state);
        let path = format!("/patients/{id}");
        let input = lab().request(3, "PUT", &path, r#"{"name":"x"}"#, Some(&page));
        let expected = if id == 101 { state } else { "missing" };
        assert_eq!(input.targets[0].page, expected, "{state} {id}");
    }
}

#[test]
fn what_the_origin_or_a_grey_control_says_outweighs_the_click() {
    let mut lab = lab();
    lab.fetch(3, "/patients", r#"[{"id":101,"canEdit":false}]"#);
    let mut page = click(1, "101", "unknown", "enabled");
    page.items[0].source = rid(3);
    let input = lab.request(4, "PUT", "/patients/101", r#"{"name":"x"}"#, Some(&page));
    assert_eq!(input.targets[0].origin, "deny");
    assert_ne!(input.targets[0].page, "enabled");

    let mut page = click(1, "101", "unknown", "enabled");
    page.items
        .push(report(1, 1, 2, "101", "disabled").items.remove(0));
    let mut lab = self::lab();
    let input = lab.request(4, "PUT", "/patients/101", r#"{"name":"x"}"#, Some(&page));
    assert_eq!(input.targets[0].page, "disabled");
}

#[test]
fn a_click_counts_for_one_request_only() {
    let mut lab = lab();
    let body = r#"{"id":101}"#;
    let page = click(1, "101", "unknown", "enabled");
    assert!(
        lab.request(3, "POST", "/patients/shoufei", body, Some(&page))
            .clicked
    );
    assert!(
        !lab.request(4, "POST", "/patients/shoufei", body, Some(&page))
            .clicked
    );
    assert!(
        !lab.request(5, "POST", "/patients/shoufei", body, None)
            .clicked
    );
    // A second click in one report is no report.
    let mut page = click(2, "101", "unknown", "enabled");
    page.items.push(page.items[0].clone());
    assert!(
        !lab.request(6, "POST", "/patients/shoufei", body, Some(&page))
            .clicked
    );
}

#[test]
fn an_operation_without_a_record_needs_a_button_and_no_hidden_choice() {
    for (method, path, body, page, usable) in [
        (
            "PUT",
            "/settings",
            r#"{"theme":"dark"}"#,
            button(1, "edit", "enabled"),
            true,
        ),
        (
            "PUT",
            "/settings",
            r#"{"theme":"dark"}"#,
            button(1, "unknown", "enabled"),
            true,
        ),
        (
            "PUT",
            "/settings",
            r#"{"theme":"dark"}"#,
            button(1, "edit", "disabled"),
            false,
        ),
        (
            "PUT",
            "/settings",
            r#"{"theme":"dark"}"#,
            button(1, "delete", "enabled"),
            false,
        ),
        (
            "POST",
            "/export",
            "{}",
            button(1, "export", "enabled"),
            true,
        ),
        // This names a patient that nobody was shown.
        (
            "PUT",
            "/settings",
            r#"{"patient":"999"}"#,
            button(1, "edit", "enabled"),
            false,
        ),
    ] {
        let input = lab().request(3, method, path, body, Some(&page));
        assert!(input.targets.is_empty(), "{body}");
        assert_eq!(input.clicked, usable, "{method} {path} {body}");
    }
}

#[test]
fn a_usable_create_button_names_a_request_that_creates() {
    let message = r#"{"patientId":101,"text":"x","pending_note_id":"u7:1735"}"#;
    for (body, state, action, shown) in [
        (message, "enabled", "create", true),
        (message, "disabled", "unknown", false),
        // The new row may still refer to nothing that was not shown,
        (r#"{"patientId":999}"#, "enabled", "create", false),
        (r#"{"pending_order_id":999}"#, "enabled", "create", false),
        // nor replace a row.
        (r#"{"id":999}"#, "enabled", "create", false),
    ] {
        let page = button(1, "create", state);
        let mut lab = lab();
        lab.fetch(3, "/wards/5", r#"{"id":5,"notes":[{"id":7}]}"#);
        let input = lab.request(4, "POST", "/notes", body, Some(&page));
        assert_eq!(input.action, action, "{body} {state}");
        let known = input
            .targets
            .iter()
            .all(|t| t.detail.shown == Shown::SameKind);
        assert_eq!(known, shown, "{body} {state}");
    }
}

#[test]
fn the_console_cannot_borrow_a_click() {
    let sent = |mut page: PageReport, method, path, body| {
        page.scripted = true;
        lab().request(3, method, path, body, Some(&page))
    };
    let row = |action| click(1, "101", action, "enabled");
    let body = r#"{"id":101}"#;
    for (page, method, path, body) in [
        (row("unknown"), "POST", "/patients/discharge", body),
        (row("edit"), "POST", "/patients/discharge", body),
        (row("unknown"), "PUT", "/patients/101", "{}"),
        (
            button(1, "unknown", "enabled"),
            "POST",
            "/patients/export",
            "{}",
        ),
    ] {
        let input = sent(page, method, path, body);
        assert!(!input.clicked && input.button.is_none(), "{method} {path}");
        assert!(input.targets.iter().all(|t| t.page != "enabled"), "{path}");
    }
    // What the control does anyway may also be asked for directly.
    let input = sent(
        button(1, "export", "enabled"),
        "POST",
        "/patients/export",
        "{}",
    );
    assert!(input.button.is_some());
    let input = sent(row("edit"), "PUT", "/patients/101", "{}");
    assert_eq!(input.targets[0].page, "enabled");
}

#[test]
fn a_create_button_creates_in_a_list_only() {
    let mut lab = lab();
    lab.fetch(3, "/orders", r#"[{"id":7,"patientId":101}]"#);
    let page = |seq| button(seq, "create", "enabled");
    let body = r#"{"patientId":101}"#;
    for (id, path, creates) in [
        (4, "/orders", true),
        (5, "/orders/pay", false),
        (6, "/patients/101", false),
        (7, "/patients/101/orders", true),
        (8, "/patients/101/discharge", false),
    ] {
        let seq = u32::try_from(id).unwrap();
        let input = lab.request(id, "POST", path, body, Some(&page(seq)));
        assert_eq!(input.action == "create", creates, "{path}");
    }
}

type Change = fn(&mut PageReport);

#[test]
fn a_button_outside_the_row_answers_for_the_records_it_works_on() {
    let page = |change: fn(&mut PageReport)| {
        let mut page = button(1, "unknown", "enabled");
        page.button.as_mut().unwrap().untouched = true;
        change(&mut page);
        page
    };
    let batch = r#"{"ids":[101,102]}"#;
    let usable = |method, path, body, page: &PageReport| {
        let input = lab().request(3, method, path, body, Some(page));
        assert!(!input.targets.is_empty(), "{path}");
        input.targets.iter().all(|t| t.page == "enabled")
            && (input.clicked || input.action != "unknown")
    };
    let clean = page(|_| {});
    for (method, path, body, expected) in [
        ("DELETE", "/patients/101", "", true),
        ("DELETE", "/patients/101,102", "", true),
        ("POST", "/patients/101/discharge", "{}", true),
        ("POST", "/patients/batchDischarge", batch, true),
        // Nobody was shown this one.
        ("DELETE", "/patients/101,999", "", false),
        ("POST", "/patients/999/discharge", "{}", false),
    ] {
        assert_eq!(usable(method, path, body, &clean), expected, "{path}");
    }
    let changes: [(&str, Change); 6] = [
        ("not watched", |p| {
            p.button.as_mut().unwrap().untouched = false;
        }),
        ("grey", |p| {
            p.button.as_mut().unwrap().state = "disabled".into();
        }),
        ("made usable", |p| {
            p.button.as_mut().unwrap().tamper = Some(Tamper::DomEdit);
        }),
        ("page altered", |p| p.tamper = Some(Tamper::DomEdit)),
        ("console", |p| p.scripted = true),
        ("another action", |p| {
            p.button.as_mut().unwrap().action = "export".into();
        }),
    ];
    for (case, change) in changes {
        let page = page(change);
        assert!(!usable("DELETE", "/patients/101", "", &page), "{case}");
    }
    // The record's own grey control for this action says no.
    let own = page(|p| {
        p.items
            .extend(click(1, "101", "delete", "disabled").items.pop());
        p.items[0].clicked = false;
    });
    assert!(!usable("DELETE", "/patients/101", "", &own));
}

#[test]
fn a_row_control_also_explains_a_request_without_a_record() {
    for (state, usable) in [("enabled", true), ("disabled", false)] {
        let page = click(1, "101", "unknown", state);
        let body = r#"{"button":"discharge"}"#;
        let input = lab().request(3, "POST", "/track/click", body, Some(&page));
        assert_eq!(
            input.clicked,
            usable,
            "{:?}",
            (
                input.action,
                input.targets.len(),
                input.incomplete,
                input.reading
            )
        );
    }
}

#[test]
fn a_click_answers_for_a_row_whose_kind_the_page_does_not_say() {
    let send = |page: &PageReport| {
        let mut lab = lab();
        let row = r#"<table><tr data-id="201"><td>x</td></tr></table>"#;
        lab.fetch(3, "/ward/main", row);
        let sent = lab.request(
            4,
            "POST",
            "/patient/discharge.do",
            r#"{"id":201}"#,
            Some(page),
        );
        (sent.targets[0].page.clone(), sent.clicked)
    };
    let mut row = click(1, "201", "unknown", "enabled");
    row.items[0].source = rid(3);
    assert_eq!(send(&row), ("enabled".into(), true));
    let mut above = button(1, "unknown", "enabled");
    above.button.as_mut().unwrap().untouched = true;
    assert_eq!(send(&above), ("enabled".into(), true));
}

/// A click of a button beside the list that names `action`, on a page that
/// also reports these controls in its rows.
fn beside(seq: u32, action: &str, rows: &[(&str, &str, &str)], greyed: &[&str]) -> PageReport {
    let mut page = button(seq, action, "enabled");
    let own = page.button.as_mut().unwrap();
    own.untouched = true;
    own.greyed = greyed.iter().map(|&name| name.to_owned()).collect();
    for &(id, action, state) in rows {
        let mut item = report(1, seq, 2, id, state).items.remove(0);
        item.action = action.into();
        page.items.push(item);
    }
    page
}

/// Whether the control stands behind every record of the request.
fn backed(input: &BusinessInput) -> bool {
    !input.incomplete
        && !input.targets.is_empty()
        && input.targets.iter().all(|t| t.page == "enabled")
}

#[test]
fn toolbar_clicks_follow_the_buttons_of_the_rows() {
    for (state, own, expected) in [
        ("disabled", "edit", false),
        ("hidden", "edit", false),
        ("unknown", "edit", true),
        ("enabled", "edit", true),
        ("disabled", "delete", true),
    ] {
        let page = beside(1, "edit", &[("101", own, state)], &[]);
        let input = lab().request(3, "PUT", "/patients/101", "{}", Some(&page));
        assert_eq!(backed(&input), expected, "{own} {state}: {input:?}");
    }
    // One record of two is greyed, and neither is backed.
    let page = beside(1, "delete", &[("101", "delete", "disabled")], &[]);
    let input = lab().request(3, "DELETE", "/patients/101,102", "", Some(&page));
    assert!(
        input.targets.iter().all(|t| t.page != "enabled"),
        "{input:?}"
    );
}

#[test]
fn row_states_are_kept_for_their_own_page() {
    // Reported with an earlier request, not again with this one.
    let mut lab = lab();
    let earlier = beside(1, "view", &[("101", "edit", "disabled")], &[]);
    lab.request(3, "GET", "/patients/102", "", Some(&earlier));
    let page = beside(2, "edit", &[], &[]);
    let input = lab.request(4, "PUT", "/patients/101", "{}", Some(&page));
    assert!(!backed(&input), "{input:?}");
    // Another tab says nothing about this one.
    let mut lab = self::lab();
    lab.fetch(5, "/", "<html></html>");
    let mut other = report(5, 1, 2, "101", "disabled");
    other.items[0].action = "edit".into();
    lab.request(6, "GET", "/patients/102", "", Some(&other));
    let page = beside(1, "edit", &[], &[]);
    let input = lab.request(7, "PUT", "/patients/101", "{}", Some(&page));
    assert!(backed(&input), "{input:?}");
}

#[test]
fn the_states_of_picked_rows_are_honoured() {
    for (button, greyed, method, path, expected) in [
        ("edit", "edit", "PUT", "/patients/101", false),
        ("edit", "delete", "PUT", "/patients/101", true),
        // The button's word is not known; the request says what it does.
        ("unknown", "edit", "PUT", "/patients/101", false),
        // Neither says what it does.
        ("unknown", "edit", "POST", "/patients/101/discharge", true),
    ] {
        let page = beside(1, button, &[], &[greyed]);
        let input = lab().request(3, method, path, "{}", Some(&page));
        let got = input.targets.iter().all(|t| t.page == "enabled")
            && (input.clicked || input.action != "unknown");
        assert_eq!(
            got, expected,
            "{button} {greyed} {method} {path}: {input:?}"
        );
    }
}

#[test]
fn a_button_beside_the_rows_does_not_speak_for_what_they_mention() {
    let page = concat!(
        r#"<table><tr><td><input type="checkbox" name="ids" value="101"></td></tr></table>"#,
        r#"<select name="doctorId"><option value="777"></option></select>"#,
        r#"<select name="nurseId" size="5"><option value="888"></option></select>"#,
    );
    let visits = r#"[{"visitId":9001,"patientId":5001,"doctorId":555}]"#;
    for (shown, path, body, expected) in [
        (page, "/api/patients/update", r#"{"id":101}"#, true),
        (page, "/api/nurses/update", r#"{"id":888}"#, true),
        (page, "/api/doctors/update", r#"{"id":777}"#, false),
        (visits, "/api/visits/update", r#"{"id":9001}"#, true),
        (visits, "/api/doctors/update", r#"{"id":555}"#, false),
        (visits, "/api/patients/update", r#"{"id":5001}"#, false),
        // The request calls it what the row did.
        (
            visits,
            "/api/patients/update",
            r#"{"patientId":5001}"#,
            true,
        ),
    ] {
        let mut lab = Lab {
            site_wide: Some(crate::business::Shared::default()),
            ..Lab::new()
        };
        let list = if shown == page {
            "/patients"
        } else {
            "/visits"
        };
        lab.fetch(1, list, shown);
        let click = beside(1, "edit", &[], &[]);
        let input = lab.request(2, "POST", path, body, Some(&click));
        assert_eq!(backed(&input), expected, "{path} {body}: {input:?}");
    }
}
