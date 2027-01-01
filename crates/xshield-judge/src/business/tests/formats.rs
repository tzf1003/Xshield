//! Rows in the formats of older applications, and what a PUT does.
use super::*;
use xshield_core::context::business::Shown;

fn lab() -> Lab {
    Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    }
}

fn shown(page: &str, id: u32) -> Shown {
    let mut lab = lab();
    lab.fetch(1, "/patient/list", page);
    let input = lab.request(2, "GET", &format!("/patient/view.do?id={id}"), "", None);
    input.targets[0].detail.shown
}

#[test]
fn data_in_a_page_is_shown_and_a_number_without_a_meaning_is_unclear() {
    for (page, expected) in [
        (" {rows:[{id:101,name:'a'}]}", Shown::SameKind),
        ("<script>var rows=[{id:101}];</script>", Shown::SameKind),
        ("<script>var patientId='101';</script>", Shown::SameKind),
        (
            "<tr onclick=\"view('101')\"><td>a</td></tr>",
            Shown::SameKind,
        ),
        (
            "<a href=\"/patient/view.do;jsessionid=0A?id=101\">a</a>",
            Shown::SameKind,
        ),
        ("<script>var rows=[[101,'a']];</script>", Shown::Ambiguous),
        ("<tr id=\"row_101\"><td>a</td></tr>", Shown::Ambiguous),
        ("<tr><td>101</td><td>a</td></tr>", Shown::Ambiguous),
        (" 101^a\u{1}102^b", Shown::Ambiguous),
        // Neither the place of a row nor what a user wrote.
        ("<tr onclick=\"toggle(101)\"><td>a</td></tr>", Shown::Never),
        ("<p>see 101 and 102</p>", Shown::Never),
        ("<script>var note='rows=[{id:101}]';</script>", Shown::Never),
    ] {
        assert_eq!(shown(page, 101), expected, "{page}");
        assert_eq!(shown(page, 901), Shown::Never, "{page}");
    }
}

#[test]
fn a_reference_in_a_script_repeats_its_author() {
    let mut lab = lab();
    lab.fetch(1, "/patient/list", r#"[{"id":101}]"#);
    lab.request(2, "POST", "/settings", r#"{"patientId":"901"}"#, None);
    lab.fetch(3, "/desk", "<script>var patientId='901';</script>");
    let input = lab.request(4, "GET", "/patient/view.do?id=901", "", None);
    assert_ne!(input.targets[0].detail.shown, Shown::SameKind);
}

#[test]
fn the_right_to_edit_covers_no_other_operation_sent_as_put() {
    let act = |method: &str, path: &str, body: &str| {
        let mut lab = lab();
        lab.fetch(1, "/patients", r#"[{"id":101,"canEdit":true}]"#);
        lab.request(2, method, path, body, None).action
    };
    for method in ["PUT", "PATCH"] {
        for (path, body, action) in [
            ("/patients/101", "{}", "edit"),
            ("/patients", r#"{"id":101}"#, "edit"),
            ("/patients/101/update", "{}", "edit"),
            ("/patients/101/discharge", "{}", "unknown"),
            ("/patients/discharge", r#"{"id":101}"#, "unknown"),
            ("/patients/resetPwd", r#"{"id":101}"#, "unknown"),
            ("/dischargePatient/101", "{}", "unknown"),
            ("/patients/101/approve", "{}", "approve"),
            ("/patients/delete/101", "{}", "delete"),
        ] {
            assert_eq!(act(method, path, body), action, "{method} {path}");
        }
    }
    // Its name has two words, but this login saw the list.
    let mut lab = lab();
    lab.fetch(1, "/care-plans", r#"[{"id":101,"canEdit":true}]"#);
    let input = lab.request(2, "PUT", "/care-plans/101", "{}", None);
    assert_eq!(input.action, "edit");
}
