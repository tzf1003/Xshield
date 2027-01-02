//! Every way in which a reply can show an object, and what is no object.
use super::*;
use xshield_core::context::business::Shown;

fn lab() -> Lab {
    Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    }
}

/// What the request selects: `None` if nothing.
fn shown(lab: &mut Lab, id: u128, path: &str) -> Option<bool> {
    let input = lab.request(id, "GET", path, "", None);
    input.targets.first().map(|t| t.origin != "absent")
}

#[test]
fn a_reply_shows_an_object_by_its_link_name_reference_or_form_value() {
    let page = |body: &str| format!("<html><body>{body}</body></html>");
    for (reply, path) in [
        (
            page(r#"<a href="http://local.test/books/103">x</a>"#),
            "/books/103",
        ),
        (
            page(r#"<a href="https://local.test:8443/books/port-operations">x</a>"#),
            "/books/port-operations",
        ),
        (
            page(r#"<div data-x="a>b"><a href="/books/103">x</a></div>"#),
            "/books/103",
        ),
        (
            page(
                r#"<form action="/books/save"><input type="hidden" name="id" value="103"></form>"#,
            ),
            "/books/103",
        ),
        (
            page(r#"<select name="ownerId"><option value="7">x</option></select>"#),
            "/owners/7",
        ),
        (
            page(
                r#"<select name="data[Issue][owner_ids][]"><option value="7">x</option></select>"#,
            ),
            "/owners/7",
        ),
        (
            r#"{"books":[{"id":1,"slug":"port-operations"}]}"#.into(),
            "/books/port-operations",
        ),
        (
            r#"{"users":[{"id":1,"username":"lin"}]}"#.into(),
            "/users/lin",
        ),
        (
            r#"{"visits":[{"id":1,"patientId":103}]}"#.into(),
            "/patients/103",
        ),
        (
            r#"{"visits":[{"id":1,"patientIds":[102,103]}]}"#.into(),
            "/patients/103",
        ),
        (
            r#"{"list":[{"url":"http://local.test/api/books/103"}]}"#.into(),
            "/api/books/103",
        ),
        (
            r#"{"depts":[{"id":1,"children":[{"id":103,"children":[]}]}]}"#.into(),
            "/depts/103",
        ),
        (r#"{"categories":[{"id":103}]}"#.into(), "/category/103"),
    ] {
        let mut lab = lab();
        assert_ne!(shown(&mut lab, 1, path), Some(true), "{path}");
        lab.fetch(2, "/overview", &reply);
        assert_eq!(shown(&mut lab, 3, path), Some(true), "{reply}");
    }
}

#[test]
fn a_reference_shows_its_own_kind_only_and_grants_nothing() {
    let mut lab = lab();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        6,
        "/visits",
        r#"[{"id":9,"patientId":103,"canEdit":true},{"id":103,"patientId":9}]"#,
    );
    assert_eq!(shown(&mut lab, 7, "/doctors/103"), Some(false));
    let edit = lab.request(8, "PATCH", "/patients/103", "{}", None);
    assert_eq!(edit.targets[0].origin, "unknown");
    let edit = lab.request(9, "PATCH", "/visits/9", "{}", None);
    assert_eq!(edit.targets[0].origin, "allow");
    // A reference with the same number does not hide the row's own button.
    let page = report(1, 1, 6, "103", "enabled");
    let edit = lab.request(10, "PATCH", "/visits/103", "{}", Some(&page));
    assert_eq!(edit.targets[0].page, "enabled");
}

#[test]
fn a_word_is_an_object_only_if_somebody_was_shown_it() {
    let mut lab = lab();
    for (id, path) in [
        (1, "/api/notifications/unread-count"),
        (2, "/api/users/me"),
        (3, "/api/books/port-operations"),
        (4, "/apis/console/v1alpha1/tags"),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!((input.action.as_str(), input.targets.len()), ("list", 0));
        assert!(!input.incomplete, "{path}");
    }
    // A change of such a word is still nothing that is known.
    let delete = lab.request(5, "DELETE", "/api/books/port-operations", "", None);
    assert_eq!(
        (delete.action.as_str(), delete.targets.len()),
        ("delete", 0)
    );
    // Another login was shown the book.
    lab.fetch(6, "/api/books", r#"[{"id":3,"slug":"port-operations"}]"#);
    assert_eq!(shown(&mut lab, 7, "/api/books/port-operations"), Some(true));
    lab.store = ContextStore::new();
    assert_eq!(
        shown(&mut lab, 8, "/api/books/port-operations"),
        Some(false)
    );
    assert_eq!(shown(&mut lab, 9, "/api/shelves/port-operations"), None);
}

#[test]
fn a_page_that_was_linked_stays_a_page_with_other_parameters() {
    let mut lab = lab();
    lab.fetch(1, "/", r#"<html><a href="/issues/calendar">x</a></html>"#);
    assert_eq!(shown(&mut lab, 2, "/issues/calendar?year=2027"), None);
    lab.store = ContextStore::new();
    assert_eq!(
        shown(&mut lab, 3, "/issues/calendar?year=2027"),
        Some(false)
    );
}

#[test]
fn a_new_row_brings_its_own_code_but_no_plain_id() {
    const RANDOM: &str = "0d3c1f5e-8a57-4c39-9a53-2f6f6f0f7a11";
    let mut lab = lab();
    lab.fetch(1, "/api/patients", r#"{"rows":[]}"#);
    lab.fetch(2, "/api/orders", r#"[{"id":5}]"#);
    lab.fetch(3, "/api/doctors", r#"[{"id":7,"canEdit":false}]"#);
    lab.fetch(4, "/api/orders/5/notes", r#"{"data":{"items":[]}}"#);
    for (id, path, body, action, targets) in [
        (
            10,
            "/api/patients",
            r#"{"inpatientNo":"2026001"}"#.to_owned(),
            "create",
            0,
        ),
        (
            11,
            "/api/patients",
            r#"{"code":"P-1","tagIds":[],"wardId":null}"#.to_owned(),
            "create",
            0,
        ),
        (
            12,
            "/api/patients",
            format!(r#"{{"id":"{RANDOM}"}}"#),
            "create",
            0,
        ),
        (
            13,
            "/api/orders",
            r#"{"doctorId":7}"#.to_owned(),
            "create",
            1,
        ),
        (
            14,
            "/api/orders/5/notes",
            r#"{"text":"x"}"#.to_owned(),
            "create",
            1,
        ),
        (
            20,
            "/api/patients",
            r#"{"id":999}"#.to_owned(),
            "unknown",
            1,
        ),
        (
            21,
            "/api/patients/save",
            r#"{"employeeNo":"1024"}"#.to_owned(),
            "edit",
            1,
        ),
        (
            22,
            "/api/patients/save",
            format!(r#"{{"id":"{RANDOM}"}}"#),
            "edit",
            1,
        ),
        (
            23,
            "/api/patients/disable",
            r#"{"employeeNo":"1024"}"#.to_owned(),
            "unknown",
            1,
        ),
    ] {
        let input = lab.request(id, "POST", path, &body, None);
        assert_eq!(
            (input.action.as_str(), input.targets.len()),
            (action, targets),
            "{path} {body}"
        );
    }
    let order = lab.request(30, "POST", "/api/orders", r#"{"doctorId":7}"#, None);
    // Nobody edits the doctor, so that prohibition does not matter here.
    assert!(!confirmed_denial(&order));
    let edit = lab.request(31, "PATCH", "/api/doctors/7", "{}", None);
    assert!(confirmed_denial(&edit));
}

#[test]
fn a_graphql_endpoint_runs_the_document_and_not_its_name() {
    let mut lab = lab();
    for (id, path, document, action) in [
        (1, "/graphql", "query Check { user { id } }", "list"),
        (2, "/graphql", "{ user { id } }", "list"),
        (
            3,
            "/graphql",
            "query A { a } mutation B { deleteAll }",
            "delete",
        ),
        (4, "/orders/reset", "query A { a }", "unknown"),
    ] {
        let body = serde_json::json!({"operationName": "CheckUser", "query": document});
        let input = lab.request(id, "POST", path, &body.to_string(), None);
        assert_eq!(input.action, action, "{path} {document}");
    }
}

#[test]
fn long_polling_and_filters_select_no_object() {
    let mut lab = lab();
    lab.fetch(1, "/orders", r#"[{"id":4,"name":"x"}]"#);
    for (id, method, path, body, action) in [
        (
            2,
            "GET",
            "/socket.io/?EIO=4&transport=polling&sid=kX4",
            "",
            "list",
        ),
        (
            3,
            "POST",
            "/socket.io/?EIO=4&transport=polling&sid=kX4",
            "40",
            "list",
        ),
        (
            4,
            "POST",
            "/socket.io/?EIO=4&transport=polling&sid=kX4",
            r#"42["drop",{"id":4}]"#,
            "unknown",
        ),
        (
            5,
            "GET",
            "/users?where[0][type]=in&where[1][type]=eq&priority=4",
            "",
            "list",
        ),
        (7, "GET", "/orders?parent=0&bucketId=0", "", "list"),
        (6, "GET", "/tasks/layout/sidePanelsEdit", "", "list"),
    ] {
        let input = lab.send(id, method, path, body, "text/plain", None);
        assert_eq!(input.action, action, "{path} {body}");
        assert_eq!(input.incomplete, action == "unknown", "{path} {body}");
        if action == "list" {
            assert!(input.targets.is_empty(), "{path} {body}");
        }
    }
}

#[test]
fn a_plain_id_of_zero_is_still_an_object() {
    for path in ["/orders?id=0", "/orders/0"] {
        assert_eq!(shown(&mut lab(), 1, path), Some(false), "{path}");
    }
}

#[test]
fn an_encrypted_reply_was_not_read_and_an_empty_one_hides_nothing() {
    for (reply, gap) in [
        (
            r#"{"code":200,"data":"b3JkZXIgbGlzdCBhcyBjaXBoZXJ0ZXh0IQ=="}"#,
            true,
        ),
        (r#""b3JkZXIgbGlzdCBhcyBjaXBoZXJ0ZXh0IQ==""#, true),
        (r#"{"data":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0"}"#, false),
        (r#"{"data":"saved","id":3}"#, false),
        ("", false),
    ] {
        let mut lab = lab();
        lab.fetch(1, "/reply", reply);
        let input = lab.request(2, "GET", "/orders/9", "", None);
        assert_eq!(input.reading.gap, gap, "{reply}");
    }
}

#[test]
fn what_an_author_never_saw_does_not_come_back_as_evidence() {
    // The field, and how a list shows it afterwards.
    for (body, reply) in [
        (r#"{"patient":"999"}"#, r#"[{"id":7,"patientId":999}]"#),
        (r#"{"patient":" 0999.0"}"#, r#"[{"id":7,"patientId":999}]"#),
        (
            r#"{"subject":"Patient/999"}"#,
            r#"[{"id":7,"patientId":999}]"#,
        ),
        (
            r#"{"site":"/patients/999"}"#,
            r#"[{"id":7,"link":"/patients/999"}]"#,
        ),
    ] {
        let mut lab = lab();
        lab.fetch(1, "/notes", "[]");
        lab.request(2, "POST", "/notes", body, None);
        // Neither the author nor another login learns from it.
        for id in [3, 5] {
            lab.fetch(id, "/notes", reply);
            assert_eq!(
                shown(&mut lab, id + 1, "/patients/999"),
                Some(false),
                "{body}"
            );
            lab.store = ContextStore::new();
        }
        // The record itself does count.
        lab.fetch(7, "/patients", r#"[{"id":999}]"#);
        assert_eq!(shown(&mut lab, 8, "/patients/999"), Some(true), "{body}");
    }
}

#[test]
fn a_note_about_a_known_record_changes_nothing_for_others() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    lab.fetch(2, "/notes", "[]");
    lab.request(
        3,
        "POST",
        "/notes",
        r#"{"patientId":101,"patient":"101","age":55}"#,
        None,
    );
    lab.store = ContextStore::new();
    lab.fetch(
        4,
        "/notes",
        r#"[{"id":7,"patientId":101},{"id":8,"patientId":55}]"#,
    );
    assert_eq!(shown(&mut lab, 5, "/patients/101"), Some(true));
    assert_eq!(shown(&mut lab, 6, "/patients/55"), Some(true));
}

#[test]
fn one_login_cannot_displace_what_others_wrote() {
    let mut lab = lab();
    lab.fetch(1, "/notes", "[]");
    let mut id = 1;
    let mut post = |lab: &mut Lab| {
        id += 1;
        let values: Vec<_> = (0..20)
            .map(|n| format!("\"p{n}\":\"{}\"", id * 100 + n))
            .collect();
        let body = format!("{{{}}}", values.join(","));
        lab.request(id, "POST", "/notes", &body, None).incomplete
    };
    assert!((0..200).all(|_| !post(&mut lab)));
    assert!((0..10).any(|_| post(&mut lab)));
}

#[test]
fn a_measured_number_says_nothing_about_the_record_of_that_number() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    let body = r#"{"patientId":101,"systolic":120,"heartRate":72,"remark":"12"}"#;
    lab.request(2, "POST", "/vitals", body, None);
    // `doctor` and `to` could be references.
    lab.request(3, "POST", "/notes", r#"{"doctor":33,"to":"44"}"#, None);
    lab.store = ContextStore::new();
    let orders = r#"[{"id":9,"patientId":120,"doctorId":72,"deptId":12},
        {"id":8,"patientId":33,"doctorId":33,"deptId":44}]"#;
    lab.fetch(4, "/orders", orders);
    for (id, path, seen) in [
        (5, "/patients/120", true),
        (6, "/doctors/72", true),
        (7, "/depts/12", true),
        (8, "/patients/33", true),
        (9, "/doctors/33", false),
        (10, "/depts/44", false),
    ] {
        assert_eq!(shown(&mut lab, id, path), Some(seen), "{path}");
    }
}

#[test]
fn a_login_may_fill_in_any_number_of_forms() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    for id in 2..250 {
        let values: Vec<_> = ('a'..='t')
            .enumerate()
            .map(|(n, name)| format!("\"{name}dose\":{}", (n + 1) * 100_000 + id))
            .collect();
        let body = format!("{{{}}}", values.join(","));
        let input = lab.request(id as u128, "POST", "/patients/add", &body, None);
        assert!(!input.incomplete, "form {id}");
    }
}

#[test]
fn an_action_after_a_list_works_on_the_rows_of_that_list() {
    use xshield_core::context::business::Shown;
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    for (id, path, body, seen) in [
        (2, "/patients/audit", r#"{"id":101}"#, true),
        (3, "/patients/shenhe", r#"{"ids":[101]}"#, true),
        (4, "/patients/audit", r#"{"id":999}"#, false),
        // This is a list of its own, whose rows nobody was shown.
        (5, "/patients/prescriptions", r#"{"id":101}"#, false),
    ] {
        let input = lab.request(id, "POST", path, body, None);
        let same = input.targets[0].detail.shown == Shown::SameKind;
        assert_eq!(same, seen, "{path} {body}");
        // It still needs a permission or a button.
        assert_eq!(input.action, "unknown", "{path}");
    }
    // The site has audits: then the number is one of theirs.
    lab.fetch(6, "/audits", r#"[{"auditId":5}]"#);
    let input = lab.request(7, "POST", "/patients/audit", r#"{"id":101}"#, None);
    assert_ne!(input.targets[0].detail.shown, Shown::SameKind);
}

#[test]
fn numbers_in_a_body_ask_for_the_rows_of_a_list() {
    use xshield_core::context::business::Shown;
    let mut lab = lab();
    lab.fetch(1, "/users", r#"[{"id":101}]"#);
    for (id, path, action) in [
        (2, "/users/ids", "view"),
        (3, "/users/status/ids", "view"),
        (4, "/users/lock/ids", "unknown"),
        (5, "/users/delete/ids", "unknown"),
    ] {
        let input = lab.request(id, "POST", path, "[101]", None);
        assert_eq!(input.action, action, "{path}");
        if action == "view" {
            assert_eq!(input.targets[0].detail.shown, Shown::SameKind, "{path}");
        }
        let input = lab.request(id + 10, "POST", path, "[999]", None);
        assert_eq!(input.targets[0].origin, "absent", "{path}");
    }
}

#[test]
fn a_type_and_a_membership_of_one_row_do_not_contradict_each_other() {
    let mut lab = lab();
    lab.fetch(
        1,
        "/teams",
        r#"[{"id":7,"type":"open"},{"id":8,"type":"open"},{"id":9,"type":"open","canEdit":false}]"#,
    );
    lab.fetch(
        2,
        "/members",
        r#"[{"teamId":7,"role":"x"},{"teamId":9,"role":"x"}]"#,
    );
    lab.fetch(3, "/teams", r#"[{"id":8,"type":"closed"}]"#);
    for (id, path, clear) in [
        (4, "/teams/7", true),
        // Two types of team have this number.
        (5, "/teams/8", false),
        // The refusal of one row still counts.
        (6, "/teams/9", false),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(!input.incomplete, clear, "{path}");
    }
}

#[test]
fn json_that_is_labelled_a_page_and_long_attributes_are_read() {
    let long = format!(
        r#"<html><div data-state="{}"></div><a href="/patients/101">x</a></html>"#,
        "x".repeat(20_000)
    );
    for text in [long.as_str(), "<html></html>", r#" [{"id":101}]"#] {
        let mut lab = lab();
        lab.fetch(1, "/patients", text);
        let read = text != "<html></html>";
        assert_eq!(shown(&mut lab, 2, "/patients/101"), Some(read));
    }
}

#[test]
fn an_export_is_a_title_only_if_the_origin_named_it() {
    let mut lab = lab();
    let wiki = r#"<html><a href="/wiki/export-from-excel">a</a></html>"#;
    lab.fetch(1, "/wiki", wiki);
    lab.fetch(2, "/patients", r#"[{"id":101}]"#);
    for (id, method, path, action) in [
        (3, "GET", "/patients/export-all-data", "export"),
        (4, "POST", "/patients/export-all-data", "export"),
        (5, "GET", "/export-patient-list", "export"),
        (6, "GET", "/patients/101/export-full-record", "export"),
        (7, "POST", "/patients/create-new-record", "create"),
        (8, "GET", "/patients/view-all-records", "list"),
        (9, "GET", "/wiki/export-from-excel", "view"),
    ] {
        let input = lab.request(id, method, path, "", None);
        assert_eq!(input.action, action, "{method} {path}");
    }
}

#[test]
fn another_name_of_a_row_is_no_number_and_has_no_rights() {
    let mut lab = lab();
    lab.fetch(
        1,
        "/users",
        r#"[{"id":9,"username":"103","canEdit":true},{"id":8,"username":"lin","canEdit":true}]"#,
    );
    assert_eq!(shown(&mut lab, 2, "/users/103"), Some(false));
    assert_eq!(shown(&mut lab, 3, "/users/lin"), Some(true));
    let edit = lab.request(4, "PUT", "/users/lin", "{}", None);
    assert_eq!(edit.targets[0].origin, "unknown");
    // A user called `me` takes the page from nobody.
    lab.fetch(5, "/users", r#"[{"id":7,"username":"me"}]"#);
    assert_eq!(shown(&mut lab, 6, "/users/me"), None);
}

#[test]
fn a_name_or_parameter_that_hides_a_change_is_not_a_list() {
    let mut lab = lab();
    lab.fetch(1, "/api/patients", r#"[{"id":102}]"#);
    for (id, method, path, body, action, targets) in [
        (2, "GET", "/api/patients/detail?patient=999", "", "view", 0),
        (
            3,
            "GET",
            "/api/patients/detail?_=999&from=2027-01-02",
            "",
            "list",
            0,
        ),
        (4, "GET", "/api/patients/102/updateStatus", "", "edit", 1),
        (5, "GET", "/api/patients/102/setDischarged", "", "edit", 1),
        (6, "GET", "/api/patients/kRbQ", "", "view", 1),
        (
            7,
            "GET",
            "/api/patients/detail?id=999&EIO=4&transport=polling",
            "",
            "view",
            1,
        ),
        (
            8,
            "GET",
            "/socket.io/?id=999&EIO=4&transport=polling",
            "",
            "view",
            1,
        ),
        (
            9,
            "POST",
            "/graphql",
            "{\"query\":\"\u{feff}mutation{drop(id:102){ok}}\"}",
            "unknown",
            1,
        ),
    ] {
        let input = lab.request(id, method, path, body, None);
        assert_eq!(
            (input.action.as_str(), input.targets.len()),
            (action, targets),
            "{path}"
        );
    }
    // A `postId` below `/user` names no user.
    lab.fetch(18, "/system/user/list", r#"{"rows":[{"userId":2}]}"#);
    lab.fetch(19, "/system/post/list", r#"{"rows":[{"postId":4}]}"#);
    let user = lab.request(21, "POST", "/system/user", r#"{"postIds":[4]}"#, None);
    assert_eq!(user.action, "create");
    assert_eq!(
        user.targets[0].detail.part,
        xshield_core::context::business::Part::Mentioned
    );
    // This may replace row 102, so it needs the right to change it.
    let add = lab.request(
        20,
        "POST",
        "/api/patients/add",
        r#"{"patientId":102}"#,
        None,
    );
    assert_eq!(
        add.targets[0].detail.part,
        xshield_core::context::business::Part::Operated
    );
}

#[test]
fn a_graphql_variable_has_the_type_of_the_field_that_uses_it() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    lab.fetch(2, "/depts", r#"[{"id":77}]"#);
    let query = "query Q($id: ID!) { patient(id: $id) { name } }";
    for (id, query, variable, ambiguous) in [
        (3, query, "101", false),
        (4, query, "77", true),
        (5, "{ patient(id: 77) { name } }", "0", true),
        (
            6,
            "query($id: ID!) { depts { one(id: $id) { name } } }",
            "77",
            false,
        ),
    ] {
        let body = serde_json::json!({"query": query, "variables": {"id": variable}});
        let input = lab.request(id, "POST", "/graphql", &body.to_string(), None);
        assert_eq!(input.action, "view", "{query}");
        assert_eq!(input.incomplete, ambiguous, "{query} {variable}");
    }
}

#[test]
fn an_edit_that_sends_the_whole_row_operates_on_that_row_only() {
    use xshield_core::context::business::Part;
    let mut lab = lab();
    lab.fetch(
        1,
        "/system/post/list",
        r#"{"rows":[{"postId":4,"postCode":"ceo"},{"postId":5,"postCode":"cto"}]}"#,
    );
    lab.fetch(
        2,
        "/system/role/list",
        r#"{"rows":[{"roleId":2,"roleKey":"common"}]}"#,
    );
    lab.fetch(
        3,
        "/system/user/list",
        r#"{"rows":[{"userId":9,"deptId":103}]}"#,
    );
    let edit = lab.request(
        4,
        "PUT",
        "/system/post",
        r#"{"postId":4,"postCode":"ceo"}"#,
        None,
    );
    let body = r#"{"userId":9,"dept":{"deptId":103,"orderNum":1},"postIds":[4],"roleIds":[2],
        "roles":[{"roleId":2,"roleKey":"common"}]}"#;
    let user = lab.request(5, "PUT", "/system/user", body, None);
    for input in [&edit, &user] {
        assert!(
            input.targets.iter().all(|t| t.origin != "absent"),
            "{:?}",
            input.targets
        );
        let operated = input
            .targets
            .iter()
            .filter(|t| t.detail.part == Part::Operated);
        assert_eq!(operated.count(), 1, "{:?}", input.targets);
    }
    let other = lab.request(
        6,
        "PUT",
        "/system/post",
        r#"{"postId":4,"postCode":"boss"}"#,
        None,
    );
    assert!(other.targets.iter().any(|t| t.origin == "absent"));
}

#[test]
fn the_page_of_one_record_is_no_list_to_create_in() {
    let mut lab = lab();
    let wiki = r#"<html><a href="/wiki/bed-plan">a</a><a href="/wiki/new-employee-guide">e</a><a href="/orders">b</a><a href="/settings">s</a>
        <a href="/charts/12-create-a-chart">c</a><a href="/charts/export-2027">d</a></html>"#;
    lab.fetch(1, "/wiki", wiki);
    lab.fetch(2, "/orders", r#"<html><a href="/orders/7">a</a></html>"#);
    for (id, method, path, action) in [
        (3, "POST", "/wiki/bed-plan", "unknown"),
        (4, "POST", "/charts/12-create-a-chart", "unknown"),
        (5, "POST", "/charts/export-2027", "unknown"),
        (6, "GET", "/charts/12-create-a-chart", "view"),
        (7, "POST", "/orders", "create"),
        (8, "POST", "/wiki/new-employee-guide", "unknown"),
        (9, "GET", "/wiki/new-employee-guide", "list"),
        (10, "POST", "/wiki/delete-all-pages", "delete"),
        (11, "POST", "/settings", "unknown"),
        (12, "POST", "/avatar/upload", "create"),
    ] {
        let input = lab.request(id, method, path, r#"{"title":"x"}"#, None);
        assert_eq!(input.action, action, "{path}");
    }
    assert_eq!(
        lab.request(13, "GET", "/orders/new", "", None).action,
        "list"
    );
}

#[test]
fn a_link_that_changes_something_is_worth_as_much_as_its_author_knew() {
    for (path, link, refused) in [
        ("/patients/901/delete", "", true),
        ("/patients/901/discharge", "", true),
        ("/patients/901", "", false),
        // The site has such rows, so the page lists them.
        ("/patients/901/notes", "", false),
        ("/patients/901/delete", r#" method="post""#, true),
    ] {
        let html = if link.is_empty() {
            format!(r#"<html><a href="{path}">x</a></html>"#)
        } else {
            format!(r#"<html><form action="{path}"{link}><button>x</button></form></html>"#)
        };
        let method = if link.is_empty() { "GET" } else { "POST" };
        let mut lab = lab();
        lab.fetch(1, "/notes", r#"[{"id":7}]"#);
        // Until somebody writes the address, the page is the origin's own.
        lab.fetch(2, "/notes/7", &html);
        let input = lab.request(3, method, path, "", None);
        assert_eq!(input.targets[0].detail.shown, Shown::SameKind, "{path}");

        lab.store = ContextStore::new();
        let note = serde_json::json!({ "text": html }).to_string();
        lab.request(4, "POST", "/notes", &note, None);
        for id in [5, 7] {
            lab.store = ContextStore::new();
            lab.fetch(id, "/notes/7", &html);
            let input = lab.request(id + 1, method, path, "", None);
            assert_eq!(
                input.targets[0].detail.shown != Shown::SameKind,
                refused,
                "{method} {path}"
            );
        }
    }
}

#[test]
fn a_reply_to_a_creation_leads_to_the_new_record() {
    for (method, reply, leads) in [
        ("POST", r#"{"ok":true,"redirect":"/orders/77"}"#, true),
        ("POST", r#"{"id":77,"redirect":"/orders/77"}"#, true),
        // A stored record may hold any address.
        ("POST", r#"{"id":5,"redirect":"/orders/77"}"#, false),
        ("GET", r#"{"ok":true,"redirect":"/orders/77"}"#, false),
        ("POST", r#"{"redirect":"/orders/77/delete"}"#, false),
    ] {
        let mut lab = lab();
        lab.fetch(1, "/orders", "[]");
        lab.request(
            2,
            "POST",
            "/notes",
            r#"{"text":"/orders/77 /orders/77/delete"}"#,
            None,
        );
        lab.store = ContextStore::new();
        lab.fetch(3, "/orders", "[]");
        lab.request(4, method, "/orders", "{}", None);
        lab.answers = method;
        lab.response(4, "/orders", reply);
        let path = if reply.contains("delete") {
            "/orders/77/delete"
        } else {
            "/orders/77"
        };
        let input = lab.request(5, "GET", path, "", None);
        let led = input.targets[0].detail.shown == Shown::SameKind;
        assert_eq!(led, leads, "{method} {reply}");
    }
}

#[test]
fn another_way_to_write_a_request_names_the_same_record() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    for (id, path, expected) in [
        (2, "/patients/%EF%BC%91%EF%BC%90%EF%BC%91", true),
        (3, "/patients/%EF%BC%99%EF%BC%90%EF%BC%91", false),
        (4, "/patients/%D9%A9%D9%A0%D9%A1/notes", false),
        (5, "/patients/%EF%BC%B0901", false),
        (6, "/patients/view.do?x=1;id=101", true),
        (7, "/patients/view.do?x=1;id=901", false),
    ] {
        assert_eq!(shown(&mut lab, id, path), Some(expected), "{path}");
    }
}

#[test]
fn a_command_that_names_no_record_needs_a_page_that_leads_there() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    let mut action = |id, method, path| lab.request(id, method, path, "", None).action;
    for method in ["GET", "OPTIONS"] {
        assert_eq!(action(2, method, "/patients/clear-old-records"), "unknown");
        assert_eq!(action(3, method, "/patients/101/discharge"), "unknown");
        assert_eq!(action(4, method, "/patients/overview"), "list");
    }
    lab.fetch(5, "/", r#"<a href="/patients/clear-old-records">x</a>"#);
    let open = lab.request(6, "GET", "/patients/clear-old-records", "", None);
    assert_eq!(open.action, "list");
}

#[test]
fn a_post_that_only_asks_needs_no_button_but_names_shown_records() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    for (path, body, action) in [
        (
            "/patients/queryPage",
            r#"{"pageNum":1,"name":"Li"}"#,
            "list",
        ),
        ("/patients/page", r#"{"pageNum":1,"name":"Li"}"#, "list"),
        ("/dict/tree", "{}", "list"),
        (
            "/patients/queryByPage",
            r#"{"pageNum":1,"pageSize":20}"#,
            "list",
        ),
        ("/books/drug-list", "{}", "list"),
        ("/patients/getDetail", r#"{"id":101}"#, "view"),
        ("/patients/info", r#"{"id":101}"#, "view"),
        // It may store what it takes, or select a record that was not shown.
        ("/patients/info", r#"{"id":101,"name":"Li"}"#, "unknown"),
        ("/patients/page", r#"{"title":"Li"}"#, "unknown"),
        ("/visits/queryPage", r#"{"patient":"999"}"#, "view"),
        ("/patients/getAndClearList", "{}", "unknown"),
        ("/patients/PatientList.aspx", "{}", "unknown"),
    ] {
        let input = lab.request(3, "POST", path, body, None);
        assert_eq!(input.action, action, "{path} {body}");
    }
    let unseen = lab.request(4, "POST", "/patients/getDetail", r#"{"id":901}"#, None);
    assert_eq!(unseen.targets[0].origin, "absent");
    // A wiki may have a page of that name.
    lab.fetch(5, "/books", r#"[{"id":7,"slug":"bed-list"}]"#);
    let named = lab.request(6, "POST", "/books/bed-list", "{}", None);
    assert_eq!(named.action, "unknown");
}

#[test]
fn a_tick_box_names_the_row_of_its_table() {
    let page = |row: &str| format!("<table><tbody>{row}</tbody></table>");
    for (row, known) in [
        (
            r#"<tr><td><input type="checkbox" name="ckItem" value="101"></td></tr>"#,
            true,
        ),
        (
            r#"<tr><td><input type="radio" value="101"><td>Li</tr>"#,
            true,
        ),
        // Two boxes: a table of switches.
        (
            r#"<tr><td><input type="checkbox" value="101"><input type="checkbox" value="102"></td></tr>"#,
            false,
        ),
        (
            r#"<tr><td><input type="text" name="ckItem" value="101"></td></tr>"#,
            false,
        ),
        (r#"<tr></tr><input type="checkbox" value="101">"#, false),
    ] {
        let mut lab = lab();
        lab.fetch(1, "/patient/list.do", &page(row));
        let input = lab.request(2, "POST", "/patient/delete.do", r#"{"ids":"101"}"#, None);
        assert_eq!(input.targets[0].origin != "absent", known, "{row}");
    }
}

#[test]
fn a_filter_names_the_records_that_it_selects() {
    let rows = r#"{"rows":[{"id":101},{"id":102}]}"#;
    let ask = |query: &str, body: &str| {
        let mut lab = lab();
        lab.fetch(1, "/patients", rows);
        let (method, path) = if body.is_empty() {
            ("GET", format!("/patients?{query}"))
        } else {
            ("POST", "/patients/list".to_owned())
        };
        let input = lab.request(2, method, &path, body, None);
        assert!(!input.incomplete, "{query} {body}");
        input
            .targets
            .iter()
            .map(|t| t.origin != "absent")
            .collect::<Vec<_>>()
    };
    for query in [
        "filter[id][_eq]=N",
        r#"filter={"id":{"_eq":N}}"#,
        "id__in=N",
        "q[id_eq]=N",
        "query=id==N",
        "search=id:N",
        "where=id = N",
        "where=p.id in (N)",
        "where=patient_id='N'",
        "q=id=in=(N)",
        "searchField=id&searchString=N&searchOper=eq",
        "id_gte=N",
    ] {
        assert_eq!(ask(&query.replace('N', "901"), ""), [false], "{query}");
        assert_eq!(ask(&query.replace('N', "101"), ""), [true], "{query}");
    }
    for body in [
        r#"{"conditions":[{"column":"id","value":"N"}]}"#,
        r#"{"filters":[{"field":"id","op":"eq","value":N}]}"#,
        r#"{"domain":[["id","=",N]]}"#,
        r#"{"condition":"id = N"}"#,
        r#"{"filter":{"id":{"in":[N]}}}"#,
    ] {
        assert_eq!(ask("", &body.replace('N', "901")), [false], "{body}");
        assert_eq!(ask("", &body.replace('N', "101")), [true], "{body}");
    }
    for query in [
        "filter[age][_gt]=60",
        "where=age > 60",
        "created[gte]=2026-12-01",
        "$filter=Age gt 60&$top=20",
        "search=paid: 60",
        "searchField=age&searchString=60",
        "where[0][type]=notIn&where[0][attribute]=id&where[0][value][]=901",
        "where[0][attribute]=id&where[0][value]=&where[1][value]=901",
        "id__ne=901",
    ] {
        assert!(ask(query, "").is_empty(), "{query}");
    }
    let age = r#"{"filters":[{"field":"age","op":"gt","value":60}],"pageNum":1}"#;
    assert!(ask("", age).is_empty());
}

#[test]
fn a_graphql_variable_stands_for_what_it_is_compared_with() {
    let ask = |query: &str, variables: &str| {
        let mut lab = lab();
        lab.fetch(1, "/patients", r#"{"rows":[{"id":101}]}"#);
        lab.fetch(2, "/doctors", r#"{"rows":[{"id":7}]}"#);
        let body = format!(r#"{{"query":"{query}","variables":{variables}}}"#);
        let input = lab.request(3, "POST", "/graphql", &body, None);
        input
            .targets
            .iter()
            .map(|t| t.detail.shown)
            .collect::<Vec<_>>()
    };
    for (query, variables) in [
        ("query ($x: ID!) { patient(id: $x) { id } }", r#"{"x":N}"#),
        (
            "query ($x: [ID!]) { patients(ids: $x) { id } }",
            r#"{"x":["N"]}"#,
        ),
        (
            "query ($x: ID!) { patients(filter: {id: {eq: $x}}) { id } }",
            r#"{"x":"N"}"#,
        ),
        (
            "query ($f: F) { patients(filter: $f) { id } }",
            r#"{"f":{"id":{"eq":N}}}"#,
        ),
        ("query ($x: ID = N) { patient(id: $x) { id } }", "{}"),
        ("query ($x: [ID!] = [N]) { patient(ids: $x) { id } }", "{}"),
        (
            "mutation ($x: ID!) { updatePatient(id: $x) { id } }",
            r#"{"x":N}"#,
        ),
        (
            "mutation ($id: ID!) { updatePatient(id: $id) { id } }",
            r#"{"id":N}"#,
        ),
        (
            "mutation ($id: ID!) { discharge(id: $id) { id } }",
            r#"{"id":N}"#,
        ),
    ] {
        let with = |id: &str| ask(&query.replace('N', id), &variables.replace('N', id));
        assert_eq!(with("901"), [Shown::Never], "{query}");
        assert_eq!(with("101"), [Shown::SameKind], "{query}");
    }
    // 7 is a doctor.
    let query = "mutation ($id: ID!) { updatePatient(id: $id) { id } }";
    assert_ne!(ask(query, r#"{"id":7}"#), [Shown::SameKind]);
    for (query, variables) in [
        (
            "query ($n: Int) { patients(first: $n) { id } }",
            r#"{"n":20}"#,
        ),
        (
            "query ($y: Int!) { report(year: $y) { total } }",
            r#"{"y":2026}"#,
        ),
    ] {
        assert!(ask(query, variables).is_empty(), "{query}");
    }
}

#[test]
fn plain_values_of_a_record_select_nothing() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101,"canEdit":true}]"#);
    let mut id = 1;
    let mut save = |field: &str| {
        id += 1;
        let body = format!(r#"{{"name":"Li",{field}}}"#);
        let input = lab.request(id, "PUT", "/patients/101", &body, None);
        assert!(!input.incomplete, "{field}");
        let origins = input.targets.iter().map(|t| t.origin.clone());
        origins.collect::<Vec<_>>()
    };
    for field in [
        r#""uricAcid":420"#,
        r#""bedNo":12"#,
        r#""icdCode":"J18.9""#,
        r#""num":2"#,
        r#""prepaid":500"#,
        r#""a b/c":1"#,
    ] {
        assert_eq!(save(field), ["allow"], "{field}");
    }
    for field in [r#""patientNo":901"#, r#""doctorId":9"#, r#""macId":901"#] {
        assert_eq!(save(field).len(), 2, "{field}");
    }
}

#[test]
fn a_dictionary_shows_each_of_its_rows() {
    let rows = |from: u32, more: &str| {
        let row = |i| format!(r#"{{"id":{i},"name":"drug {i}"{more}}}"#);
        let rows: Vec<_> = (from..from + 9_000).map(row).collect();
        format!("[{}]", rows.join(","))
    };
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    lab.fetch(2, "/drugs", &rows(500_000, ""));
    for (id, path, known) in [
        (3, "/drugs/500000", true),
        (4, "/drugs/508999", true),
        (5, "/drugs/509000", false),
        (6, "/orders/508999", false),
        (7, "/patients/101", true),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(input.targets[0].origin != "absent", known, "{path}");
        assert!(!input.reading.gap);
    }
    // So many permissions are not kept, and nothing is learned without them.
    lab.fetch(8, "/orders", &rows(1, r#","canEdit":false"#));
    let input = lab.request(9, "PUT", "/orders/8999", "{}", None);
    assert_eq!(input.targets[0].origin, "absent");
    assert!(input.reading.gap);
}

#[test]
fn an_address_in_a_parameter_names_its_record_and_what_is_done() {
    let page = |links: &[&str]| {
        let links: Vec<_> = links
            .iter()
            .map(|l| format!(r#"<a href="{l}">x</a>"#))
            .collect();
        format!("<html>{}</html>", links.concat())
    };
    let mut lab = lab();
    lab.fetch(
        1,
        "/home",
        &page(&[
            "/index.php?q=node/101",
            "/index.php?s=/patient/102/delete",
            "/main.jsp?page=/patient/view.do?id=103",
        ]),
    );
    for (id, (path, query, known, action)) in (2..).zip([
        ("/index.php", "q=node/101", true, "view"),
        ("/index.php", "s=/patient/102/delete", true, "view"),
        ("/main.jsp", "page=/patient/view.do?id=103", true, "view"),
        ("/index.php", "q=node/901", false, "view"),
        ("/index.php", "q=node%2F901", false, "view"),
        ("/patient", "901", false, "unknown"),
        // The page leads to the record, not to its deletion.
        ("/index.php", "q=node/101/delete", true, "unknown"),
        (
            "/main.jsp",
            "page=/patient/view.do?id=901",
            false,
            "unknown",
        ),
        ("/main.jsp", "page=view.do%3Fid%3D901", false, "unknown"),
        (
            "/main.jsp",
            "page=/main.jsp?page=/node/901",
            false,
            "unknown",
        ),
        ("/main.jsp", "page=%5Cnode%5C901", false, "unknown"),
        ("/index.php", "s=patient-delete-id-901", false, "unknown"),
        (
            "/index.php",
            "s=%20//node/%EF%BC%99%EF%BC%90%EF%BC%91'",
            false,
            "view",
        ),
        (
            "/main.jsp",
            "goto=/patient/delete.do?id=901",
            false,
            "unknown",
        ),
    ]) {
        let input = lab.request(id, "GET", &format!("{path}?{query}"), "", None);
        let target = &input.targets[0];
        assert_eq!(target.detail.shown == Shown::SameKind, known, "{query}");
        assert_eq!(input.action, action, "{query}");
    }
    for (id, query, command) in [
        (40, "s=/system/cache/clear", true),
        (41, "page=/system/reset.do", true),
        (42, "s=/system/cache/list", false),
    ] {
        let input = lab.request(id, "GET", &format!("/index.php?{query}"), "", None);
        assert_eq!(input.action == "unknown", command, "{query}");
    }
    let sent = r#"{"url":"/patient/901/delete"}"#;
    let input = lab.request(50, "POST", "/dispatch", sent, None);
    assert_eq!(input.targets[0].detail.shown, Shown::Never);
    for (id, query) in (60..).zip([
        "_wp_http_referer=/wp-admin/post.php?post=901",
        "path=/reports/2024/05",
        "search=3/5 mg",
        "day=2026/01/02",
        "1767225600",
        "filter_timezone=Asia/Shanghai",
        "accept=image/png;q=0.9",
        "cursor=IXg1Knhgeng/PzY9",
        r#"variables={"x":901}"#,
    ]) {
        let input = lab.request(id, "GET", &format!("/home?{query}"), "", None);
        assert!(input.targets.is_empty(), "{query}");
    }
}

#[test]
fn the_field_that_uses_a_graphql_variable_decides_and_not_its_name() {
    let mut lab = lab();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    lab.fetch(2, "/departments", r#"[{"id":905}]"#);
    for (id, foo) in [(3, "101"), (4, "905"), (5, "999")] {
        let body = format!(
            r#"{{"query":"query($userID: ID!, $id: ID!){{a: patient(id: $userID){{id}} b: patient(id: $id){{id}}}}","variables":{{"userID":{foo},"id":101}}}}"#
        );
        let input = lab.request(id, "POST", "/graphql", &body, None);
        let shown = (input.targets.iter()).all(|t| t.detail.shown == Shown::SameKind);
        assert_eq!(shown, foo == "101", "{foo}");
    }
}
