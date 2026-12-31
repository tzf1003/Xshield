use super::*;

#[test]
fn same_number_in_qualified_and_unqualified_rows_is_never_merged() {
    for typed_first in [true, false] {
        let mut lab = Lab::new();
        let mut responses = [
            ("/orders", r#"[{"id":11,"canEdit":false}]"#),
            ("/list", r#"[{"id":11,"canEdit":true}]"#),
        ];
        if !typed_first {
            responses.reverse();
        }
        for (index, (path, rows)) in responses.into_iter().enumerate() {
            lab.fetch(index as u128 + 1, path, rows);
        }
        let order = lab.request(3, "PATCH", "/orders/11", "{}", None);
        assert!(confirmed_denial(&order));
        let room = lab.request(4, "PATCH", "/rooms/11", "{}", None);
        assert_eq!(room.targets[0].origin, "absent");
        assert!(!confirmed_denial(&room));
        let untyped = lab.edit(5, 11);
        assert!(untyped.incomplete);
        assert_eq!(untyped.targets[0].origin, "absent");
    }
}

#[test]
fn unambiguous_rows_match_in_both_directions_until_a_second_kind_is_seen() {
    let mut lab = Lab::new();
    lab.fetch(1, "/list", r#"[{"id":11,"canEdit":true}]"#);
    assert_eq!(
        lab.request(2, "PATCH", "/orders/11", "{}", None).targets[0].origin,
        "allow"
    );
    lab.fetch(3, "/rooms", r#"[{"id":11,"canEdit":false}]"#);
    assert!(!lab.valid(2));
    assert_eq!(
        lab.request(4, "PATCH", "/orders/11", "{}", None).targets[0].origin,
        "absent"
    );
    assert!(confirmed_denial(&lab.request(
        5,
        "PATCH",
        "/rooms/11",
        "{}",
        None
    )));
    lab.fetch(6, "/orders", r#"[{"id":12,"canEdit":true}]"#);
    assert_eq!(lab.edit(7, 12).targets[0].origin, "allow");
}

#[test]
fn same_principal_refresh_keeps_older_list_and_restriction_responses() {
    let mut lab = Lab::new();
    let identity = r#"{"principal":{"userId":"one","tenantId":"office","role":"editor"}}"#;
    lab.fetch(1, "/me", identity);
    lab.fetch(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.edit(3, 11);
    lab.request(4, "GET", "/orders?page=2", "", None);
    lab.request(5, "GET", "/orders/11", "", None);
    lab.fetch(6, "/me", identity);
    assert!(lab.valid(3));
    lab.response(4, "/orders", r#"[{"id":12,"canEdit":true}]"#);
    lab.response(5, "/orders/11", r#"{"id":11,"canEdit":false}"#);
    assert_eq!(lab.edit(7, 12).targets[0].origin, "allow");
    assert!(confirmed_denial(&lab.edit(8, 11)));
    assert!(!lab.valid(3));
}

fn pending_order_edit() -> Lab {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/me",
        r#"{"userId":"one","tenantId":"office","role":"editor"}"#,
    );
    lab.fetch(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    assert_eq!(lab.edit(3, 11).targets[0].origin, "allow");
    assert!(lab.valid(3));
    lab
}

#[test]
fn colleague_details_preserve_the_pending_order_edit_and_its_source() {
    for detail in [
        r#"{"memberId":22,"role":"reader"}"#,
        r#"{"uuid":"member-22","tenantId":"other"}"#,
        r#"{"row_key":22,"userId":"two","roles":["reader"]}"#,
        r#"{"memberNo":22,"organizationId":"other","roleId":7}"#,
        r#"{"member_id":22,"userId":"two","role":"reader"}"#,
    ] {
        let mut lab = pending_order_edit();
        lab.fetch(4, "/members/22", detail);
        assert!(lab.valid(3), "{detail}");
        let edit = lab.edit(5, 11);
        assert_eq!(edit.targets[0].origin, "allow", "{detail}");
        assert_eq!(edit.targets[0].source, Some(rid(2)), "{detail}");
    }
}

#[test]
fn a_requested_user_record_is_not_an_unwrapped_login_change() {
    for (path, detail) in [
        ("/users/22", r#"{"userId":22,"role":"reader"}"#),
        (
            "/lookup?user_id=22",
            r#"{"user_id":"22","tenantId":8,"roles":["finance"]}"#,
        ),
        ("/roles/22", r#"{"roleId":22,"role":"reviewer"}"#),
        ("/tenants/22", r#"{"tenant_id":22,"role":"owner"}"#),
    ] {
        let mut lab = pending_order_edit();
        lab.fetch(4, "/users", r#"[{"userId":22,"canView":true}]"#);
        let user = lab.request(5, "GET", path, "", None);
        assert_eq!(user.targets.len(), 1, "{path}");
        lab.response(5, path.split('?').next().unwrap(), detail);
        assert!(lab.valid(3), "{path}");
        let edit = lab.edit(6, 11);
        assert_eq!(edit.targets[0].source, Some(rid(2)), "{path}");
        assert_eq!(edit.targets[0].origin, "allow", "{path}");
    }
}

#[test]
fn unwrapped_and_explicit_identity_changes_retire_pending_edits() {
    for (path, change) in [
        ("/home", r#"{"userId":"two","tenantId":"office"}"#),
        ("/home", r#"{"userId":"one","tenantId":"other"}"#),
        ("/home", r#"{"current_user_id":"two"}"#),
        (
            "/users/22",
            r#"{"userId":22,"principal":{"role":"reader"}}"#,
        ),
        ("/users/22", r#"{"userId":22,"currentRole":"reader"}"#),
        ("/users/22", r#"{"userId":23,"role":"reader"}"#),
        ("/home", r#"{"organizationId":"other"}"#),
        ("/profile", r#"{"memberId":22,"role":"reader"}"#),
        (
            "/members/22",
            r#"{"memberId":22,"principal":{"role":"reader"}}"#,
        ),
    ] {
        let mut lab = pending_order_edit();
        lab.fetch(4, path, change);
        assert!(!lab.valid(3), "{change}");
        assert_eq!(lab.edit(5, 11).targets[0].origin, "absent", "{change}");
    }
}

#[test]
fn order_detail_revocation_only_retires_the_named_order() {
    let mut lab = Lab::new();
    lab.fetch(1, "/me", r#"{"role":"editor"}"#);
    lab.fetch(
        2,
        "/orders",
        r#"[{"id":11,"canEdit":true},{"id":12,"canEdit":true}]"#,
    );
    lab.edit(3, 11);
    lab.edit(4, 12);
    lab.fetch(
        5,
        "/orders/11",
        r#"{"orderId":11,"role":"reader","revoked":true}"#,
    );
    assert!(!lab.valid(3));
    assert!(lab.valid(4));
    assert!(confirmed_denial(&lab.edit(6, 11)));
}

#[test]
fn stale_disagreeing_claims_cannot_switch_accounts_or_supply_rows() {
    let mut lab = Lab::new();
    lab.fetch(1, "/me", r#"{"userId":"one","tenantId":"office"}"#);
    lab.fetch(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.request(3, "GET", "/me", "", None);
    lab.request(4, "GET", "/me", "", None);
    lab.fetch(5, "/me", r#"{"userId":"one"}"#);
    lab.response(
        3,
        "/me",
        r#"{"userId":"two","orders":[{"id":12,"canEdit":true}]}"#,
    );
    assert_eq!(lab.edit(6, 11).targets[0].origin, "allow");
    assert_eq!(lab.edit(7, 12).targets[0].origin, "absent");
    // A later user-only refresh does not supersede the outstanding tenant claim.
    lab.response(4, "/me", r#"{"tenantId":"other"}"#);
    assert_eq!(lab.edit(8, 11).targets[0].origin, "absent");
    assert!(!lab.valid(6));
}

#[test]
fn detail_echo_can_only_narrow_fields_until_a_new_independent_grant() {
    let mut lab = Lab::new();
    let broad = r#"[{"id":11,"canEdit":true,"writableFields":["title","amount"]}]"#;
    lab.fetch(1, "/orders", broad);
    lab.edit(2, 11);
    lab.request(3, "GET", "/orders", "", None);
    lab.fetch(
        4,
        "/orders/11",
        r#"{"id":11,"writableFields":["amount","note"]}"#,
    );
    assert!(!lab.valid(2));
    assert!(confirmed_denial(&lab.edit(5, 11)));
    let note = lab.request(6, "PATCH", "/orders/11", r#"{"note":"draft"}"#, None);
    assert!(confirmed_denial(&note));
    let amount = lab.request(7, "PATCH", "/orders/11", r#"{"amount":2}"#, None);
    assert_eq!(amount.targets[0].origin, "allow");
    assert_eq!(amount.targets[0].source, Some(rid(1)));
    lab.response(3, "/orders", broad);
    assert!(confirmed_denial(&lab.edit(8, 11)));
    lab.fetch(9, "/orders/11", broad);
    assert!(confirmed_denial(&lab.edit(10, 11)));
    lab.fetch(11, "/orders", broad);
    assert_eq!(lab.edit(12, 11).targets[0].origin, "allow");
    assert!(!lab.valid(2));
}

#[test]
fn detail_limits_survive_pending_preload_and_echoed_positive_flags() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        2,
        "/orders?prefetch=1",
        r#"[{"id":11,"canEdit":true,"writableFields":["title"]}]"#,
    );
    lab.fetch(3, "/orders/11", r#"{"id":11,"writableFields":[]}"#);
    let page = report(1, 1, 2, "11", "enabled");
    let edit = lab.request(
        4,
        "PATCH",
        "/orders/11",
        r#"{"title":"again"}"#,
        Some(&page),
    );
    assert!(confirmed_denial(&edit));
    lab.fetch(5, "/orders", r#"[{"id":13}]"#);
    lab.fetch(
        6,
        "/orders/13",
        r#"{"id":13,"canEdit":true,"writableFields":["title"]}"#,
    );
    assert_eq!(lab.edit(7, 13).targets[0].origin, "unknown");
    assert!(confirmed_denial(&lab.request(
        8,
        "PATCH",
        "/orders/13",
        r#"{"amount":1}"#,
        None
    )));
}

#[test]
fn detail_without_a_kind_can_tighten_only_the_rows_bound_to_its_request() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.edit(2, 11);
    lab.fetch(3, "/detail?id=11", r#"{"id":11,"editableFields":[]}"#);
    assert!(!lab.valid(2));
    assert!(confirmed_denial(&lab.edit(4, 11)));

    lab.fetch(5, "/rooms", r#"[{"id":12,"canEdit":true}]"#);
    lab.fetch(6, "/orders", r#"[{"id":12,"canEdit":true}]"#);
    lab.fetch(7, "/detail?orderId=12", r#"{"id":12,"writableFields":[]}"#);
    let room = lab.request(8, "PATCH", "/rooms/12", r#"{"title":"room"}"#, None);
    let order = lab.request(9, "PATCH", "/orders/12", r#"{"title":"draft"}"#, None);
    assert_eq!(room.targets[0].origin, "allow");
    assert!(confirmed_denial(&order));
    assert!(lab.edit(10, 12).incomplete);
    lab.fetch(11, "/detail?id=12", r#"{"id":12,"canEdit":false}"#);
    assert_eq!(
        lab.request(12, "PATCH", "/rooms/12", "{}", None).targets[0].origin,
        "allow"
    );
}

#[test]
fn echo_binding_preserves_an_untyped_row_without_creating_a_second_object() {
    let mut lab = Lab::new();
    lab.fetch(1, "/list", r#"[{"id":11,"canEdit":true}]"#);
    lab.fetch(2, "/orders/11", r#"{"id":11,"editableFields":[]}"#);
    let input = lab.edit(3, 11);
    assert!(confirmed_denial(&input));
    assert!(!input.incomplete);
    lab.fetch(
        4,
        "/orders/11",
        r#"{"id":11,"canEdit":true,"editableFields":["title"]}"#,
    );
    assert!(confirmed_denial(&lab.edit(5, 11)));
}

#[test]
fn field_restrictions_have_their_own_response_order() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.request(2, "GET", "/orders/11", "", None);
    lab.fetch(3, "/orders", r#"[{"id":11,"canApprove":true}]"#);
    lab.response(2, "/orders/11", r#"{"id":11,"editableFields":[]}"#);
    assert!(confirmed_denial(&lab.edit(4, 11)));
    lab.request(5, "GET", "/orders/11", "", None);
    lab.fetch(
        6,
        "/orders",
        r#"[{"id":11,"canEdit":true,"editableFields":["title"]}]"#,
    );
    lab.response(5, "/orders/11", r#"{"id":11,"editableFields":[]}"#);
    assert_eq!(lab.edit(7, 11).targets[0].origin, "allow");
}

#[test]
fn detail_control_uses_the_original_list_deadline_and_document() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2, "/", "<html></html>");
    lab.fetch(3, "/invoices", r#"[{"invoiceNumber":311,"canView":true}]"#);
    let opened = PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        page: rid(1),
        seq: 1,
        prefetch: false,
        items: vec![],
    };
    lab.now += MINUTE - 10;
    let detail = lab.request(4, "GET", "/invoices/311", "", Some(&opened));
    assert_eq!(detail.action, "view");
    assert_eq!(detail.targets[0].source, Some(rid(3)));
    lab.response(
        4,
        "/invoices/311",
        r#"{"invoiceNumber":311,"title":"Draft"}"#,
    );
    let edit = |lab: &mut Lab, n, page, seq| {
        lab.request(
            n,
            "PATCH",
            "/invoices/311",
            "{}",
            Some(&report(page, seq, 4, "311", "enabled")),
        )
    };
    let other = edit(&mut lab, 5, 2, 1);
    assert_eq!(other.hook, "mismatch");
    assert_eq!(other.targets[0].page, "missing");
    let save = edit(&mut lab, 6, 1, 2);
    assert_eq!(save.hook, "valid");
    assert_eq!(save.targets[0].origin, "unknown");
    assert_eq!(save.targets[0].page, "enabled");
    assert_eq!(save.targets[0].source, Some(rid(3)));
    lab.now += 10;
    let expired = edit(&mut lab, 7, 1, 3);
    assert_eq!(expired.targets[0].origin, "expired");
    assert_eq!(expired.targets[0].page, "missing");
}
