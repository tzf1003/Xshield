//! An identifier can be unique only below its parent.
use super::*;

fn origins(input: &BusinessInput) -> Vec<&str> {
    input.targets.iter().map(|t| t.origin.as_str()).collect()
}

fn action(
    lab: &mut Lab,
    id: u128,
    method: &str,
    path: &str,
    page: Option<&PageReport>,
) -> BusinessInput {
    lab.request(id, method, path, "", page)
}

#[test]
fn a_link_below_one_named_parent_does_not_show_the_same_number_below_another() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/lin/billing/issues",
        r#"<a href="/lin/billing/issues/1">First</a>"#,
    );
    for (id, path) in [
        (2, "/lin/ops-notes/issues/1"),
        (3, "/bob/billing/issues/1"),
        (4, "/api/v1/repos/lin/ops-notes/issues/1"),
        (5, "/lin/ops-notes/issues/1/title"),
        // A type read elsewhere in the request does not hide the parents.
        (10, "/lin/ops-notes/issues/1?type=bug"),
    ] {
        let input = action(&mut lab, id, "GET", path, None);
        assert_eq!(origins(&input), ["absent"], "{path}");
    }
    for (id, path) in [
        (6, "/lin/billing/issues/1"),
        (7, "/lin/billing/issues/1/title"),
        (8, "/api/v1/repos/lin/billing/issues/1"),
        (9, "/api/issues/1"),
    ] {
        let input = action(&mut lab, id, "GET", path, None);
        assert_eq!(origins(&input), ["allow"], "{path}");
    }
}

#[test]
fn a_parent_far_above_the_record_still_counts() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/home",
        r#"<html><a href="/t/acme/a/b/c/d/issues/1">First</a></html>"#,
    );
    for (id, path, expected) in [
        (2, "/t/acme/a/b/c/d/issues/1/title", "allow"),
        (3, "/t/other/a/b/c/d/issues/1/title", "absent"),
    ] {
        let input = action(&mut lab, id, "GET", path, None);
        assert_eq!(origins(&input), [expected], "{path}");
    }
}

#[test]
fn a_nested_collection_binds_its_rows_to_the_parent_in_its_path() {
    let mut lab = Lab::new();
    lab.fetch(1, "/api/projects", r#"[{"id":7},{"id":8}]"#);
    lab.fetch(
        2,
        "/api/projects/7/issues",
        r#"[{"id":1,"canEdit":true},{"id":2}]"#,
    );
    let own = action(&mut lab, 3, "PATCH", "/api/projects/7/issues/1", None);
    assert_eq!(origins(&own), ["unknown", "allow"]);
    let other = action(&mut lab, 4, "PATCH", "/api/projects/8/issues/1", None);
    assert_eq!(origins(&other), ["unknown", "absent"]);
    // An endpoint without a parent says nothing about it.
    lab.fetch(5, "/api/mine/orders", r#"[{"id":31}]"#);
    let order = action(&mut lab, 6, "GET", "/api/shop/orders/31", None);
    assert_eq!(origins(&order), ["unknown"]);
}

#[test]
fn permissions_stay_with_the_parent_that_declared_them() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/api/projects/7/issues",
        r#"[{"id":1,"canEdit":true,"canDelete":false}]"#,
    );
    lab.fetch(
        2,
        "/api/projects/8/issues",
        r#"[{"id":1,"canDelete":true}]"#,
    );
    let own = action(&mut lab, 3, "PATCH", "/api/projects/7/issues/1", None);
    assert_eq!(own.targets[1].origin, "allow");
    let other = action(&mut lab, 4, "PATCH", "/api/projects/8/issues/1", None);
    assert_eq!(other.targets[1].origin, "unknown");
    // The later permission neither lifts nor inherits the prohibition.
    let refused = action(&mut lab, 5, "DELETE", "/api/projects/7/issues/1", None);
    assert_eq!(refused.targets[1].origin, "deny");
    assert!(confirmed_denial(&refused));
    let allowed = action(&mut lab, 6, "DELETE", "/api/projects/8/issues/1", None);
    assert_eq!(allowed.targets[1].origin, "allow");
    // A new listing of the same parent can lift its own prohibition.
    lab.fetch(
        7,
        "/api/projects/7/issues",
        r#"[{"id":1,"canDelete":true}]"#,
    );
    let lifted = action(&mut lab, 8, "DELETE", "/api/projects/7/issues/1", None);
    assert_eq!(lifted.targets[1].origin, "allow");
}

#[test]
fn a_page_control_counts_only_below_the_parent_its_page_displayed() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/lin/billing/issues",
        r#"<a href="/lin/billing/issues/1">First</a>"#,
    );
    lab.fetch(
        2,
        "/lin/ops/issues",
        r#"<a href="/lin/ops/issues/1">First</a>"#,
    );
    // The detail page of one parent displays an enabled edit control.
    lab.fetch(
        3,
        "/lin/billing/issues/1",
        r#"<html><h1 data-issue-id="1">First</h1></html>"#,
    );
    let page = report(3, 1, 3, "1", "enabled");
    let own = action(&mut lab, 4, "PATCH", "/lin/billing/issues/1", Some(&page));
    assert_eq!(own.hook, "valid");
    assert_eq!(own.targets[0].page, "enabled");
    let other = action(&mut lab, 5, "PATCH", "/lin/ops/issues/1", None);
    assert_eq!(other.targets[0].origin, "unknown");
    assert_eq!(other.targets[0].page, "missing");
}

#[test]
fn a_page_mixing_parents_shows_each_row_without_sharing_a_permission() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/issues",
        r#"<a href="/lin/billing/issues/1">A</a><a href="/lin/ops/issues/1">B</a>
           <a href="/lin/billing/issues/1/edit">Edit</a>"#,
    );
    // Exactly the linked address is offered. Another address of the same row
    // is known, without the permission that belongs to one of the two.
    for (id, path, origin) in [
        (2, "/lin/billing/issues/1", "allow"),
        (3, "/lin/ops/issues/1", "allow"),
        (6, "/api/v1/repos/lin/billing/issues/1", "unknown"),
        (7, "/api/v1/repos/lin/ops/issues/1", "unknown"),
    ] {
        let view = action(&mut lab, id, "GET", path, None);
        assert_eq!(origins(&view), [origin], "{path}");
        assert!(view.targets[0].source.is_some());
    }
    let edit = action(&mut lab, 4, "PATCH", "/lin/ops/issues/1", None);
    assert_eq!(edit.targets[0].origin, "unknown");
    let hidden = action(&mut lab, 5, "GET", "/lin/secret/issues/1", None);
    assert_eq!(origins(&hidden), ["absent"]);
}

#[test]
fn a_repeated_listing_keeps_a_pending_decision_and_an_old_one_expires() {
    let mut lab = Lab::new();
    let list = |lab: &mut Lab, id, name: &str| {
        lab.fetch(
            id,
            &format!("/lin/{name}/issues"),
            &format!(r#"<a href="/lin/{name}/issues/1">First</a>"#),
        );
    };
    list(&mut lab, 1, "billing");
    list(&mut lab, 2, "ops");
    action(&mut lab, 3, "PATCH", "/lin/billing/issues/1", None);
    lab.now += MINUTE / 2;
    list(&mut lab, 4, "billing");
    assert!(lab.valid(3));
    lab.now += MINUTE / 2 + 1;
    // Another parent's fresh row does not renew this one.
    let old = action(&mut lab, 5, "PATCH", "/lin/ops/issues/1", None);
    assert_eq!(origins(&old), ["expired"]);
}

#[test]
fn forgetting_the_parent_of_a_prohibition_keeps_the_prohibition() {
    let mut lab = Lab::new();
    // One denial for each parent, then a page that offers the first address.
    let mut id = 0;
    for a in 'a'..='c' {
        for b in 'a'..='z' {
            id += 1;
            let page = format!(
                r#"<html><a href="/lin/{a}{b}/issues/1" data-can-delete="false">First</a></html>"#
            );
            lab.fetch(id, &format!("/lin/{a}{b}/issues"), &page);
        }
    }
    let path = "/lin/aa/issues/1/delete";
    let page = format!(r#"<html><button data-url="{path}">x</button></html>"#);
    lab.fetch(90, "/home", &page);
    let input = action(&mut lab, 91, "POST", path, None);
    assert_ne!(origins(&input), ["allow"]);
}
