//! An address counts when a page of this session offered exactly it.
use super::*;

const FORM: &str = "application/x-www-form-urlencoded";
const ISSUE: &str = r#"<html><h1>First</h1>
    <button data-update-url="/lin/ops/issues/1/title">Save</button>
    <form method="post" action="/lin/ops/issues/1/comments">
      <input type="hidden" name="_csrf" value="x"><textarea name="content"></textarea>
      <button>Comment</button></form>
    <form method="post" action="/lin/ops/issues/1/lock"><button disabled>Lock</button></form>
    <a href="/lin/ops-notes/issues">Notes</a></html>"#;

fn issue() -> Lab {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/lin/ops/issues",
        r#"<a href="/lin/ops/issues/1">First</a>"#,
    );
    lab.fetch(2, "/lin/ops/issues/1", ISSUE);
    lab
}

fn post(lab: &mut Lab, id: u128, path: &str, body: &str) -> BusinessInput {
    lab.send(id, "POST", path, body, FORM, None)
}

fn origin(input: &BusinessInput) -> &str {
    &input.targets[0].origin
}

#[test]
fn a_form_or_button_explains_an_operation_the_gateway_cannot_name() {
    let mut lab = issue();
    for (id, word, body) in [(3, "title", "title=New"), (4, "comments", "content=Hi")] {
        let path = format!("/lin/ops/issues/1/{word}");
        let input = post(&mut lab, id, &path, body);
        assert_eq!(input.action, "declared");
        assert_eq!(input.declared_operation.as_deref(), Some(word));
        assert_eq!(origin(&input), "allow");
        assert!(!input.incomplete);
        assert!(lab.valid(id));
    }
    for (id, path, body) in [
        (5, "/lin/ops/issues/1/lock", ""),
        (6, "/lin/ops/issues/1/pin", ""),
        (7, "/lin/ops/issues/2/title", "title=New"),
        (8, "/bob/ops/issues/1/title", "title=New"),
        (9, "/lin/ops/issues/1/comments", "content=Hi&author=9"),
        (
            10,
            "/lin/ops/issues/1/comments",
            "content=Hi&action=resolve",
        ),
    ] {
        let input = post(&mut lab, id, path, body);
        assert_eq!(input.action, "unknown", "{path} {body}");
        assert_ne!(origin(&input), "allow", "{path} {body}");
    }
    // The page offers a submission there, not another method.
    let other = lab.request(11, "DELETE", "/lin/ops/issues/1/title", "", None);
    assert_ne!(origin(&other), "allow");
}

#[test]
fn a_linked_list_is_shown_and_a_typed_one_is_not() {
    let mut lab = issue();
    let linked = lab.request(3, "GET", "/lin/ops-notes/issues", "", None);
    assert_eq!(origin(&linked), "allow");
    for (id, path) in [(4, "/bob/ops-notes/issues"), (5, "/admin/users")] {
        let typed = lab.request(id, "GET", path, "", None);
        assert_eq!(origin(&typed), "absent", "{path}");
    }
}

#[test]
fn a_prohibition_outweighs_an_offered_address() {
    let mut lab = issue();
    lab.fetch(3, "/api/issues", r#"[{"id":1,"canEdit":false}]"#);
    let input = post(&mut lab, 4, "/lin/ops/issues/1/title", "title=New");
    assert_ne!(origin(&input), "allow");
}

#[test]
fn an_offer_ends_with_the_page_that_made_it() {
    let mut lab = issue();
    let path = "/lin/ops/issues/1/title";
    post(&mut lab, 3, path, "title=New");
    lab.fetch(4, "/lin/ops/issues/1", ISSUE);
    assert!(lab.valid(3));
    lab.fetch(5, "/lin/ops/issues/1", "<html><h1>First</h1></html>");
    assert!(!lab.valid(3));
    assert_eq!(post(&mut lab, 6, path, "title=New").action, "unknown");
    let mut lab = issue();
    lab.now += MINUTE;
    assert_ne!(origin(&post(&mut lab, 3, path, "title=New")), "allow");
}

#[test]
fn an_address_from_the_request_itself_proves_nothing() {
    for (query, page) in [
        (
            "next=/bob/hr/issues/9",
            r#"<a href="/bob/hr/issues/9">Back</a>"#,
        ),
        (
            "next=http://local.test/bob/hr/issues/9%23top",
            r#"{"redirect":"/bob/hr/issues/9"}"#,
        ),
        ("issue_id=9", r#"<a href="/bob/hr/issues/9/edit">Edit</a>"#),
    ] {
        let mut lab = Lab::new();
        lab.fetch(1, &format!("/go?{query}"), page);
        for (id, path) in [(2, "/bob/hr/issues/9"), (3, "/bob/hr/issues/9/edit")] {
            let input = lab.request(id, "GET", path, "", None);
            assert_eq!(origin(&input), "absent", "{query} {path}");
        }
    }
    let mut lab = Lab::new();
    lab.fetch(1, "/new", r#"{"redirect":"/lin/ops/issues/5#top"}"#);
    let input = lab.request(2, "GET", "/lin/ops/issues/5", "", None);
    assert_eq!(origin(&input), "allow");
}

#[test]
fn page_resources_leave_no_gap_in_the_evidence() {
    for (media, gap) in [
        ("text/css; charset=utf-8", false),
        ("image/png", false),
        ("text/csv", true),
    ] {
        let mut lab = Lab::new();
        lab.fetch(1, "/orders", r#"[{"id":7}]"#);
        lab.request(2, "GET", "/assets/file", "", None);
        let obs = Observation {
            request_id: &rid(2),
            credential: None,
            issued_credential: None,
            client: "",
            method: "GET",
            path: "/assets/file",
            status: 200,
            route: None,
            content_type: Some(media),
            body: b"x",
            unread: None,
            would_block: false,
            now_ms: lab.now,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
        };
        OriginEvidence::extract(&lab.key, &lab.site, &obs).publish(lab.session());
        let input = lab.request(3, "GET", "/orders/8", "", None);
        assert_eq!((input.gap, input.incomplete), (gap, gap), "{media}");
        assert_eq!(origin(&input), "absent");
    }
}
