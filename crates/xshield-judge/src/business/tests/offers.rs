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
        ("application/pdf", false),
        ("text/csv", true),
    ] {
        let mut lab = Lab::new();
        lab.fetch(1, "/orders", r#"[{"id":7}]"#);
        lab.request(2, "GET", "/assets/file", "", None);
        let obs = Observation {
            request_id: &rid(2),
            credential: None,
            location: None,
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
            delivery: crate::engine::Delivery::Answer,
        };
        OriginEvidence::extract(&lab.key, &lab.site, &obs).publish(lab.session());
        let input = lab.request(3, "GET", "/orders/8", "", None);
        assert_eq!((input.reading.gap, input.incomplete), (gap, gap), "{media}");
        assert_eq!(origin(&input), "absent");
    }
}

#[test]
fn a_redirect_of_the_origin_leads_to_its_page() {
    let page = Some("/lin/ops/issues/5");
    for (id, sent, location, expected) in [
        (2, "/new", Some("/lin/ops/issues/5?tab=1"), "allow"),
        (
            3,
            "/new",
            Some("https://LOCAL.test:8443/lin/ops/issues/5"),
            "allow",
        ),
        (
            4,
            "/new",
            Some("https://other.test/lin/ops/issues/5"),
            "absent",
        ),
        (5, "/new?next=/lin/ops/issues/5", page, "absent"),
        (10, "/lin/ops/issues/new", Some("5?tab=1"), "allow"),
        (11, "/lin/ops/other/new", Some("5"), "absent"),
        (6, "/new?issue_id=5", page, "absent"),
        (7, "/new", None, "absent"),
        (8, "/open/5", page, "absent"),
    ] {
        let mut lab = Lab::new();
        lab.fetch(1, "/orders", r#"[{"id":7}]"#);
        lab.request(id, "GET", sent, "", None);
        let obs = Observation {
            request_id: &rid(id),
            credential: None,
            issued_credential: None,
            location,
            client: "",
            method: "GET",
            path: sent.split('?').next().unwrap(),
            status: 303,
            route: None,
            content_type: None,
            body: b"",
            unread: None,
            would_block: false,
            now_ms: lab.now,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: crate::engine::Delivery::Answer,
        };
        OriginEvidence::extract(&lab.key, &lab.site, &obs).publish(lab.session());
        let input = lab.request(20, "GET", "/lin/ops/issues/5", "", None);
        assert_eq!(origin(&input), expected, "{sent} {location:?}");
        assert!(!input.reading.gap);
    }
}

#[test]
fn a_link_that_the_login_wrote_itself_proves_nothing() {
    let page = |link: &str| format!("<html><p>{link}</p></html>");
    let long = format!("/patients/999?x={}", "a".repeat(1100));
    let many = (0..64).fold(String::new(), |s, i| format!("{s} /p/{i}")) + " /patients/999";
    let link = r#"<a href="/patients/999">x</a>"#;
    for (text, link) in [
        ("see /patients/999", link),
        ("LINK:/patients/999:END", link),
        ("[x](/patients/999)", link),
        (many.as_str(), link),
        (long.as_str(), link),
        ("[x][1]\n\n[1]: 999", r#"<a href="999">x</a>"#),
        ("[x][1]\n[1]:\t<999> 't'", r#"<a href="999">x</a>"#),
        ("[1]: 999 \"t\"\n[x][1]", r#"<a href="999">x</a>"#),
        ("[[999 ]] or [[ 999 | x]]", r#"<a href="999">x</a>"#),
        (r#"<a href="https://local.test/patients/999">x</a>"#, link),
        // An address may be spelled in other ways, or shortened.
        ("[x](&#47;patients&#x2F;999)", link),
        ("[x](/patients/%39%39%39)", link),
        ("[x](/a/../patients/./999)", link),
        ("[x](999)", r#"<a href="999">x</a>"#),
        ("<a href = '999'>", r#"<a href="999">x</a>"#),
        ("[x](&#47patients&#47;999)", link),
        ("<a href='/patients/9&#9;9\n9'>", link),
        ("[x](./999)", link),
        ("[[../patients/999]]", r#"<a href="./999">x</a>"#),
        (
            "[x](/patients/999?action=delete)",
            r#"<a href="/patients/999?action=delete">x</a>"#,
        ),
        (
            "<a href='/patient?id=999'>",
            r#"<a href="/patient?id=999">x</a>"#,
        ),
        ("", r#"<a rel="noopener UGC" href="/patients/999">x</a>"#),
    ] {
        for own in [false, true] {
            let mut lab = Lab::new();
            lab.fetch(1, "/patients", r#"[{"id":101}]"#);
            if own {
                let body = serde_json::json!({ "text": text }).to_string();
                lab.request(2, "POST", "/api/comments", &body, None);
            }
            lab.fetch(3, "/patients/list", &page(link));
            let input = lab.request(4, "GET", "/patients/999", "", None);
            let shown = !own && !link.contains("UGC");
            if link.contains("?id") {
                assert_eq!(origin(&input) != "absent", shown, "{text} {own}");
            } else {
                assert_eq!(origin(&input) == "allow", shown, "{text} {own}");
            }
        }
    }
    // Neither can a login add an operation to a record it may see.
    let mut lab = Lab::new();
    lab.fetch(1, "/patients", r#"<a href="/patients/101">First</a>"#);
    let body = r#"{"text":"/patients/101/delete and /patients/101"}"#;
    lab.request(2, "POST", "/api/comments", body, None);
    let links = r#"<a href="/patients/101">a</a><a href="/patients/101/delete">b</a>"#;
    lab.fetch(3, "/comments", &page(links));
    let view = lab.request(4, "GET", "/patients/101", "", None);
    assert_eq!(origin(&view), "allow");
    let delete = lab.request(5, "DELETE", "/patients/101", "", None);
    assert_eq!(origin(&delete), "unknown");
}

#[test]
fn a_control_that_the_login_wrote_itself_offers_no_operation() {
    for control in [
        r#"<a data-url="/patients/999/delete">x</a>"#,
        r#"<form method="post" action="/patients/999/delete"><button>x</button></form>"#,
    ] {
        for own in [false, true] {
            let mut lab = Lab::new();
            lab.fetch(1, "/patients", r#"[{"id":101}]"#);
            if own {
                let body = serde_json::json!({ "text": control }).to_string();
                lab.request(2, "POST", "/api/comments", &body, None);
            }
            lab.fetch(3, "/comments", &format!("<html><p>{control}</p></html>"));
            let input = lab.request(4, "POST", "/patients/999/delete", "", None);
            assert_eq!(origin(&input) == "allow", !own, "{control} {own}");
        }
    }
    // A page that only repeats what the request asked for.
    let mut lab = Lab::new();
    lab.fetch(1, "/patients", r#"[{"id":101}]"#);
    lab.fetch(
        2,
        "/patients/go?next=./999",
        r#"<html><a href="./999">x</a></html>"#,
    );
    let input = lab.request(3, "GET", "/patients/999", "", None);
    assert_eq!(origin(&input), "absent");
}

#[test]
fn a_batch_in_the_path_belongs_to_the_parent_that_the_path_names() {
    let mut lab = Lab::new();
    let list = r#"<html><a href="/lin/billing/issues/1">a</a><a href="/lin/billing/issues/2">b</a></html>"#;
    lab.fetch(1, "/lin/billing/issues", list);
    for (path, shown) in [
        ("/lin/billing/issues/1,2", true),
        ("/lin/ops-notes/issues/1,2", false),
        ("/lin/ops-notes/issues/1,1", false),
    ] {
        let input = lab.request(2, "GET", path, "", None);
        assert!(!input.targets.is_empty());
        let seen = input.targets.iter().all(|t| t.origin == "allow");
        assert_eq!(seen, shown, "{path}");
    }
}

#[test]
fn a_fraction_or_a_date_is_no_link_to_a_record() {
    let mut lab = Lab::new();
    let body = r#"{"text":"3/5, 4/5 分, 第 1/5 页, see /5, 日期 2026/12/31","score":"3/5"}"#;
    lab.request(1, "POST", "/api/notes", body, None);
    // Neither is a remark, a link to another site, or a long one elsewhere.
    let long = "a".repeat(1100);
    for (id, text) in [
        (11, "[ERROR]: 5 retries, [[5,6]], link: 5".to_owned()),
        (12, format!("https://maps.example/place?data={long}")),
        (13, format!("/search?data={long}")),
        (14, "https://maps.example/patients/5".to_owned()),
    ] {
        let body = serde_json::json!({ "text": text }).to_string();
        lab.request(id, "POST", "/api/notes", &body, None);
    }
    lab.fetch(
        2,
        "/home",
        r#"<html><a href="/patients/5">a</a><a href="/orders/12/31">b</a></html>"#,
    );
    for path in ["/patients/5", "/orders/12/31"] {
        let input = lab.request(3, "GET", path, "", None);
        assert_eq!(origin(&input), "allow", "{path}");
    }
}

#[test]
fn a_large_body_of_unfinished_links_is_read_in_linear_time() {
    let started = std::time::Instant::now();
    for text in ["href=", "](", "link:/1?", "&#47", "/%39"] {
        let mut lab = Lab::new();
        let body = text.repeat(1024 * 1024 / text.len());
        lab.send(1, "POST", "/api/notes", &body, "text/plain", None);
    }
    // It took minutes when each link was read to the end of the body.
    assert!(started.elapsed().as_secs() < 60);
}

#[test]
fn a_parameter_does_not_turn_an_offered_address_into_another_operation() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/patients",
        r#"<html><a href="/patients/101">a</a><form action="/patients/102">
        <input type="hidden" name="action" value="view"><button>Open</button></form></html>"#,
    );
    for path in ["/patients/101?action=delete", "/patients/102?action=delete"] {
        let input = lab.request(2, "GET", path, "", None);
        assert_eq!(input.action, "delete");
        assert_ne!(origin(&input), "allow", "{path}");
    }
}

#[test]
fn a_contributed_link_offers_nothing_whatever_surrounds_it() {
    for (link, path) in [
        (
            r#"<a rel="ugc" data-url="/patients/999/delete">x</a>"#,
            "/patients/999/delete",
        ),
        (
            r#"<div data-patient-id="999"><a rel="nofollow" href="/patients/999/delete">x</a></div>"#,
            "/patients/999/delete",
        ),
    ] {
        for (html, shown) in [
            (link.to_owned(), false),
            (link.replace("nofollow", "x").replace("ugc", "x"), true),
        ] {
            let mut lab = Lab::new();
            lab.fetch(1, "/patients", &format!("<html>{html}</html>"));
            let input = lab.request(2, "POST", path, "", None);
            assert_eq!(origin(&input) == "allow", shown, "{html}");
        }
    }
}

#[test]
fn only_a_form_that_sends_a_request_offers_its_address() {
    for (form, button, shown) in [
        ("get", "", true),
        ("dialog", "", false),
        ("get", " formmethod=\"dialog\"", false),
    ] {
        let mut lab = Lab::new();
        let page = format!(
            r#"<html><form method="{form}" action="/patients/999"><button{button}>x</button></form></html>"#
        );
        lab.fetch(1, "/patients", &page);
        let input = lab.request(2, "GET", "/patients/999", "", None);
        assert_eq!(origin(&input) == "allow", shown, "{form}{button}");
    }
}

#[test]
fn only_the_exact_spelling_of_an_offered_address_counts() {
    let mut lab = Lab::new();
    lab.fetch(1, "/new", r#"{"redirect":"/bob/ops/issues/9/title/"}"#);
    for (id, path, shown) in [
        (2, "/bob/ops/issues/9/title/", true),
        (3, "/bob/ops/issues/9/title", false),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(origin(&input) == "allow", shown, "{path}");
    }
}

#[test]
fn a_redirect_counts_only_for_the_host_the_browser_opens() {
    for (host, shown) in [
        ("local.test", true),
        ("local.test:8443", true),
        ("local.test:pw@evil.test", false),
        ("local.test@evil.test", false),
        ("evil.test", false),
    ] {
        let mut lab = Lab::new();
        let reply = format!(r#"{{"redirect":"https://{host}/patients/999"}}"#);
        lab.fetch(1, "/new", &reply);
        let input = lab.request(2, "GET", "/patients/999", "", None);
        assert_eq!(origin(&input) == "allow", shown, "{host}");
    }
}

#[test]
fn a_stored_document_needs_the_address_or_the_name_the_origin_gave() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/api/records",
        r#"[{"id":7,"url":"/uploads/张三.pdf","report":"http://local.test/files/8f2c.docx?sign=x",
            "attachment":"李四.xlsx","path":"2024/scan.pdf"}]"#,
    );
    for (id, path, shown) in [
        (2, "/uploads/%E5%BC%A0%E4%B8%89.pdf", true),
        (3, "/files/8f2c.docx", true),
        (4, "/download/%E6%9D%8E%E5%9B%9B.xlsx", true),
        (5, "/files/2024/scan.pdf", true),
        (6, "/uploads/%E7%8E%8B%E4%BA%94.pdf", false),
        (7, "/uploads/wangwu.PDF", false),
        (8, "/other/%E5%BC%A0%E4%B8%89.pdf", false),
    ] {
        let input = lab.request(id, "GET", path, "", None);
        assert_eq!(origin(&input) == "allow", shown, "{path}");
    }
}

#[test]
fn a_login_cannot_name_a_stored_document_itself() {
    for (body, reply) in [
        (r#"{"note":"wangwu.pdf"}"#, r#"[{"note":"wangwu.pdf"}]"#),
        (
            r#"{"note":"see /uploads/wangwu.pdf"}"#,
            r#"[{"note":"/uploads/wangwu.pdf"}]"#,
        ),
        (
            r#"{"note":"uploads/wangwu.pdf"}"#,
            r#"[{"note":"uploads/wangwu.pdf"}]"#,
        ),
    ] {
        let mut lab = Lab::new();
        lab.request(1, "POST", "/api/notes", body, None);
        lab.fetch(2, "/api/notes", reply);
        let input = lab.request(3, "GET", "/uploads/wangwu.pdf", "", None);
        assert_eq!(origin(&input), "absent", "{body}");
    }
    // The origin repeats the name of a file that this login uploaded.
    let mut lab = Lab::new();
    let upload = "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"mine.pdf\"\r\n\r\nx\r\n--b--";
    lab.send(
        1,
        "POST",
        "/api/upload",
        upload,
        "multipart/form-data; boundary=b",
        None,
    );
    lab.fetch(2, "/api/files", r#"[{"id":3,"name":"mine.pdf"}]"#);
    let input = lab.request(3, "GET", "/uploads/mine.pdf", "", None);
    assert_eq!(origin(&input), "allow");
}
