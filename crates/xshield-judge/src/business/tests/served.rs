//! Links with parameters and forms that the origin wrote into its pages.
use super::*;
use xshield_core::context::business::{PageButton, Shown};

const MEDIA: &str = "application/x-www-form-urlencoded";

fn lab(html: &str) -> Lab {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(1, "/patient/list.do", &format!("<html>{html}</html>"));
    lab
}

/// Whether the page explains the request.
fn led(lab: &mut Lab, id: u128, method: &str, url: &str, body: &str) -> bool {
    let input = lab.send(id, method, url, body, MEDIA, None);
    !input.targets.is_empty()
        && !input.incomplete
        && input.action != "unknown"
        && (input.targets.iter()).all(|t| t.origin == "allow" && t.detail.shown == Shown::SameKind)
}

#[test]
fn a_link_leads_to_exactly_what_its_parameters_say() {
    let page = r#"<a href="/patient/edit.do?id=101&amp;from=list">x</a>
        <a href="delete.do?id=102">x</a><a href="/patient/delete.do?id=103" disabled>x</a>
        <button onclick="location.href='/patient/print.do?id=104'">x</button>
        <a href="/run.do?op=view&id=105">x</a><a href="/run.do?op=delete&id=106">x</a>"#;
    for (url, expected) in [
        ("/patient/edit.do?id=101&from=list", true),
        ("/patient/edit.do?from=list&id=101", true),
        ("/patient/delete.do?id=102", true),
        ("/patient/print.do?id=104", true),
        ("/run.do?op=delete&id=106", true),
        // Another record, another operation or another parameter.
        ("/patient/edit.do?id=102&from=list", false),
        ("/patient/delete.do?id=101", false),
        ("/patient/delete.do?id=103", false),
        ("/patient/delete.do?id=102&id=101", false),
        ("/patient/delete.do?id=102&force=1", false),
        ("/run.do?op=delete&id=105", false),
    ] {
        assert_eq!(led(&mut lab(page), 2, "GET", url, ""), expected, "{url}");
    }
}

#[test]
fn a_form_sends_the_records_that_the_origin_put_there() {
    let row = r#"<form method="post" action="/patient/discharge.do">
        <input type="hidden" name="id" value="101"><input type="hidden" name="op" value="out">
        <input type="hidden" name="token" value=""><input name="note"><button>出院</button></form>
        <form method="post" action="/patient/discharge.do"><input type="hidden" name="id" value="102">
        <input type="hidden" name="op" value="void"><button disabled>作废</button></form>"#;
    for (body, expected) in [
        ("id=101&op=out&token=a7&note=home", true),
        ("id=101&op=out&token=&note=", true),
        ("id=102&op=out&token=&note=", false),
        ("id=101&op=void&token=&note=", false),
        ("id=102&op=void", false),
        ("id=101&op=out&token=", false),
        ("id=101&id=102&op=out&token=&note=", false),
        ("id=101&op=out&token=&note=&bed=9", false),
    ] {
        let mut lab = lab(row);
        let got = led(&mut lab, 2, "POST", "/patient/discharge.do", body);
        assert_eq!(got, expected, "{body}");
    }
    let table = r#"<form method="post" action="/patient/batchDelete.do"><button>删除</button>
        <input type="checkbox" name="ids" value="101"><input type="checkbox" name="ids" value="102">
        <input type="checkbox" name="ids" value="103" disabled></form>
        <form action="/patient/edit.do"><input type="radio" name="id" value="101"><button>修改</button></form>"#;
    for (method, url, body, expected) in [
        ("POST", "/patient/batchDelete.do", "ids=101&ids=102", true),
        ("POST", "/patient/batchDelete.do", "ids=101&ids=103", false),
        ("GET", "/patient/edit.do?id=101", "", true),
        ("GET", "/patient/edit.do?id=102", "", false),
    ] {
        let got = led(&mut lab(table), 2, method, url, body);
        assert_eq!(got, expected, "{url} {body}");
    }
}

#[test]
fn a_control_that_the_page_does_not_have_cannot_send_its_form() {
    let page = r#"<form method="post" action="/patient/list.aspx">
        <input type="hidden" name="__EVENTTARGET" value=""><input type="hidden" name="__EVENTARGUMENT">
        <input type="hidden" name="__VIEWSTATE" value="dDw5"><input type="submit" name="find" value="查询">
        <a href="javascript:__doPostBack(&#39;Grid$ctl02$del&#39;,&#39;&#39;)">删除</a></form>"#;
    for (target, expected) in [("Grid%24ctl02%24del", true), ("Grid%24ctl03%24del", false)] {
        let body = format!("__EVENTTARGET={target}&__EVENTARGUMENT=&__VIEWSTATE=dDw5");
        let input = lab(page).send(2, "POST", "/patient/list.aspx", &body, MEDIA, None);
        assert_eq!(input.action != "unknown", expected, "{target}");
    }
}

#[test]
fn a_script_call_names_the_record_of_its_control() {
    let page = r#"<a href="javascript:del(101)">删除</a><button onclick="edit('102', this)">修改</button>
        <a href="javascript:move(103, 104)">删除</a>"#;
    for (path, expected) in [
        ("/patient/101/delete", true),
        ("/patient/102/edit", true),
        ("/patient/103/delete", false),
        ("/order/101/delete", false),
        ("/patient/101/approve", false),
    ] {
        let input = lab(page).send(2, "POST", path, "", MEDIA, None);
        assert_eq!(input.targets[0].origin == "allow", expected, "{path}");
    }
}

#[test]
fn a_form_or_link_in_a_note_proves_what_its_author_knew() {
    for html in [
        r#"<a href="/patient/delete.do?id=901">x</a>"#,
        r#"<form method="post" action="/patient/delete.do"><input type="hidden" name="id" value="901"><button>x</button></form>"#,
    ] {
        let post = html.starts_with("<form");
        let request = |lab: &mut Lab, id| {
            if post {
                led(lab, id, "POST", "/patient/delete.do", "id=901")
            } else {
                led(lab, id, "GET", "/patient/delete.do?id=901", "")
            }
        };
        assert!(request(&mut lab(html), 2));
        let mut lab = lab("");
        let note = serde_json::json!({ "text": html }).to_string();
        lab.request(2, "POST", "/notes", &note, None);
        for id in [3, 5] {
            lab.fetch(id, "/notes/7", html);
            assert!(!request(&mut lab, id + 1), "{html}");
            lab.store = ContextStore::new();
        }
    }
}

#[test]
fn a_form_whose_button_says_nothing_still_offers_its_record() {
    let form = r#"<section data-event-id="28"><form method="POST" action="/dispatch">
        <input type="hidden" name="noteId" value="28"><input name="summary"><button>Next</button>
        <button>Approve</button></form></section>"#;
    assert!(led(
        &mut lab(form),
        2,
        "POST",
        "/dispatch",
        "noteId=28&summary=concept"
    ));
}

#[test]
fn a_get_that_may_change_something_needs_a_page_that_leads_there() {
    for (url, plain) in [
        ("/patient/discharge.do?id=", false),
        ("/patient.do?act=void&id=", false),
        ("/patient.do?method=discharge&id=", false),
        ("/patient/tf.aspx?pid=", false),
        ("/patients/{}/zuofei", false),
        ("/patient/discharge/{}", false),
        ("/patients/{}?status=out", false),
        ("/patients/{}/history", true),
        ("/patients/{}?tab=notes&page=2", true),
    ] {
        let to = |id: &str| {
            if url.contains("{}") {
                url.replace("{}", id)
            } else {
                format!("{url}{id}")
            }
        };
        let row = |id| format!(r#"<a href="/patients/{id}">{id}</a>"#);
        let page = format!(
            r#"{}{}<a href="{}">x</a>"#,
            row("101"),
            row("103"),
            to("101").replace('&', "&amp;")
        );
        let mut lab = lab(&page);
        let mut known = |id, url: &str, page: Option<&PageReport>| {
            let input = lab.request(id, "GET", url, "", page);
            input.action != "unknown"
        };
        assert!(known(2, &to("101"), None), "{url}");
        if !url.contains('?') {
            assert!(known(6, &format!("{}?", to("101")), None), "{url}");
        }
        assert_eq!(known(3, &to("103"), None), plain, "{url}");
        // The page may read what it wants, but not the console.
        let mut page = report(1, 1, 1, "101", "enabled");
        let word = !url.contains("method=") && !url.contains("act=");
        assert_eq!(known(4, &to("103"), Some(&page)), word, "{url}");
        (page.seq, page.scripted) = (2, true);
        assert_eq!(known(5, &to("103"), Some(&page)), plain, "{url}");
    }
}

#[test]
fn a_link_or_form_without_a_record_is_a_list_or_a_new_one() {
    let page = r#"<a href="/admin/edit.php?type=page">x</a>
        <form method="post" action="/?controller=user&action=check"><input name="login"><button>x</button></form>"#;
    for (method, url, body, action) in [
        ("GET", "/admin/edit.php?type=page", "", "list"),
        ("GET", "/admin/edit.php?type=user", "", "edit"),
        (
            "POST",
            "/?controller=user&action=check",
            "login=ann",
            "create",
        ),
        (
            "POST",
            "/?controller=user&action=drop",
            "login=ann",
            "unknown",
        ),
    ] {
        let input = lab(page).send(2, method, url, body, MEDIA, None);
        assert_eq!(input.action, action, "{url}");
    }
}

#[test]
fn a_page_that_repeats_the_request_offers_nothing() {
    let list = r#"<a href="/patient/delete.do?id=101">x</a><p><a href="/patient/view.do?id=103">y</a></p>"#;
    let delete = "/patient/delete.do?id=103";
    let link = |url: &str| format!(r#"<html><a href="{url}">x</a></html>"#);
    let form = r#"<html><form method="post" action="/patient.do"><input type="hidden" name="act" value="void">
        <input type="hidden" name="id" value="103"><button>x</button></form></html>"#;
    for (first, page, then, body) in [
        ("/page.do?back=delete.do?id=103", link(delete), delete, ""),
        (
            "/page.do?back=%252Fpatient%252Fdelete.do%253Fid%253D103",
            link(delete),
            delete,
            "",
        ),
        (
            "/keep.do?act=void&id=103&x",
            link("/patient.do?act=void&id=103&page=2"),
            "/patient.do?act=void&id=103&page=2",
            "",
        ),
        (
            "/form.do?act=void&id=103",
            form.into(),
            "/patient.do",
            "act=void&id=103",
        ),
    ] {
        let method = if body.is_empty() { "GET" } else { "POST" };
        let mut lab = lab(list);
        lab.send(2, "GET", first, "", MEDIA, None);
        lab.response(2, "/patient/page.do", &page);
        assert!(!led(&mut lab, 3, method, then, body), "{first}");
        // It does not come true when the page is opened again.
        if page.contains(delete) {
            lab.fetch(4, "/patient/other.do", &page);
            assert!(!led(&mut lab, 5, method, then, body), "{first}");
        }
        // The page of a record that the origin led to may offer more.
        lab.send(6, "GET", "/patient/view.do?id=103", "", MEDIA, None);
        lab.response(6, "/patient/view.do", &link("/patient.do?act=close&id=103"));
        assert!(
            led(&mut lab, 7, "GET", "/patient.do?act=close&id=103", ""),
            "{first}"
        );
    }
}

/// The page at `/visit/index`, whose address and API name its records
/// differently, and a click of the edit button in its row 101.
fn edit_in_a_rendered_table(page: &str, method: &str, path: &str) -> BusinessInput {
    let mut lab = Lab {
        site_wide: Some(crate::business::Shared::default()),
        ..Lab::new()
    };
    lab.fetch(1, "/visit/index", &format!("<html>{page}</html>"));
    let mut click = report(1, 1, 1, "101", "enabled");
    click.items[0].clicked = true;
    lab.request(2, method, path, "{}", Some(&click))
}

#[test]
fn a_row_of_a_rendered_table_and_its_controls_are_one_record() {
    let page = r#"<table><tr data-id="101">
        <td><input type="checkbox" name="patientIds" value="101"></td>
        <td><button onclick="edit(101)">编辑</button></td></tr></table>
        <form action="/api/patients"><select name="patientId">
        <option value="101">a</option></select></form>"#;
    let input = edit_in_a_rendered_table(page, "PUT", "/api/patients/101");
    assert!(!input.incomplete, "{input:?}");
    assert_eq!(input.targets.len(), 1, "{input:?}");
    assert_eq!(input.targets[0].origin, "allow", "{input:?}");
}

#[test]
fn rows_that_share_a_number_are_not_merged_and_a_typed_row_keeps_its_boxes() {
    // Two rows with one number: the button outside keeps the page's own kind.
    let two = r#"<table><tr data-patient-id="101"><td>a</td></tr>
        <tr data-order-id="101"><td>b</td></tr></table>
        <button onclick="edit(101)">编辑</button>"#;
    let input = edit_in_a_rendered_table(two, "PUT", "/api/visit/101");
    assert_eq!(input.targets[0].origin, "allow", "{input:?}");
    // The row says what it is: the box still refers to a patient.
    let typed = r#"<table><tr data-order-id="101">
        <td><input type="checkbox" name="patientIds" value="101"></td></tr></table>"#;
    let input = edit_in_a_rendered_table(typed, "GET", "/api/patients/101");
    assert_eq!(input.targets[0].detail.shown, Shown::SameKind, "{input:?}");
}

#[test]
fn classes_and_styles_of_script_buttons_are_read() {
    for (attribute, granted) in [
        (r#"class="btn disabled""#, false),
        (r#"class="l-btn l-btn-disabled""#, false),
        (r#"class="is-disabled""#, false),
        (r#"style="display: none""#, false),
        (r#"style="visibility:hidden !important""#, false),
        (r#"class="disabled-hint-text""#, true),
        (r#"style="display:inline""#, true),
    ] {
        let page = format!(r#"<a {attribute} onclick="edit(101)">编辑</a>"#);
        let mut lab = lab(&page);
        let input = lab.send(2, "POST", "/patient/101/edit", "", MEDIA, None);
        assert_eq!(
            input.targets[0].origin == "allow",
            granted,
            "{attribute}: {input:?}"
        );
    }
}

#[test]
fn a_row_state_applies_to_the_record_that_its_box_names() {
    // The row says it is an order; its box names a patient by the same number.
    let page = r#"<table><tr data-order-id="101">
        <td><input type="checkbox" name="patientIds" value="101"></td></tr></table>"#;
    for (state, expected) in [("disabled", false), ("enabled", true)] {
        let mut lab = Lab {
            site_wide: Some(crate::business::Shared::default()),
            ..Lab::new()
        };
        lab.fetch(1, "/visit/index", &format!("<html>{page}</html>"));
        let mut sent = report(1, 1, 1, "101", state);
        sent.button = Some(PageButton {
            action: "edit".into(),
            state: "enabled".into(),
            untouched: true,
            ..PageButton::default()
        });
        let input = lab.request(2, "PUT", "/api/patients/101", "{}", Some(&sent));
        let backed = input.targets.iter().all(|t| t.page == "enabled");
        assert_eq!(backed, expected, "{state}: {input:?}");
    }
}
