use super::*;
use crate::business::OriginEvidence;
use crate::engine::Observation;

const PATH: &str = "/manual/42/chapter";
const PAGE: &str = r#"<form action="/manual/42/chapter?do=revisions" method="post">
  <div class="no"><input type="hidden" name="stamp" value="sample+fixed">
  <fieldset><ul>
    <li><div><input type="checkbox" name="rev2[]" value="91">
      <a href="/manual/42/chapter?rev=91&amp;do=diff"><img alt="diff"></a>
      <a href="/manual/42/chapter?rev=91">Chapter</a>
      <span class="user"><bdi><a href="/authors/demo">Editor</a></bdi></span></div></li>
    <li><input type="checkbox" name="rev2[]" value="02">
      <img alt=""><a href="/manual/42/chapter">Chapter</a></li>
    <li><a href="/manual/42/chapter?rev=rB">Chapter</a>
      <input type="checkbox" name="rev2[]" value="rB"></li>
  </ul></fieldset>
  <button type="submit" name="do[diff]" value="1">比较版本</button></div>
</form>"#;
const POST: &str = "stamp=sample%2Bfixed&rev2%5B%5D=91&rev2%5B%5D=rB&do%5Bdiff%5D=1";

fn fixture() -> (ContextKey, SiteSpec) {
    let site = SiteSpec::from_json(
        r#"{"name":"demo","hosts":["demo.test"],"origin":"http://demo.test",
        "session":{"cookie":"SID"},"entries":["GET /"],
        "business_ai":{"evidence_ttl_minutes":1}}"#,
    )
    .unwrap();
    (ContextKey::new(vec![3; 32]), site)
}

fn menu(key: &ContextKey, site: &SiteSpec, html: &str) -> Option<Box<Menu>> {
    let obs = Observation {
        request_id: &crate::context::request_text(9).unwrap(),
        credential: None,
        location: None,
        issued_credential: None,
        client: "",
        method: "GET",
        path: PATH,
        status: 200,
        route: None,
        content_type: Some("text/html"),
        body: html.as_bytes(),
        unread: None,
        would_block: false,
        now_ms: 1000,
        sent: &[],
        typed: &[],
        echo: &[],
        skip_learning: false,
        password: false,
        delivery: crate::engine::Delivery::Answer,
    };
    OriginEvidence::extract(key, site, &obs).navigation.menu
}

fn request(body: &str) -> RequestFacts<'_> {
    RequestFacts {
        request_id: "",
        method: "POST",
        path: PATH,
        query: Some("do=revisions"),
        content_type: Some(forms::MEDIA),
        body: body.as_bytes(),
        credential: None,
        client: "",
        now_ms: 1001,
        route: None,
        request_headers: &[],
        headers: &[],
        method_overrides: &[],
        body_over_limit: false,
    }
}

#[test]
fn current_is_the_unique_document_link_even_when_unselected() {
    let (key, site) = fixture();
    let page = format!(
        r#"<form><input name="q"></form>{PAGE}
        <form method="post" action="/settings"><button>Update</button></form>"#
    );
    let menu = menu(&key, &site, &page).unwrap();
    assert_eq!(menu.query, key.mac("business.query", b"do=revisions"));
    let post = submission(&key, &site, &request(POST)).unwrap();
    assert_eq!(
        menu.selected(&post),
        Some(Selection {
            options: 3,
            current: 1,
            selected: [0, 2]
        })
    );
    assert!(!format!("{menu:?}").contains("sample"));
}

#[test]
fn a_separate_search_form_can_own_its_external_submitter() {
    let (key, site) = fixture();
    let search = r#"<form id="search" action="/find" method="get"><input name="q"></form>"#;
    let button = r#"<button form="search">Find</button>"#;
    let preferences =
        r#"<form action="/settings" method="post"><button formmethod="post">Save</button></form>"#;
    let page = PAGE.replace("<form ", r#"<form id="compare" "#);
    for other in [format!("{search}{button}"), preferences.into()] {
        for html in [format!("{page}{other}"), format!("{other}{page}")] {
            assert!(menu(&key, &site, &html).is_some());
        }
    }
    for other in [
        format!("{search}{search}{button}"),
        format!("{search}{}", button.replace("search", "compare")),
        format!("{search}{}", button.replace("search", "missing")),
        format!(
            "{search}{}",
            button.replace("form=", r#"formaction="?do=revisions" form="#)
        ),
        format!(
            "{}{}",
            search.replace("search", "compare"),
            button.replace("search", "compare")
        ),
        preferences.replace("/settings", "/manual/42/chapter?do=revisions"),
    ] {
        assert!(menu(&key, &site, &format!("{other}{page}")).is_none());
    }
}

#[test]
fn icon_and_row_markers_must_agree_with_the_document_links() {
    let (key, site) = fixture();
    let html = PAGE
        .replace("stamp", "sectok")
        .replace("&amp;do=diff", "&do=diff")
        .replace("<li><div>", r#"<li aria-current="false"><div>"#)
        .replace(r#"value="02""#, r#"value="02" aria-current="true""#);
    let body = POST.replace("stamp", "sectok").replace("=91", "=02");
    let post = submission(&key, &site, &request(&body)).unwrap();
    let actual = menu(&key, &site, &html).unwrap().selected(&post).unwrap();
    assert_eq!((actual.current, actual.selected), (1, [1, 2]));
    let changed = html.replace("aria-current=\"false\"", "aria-current=\"true\"");
    assert!(menu(&key, &site, &changed).is_none());
}

#[test]
fn flat_group_and_early_button_preserve_the_full_control_order() {
    let (key, site) = fixture();
    let page = r#"<form action="/manual/42/chapter?view=history" method="POST">
        <input type="submit" name="action" value="Compare">
        <input type="hidden" name="stamp" value="two words">
        <ol><li><input type="checkbox" name="pick" value="A"><a href="/manual/42/chapter?rev=A">A</a></li>
        <li><input type="checkbox" name="pick" value="B"><a href="/manual/42/chapter">B</a></li></ol></form>"#;
    let menu = menu(&key, &site, page).unwrap();
    let pick = |body| {
        let mut req = request(body);
        req.query = Some("view=history");
        menu.selected(&submission(&key, &site, &req)?)
    };
    assert_eq!(
        pick("action=Compare&stamp=two+words&pick=A&pick=B"),
        Some(Selection {
            options: 2,
            current: 1,
            selected: [0, 1]
        })
    );
    assert!(pick("stamp=two+words&pick=A&pick=B&action=Compare").is_none());
}

#[test]
fn ambiguous_rows_and_incomplete_forms_do_not_identify_a_pair() {
    let (key, site) = fixture();
    for (from, to) in [
        ("?rev=rB", ""),
        ("chapter\">Chapter", "chapter?rev=02\">Chapter"),
        ("?rev=rB", "?rev=rb"),
        ("?rev=91&amp;do=diff", "?rev=02&amp;do=diff"),
        ("<a href=\"/manual/42/chapter?rev=91\">Chapter</a>", ""),
        ("chapter?rev=91\"", "sibling?rev=91\""),
        ("?rev=rB", "?rev=rB&amp;page=2"),
        ("value=\"02\"", "value=\"91\""),
        (
            "name=\"rev2[]\" value=\"02\"",
            "name=\"other\" value=\"02\"",
        ),
        ("<fieldset>", "<fieldset disabled>"),
        ("<ul>", "<ul hidden>"),
        ("type=\"checkbox\"", "type=\"checkbox\" checked"),
        (
            "type=\"checkbox\"",
            "type=\"checkbox\" aria-checked=\"true\"",
        ),
        ("type=\"checkbox\"", "type=\"image\""),
        ("name=\"stamp\"", "name=\"_charset_\""),
        ("name=\"stamp\"", "name=\"SID\""),
        ("name=\"do[diff]\"", "name=\"do[save]\""),
        (
            "name=\"do[diff]\"",
            "name=\"do[diff]\" data-action=\"save\"",
        ),
        (
            "name=\"do[diff]\" value=\"1\"",
            "name=\"save\" value=\"Compare\"",
        ),
        ("type=\"submit\"", "type=\"submit\" formaction=\"/other\""),
        ("sample+fixed", ""),
        ("do=revisions", "do=revisions&amp;page=2"),
        ("method=\"post\"", "method=\"get\""),
        ("</ul>", "</ul><a href=\"/manual/42/chapter\">Other</a>"),
        ("</form>", "<select name=\"extra\"></select></form>"),
        ("</form>", ""),
    ] {
        let changed = PAGE.replacen(from, to, 1);
        assert_ne!(changed, PAGE);
        assert!(menu(&key, &site, &changed).is_none(), "{from}");
    }
    assert!(menu(&key, &site, &PAGE.repeat(2)).is_none());
    let duplicate = PAGE.replace("do=revisions", "do=revisions#list");
    assert!(menu(&key, &site, &format!("{PAGE}{duplicate}")).is_none());
    assert!(menu(&key, &site, &format!("{PAGE}<input form=\"extra\">")).is_none());
    let other = r#"<form action="/archive" method="post">
        <button formaction="/manual/42/chapter?do=revisions">Go</button></form>"#;
    assert!(menu(&key, &site, &format!("{other}{PAGE}")).is_none());
}

#[test]
fn only_two_distinct_issued_values_match_in_order() {
    let (key, site) = fixture();
    let menu = menu(&key, &site, PAGE).unwrap();
    for body in [
        POST.replace("=91", "=rB").replace("=rB&do", "=91&do"),
        POST.replace("=91", "=02").replace("=rB", "=2"),
        POST.replace("=91", "=rB"),
        POST.replace("=rB", "=rb"),
        POST.replace("=rB", "=%2572B"),
        POST.replace("rev2%5B%5D", "rev2"),
        POST.replace("sample%2Bfixed", "sample+fixed"),
        POST.replace("=1", "=0"),
        POST.replace("&rev2%5B%5D=91", ""),
        POST.replace("&do%5Bdiff%5D=1", ""),
        format!("{POST}&extra="),
    ] {
        assert!(
            submission(&key, &site, &request(&body))
                .and_then(|s| menu.selected(&s))
                .is_none()
        );
    }
}

#[test]
fn malformed_or_truncated_wire_data_cannot_supply_a_submission() {
    let (key, site) = fixture();
    for val in ["%", "%0", "%xx", "%FF", "%00", "%EF%BF%BD", "a=b"] {
        let body = POST.replace("sample%2Bfixed", val);
        assert!(submission(&key, &site, &request(&body)).is_none());
    }
    for name in ["a%5B", "a%5Bb%5D%5Bc%5D", "a%5B%5Db", "_method", "SID"] {
        let body = POST.replace("stamp", name);
        assert!(submission(&key, &site, &request(&body)).is_none());
    }
    let mut req = request(POST);
    req.body_over_limit = true;
    assert!(submission(&key, &site, &req).is_none());
    let header = ("content-type".to_owned(), forms::MEDIA.to_owned());
    let duplicate = [header.clone(), header];
    req = request(POST);
    req.headers = &duplicate;
    assert!(submission(&key, &site, &req).is_none());
    let mut padded = POST.replace("sample", &"x".repeat(64 * 1024 - POST.len() + 6));
    assert!(submission(&key, &site, &request(&padded)).is_some());
    padded.push('x');
    assert!(submission(&key, &site, &request(&padded)).is_none());
}

#[test]
fn control_budget_includes_both_fixed_controls() {
    use std::fmt::Write;
    let (key, site) = fixture();
    let mut more = String::new();
    for index in 3..=30 {
        write!(more, r#"<li><input type="checkbox" name="rev2[]" value="r{index}"><a href="{PATH}?rev=r{index}">Chapter</a></li>"#).unwrap();
        if index >= 29 {
            let page = PAGE.replace("</ul>", &format!("{more}</ul>"));
            let post = submission(&key, &site, &request(POST)).unwrap();
            let got = menu(&key, &site, &page).and_then(|m| m.selected(&post));
            assert_eq!(got.map(|s| s.options), (index == 29).then_some(30));
        }
    }
}
