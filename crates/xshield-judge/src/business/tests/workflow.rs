use super::*;
use xshield_core::context::business::SelectedState;

const EDIT: &str = "/articles/28/edit";
const MEDIA: &str = "application/x-www-form-urlencoded";
const LIST: &str = r#"<a href="/articles/28/edit">Edit</a><a href="/articles/29/edit">Edit</a>"#;
const PAGE: &str = r#"<form method="post" action="/articles/28/edit">
  <input type="hidden" name="csrf_token" value="sample-form-00001">
  <div><input type="text" name="headline[0][value]"></div>
  <details open id="revision-panel"><textarea name="notes[0][value]"></textarea></details>
  <input type="hidden" name="view__active_tab" value="">
  <input type="checkbox" name="revision" value="1" disabled>
  <select name="editorial[0][state]">
    <option value="draft" selected>Draft</option>
    <option value="review">In review</option>
  </select>
  <input type="submit" name="op" value="Save">
  <input type="submit" name="op" value="Preview">
</form>"#;
const POST: &str = "headline%5B0%5D%5Bvalue%5D=Local+notice&csrf_token=sample-form-00001&notes%5B0%5D%5Bvalue%5D=&editorial%5B0%5D%5Bstate%5D=review&view__active_tab=revision-panel&op=Save";

fn editor(page: &str) -> Lab {
    let mut lab = Lab::new();
    lab.fetch(1, "/articles", LIST);
    lab.fetch(2, EDIT, page);
    lab
}

fn select(lab: &mut Lab, id: u128, body: &str) -> BusinessInput {
    lab.send(id, "POST", EDIT, body, MEDIA, None)
}

#[test]
fn native_status_is_the_exact_enabled_choice_on_the_issued_editor() {
    let mut lab = editor(PAGE);
    for (id, selected) in [(3, SelectedState::Review), (4, SelectedState::Draft)] {
        let input = select(
            &mut lab,
            id,
            &POST.replace("=review", &format!("={}", selected.name())),
        );
        assert_eq!(input.selected_state, Some(selected));
        assert!(!input.incomplete);
        assert_eq!(input.action, "edit");
        assert_eq!(input.hook, "missing");
        assert_eq!(input.targets.len(), 1);
        let row = &input.targets[0];
        assert_eq!(row.source, Some(rid(2)));
        assert_eq!(row.origin, "allow");
        assert_eq!(row.page, "missing");
        assert_eq!(
            input.fields,
            [
                "headline[0][value]",
                "notes[0][value]",
                "editorial[0][state]"
            ]
        );
        let encoded = serde_json::to_string(&input).unwrap();
        for private in [
            "Local",
            "notice",
            "csrf",
            "sample-form",
            "revision-panel",
            "Save",
        ] {
            assert!(!encoded.contains(private));
        }
        assert!(lab.valid(id));
    }
}

#[test]
fn a_button_or_page_alone_does_not_determine_the_status() {
    let mut lab = editor(PAGE);
    for (n, body) in [
        POST.replace("=Save", "=Preview"),
        POST.replace("=review", "=published"),
        POST.replace("=review", "=unknown"),
        POST.replace("%5B0%5D", "%5B1%5D"),
        POST.replace("notes%5B0%5D%5Bvalue%5D=&", ""),
        POST.replace("revision-panel", "other-panel"),
        POST.replace("00001", "00002"),
        POST.replace("op=Save", "op=Save&op=Preview"),
        format!("{POST}&owner_id=29"),
        format!("{POST}&revision=1"),
    ]
    .iter()
    .enumerate()
    {
        let input = select(&mut lab, n as u128 + 4, body);
        assert!(input.incomplete, "{n}");
        assert!(input.selected_state.is_none(), "{n}");
    }
    assert!(
        lab.send(30, "POST", "/articles/29/edit", POST, MEDIA, None)
            .selected_state
            .is_none()
    );
    assert!(
        lab.send(
            31,
            "POST",
            EDIT,
            POST,
            MEDIA,
            Some(&report(2, 1, 1, "28", "enabled"))
        )
        .selected_state
        .is_none()
    );
}

#[test]
fn a_refresh_or_a_change_in_the_original_grant_ends_a_pending_submission() {
    let mut lab = editor(PAGE);
    assert!(select(&mut lab, 3, POST).selected_state.is_some());
    lab.request(4, "GET", EDIT, "", None);
    assert!(!lab.valid(3));
    lab.response(4, EDIT, &PAGE.replace("00001", "00002"));
    assert!(select(&mut lab, 5, POST).selected_state.is_none());
    let next = POST.replace("00001", "00002");
    assert!(select(&mut lab, 6, &next).selected_state.is_some());
    lab.fetch(7, "/articles", r#"[{"id":28,"canEdit":false}]"#);
    assert!(!lab.valid(6));
    assert!(confirmed_denial(&select(&mut lab, 8, &next)));
    lab.fetch(9, "/articles", LIST);
    assert!(select(&mut lab, 10, &next).selected_state.is_none());
    lab.fetch(11, EDIT, PAGE);
    assert!(select(&mut lab, 12, POST).selected_state.is_some());
    lab.now += MINUTE;
    assert!(!lab.valid(12));
    assert!(select(&mut lab, 13, POST).selected_state.is_none());
}

#[test]
fn an_edit_document_cannot_introduce_its_own_object_or_other_controls() {
    let mut fresh = Lab::new();
    fresh.fetch(1, EDIT, PAGE);
    assert!(select(&mut fresh, 2, POST).selected_state.is_none());
    for (n, page) in [
        PAGE.replace("draft\" selected", "draft\" disabled"),
        PAGE.replace("In review", "Published"),
        PAGE.replace(
            "name=\"op\" value=\"Save\"",
            "name=\"op\" disabled value=\"Save\"",
        ),
        PAGE.replace("<select", "<select multiple"),
        PAGE.replace("<div>", "<div hidden>"),
        PAGE.replace("articles/28", "articles/29"),
        PAGE.replace("Preview", "Save"),
        PAGE.replace("open id", "id"),
        format!("{PAGE}{PAGE}"),
        format!("{PAGE}<input form='x' name='f'>"),
    ]
    .iter()
    .enumerate()
    {
        assert!(
            select(&mut editor(page), 3, POST).selected_state.is_none(),
            "{n}"
        );
    }
}

#[test]
fn an_indexed_clear_and_state_change_both_need_field_permission() {
    for (fields, allowed) in [
        (
            r#"["headline[0][value]","notes[0][value]","editorial[0][state]"]"#,
            true,
        ),
        (r#"["headline[0][value]","editorial[0][state]"]"#, false),
        (r#"["headline[0][value]","notes[0][value]"]"#, false),
    ] {
        let mut lab = Lab::new();
        let scope = format!(r#"[{{"id":28,"canEdit":true,"writableFields":{fields}}}]"#);
        lab.fetch(1, "/articles", &scope);
        lab.fetch(2, "/index", LIST);
        lab.fetch(3, EDIT, PAGE);
        let input = select(&mut lab, 4, POST);
        assert_eq!(input.selected_state, Some(SelectedState::Review));
        assert_eq!(
            input.targets[0].origin,
            if allowed { "allow" } else { "deny" }
        );
        assert_eq!(confirmed_denial(&input), !allowed);
        assert_eq!(
            input.targets[0].source,
            Some(rid(if allowed { 3 } else { 1 }))
        );
    }
}

#[test]
fn an_unqualified_edit_right_cannot_identify_a_different_collection() {
    let mut lab = Lab::new();
    let edit = "/node/28/edit";
    lab.fetch(1, "/index", r#"<a href="/item/28/edit">Edit</a>"#);
    lab.fetch(2, edit, &PAGE.replace(EDIT, edit));
    let input = lab.send(3, "POST", edit, POST, MEDIA, None);
    assert!(input.incomplete && input.selected_state.is_none());

    let mut lab = Lab::new();
    lab.fetch(1, "/articles", r#"[{"id":28,"canEdit":true}]"#);
    lab.fetch(2, EDIT, PAGE);
    assert!(select(&mut lab, 3, POST).selected_state.is_none());
    // Unrelated JSON editing keeps the existing structured permission.
    let ordinary = lab.request(4, "POST", EDIT, r#"{"title":"updated"}"#, None);
    assert_eq!(ordinary.targets[0].origin, "allow");
    assert!(!ordinary.incomplete);
}

#[test]
fn a_return_destination_requires_an_active_detail_with_the_exact_edit_link() {
    for destination in ["%2Findex", "/index", "/other", "/index&extra=1"] {
        let mut lab = Lab::new();
        let list = format!(
            r#"<a href="/articles/28">Read</a><a href="/articles/28/edit?destination={destination}">Edit</a>"#
        );
        let detail = r#"<a href="/articles/28/edit">Edit</a>"#;
        lab.fetch(1, "/index", &list);
        lab.fetch(2, EDIT, PAGE);
        assert!(select(&mut lab, 3, POST).selected_state.is_none());
        lab.fetch(4, "/articles/28", detail);
        lab.fetch(5, EDIT, PAGE);
        let good = matches!(destination, "%2Findex" | "/index");
        let input = select(&mut lab, 6, POST);
        assert_eq!(input.selected_state.is_some(), good, "{destination}");
        lab.fetch(7, "/articles/28", "<p>Closed</p>");
        if good {
            assert!(!lab.valid(6));
        }
        assert!(select(&mut lab, 8, POST).selected_state.is_none());
    }
}

#[test]
fn explicit_owners_and_visible_ancestors_constrain_the_offer() {
    for page in [
        format!("<div hidden>{PAGE}</div>"),
        format!(r#"<div aria-hidden="true">{PAGE}</div>"#),
        format!(r#"<div data-id="29">{PAGE}</div>"#),
        PAGE.replace("<form ", r#"<form data-id="29" "#),
        PAGE.replace("<form ", r#"<form data-item-id="28" data-id="29" "#),
        PAGE.replace("<form ", r#"<form data-note-id="28" "#),
    ] {
        assert!(select(&mut editor(&page), 3, POST).selected_state.is_none());
    }
    let visible = format!(r#"<section data-article-id="28">{PAGE}</section>"#);
    assert!(
        select(&mut editor(&visible), 3, POST)
            .selected_state
            .is_some()
    );
}

#[test]
fn other_roles_do_not_block_an_authors_edits_but_destination_limits_still_apply() {
    let page = PAGE.replace(
        "</select>",
        r#"<option value="published">Published</option></select>"#,
    );
    for (flag, denied) in [
        ("canArchive", None),
        ("canApprove", Some("published")),
        ("canPublish", Some("published")),
        ("canSubmitForReview", Some("review")),
        ("canSaveDraft", Some("draft")),
    ] {
        for state in ["draft", "review", "published"] {
            let mut lab = Lab::new();
            let other = format!(r#"[{{"id":28,"{flag}":false,"canEdit":true}}]"#);
            lab.fetch(1, "/articles", &other);
            lab.fetch(2, "/index", LIST);
            lab.fetch(3, EDIT, &page);
            let body = POST.replace("=review", &format!("={state}"));
            let input = select(&mut lab, 4, &body);
            let blocked = denied == Some(state);
            assert_eq!(
                input.selected_state.map(SelectedState::name),
                Some(state),
                "{flag}"
            );
            assert_eq!(confirmed_denial(&input), blocked, "{flag} {state}");
            let row = &input.targets[0];
            assert_eq!(row.origin, if blocked { "deny" } else { "allow" });
            assert_eq!(row.source, Some(rid(if blocked { 1 } else { 3 })));
            if !blocked {
                assert!(lab.valid(4));
            }
        }
    }
}

#[test]
fn ordinary_text_and_unresolved_status_are_distinct() {
    let mut lab = Lab::new();
    lab.fetch(1, "/articles", LIST);
    let address = select(&mut lab, 2, "billing_state=Florida");
    assert!(!address.incomplete);
    assert!(address.selected_state.is_none());
    let mut article = String::from("body=");
    article.extend(std::iter::repeat_n('x', 64 * 1024 - article.len()));
    for (i, suffix) in ["", "x", "&state=", "&status=review"].iter().enumerate() {
        let input = select(&mut lab, 20 + i as u128, &format!("{article}{suffix}"));
        assert_eq!(input.incomplete, i >= 2, "{suffix}");
        assert!(input.selected_state.is_none());
    }
    for (i, form) in ["state=", "status=published", "editor%5B0%5D%5Bstage%5D="]
        .iter()
        .enumerate()
    {
        let input = select(&mut lab, 3 + i as u128, form);
        assert!(input.incomplete && input.selected_state.is_none());
    }
}
