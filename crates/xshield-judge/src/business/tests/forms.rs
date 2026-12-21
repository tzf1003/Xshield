use super::*;

const FORM: &str = r#"<section data-note-id="28"><form method="POST" action="/dispatch">
    <input type="hidden" name="noteId" value="28"><input name="summary">
    <button>Save draft</button></form></section>"#;
const BODY: &str = "noteId=28&summary=concept";
const MEDIA: &str = "application/x-www-form-urlencoded";

impl Lab {
    fn submit(&mut self, id: u128, path: &str, body: &str) -> BusinessInput {
        self.send(id, "POST", path, body, MEDIA, None)
    }
}

#[test]
fn native_save_uses_the_form_only_for_the_matching_submission() {
    let mut lab = Lab::new();
    let path = "/notes/save";
    lab.fetch(1, "/notes", &FORM.replace("/dispatch", path));
    for (id, body) in [(2, BODY), (3, "summary=&noteId=28")] {
        let input = lab.submit(id, path, body);
        assert_eq!(input.action, "edit");
        assert_eq!(input.fields, ["summary"]);
        assert_eq!(input.targets[0].origin, "allow");
        assert_eq!(input.targets[0].source, Some(rid(1)));
        assert!(!input.incomplete);
        assert!(lab.valid(id));
    }
    for (id, body) in [
        (4, "noteId=29&summary=concept"),
        (5, "noteId=28"),
        (6, "noteId=28&summary=&title=draft"),
    ] {
        assert_ne!(lab.submit(id, path, body).targets[0].origin, "allow");
    }
    assert_ne!(
        lab.submit(7, "/notes/update", BODY).targets[0].origin,
        "allow"
    );
    lab.fetch(8, "/notes", r#"[{"id":28,"writableFields":["title"]}]"#);
    assert!(!lab.valid(3));
    assert!(confirmed_denial(&lab.submit(9, path, "noteId=28&summary=")));
}

#[test]
fn native_save_preserves_the_request_action_when_the_button_disagrees() {
    let mut lab = Lab::new();
    let path = "/notes/save";
    let form = FORM
        .replace("/dispatch", path)
        .replace("Save draft", "Approve");
    lab.fetch(1, "/notes", &form);
    let input = lab.submit(2, path, BODY);
    assert_eq!(input.action, "edit");
    assert_ne!(input.targets[0].origin, "allow");
}

#[test]
fn native_save_keeps_explicit_and_declared_operations_separate() {
    let mut lab = Lab::new();
    let path = "/notes/save";
    lab.fetch(1, "/notes", &FORM.replace("/dispatch", path));
    let explicit = lab.submit(2, path, "noteId=28&summary=draft&action=approve");
    assert_eq!(explicit.action, "approve");
    assert_ne!(explicit.targets[0].origin, "allow");
    lab.fetch(3, "/notes", r#"[{"id":28,"canArchive":true}]"#);
    let declared = lab.submit(4, path, "noteId=28&summary=draft&action=archive");
    assert_eq!(declared.action, "declared");
    assert_eq!(declared.declared_operation.as_deref(), Some("archive"));
    assert_eq!(declared.targets[0].source, Some(rid(3)));
}

#[test]
fn clearing_an_optional_field_is_an_edit_and_requires_write_permission() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    let input = lab.submit(2, "/dispatch", "noteId=28&summary=");
    assert_eq!(input.action, "edit");
    assert_eq!(input.fields, ["summary"]);
    assert_eq!(input.targets[0].origin, "allow");
    assert_eq!(input.targets[0].source, Some(rid(1)));
    assert!(!input.incomplete);
    assert!(lab.valid(2));

    lab.fetch(3, "/notes", r#"[{"id":28,"writableFields":["priority"]}]"#);
    assert!(!lab.valid(2));
    let denied = lab.submit(4, "/dispatch", "summ%61ry=&noteId=28");
    assert_eq!(denied.fields, ["summary"]);
    assert!(confirmed_denial(&denied));
}

#[test]
fn clearing_one_field_keeps_the_other_submitted_fields() {
    let mut lab = Lab::new();
    let form = FORM.replace("<button>", "<input name='title'><button>");
    lab.fetch(1, "/notes", &form);
    lab.fetch(2, "/notes", r#"[{"id":28,"writableFields":["title"]}]"#);
    let input = lab.submit(3, "/dispatch", "noteId=28&title=draft&summary=");
    assert_eq!(input.action, "edit");
    assert_eq!(input.fields, ["title", "summary"]);
    assert!(confirmed_denial(&input));
}

#[test]
fn empty_controls_preserve_absence_and_privacy() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    let absent = lab.submit(2, "/dispatch", "noteId=28");
    assert!(absent.fields.is_empty());
    assert_eq!(absent.action, "unknown");
    let missing_id = lab.submit(3, "/dispatch", "noteId=&summary=");
    assert!(missing_id.targets.is_empty());
    assert!(missing_id.incomplete);
    let extra = lab.submit(4, "/dispatch", "noteId=28&summary=&privatefield=");
    assert_eq!(extra.fields, ["summary"]);
    assert_eq!(extra.action, "unknown");
}

#[test]
fn only_a_corresponding_submit_can_use_form_evidence() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    let input = lab.submit(2, "/dispatch", "summary=another+draft&noteId=28");
    assert_eq!(input.action, "edit");
    assert_eq!(input.fields, ["summary"]);
    assert_eq!(input.targets[0].origin, "allow");
    assert_eq!(input.targets[0].source, Some(rid(1)));
    assert!(lab.valid(2));
    assert!(!serde_json::to_string(&input).unwrap().contains("another"));
    assert_eq!(
        lab.request(3, "PATCH", "/notes/28", "{}", None).targets[0].origin,
        "unknown"
    );
    lab.fetch(4, "/notes", r#"[{"id":28,"canEdit":true}]"#);
    for (index, (path, body)) in [
        ("/other", BODY),
        ("/dispatch?extra=1", BODY),
        ("/dispatch", "noteId=29&summary=concept"),
        ("/dispatch", "id=28&summary=concept"),
        ("/dispatch", "noteId=28&summary=concept&rank=1"),
        ("/dispatch", "noteId=28&summary=concept&rank="),
        ("/dispatch", "noteId=28&summary=a&summary=b"),
        ("/dispatch", "noteId=28&summary=&summary="),
        ("/dispatch", "noteId=28&summary=a&summ%61ry="),
        ("/dispatch", "noteId=28&noteId=&summary="),
        ("/dispatch", "noteId=28&noteId=28&summary=concept"),
        ("/dispatch", "noteId=28&summary"),
        ("/dispatch", "noteId=28"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = lab.submit(10 + index as u128, path, body);
        assert_eq!(input.action, "unknown");
        assert!(input.targets.iter().all(|t| t.origin != "allow"));
    }
    let json = lab.request(
        100,
        "POST",
        "/dispatch",
        r#"{"noteId":28,"summary":"new"}"#,
        None,
    );
    assert_eq!(json.action, "unknown");
}

#[test]
fn missing_disabled_and_unrelated_controls_cannot_supply_an_enabled_form() {
    for html in [
        FORM.replace("<button>", "<button disabled>"),
        FORM.replace("<button>", "<button type='button'>"),
        FORM.replace("<button>", "<button formaction='/other'>"),
        FORM.replace("<button>Save draft</button>", ""),
        FORM.replace("Save draft", "Next"),
        FORM.replace("method=\"POST\"", "method=\"get\""),
        FORM.replace("value=\"28\"", "value=\"29\""),
        FORM.replace("/dispatch", "https://other.test/dispatch"),
        FORM.replace("/dispatch", "//other.test/dispatch"),
        FORM.replace("<section", "<base href='//other.test/'><section"),
        FORM.replace("name=\"summary\"", "disabled name=\"summary\""),
        FORM.replace("</form>", "<button>Approve</button></form>"),
    ] {
        let mut lab = Lab::new();
        lab.fetch(1, "/notes", &html);
        let input = lab.submit(2, "/dispatch", BODY);
        assert_ne!(input.targets[0].origin, "allow", "{html}");
        assert_ne!(input.targets[0].page, "enabled");
        assert!(!confirmed_denial(&input));
    }
}

#[test]
fn refresh_removal_revocation_and_expiry_invalidate_pending_submissions() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    lab.submit(2, "/dispatch", BODY);
    lab.fetch(3, "/notes", &FORM.replace("<button>", "<button disabled>"));
    assert!(!lab.valid(2));
    let disabled = lab.submit(4, "/dispatch", BODY);
    assert_eq!(disabled.action, "edit");
    assert_eq!(disabled.targets[0].page, "disabled");
    assert!(!confirmed_denial(&disabled));
    lab.fetch(5, "/notes", FORM);
    lab.submit(6, "/dispatch", BODY);
    lab.fetch(7, "/notes", "<html></html>");
    assert!(!lab.valid(6));
    assert_eq!(lab.submit(8, "/dispatch", BODY).action, "unknown");
    lab.fetch(9, "/notes", FORM);
    lab.submit(10, "/dispatch", BODY);
    lab.fetch(11, "/notes", r#"[{"id":28,"revoked":true}]"#);
    assert!(!lab.valid(10));
    assert!(confirmed_denial(&lab.submit(12, "/dispatch", BODY)));

    let mut other = Lab::new();
    assert_eq!(other.submit(13, "/dispatch", BODY).action, "unknown");
    other.fetch(14, "/notes", FORM);
    other.submit(15, "/dispatch", BODY);
    other.now += MINUTE;
    assert!(!other.valid(15));
    assert_ne!(
        other.submit(16, "/dispatch", BODY).targets[0].origin,
        "allow"
    );
}

#[test]
fn prefetched_form_needs_its_own_display_and_explicit_verb() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes?prefetch=1", FORM);
    assert_ne!(lab.submit(2, "/dispatch", BODY).targets[0].origin, "allow");
    let page = report(1, 1, 1, "28", "enabled");
    let displayed = lab.send(3, "POST", "/dispatch", BODY, MEDIA, Some(&page));
    assert_eq!(displayed.action, "edit");
    assert_eq!(displayed.targets[0].origin, "allow");
    assert!(lab.valid(3));
    lab.fetch(4, "/notes", &FORM.replace("Save draft", "Approve request"));
    let approval = lab.submit(5, "/dispatch", BODY);
    assert_eq!(approval.action, "approve");
    assert_eq!(approval.targets[0].origin, "allow");
    assert!(!lab.valid(3));
}

#[test]
fn partial_or_ambiguous_form_submissions_remain_unresolved() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    for (i, body) in ["summary=new", "noteId=&summary=new"]
        .into_iter()
        .enumerate()
    {
        let input = lab.submit(2 + i as u128, "/dispatch", body);
        assert_eq!(input.action, "unknown");
        assert!(input.incomplete);
    }
    lab.fetch(4, "/notes", &format!("{FORM}{FORM}"));
    assert_eq!(lab.submit(5, "/dispatch", BODY).action, "unknown");
    lab.fetch(6, "/notes", &FORM.replace("data-note-id", "data-event-id"));
    assert_eq!(lab.submit(7, "/dispatch", BODY).action, "unknown");
    lab.fetch(
        8,
        "/notes",
        &format!("<fieldset disabled>{FORM}</fieldset>"),
    );
    assert_ne!(lab.submit(9, "/dispatch", BODY).targets[0].origin, "allow");
}

#[test]
fn a_regrant_for_an_action_does_not_reissue_a_withdrawn_form() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    lab.submit(2, "/dispatch", BODY);
    lab.fetch(3, "/notes", r#"[{"id":28,"canEdit":false}]"#);
    assert!(confirmed_denial(&lab.submit(4, "/dispatch", BODY)));
    lab.fetch(5, "/notes", r#"[{"id":28,"canEdit":true}]"#);
    assert!(!lab.valid(2));
    assert_eq!(lab.submit(6, "/dispatch", BODY).action, "unknown");
    lab.fetch(7, "/notes", FORM);
    assert_eq!(lab.submit(8, "/dispatch", BODY).targets[0].origin, "allow");
}

#[test]
fn only_the_bound_row_is_refreshed_and_the_original_deadline_is_preserved() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes?page=1", FORM);
    lab.submit(2, "/dispatch", BODY);
    lab.fetch(3, "/notes?page=2", &FORM.replace("28", "42"));
    assert!(lab.valid(2));
    lab.now += MINUTE / 2;
    lab.fetch(4, "/notes?page=1", FORM);
    assert!(lab.valid(2));
    lab.submit(5, "/dispatch", BODY);
    lab.now += MINUTE / 2;
    assert!(!lab.valid(2));
    assert!(lab.valid(5));
    assert_ne!(
        lab.submit(6, "/dispatch", "noteId=42&summary=second")
            .targets[0]
            .origin,
        "allow"
    );
}

#[test]
fn matching_form_checks_field_limits_and_ignores_older_html_responses() {
    let mut lab = Lab::new();
    lab.fetch(1, "/notes", FORM);
    lab.request(2, "GET", "/notes", "", None);
    lab.fetch(3, "/notes", &FORM.replace("<button>", "<button disabled>"));
    lab.response(2, "/notes", FORM);
    assert_eq!(lab.submit(4, "/dispatch", BODY).targets[0].page, "disabled");
    lab.fetch(5, "/notes", FORM);
    lab.submit(6, "/dispatch", BODY);
    lab.fetch(7, "/notes", r#"[{"id":28,"writableFields":["priority"]}]"#);
    assert!(!lab.valid(6));
    assert!(confirmed_denial(&lab.submit(8, "/dispatch", BODY)));
}
