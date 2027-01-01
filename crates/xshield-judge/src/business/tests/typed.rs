use super::*;

#[test]
fn same_route_distinguishes_same_id_by_explicit_row_type_and_request_selector() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":19,"type":"book","canEdit":true},{"id":19,"type":"film","canEdit":false}]"#,
    );
    let book = lab.request(
        2,
        "PATCH",
        "/catalog/19?type=book",
        r#"{"title":"draft"}"#,
        None,
    );
    let film = lab.request(
        3,
        "POST",
        "/catalog",
        r#"{"id":19,"type":"film","action":"edit"}"#,
        None,
    );
    assert_eq!(book.targets[0].origin, "allow");
    assert_eq!(book.targets[0].source, Some(rid(1)));
    assert!(confirmed_denial(&film));
    assert_ne!(book.targets[0].object, film.targets[0].object);
    assert!(lab.valid(2));
    let bare = lab.request(4, "PATCH", "/catalog/19", "{}", None);
    assert!(bare.incomplete);
    assert_eq!(bare.targets[0].origin, "absent");
    assert!(!confirmed_denial(&bare));
    let by_field = lab.request(5, "POST", "/save", r#"{"bookId":19}"#, None);
    assert_eq!(by_field.targets[0].object, book.targets[0].object);
    assert_eq!(by_field.targets[0].origin, "allow");
    let by_path = lab.request(6, "PATCH", "/films/19", "{}", None);
    assert!(confirmed_denial(&by_path));
    let wrong = lab.request(7, "PATCH", "/catalog/19?type=poster", "{}", None);
    assert_eq!(wrong.targets[0].origin, "absent");
    lab.fetch(8, "/catalog", r#"[{"id":19,"type":"film","canEdit":true}]"#);
    assert!(lab.valid(2));
    lab.fetch(
        9,
        "/catalog",
        r#"[{"id":19,"type":"book","canEdit":false}]"#,
    );
    assert!(!lab.valid(2));
}

#[test]
fn form_type_selectors_keep_compound_names_distinct_and_detect_query_conflicts() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":23,"type":"audio-track","canEdit":true},{"id":23,"type":"video-track","canEdit":false}]"#,
    );
    let media = "application/x-www-form-urlencoded";
    let audio = lab.send(
        2,
        "POST",
        "/catalog",
        "action=edit&id=23&type=Audio-Track",
        media,
        None,
    );
    let video = lab.send(
        3,
        "POST",
        "/catalog",
        "action=edit&id=23&kind=video-track",
        media,
        None,
    );
    assert_eq!(audio.action, "edit");
    assert!(!audio.incomplete);
    assert_eq!(audio.targets[0].origin, "allow");
    assert!(confirmed_denial(&video));
    assert_ne!(audio.targets[0].object, video.targets[0].object);
    let conflicting = lab.send(
        4,
        "POST",
        "/catalog?type=video-track",
        "action=edit&id=23&type=audio-track",
        media,
        None,
    );
    assert!(conflicting.incomplete);
    assert_ne!(conflicting.targets[0].origin, "allow");
}

#[test]
fn declared_object_type_and_generic_kind_preserve_custom_operations() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", r#"[{"id":15,"objectType":"ticket","canArchive":true},{"id":15,"object_type":"invoice","canArchive":false}]"#);
    let good = lab.request(
        2,
        "POST",
        "/save",
        r#"{"objectType":"ticket","id":15,"action":"archive"}"#,
        None,
    );
    let other = lab.request(
        3,
        "POST",
        "/save",
        r#"{"objectType":"invoice","id":15,"action":"archive"}"#,
        None,
    );
    assert_eq!(good.declared_operation.as_deref(), Some("archive"));
    assert_eq!(good.targets[0].origin, "allow");
    assert!(confirmed_denial(&other));
    lab.fetch(
        4,
        "/catalog",
        r#"[{"id":45,"kind":"book","canEdit":false},{"id":45,"kind":"film","canEdit":true}]"#,
    );
    let update = lab.request(
        5,
        "POST",
        "/catalog",
        r#"{"kind":"film","id":45,"action":"edit"}"#,
        None,
    );
    assert_eq!(update.targets[0].origin, "allow");
    let mixed = lab.request(
        6,
        "POST",
        "/catalog",
        r#"{"items":[{"id":45,"kind":"book"},{"id":45,"kind":"film"}],"action":"edit"}"#,
        None,
    );
    assert_eq!(mixed.targets.len(), 2);
    assert!(confirmed_denial(&mixed));
    assert_ne!(mixed.targets[0].object, mixed.targets[1].object);
}

#[test]
fn generic_type_values_do_not_join_unrelated_collections_or_ambiguous_reports() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        2,
        "/orders",
        r#"[{"id":45,"type":"pending","canEdit":true}]"#,
    );
    lab.fetch(
        3,
        "/loans",
        r#"[{"id":45,"type":"pending","canEdit":false}]"#,
    );
    let order = lab.request(4, "PATCH", "/orders/45", "{}", None);
    assert_eq!(order.targets[0].origin, "allow");
    assert!(confirmed_denial(&lab.request(
        5,
        "PATCH",
        "/loans/45",
        "{}",
        None
    )));
    let unclear = lab.request(6, "POST", "/save", r#"{"id":45,"type":"pending"}"#, None);
    assert!(unclear.incomplete);
    assert_eq!(unclear.targets[0].origin, "absent");
    lab.fetch(
        7,
        "/catalog",
        r#"[{"id":49,"type":"book"},{"id":49,"type":"movie"}]"#,
    );
    let page = report(1, 1, 7, "49", "enabled");
    let next = lab.request(8, "PATCH", "/books/49", "{}", Some(&page));
    assert_eq!(next.hook, "mismatch");
    assert_eq!(next.targets[0].page, "missing");
    lab.fetch(9, "/catalog", r#"[{"id":49,"type":"book"}]"#);
    let later = lab.request(
        10,
        "PATCH",
        "/movies/49",
        "{}",
        Some(&report(1, 2, 7, "49", "enabled")),
    );
    assert_eq!(later.targets[0].page, "missing");
}

#[test]
fn different_explicit_types_keep_distinct_page_reports_on_one_route() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2, "/catalog?category=book", r#"[{"id":49,"type":"book"}]"#);
    lab.fetch(
        3,
        "/catalog?category=movie",
        r#"[{"id":49,"type":"movie"}]"#,
    );
    let book = lab.request(
        4,
        "PATCH",
        "/books/49",
        "{}",
        Some(&report(1, 1, 2, "49", "enabled")),
    );
    assert_eq!(book.hook, "valid");
    assert_eq!(book.targets[0].source, Some(rid(2)));
    assert_eq!(book.targets[0].page, "enabled");
    let movie = lab.request(5, "PATCH", "/movies/49", "{}", None);
    assert_eq!(movie.targets[0].source, Some(rid(3)));
    assert_eq!(movie.targets[0].page, "missing");
    assert_ne!(book.targets[0].object, movie.targets[0].object);
}

#[test]
fn typed_detail_restriction_stays_with_the_selected_catalog_row() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":19,"type":"book","canEdit":true},{"id":19,"type":"film","canEdit":true}]"#,
    );
    let before = lab.request(2, "PATCH", "/books/19", "{}", None);
    assert_eq!(before.targets[0].origin, "allow");
    lab.fetch(3, "/books/19", r#"{"id":19,"canEdit":false}"#);
    assert!(!lab.valid(2));
    assert!(confirmed_denial(&lab.request(
        4,
        "PATCH",
        "/catalog/19?type=book",
        "{}",
        None
    )));
    let film = lab.request(5, "PATCH", "/films/19", "{}", None);
    assert_eq!(film.targets[0].origin, "allow");
}

#[test]
fn equal_ids_in_a_typed_batch_have_independent_write_sets() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", r#"[{"id":19,"type":"book","canEdit":true,"editableFields":["type","title"]},{"id":19,"type":"film","canEdit":true,"editableFields":["type","length"]}]"#);
    let mixed = lab.request(2, "POST", "/catalog",
        r#"{"action":"edit","items":[{"id":19,"type":"book","title":"intro"},{"id":19,"type":"film","length":24}]}"#,None);
    assert_eq!(mixed.targets.len(), 2);
    assert!(mixed.targets.iter().all(|t| t.origin == "allow"));
    let invalid = lab.request(3, "POST", "/catalog",
        r#"{"action":"edit","items":[{"id":19,"type":"film","title":"intro"},{"id":19,"type":"book","title":"summary"}]}"#,None);
    assert_eq!(invalid.targets[0].origin, "deny");
    assert_eq!(invalid.targets[1].origin, "allow");
}

const MEDIA: &str = r#"{
    "books":[{"id":19,"canEdit":true,"editableFields":["title"]}],
    "films":[{"id":19,"canEdit":true,"editableFields":["length"]}]
}"#;

/// The targets without the location that selected them in the request.
fn evidence(input: &BusinessInput) -> Vec<xshield_core::context::business::TargetEvidence> {
    let mut targets = input.targets.clone();
    for target in &mut targets {
        assert!(target.detail.at.take().is_some());
    }
    targets
}

#[test]
fn named_batches_keep_equal_ids_and_their_write_sets_separate() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", MEDIA);
    let book = lab.request(2, "PATCH", "/books/19", "{}", None);
    let film = lab.request(3, "PATCH", "/films/19", "{}", None);
    assert_ne!(book.targets[0].object, film.targets[0].object);
    for (id, body) in [
        (
            4,
            r#"{"books":[{"id":19,"title":"intro"}],"films":[{"id":19,"length":24}]}"#,
        ),
        (
            5,
            r#"{"films":[{"id":19,"length":24}],"books":[{"id":19,"title":"intro"}]}"#,
        ),
    ] {
        let edit = lab.request(id, "PATCH", "/catalog", body, None);
        assert!(!edit.incomplete);
        assert_eq!(edit.fields, ["books[].title", "films[].length"]);
        assert_eq!(
            evidence(&edit),
            [evidence(&book).remove(0), evidence(&film).remove(0)]
        );
        assert!(edit.targets.iter().all(|t| t.origin == "allow"));
        assert!(lab.valid(id));
    }
}

#[test]
fn named_batch_checks_each_row_and_rejects_the_whole_invalid_edit() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", MEDIA);
    let mixed = lab.request(
        2,
        "POST",
        "/save",
        r#"{"films":[{"id":19,"title":"intro"}],"books":[{"id":19,"title":"draft"}]}"#,
        None,
    );
    assert!(!mixed.incomplete);
    assert_eq!(mixed.targets.len(), 2);
    assert_eq!(mixed.targets[0].origin, "allow");
    assert_eq!(mixed.targets[1].origin, "deny");
    assert!(confirmed_denial(&mixed));
}

#[test]
fn named_batch_preserves_an_empty_row_write_set() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", MEDIA);
    let edit = lab.request(
        2,
        "PATCH",
        "/catalog",
        r#"{"books":[{"id":19}],"films":[{"id":19,"length":24}]}"#,
        None,
    );
    assert!(!edit.incomplete);
    assert_eq!(edit.targets.len(), 2);
    assert!(edit.targets.iter().all(|t| t.origin == "allow"));
}

#[test]
fn named_batch_resolves_row_selectors_within_their_collection() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/desk",
        r#"{"catalog":[
            {"id":19,"type":"book","canEdit":true,"editableFields":["type","title"]},
            {"id":19,"type":"film","canEdit":true,"editableFields":["type","length"]}
        ]}"#,
    );
    let edit = lab.request(
        2,
        "PATCH",
        "/desk",
        r#"{"catalog":[
            {"id":19,"type":"film","length":24},
            {"id":19,"type":"book","title":"draft"}
        ]}"#,
        None,
    );
    assert!(!edit.incomplete);
    assert_eq!(edit.targets.len(), 2);
    assert_ne!(edit.targets[0].object, edit.targets[1].object);
    assert!(edit.targets.iter().all(|t| t.origin == "allow"));
    assert!(lab.valid(2));
    let mixed = lab.request(
        3,
        "PATCH",
        "/desk",
        r#"{"catalog":[
            {"id":19,"type":"book","title":"draft"},
            {"id":19,"type":"film","title":"intro"}
        ]}"#,
        None,
    );
    assert!(!mixed.incomplete);
    assert_eq!(mixed.targets.len(), 2);
    assert_eq!(mixed.targets[0], edit.targets[1]);
    assert_eq!(mixed.targets[1].object, edit.targets[0].object);
    assert_eq!(mixed.targets[1].origin, "deny");
    assert!(confirmed_denial(&mixed));
}

#[test]
fn equal_subtypes_in_different_collections_keep_their_own_fields() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/desk",
        r#"{"books":[{"id":19,"type":"draft","canEdit":true,"editableFields":["type","title"]}],
            "films":[{"id":19,"type":"draft","canEdit":true,"editableFields":["type","length"]}]}"#,
    );
    let edit = lab.request(
        2,
        "PATCH",
        "/desk",
        r#"{"books":[{"id":19,"type":"draft","title":"intro"}],
            "films":[{"id":19,"type":"draft","length":90}]}"#,
        None,
    );
    assert!(!edit.incomplete);
    assert_eq!(edit.targets.len(), 2);
    assert_ne!(edit.targets[0].object, edit.targets[1].object);
    assert!(edit.targets.iter().all(|t| t.origin == "allow"));
    assert!(lab.valid(2));
    let mixed = lab.request(
        3,
        "PATCH",
        "/desk",
        r#"{"books":[{"id":19,"type":"draft","length":40}],
            "films":[{"id":19,"type":"draft","length":90}]}"#,
        None,
    );
    assert_eq!(mixed.targets[0].origin, "deny");
    assert_eq!(mixed.targets[1].origin, "allow");
    assert!(confirmed_denial(&mixed));
}

#[test]
fn named_batch_with_distinct_ids_preserves_shared_field_checks() {
    let mut lab = Lab::new();
    lab.fetch(1, "/catalog", r#"{"books":[{"id":19,"canEdit":true,"editableFields":["title"]}],"films":[{"id":23,"canEdit":true,"editableFields":["length"]}]}"#);
    let edit = lab.request(
        2,
        "PATCH",
        "/catalog",
        r#"{"books":[{"id":19,"title":"draft"}],"films":[{"id":23,"length":24}]}"#,
        None,
    );
    assert!(!edit.incomplete);
    assert_eq!(edit.targets.len(), 2);
    assert!(edit.targets.iter().all(|t| t.origin == "allow"));
    let shared = lab.request(
        3,
        "PATCH",
        "/catalog",
        r#"{"books":[{"id":19,"title":"draft"}],"films":[{"id":23,"length":24}],"title":"shared"}"#,
        None,
    );
    assert_eq!(shared.targets[0].origin, "allow");
    assert_eq!(shared.targets[1].origin, "deny");
}

#[test]
fn conflicting_type_parameters_cannot_choose_a_grant_or_hide_an_untyped_sibling() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/catalog",
        r#"[{"id":19,"type":"book","canEdit":true},{"id":19,"type":"film","canEdit":false}]"#,
    );
    let conflict = lab.request(2, "PATCH", "/catalog/19?type=film&type=book", "{}", None);
    assert!(conflict.incomplete);
    assert_ne!(conflict.targets[0].origin, "allow");
    let mixed = lab.request(
        3,
        "POST",
        "/catalog",
        r#"{"action":"edit","items":[{"id":19,"type":"book"},{"id":19}]}"#,
        None,
    );
    assert!(mixed.incomplete);
    let hidden = lab.request(
        4,
        "POST",
        "/catalog",
        r#"{"id":19,"action":"edit","privatefield":{"id":19,"type":"book"}}"#,
        None,
    );
    assert!(hidden.incomplete);
    assert_ne!(hidden.targets[0].origin, "allow");
}

#[test]
fn serial_numbers_keep_the_direct_array_and_distinguish_its_siblings() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/desk",
        r#"{"tickets":[{"work_no":71,"canEdit":true}],"visits":[{"work_no":71,"canEdit":false}]}"#,
    );
    let ticket = lab.request(2, "PATCH", "/tickets/71", "{}", None);
    assert_eq!(ticket.targets[0].source, Some(rid(1)));
    assert_eq!(ticket.targets[0].origin, "allow");
    let visit = lab.request(3, "PATCH", "/visits/71", "{}", None);
    assert!(confirmed_denial(&visit));
    assert_ne!(ticket.targets[0].object, visit.targets[0].object);
    let ambiguous = lab.request(
        4,
        "POST",
        "/save",
        r#"{"action":"edit","work_no":71}"#,
        None,
    );
    assert!(ambiguous.incomplete);
    assert_eq!(ambiguous.targets[0].origin, "absent");
    lab.fetch(5, "/tickets/71", r#"{"work_no":71,"canEdit":false}"#);
    assert!(!lab.valid(2));
    assert!(confirmed_denial(&lab.request(
        6,
        "PATCH",
        "/tickets/71",
        "{}",
        None
    )));
    let unrelated = lab.request(7, "PATCH", "/desk/71", "{}", None);
    assert_eq!(unrelated.targets[0].origin, "absent");
}

#[test]
fn ordinary_foreign_keys_do_not_authorize_the_parent_collection() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/summary",
        r#"{"visits":[{"patientId":87,"canEdit":true}]}"#,
    );
    let visit = lab.request(2, "PATCH", "/visits/87", "{}", None);
    assert_eq!(visit.targets[0].origin, "absent");
}

#[test]
fn a_business_number_identifies_the_row_and_not_its_page_or_contact_number() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/inbox",
        r#"{"pageNumber":7,"invoices":[
        {"invoiceNumber":311,"phoneNumber":"45678","controls":["read","modify"]},
        {"invoice_number":412,"controls":["view"]}
    ]}"#,
    );
    let edit = lab.request(2, "PATCH", "/invoices/311", "{}", None);
    assert_eq!(edit.targets[0].origin, "allow");
    let view = lab.request(3, "GET", "/invoices/412", "", None);
    assert_eq!(view.targets[0].origin, "allow");
    let other = lab.request(4, "PATCH", "/invoices/412", "{}", None);
    assert_ne!(other.targets[0].origin, "allow");
    let by_number = lab.request(5, "GET", "/detail?invoiceNumber=311", "", None);
    assert_eq!(evidence(&by_number), evidence(&edit));
    for (i, path) in ["/phones/45678", "/pages/7"].iter().enumerate() {
        let query = lab.request(i as u128 + 6, "GET", path, "", None);
        assert_eq!(query.targets[0].origin, "absent");
    }
}

#[test]
fn menu_actions_bind_to_their_row_and_only_the_named_operation() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/inbox",
        r#"{"documents":[
        {"draft_id":9,"menu":["inspect","revise"]},
        {"draft_id":8,"menu":["inspect","sign off"]},
        {"draft_id":7,"title":"revise","menu":["inspect"]}
    ]}"#,
    );
    let view = lab.request(2, "GET", "/read?draft_id=9", "", None);
    assert_eq!(view.targets[0].origin, "allow");
    let edit = lab.request(3, "POST", "/work/revise", r#"{"draft_id":9}"#, None);
    assert_eq!(edit.action, "edit");
    assert_eq!(edit.targets[0].origin, "allow");
    let approval = lab.request(4, "POST", "/work/sign-off", r#"{"draft_id":8}"#, None);
    assert_eq!(approval.action, "approve");
    assert_eq!(approval.targets[0].origin, "allow");
    let other = lab.request(5, "POST", "/work/sign-off", r#"{"draft_id":9}"#, None);
    assert_ne!(other.targets[0].origin, "allow");
    let title = lab.request(6, "PATCH", "/drafts/7", "{}", None);
    assert_ne!(title.targets[0].origin, "allow");
}

#[test]
fn positive_action_collections_bind_per_row_and_respect_a_disabled_control() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[
            {"id":11,"availableActions":["view","edit"]},
            {"id":12,"available_actions":["view"],"unavailableActions":["edit"]},
            {"id":13,"permittedOperations":[{"name":"edit","enabled":false}]},
            {"id":14,"enabled_buttons":["edit"],"canEdit":false},
            {"id":15,"previousActions":["edit"],"history":["edit"]}
        ]"#,
    );
    let view = lab.request(2, "GET", "/orders/12", "", None);
    assert_eq!(view.targets[0].origin, "allow");
    for (i, (number, expected)) in [
        (11, "allow"),
        (12, "unknown"),
        (13, "deny"),
        (14, "deny"),
        (15, "unknown"),
    ]
    .into_iter()
    .enumerate()
    {
        let input = lab.request(
            i as u128 + 3,
            "PATCH",
            &format!("/orders/{number}"),
            "{}",
            None,
        );
        assert_eq!(input.targets[0].origin, expected);
    }
}

#[test]
fn a_number_written_into_a_document_or_json_text_selects_its_record() {
    let mut lab = Lab::new();
    lab.fetch(1, "/api/patients", r#"[{"id":101,"canDelete":true}]"#);
    for (id, body, origin) in [
        (
            2,
            r#"{"query":"mutation { deletePatient(id: 999) { ok } }"}"#,
            "absent",
        ),
        (
            3,
            r#"[{"query":"{ patient(id: \"999\") { name } }"}]"#,
            "absent",
        ),
        (4, r#"{"data":"{\"op\":\"delete\",\"id\":999}"}"#, "absent"),
        (5, r#"{"data":"{\"op\":\"delete\",\"id\":101}"}"#, "allow"),
    ] {
        let input = lab.request(id, "POST", "/api/patients", body, None);
        assert_eq!(input.targets.len(), 1, "{body}");
        assert_eq!(input.targets[0].origin, origin, "{body}");
        assert_ne!(input.action, "create", "{body}");
    }
    // A note that shows JSON or a query to its reader selects nothing.
    let note = lab.request(
        6,
        "POST",
        "/api/notes",
        r#"{"text":"Send {\"id\":999} or { patient(id: 999) }"}"#,
        None,
    );
    assert!(note.targets.is_empty() && !note.incomplete);
}
