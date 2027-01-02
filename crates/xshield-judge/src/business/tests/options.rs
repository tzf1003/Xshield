use super::{Lab, report, rid};
use crate::business::{RequestEvidence, confirmed_denial, local};
use crate::engine::RequestFacts;
use crate::values::extract_request;
use serde_json::Value;
use xshield_core::context::business::{BusinessInput, PageReport, PageSelection};

const EDIT: &str = "op_0123456789abcdef";
const APPROVE: &str = "op_fedcba9876543210";
const LIST: &str = r#"{"orders":[{"orderId":8101,"options":[
    {"value":"op_0123456789abcdef","description":"Move shipment to next week","right":"unspecified"},
    {"value":"op_fedcba9876543210","description":"Approve shipment","right":"no"}]}]}"#;

fn page(seq: u32, source: u128, op: &str) -> PageReport {
    let mut p = report(1, seq, source, "8101", "enabled");
    p.items[0].action = "option".into();
    p.items[0].selection = Some(PageSelection {
        op: op.into(),
        label: "Save".into(),
        panel: "Shipping".into(),
        hint: "Change the date".into(),
    });
    p
}

fn select(
    lab: &mut Lab,
    id: u128,
    path: &str,
    body: &str,
    page: Option<&PageReport>,
) -> (BusinessInput, Value) {
    let req = RequestFacts {
        request_id: &rid(id),
        method: "POST",
        path,
        query: None,
        content_type: Some("application/json"),
        body: body.as_bytes(),
        credential: None,
        client: "",
        now_ms: lab.now,
        route: None,
        request_headers: &[],
        headers: &[],
        method_overrides: &[],
        body_over_limit: false,
    };
    let values = extract_request(path, None, req.content_type, req.body);
    let (candidate, mut extra) = RequestEvidence::extract_for(
        &lab.key,
        &lab.site,
        &req,
        &values,
        page,
        Some(7),
        crate::business::Stance::default(),
    );
    let input = candidate.apply_for(
        Some(lab.store.session([4; 16], [7; 16], lab.now)),
        None,
        extra.as_mut(),
        &mut crate::business::FormAudit::default(),
    );
    let frame = extra.unwrap().freeze(&input).unwrap();
    let mut bytes = br#"{"model":"xshield-context-v1"}"#.to_vec();
    let saved = bytes.clone();
    assert!(!frame.attach(8, &mut bytes));
    assert_eq!(bytes, saved);
    assert!(frame.attach(7, &mut bytes));
    let data: Value = serde_json::from_slice(&bytes).unwrap();
    (input, data["local_context"].clone())
}

fn order(lab: &mut Lab, id: u128, op: &str, page: Option<&PageReport>) -> (BusinessInput, Value) {
    select(
        lab,
        id,
        "/orders/applyChoice",
        &format!(r#"{{"orderId":8101,"option":"{op}"}}"#),
        page,
    )
}

fn setup() -> Lab {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    let mut shell = page(1, 1, EDIT);
    shell.items.clear();
    lab.request(2, "GET", "/orders", "", Some(&shell));
    lab.response_with_model(2, "/orders", LIST, true);
    lab
}

#[test]
fn static_option_titles_keep_book_marks_but_reject_markup() {
    let lab = Lab::new();
    let mut payload: Value = serde_json::from_str(LIST).unwrap();
    for (title, accepted) in [("整理《舞剧》残片", true), ("整理<舞剧>残片", false)] {
        payload["orders"][0]["options"][0]["description"] = title.into();
        let row = payload["orders"][0].as_object().unwrap();
        assert_eq!(
            local::offers(&lab.key, &lab.site, row, [None, None]).is_some(),
            accepted
        );
    }
}

#[test]
fn choice_uses_the_live_document_and_only_the_selected_offer() {
    let mut lab = setup();
    let (first, frame) = order(&mut lab, 3, EDIT, Some(&page(2, 2, EDIT)));
    let ctx = &frame["input"];
    assert_eq!(first.action, "option");
    assert_eq!(first.targets[0].page, "enabled");
    assert_eq!(ctx["display"][0]["doc"], rid(1));
    assert_eq!(ctx["origin"][0]["ref"], rid(2));
    assert_eq!(ctx["submit"]["op"], ctx["display"][0]["op"]);
    assert_eq!(ctx["origin"][0]["options"].as_array().unwrap().len(), 1);
    assert_eq!(ctx["origin"][0]["options"][0]["ref"], ctx["submit"]["op"]);
    let encoded = ctx.to_string();
    for omitted in ["8101", EDIT, APPROVE, "Approve shipment"] {
        assert!(!encoded.contains(omitted));
    }
    assert!(lab.valid(3));
    let (denied, second) = order(&mut lab, 4, APPROVE, Some(&page(3, 2, EDIT)));
    assert!(confirmed_denial(&denied));
    assert_ne!(ctx["submit"]["op"], second["input"]["submit"]["op"]);
    assert_eq!(denied.targets[0].page, "missing");
    assert!(!lab.valid(3));
    let (late, _) = order(&mut lab, 5, EDIT, Some(&page(2, 2, EDIT)));
    assert_eq!(late.hook, "late");
    assert_eq!(late.targets[0].page, "missing");
    let (foreign, _) = order(&mut lab, 6, EDIT, Some(&page(4, 3, EDIT)));
    assert_eq!(foreign.targets[0].page, "missing");
}

#[test]
fn withdrawal_cannot_be_undone_by_a_late_list_or_a_cached_page() {
    let mut lab = setup();
    lab.request(3, "GET", "/orders", "", None);
    lab.request(4, "GET", "/orders", "", None);
    order(&mut lab, 5, EDIT, Some(&page(2, 2, EDIT)));
    assert!(lab.valid(5));
    lab.response_with_model(
        4,
        "/orders",
        &LIST.replace("unspecified", "withdrawn"),
        true,
    );
    lab.response_with_model(3, "/orders", &LIST.replace("unspecified", "yes"), true);
    assert!(!lab.valid(5));
    let (revoked, ctx) = order(&mut lab, 6, EDIT, Some(&page(3, 2, EDIT)));
    assert!(confirmed_denial(&revoked));
    assert_eq!(revoked.targets[0].origin, "revoked");
    assert_eq!(ctx["input"]["origin"][0]["ref"], rid(4));
    assert_eq!(revoked.targets[0].page, "missing");
}

#[test]
fn typed_field_membership_is_bounded_and_not_mistaken_for_an_object_identifier() {
    let mut lab = setup();
    let path = "/orders/form/reassign";
    let body = r#"{"orderId":8101,"option":"op_0123456789abcdef","fields":{"ticket_ref":true,"handler_id":true}}"#;
    let (input, ctx) = select(&mut lab, 3, path, body, None);
    assert_eq!(input.fields, ["ticket_ref", "handler_id"]);
    assert_eq!(input.targets.len(), 1);
    assert_eq!(ctx["inspection"], "named_form");
    assert_eq!(ctx["input"]["submit"]["fields"][0], "ticket_ref");
    for other in [
        body.replace("true", "42"),
        body.replace("ticket_ref", "privatefield"),
        body.replace("handler_id", "ticket_ref"),
        body.replace("8101", "0"),
    ] {
        let (_, invalid) = select(&mut lab, 4, path, &other, None);
        assert_eq!(invalid["inspection"], "unverified");
        assert!(invalid["input"].is_null());
    }
}

#[test]
fn context_projection_requires_a_pinned_loopback_model() {
    use crate::jev::{JevClient, TIMEOUT};
    for (endpoint, model, enabled) in [
        ("http://127.0.0.1:8765/judge", local::MODEL, true),
        ("http://127.0.0.1:8765/judge", "generic", false),
        ("https://example.invalid/judge", local::MODEL, false),
        ("http://127.0.0.1:8765/other", local::MODEL, false),
    ] {
        let client = JevClient::new(endpoint, "fixture", model, TIMEOUT).unwrap();
        assert_eq!(local::generation(&client).is_some(), enabled);
    }
}

#[test]
fn other_form_does_not_end_a_live_display_but_changing_back_does() {
    let mut lab = setup();
    let first = page(2, 2, EDIT);
    order(&mut lab, 3, EDIT, Some(&first));
    let mut next = page(3, 2, EDIT);
    let mut other = next.items[0].clone();
    other.object = "8102".into();
    next.items.push(other);
    select(
        &mut lab,
        4,
        "/orders/applyChoice",
        &format!(r#"{{"orderId":8102,"option":"{EDIT}"}}"#),
        Some(&next),
    );
    assert!(lab.valid(3));
    order(&mut lab, 5, APPROVE, Some(&page(4, 2, APPROVE)));
    order(&mut lab, 6, EDIT, Some(&page(5, 2, EDIT)));
    assert!(!lab.valid(3));
    assert!(lab.valid(6));
}

#[test]
fn later_ambiguous_list_requires_new_evidence_even_when_an_old_list_finishes_last() {
    let mut lab = setup();
    order(&mut lab, 3, EDIT, Some(&page(2, 2, EDIT)));
    assert!(lab.valid(3));
    lab.request(4, "GET", "/orders", "", None);
    lab.request(5, "GET", "/orders", "", None);
    let mut document: Value = serde_json::from_str(LIST).unwrap();
    let item = document["orders"][0].clone();
    document["orders"].as_array_mut().unwrap().push(item);
    lab.response_with_model(5, "/orders", &document.to_string(), true);
    lab.response_with_model(4, "/orders", LIST, true);
    assert!(!lab.valid(3));
    assert!(order(&mut lab, 6, EDIT, None).0.incomplete);
    lab.request(7, "GET", "/orders", "", None);
    lab.response_with_model(7, "/orders", LIST, true);
    assert!(!order(&mut lab, 8, EDIT, None).0.incomplete);
}

#[test]
fn a_prefetched_list_without_the_selected_option_preserves_the_list_kind_only() {
    let mut lab = setup();
    let mut shell = page(2, 1, EDIT);
    shell.items.clear();
    shell.prefetch = true;
    lab.request(3, "GET", "/orders", "", Some(&shell));
    lab.response_with_model(
        3,
        "/orders",
        &LIST.replace(EDIT, "op_0000000000000002"),
        true,
    );
    let (input, frame) = order(&mut lab, 4, EDIT, None);
    assert_eq!(input.targets[0].origin, "unknown");
    assert_eq!(input.targets[0].page, "missing");
    assert_eq!(frame["input"]["origin"][0]["kind"], "prefetch");
    assert_eq!(
        frame["input"]["origin"][0]["options"],
        serde_json::json!([])
    );
}
