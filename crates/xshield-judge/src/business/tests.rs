use super::*;

#[test]
fn explicit_prohibition_and_conflicting_display_have_distinct_meanings() {
    use xshield_core::context::business::TargetEvidence;
    let mut input = BusinessInput {
        action: "edit".into(),
        targets: vec![TargetEvidence {
            source: crate::context::request_text(1),
            origin: "allow".into(),
            page: "disabled".into(),
            conflict: true,
            ..TargetEvidence::default()
        }],
        ..BusinessInput::default()
    };
    assert!(!confirmed_denial(&input));
    input.targets[0].origin = "deny".into();
    assert!(confirmed_denial(&input));
}

use crate::context::{ContextStore, request_text};
use crate::values::extract_request;
use xshield_core::context::IdentityRole;
use xshield_core::context::business::PageItem;

mod authored;
mod clicks;
mod entries;
mod formats;
mod forms;
mod narrowed;
mod numbers;
mod offers;
mod operations;
mod options;
mod own_numbers;
mod parents;
mod served;
mod session_order;
mod shown;
mod typed;
mod workflow;

const MINUTE: u64 = 60_000;

fn rid(index: u128) -> String {
    request_text(index).unwrap()
}

fn report(document: u128, seq: u32, source: u128, id: &str, state: &str) -> PageReport {
    PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        page: rid(document),
        seq,
        prefetch: false,
        items: vec![PageItem {
            tamper: None,
            clicked: false,
            source: rid(source),
            object: id.into(),
            action: "edit".into(),
            state: state.into(),
            selection: None,
        }],
    }
}

struct Lab {
    key: ContextKey,
    site: SiteSpec,
    store: ContextStore,
    now: u64,
    // What is kept for every login. Off unless a test turns it on.
    site_wide: Option<super::Shared>,
    // The method that a response answers.
    answers: &'static str,
    delivery: crate::engine::Delivery,
    // Whether requests carry the credential of a login.
    signed_in: bool,
}

impl Lab {
    fn new() -> Self {
        Self {
            key: ContextKey::new(vec![3; 32]),
            site: SiteSpec::from_json(
                r#"{
                "name":"demo","hosts":["local.test"],"origin":"http://local.test",
                "session":{"cookie":"SID"},"entries":["GET /","POST /login","GET /orders"],
                "advanced":{"secret_fields":["privatefield"]},
                "business_ai":{"evidence_ttl_minutes":1}}"#,
            )
            .unwrap(),
            store: ContextStore::new(),
            now: 1000,
            site_wide: None,
            answers: "GET",
            delivery: crate::engine::Delivery::Answer,
            signed_in: true,
        }
    }

    fn session(&mut self) -> &mut SessionContext {
        self.store.session([4; 16], [7; 16], self.now)
    }

    fn request(
        &mut self,
        id: u128,
        method: &str,
        path: &str,
        json: &str,
        page: Option<&PageReport>,
    ) -> BusinessInput {
        self.send(id, method, path, json, "application/json", page)
    }

    fn send(
        &mut self,
        id: u128,
        method: &str,
        path: &str,
        body: &str,
        media: &str,
        page: Option<&PageReport>,
    ) -> BusinessInput {
        let (path, query) = path
            .split_once('?')
            .map_or((path, None), |(p, q)| (p, Some(q)));
        let req = RequestFacts {
            request_id: &rid(id),
            method,
            path,
            query,
            content_type: Some(media),
            body: body.as_bytes(),
            credential: self.signed_in.then_some("the-credential-of-this-login"),
            client: "",
            now_ms: self.now,
            route: None,
            request_headers: &[],
            headers: &[],
            method_overrides: &[],
            body_over_limit: false,
        };
        let values = extract_request(path, query, req.content_type, req.body);
        let stance = (self.site_wide.as_ref())
            .map_or_else(crate::business::Stance::default, |shared| {
                shared.envelopes.stance(&self.key, path, &shared.kinds)
            });
        let mut pending =
            RequestEvidence::extract_for(&self.key, &self.site, &req, &values, page, None, stance)
                .0;
        if let Some(shared) = self.site_wide.as_mut()
            && let Some(asked) = pending.asked.take()
        {
            shared.envelopes.expect(id, asked);
        }
        let session = self.store.session([4; 16], [7; 16], self.now);
        let mut audit = super::FormAudit::default();
        let input = pending.apply_for(Some(session), self.site_wide.as_ref(), None, &mut audit);
        if let Some(shared) = self.site_wide.as_mut() {
            let session = self.store.session([4; 16], [7; 16], self.now);
            super::store_written(shared, Some(session), audit.writes);
        }
        input
    }

    fn response(&mut self, id: u128, path: &str, text: &str) {
        self.response_with_model(id, path, text, false);
    }

    fn response_with_model(&mut self, id: u128, path: &str, text: &str, local: bool) {
        let obs = Observation {
            request_id: &rid(id),
            credential: None,
            location: None,
            issued_credential: None,
            client: "",
            method: self.answers,
            path,
            status: 200,
            route: None,
            // JSON after a blank is labelled as a page, as PHP does.
            content_type: Some(if text.starts_with(['<', ' ']) {
                "text/html"
            } else {
                "application/json"
            }),
            body: text.as_bytes(),
            unread: None,
            would_block: false,
            now_ms: self.now,
            sent: &[],
            typed: &[],
            echo: &[],
            skip_learning: false,
            password: false,
            delivery: self.delivery,
        };
        let mut evidence = OriginEvidence::extract_for(&self.key, &self.site, &obs, local);
        if let Some(shared) = &mut self.site_wide {
            evidence.distrust(shared);
            shared.names.learn(evidence.names());
            shared.kinds.learn(evidence.kinds());
            shared.columns.learn(evidence.numbers());
            if let Some(asked) = shared.envelopes.answered(id) {
                shared.envelopes.learn(
                    &self.key,
                    asked,
                    obs.status,
                    obs.content_type,
                    obs.delivery,
                    obs.body,
                );
            }
        }
        evidence.publish(self.session());
    }

    fn fetch(&mut self, id: u128, path: &str, text: &str) {
        self.request(id, "GET", path, "", None);
        self.response(id, path.split('?').next().unwrap(), text);
    }

    fn edit(&mut self, id: u128, object: u64) -> BusinessInput {
        self.request(
            id,
            "POST",
            "/save",
            &format!(r#"{{"action":"edit","id":{object},"title":"draft"}}"#),
            None,
        )
    }

    fn valid(&mut self, id: u128) -> bool {
        let now = self.now;
        recheck(self.session(), &rid(id), now)
    }
}

#[test]
fn parallel_equivalent_refresh_preserves_a_live_decision_but_regrant_cannot_resurrect_it() {
    let mut lab = Lab::new();
    let granted = r#"[{"id":11,"canEdit":true}]"#;
    lab.fetch(1, "/orders", granted);
    lab.edit(2, 11);
    lab.now += 100;
    lab.fetch(3, "/orders", granted);
    assert!(lab.valid(2));
    lab.fetch(4, "/orders", r#"[{"id":11,"canEdit":false}]"#);
    assert!(!lab.valid(2));
    lab.fetch(5, "/orders", granted);
    assert!(!lab.valid(2));
    assert_eq!(lab.edit(6, 11).targets[0].origin, "allow");
    lab.now += MINUTE;
    assert!(!lab.valid(6));
    lab.fetch(7, "/orders", granted);
    assert!(!lab.valid(6));
}

#[test]
fn action_flags_remain_with_their_row_and_field_paths_survive_batching() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"{"rows":[{"id":11,"canEdit":true,"canApprove":false},{"id":12,"canEdit":false},{"id":13}]}"#);
    let body = r#"{"items":[{"id":13,"title":null},{"id":12,"title":"text"},{"id":11,"details":{"price":2}}],"action":"edit"}"#;
    let input = lab.request(2, "POST", "/save", body, None);
    assert_eq!(
        input
            .targets
            .iter()
            .map(|t| t.origin.as_str())
            .collect::<Vec<_>>(),
        ["unknown", "deny", "allow"]
    );
    assert_eq!(input.fields, ["items[].title", "items[].details.price"]);
    assert!(confirmed_denial(&input));
    let approve = lab.request(3, "POST", "/save", r#"{"id":11,"action":"approve"}"#, None);
    assert!(confirmed_denial(&approve));
    assert_eq!(approve.action, "approve");
    lab.fetch(
        4,
        "/orders",
        r#"[{"id":12,"canEdit":false},{"id":11,"canEdit":true}]"#,
    );
    assert_eq!(lab.edit(5, 11).targets[0].origin, "allow");
    assert_eq!(lab.edit(6, 12).targets[0].origin, "deny");
}

#[test]
fn html_and_browser_sources_are_independent_and_never_confer_on_another_row() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", r#"<html><tr data-id="11"><button data-action="edit">Change</button></tr><a href='/orders/12/edit'>Edit</a><tr data-id='13'><button disabled data-action='edit'>Edit</button></tr></html>"#);
    assert_eq!(lab.edit(2, 11).targets[0].origin, "allow");
    assert_eq!(lab.edit(3, 12).targets[0].origin, "allow");
    assert_eq!(lab.edit(4, 13).targets[0].origin, "unknown");
    let input = lab.request(
        5,
        "PATCH",
        "/orders/11",
        "{}",
        Some(&report(1, 1, 1, "11", "disabled")),
    );
    assert!(!confirmed_denial(&input));
    assert_eq!(input.hook, "conflict");
    assert!(input.targets[0].conflict);
    let other = lab.request(
        6,
        "PATCH",
        "/orders/13",
        "{}",
        Some(&report(1, 2, 1, "13", "enabled")),
    );
    assert_eq!(other.targets[0].page, "enabled");
    assert_eq!(other.targets[0].origin, "unknown");
}

#[test]
fn login_shell_accepts_only_session_rows_and_monotone_page_reports() {
    let mut lab = Lab::new();
    lab.fetch(
        2,
        "/login",
        r#"{"principal":{"userId":"a","tenantId":"first","role":"owner"}}"#,
    );
    lab.fetch(3, "/orders", r#"[{"id":11},{"id":12}]"#);
    let page = report(1, 2, 3, "11", "enabled");
    let input = lab.request(4, "PATCH", "/orders/11", "{}", Some(&page));
    assert_eq!(input.hook, "valid");
    assert_eq!(input.targets[0].page, "enabled");
    assert_eq!(
        lab.request(5, "PATCH", "/orders/12", "{}", Some(&page))
            .hook,
        "duplicate"
    );
    let old = report(1, 1, 3, "11", "disabled");
    // It was sent first. It explains its own request and changes no state.
    let overtaken = lab.request(6, "PATCH", "/orders/11", "{}", Some(&old));
    assert_eq!(overtaken.hook, "valid");
    assert_eq!(overtaken.targets[0].page, "enabled");
    assert_eq!(lab.edit(7, 11).targets[0].page, "enabled");
    let missing = report(1, 3, 3, "15", "enabled");
    let input = lab.request(8, "PATCH", "/orders/15", "{}", Some(&missing));
    assert_eq!(input.hook, "mismatch");
    assert_eq!(input.targets[0].origin, "absent");
    assert_eq!(lab.edit(9, 12).targets[0].page, "missing");
}

#[test]
fn prefetch_waits_for_display_of_this_action_and_preserves_other_pages() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2, "/orders?page=1", r#"[{"id":11,"canEdit":true}]"#);
    let prefetch = PageReport {
        button: None,
        tamper: None,
        scripted: false,
        v: 1,
        page: rid(1),
        seq: 1,
        prefetch: true,
        items: Vec::new(),
    };
    lab.request(3, "GET", "/orders?page=2", "", Some(&prefetch));
    lab.response(3, "/orders", r#"[{"id":12,"actions":["edit","approve"]}]"#);
    assert_eq!(lab.edit(4, 12).targets[0].origin, "prefetch");
    let display = report(1, 2, 3, "12", "enabled");
    let input = lab.request(5, "PATCH", "/orders/12", "{}", Some(&display));
    assert_eq!(input.targets[0].origin, "allow");
    assert_eq!(input.targets[0].page, "enabled");
    assert_eq!(
        lab.request(6, "POST", "/orders/12/approve", "{}", None)
            .targets[0]
            .origin,
        "prefetch"
    );
    assert_eq!(lab.edit(7, 11).targets[0].origin, "allow");
}

#[test]
fn inferred_identity_and_declared_claims_retire_inflight_requests() {
    for change in [
        r#"{"userId":"b"}"#,
        r#"{"tenantId":"two"}"#,
        r#"{"role":"reader"}"#,
    ] {
        let mut lab = Lab::new();
        lab.fetch(
            1,
            "/me",
            r#"{"userId":"a","tenantId":"one","role":"editor"}"#,
        );
        lab.fetch(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
        lab.edit(3, 11);
        lab.request(4, "GET", "/orders", "", None);
        lab.fetch(5, "/me", change);
        lab.response(4, "/orders", r#"[{"id":11,"canEdit":true}]"#);
        assert!(!lab.valid(3));
        assert_eq!(lab.edit(6, 11).targets[0].origin, "absent");
    }
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.edit(2, 11);
    lab.session().declare_identity(
        &ContextKey::new(vec![8; 32]),
        &[(IdentityRole::Org, "second")],
    );
    assert!(!lab.valid(2));
    assert_eq!(lab.edit(3, 11).targets[0].origin, "absent");
}

#[test]
fn prior_denial_survives_echoes_out_of_order_and_delayed_page_reports() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    let grant = r#"[{"id":11,"canEdit":true}]"#;
    lab.fetch(2, "/orders", grant);
    lab.request(3, "GET", "/orders", "", None);
    lab.fetch(4, "/orders", r#"[{"id":11,"revoked":true}]"#);
    lab.response(3, "/orders", grant);
    let page = report(1, 1, 2, "11", "enabled");
    let old = lab.request(5, "PATCH", "/orders/11", "{}", Some(&page));
    assert_eq!(old.targets[0].origin, "revoked");
    assert!(confirmed_denial(&old));
    assert!(!lab.valid(5));
    lab.request(6, "POST", "/save", r#"{"id":11,"canEdit":true}"#, None);
    lab.response(6, "/save", grant);
    let ui = report(1, 2, 4, "11", "enabled");
    let request = lab.request(
        7,
        "POST",
        "/save",
        r#"{"id":11,"action":"edit"}"#,
        Some(&ui),
    );
    assert!(confirmed_denial(&request));
    assert_eq!(request.targets[0].origin, "revoked");
    lab.fetch(8, "/orders", grant);
    assert_eq!(lab.edit(9, 11).targets[0].origin, "allow");
}

#[test]
fn clock_is_per_action_and_per_object_polling_and_page_reports_never_renew() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        2,
        "/orders",
        r#"[{"id":11,"canEdit":true,"canApprove":true},{"id":12,"canEdit":true}]"#,
    );
    lab.now += MINUTE / 2;
    lab.fetch(
        3,
        "/orders?poll=1",
        r#"[{"id":11,"canEdit":true},{"id":12,"canEdit":true}]"#,
    );
    lab.fetch(4, "/orders", r#"[{"id":11,"canApprove":true}]"#);
    lab.request(
        5,
        "PATCH",
        "/orders/12",
        "{}",
        Some(&report(1, 1, 2, "12", "enabled")),
    );
    lab.now += MINUTE / 2;
    assert_eq!(lab.edit(6, 11).targets[0].origin, "expired");
    assert_eq!(lab.edit(7, 12).targets[0].origin, "expired");
    assert_eq!(
        lab.request(8, "POST", "/orders/11/approve", "{}", None)
            .targets[0]
            .origin,
        "allow"
    );
    lab.now += MINUTE / 2;
    assert_eq!(
        lab.request(9, "POST", "/orders/11/approve", "{}", None)
            .targets[0]
            .origin,
        "expired"
    );
}

#[test]
fn registered_entries_still_extract_query_path_and_rpc_targets() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canEdit":true},{"id":12,"canEdit":false}]"#,
    );
    let input = lab.request(2, "GET", "/orders?action=edit&ids=11%2C12", "", None);
    assert_eq!(input.action, "edit");
    assert_eq!(input.targets.len(), 2);
    assert!(confirmed_denial(&input));
    let rpc = lab.request(3,"POST","/rpc",r#"{"jsonrpc":"2.0","method":"Order.update","id":888,"params":{"orderId":11,"title":"new"}}"#,None);
    assert_eq!(rpc.action, "edit");
    assert_eq!(rpc.targets.len(), 1);
    assert_eq!(rpc.targets[0].origin, "allow");
    let view = lab.request(4, "GET", "/orders/11", "", None);
    assert_eq!(view.action, "view");
    assert_eq!(view.targets[0].origin, "unknown");
    let multi = lab.request(
        5,
        "POST",
        "/save",
        r#"{"items":[{"id":11,"action":"edit"},{"id":12,"action":"approve"}]}"#,
        None,
    );
    assert!(multi.incomplete);
    assert!(!confirmed_denial(&multi));
}

#[test]
fn capacity_maintains_many_inflight_checks_and_retired_exchanges_cannot_teach() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    for n in 2..=129 {
        lab.edit(n, 11);
    }
    for n in 2..=129 {
        assert!(lab.valid(n));
    }
    cancel(lab.session(), &rid(2));
    assert!(!lab.valid(2));
    lab.response(2, "/save", r#"[{"id":22,"canEdit":true}]"#);
    assert_eq!(lab.edit(130, 22).targets[0].origin, "absent");
    lab.now += 121_000;
    assert!(!lab.valid(129));
}

#[test]
fn duplicate_fields_and_overflow_are_explicit_gaps() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canEdit":false,"canEdit":true}]"#,
    );
    let input = lab.edit(2, 11);
    assert!(input.incomplete);
    assert_eq!(input.targets[0].origin, "absent");
    let fields = (0..129)
        .map(|i| format!(r#""column{i}":true"#))
        .collect::<Vec<_>>()
        .join(",");
    let input = lab.request(3, "PATCH", "/orders/11", &format!("{{{fields}}}"), None);
    assert_eq!(input.fields.len(), 128);
    assert!(input.incomplete);
    let ids = (1..=257)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let input = lab.request(4, "POST", "/save", &format!(r#"{{"ids":[{ids}]}}"#), None);
    // None of them was shown, so one stands for all that were read.
    assert_eq!(input.targets.len(), 1);
    assert_eq!(input.targets[0].detail.alike.len(), 255);
    assert!(input.incomplete);
}

#[test]
fn a_large_batch_keeps_every_object_that_differs() {
    let mut lab = Lab::new();
    let row = |i: u32| format!(r#"{{"id":{i},"canEdit":{}}}"#, i != 150);
    let rows: Vec<_> = (101..=300).map(row).collect();
    lab.fetch(1, "/orders", &format!("[{}]", rows.join(",")));
    let mut send = |id, ids: std::ops::RangeInclusive<u32>| {
        let ids: Vec<_> = ids.map(|i| i.to_string()).collect();
        let body = format!(r#"{{"ids":[{}],"ward":4}}"#, ids.join(","));
        let input = lab.request(id, "PUT", "/orders/batch", &body, None);
        assert!(!input.incomplete);
        let origins = input.targets.iter().map(|t| t.origin.clone());
        (origins.collect::<Vec<_>>(), input.action)
    };
    assert_eq!(send(2, 151..=300), (vec!["allow".into()], "edit".into()));
    assert_eq!(
        send(3, 120..=301).0,
        ["allow", "deny", "absent"].map(String::from)
    );
}

#[test]
fn response_and_request_nested_fields_only_disclose_scoped_references() {
    let mut lab = Lab::new();
    lab.fetch(1,"/catalog",r#"{"loans":[{"loanId":"L-3123","permissions":{"edit":true},"rooms":[{"id":22,"canEdit":false}]}]}"#);
    let input=lab.request(2,"POST","/renew",r#"{"loanId":"L-3123","op":"edit","payload":{"duration":14,"privateField":"not-shared","token":"sensitive"}}"#,None);
    assert_eq!(input.fields, ["payload.duration"]);
    assert_eq!(input.targets[0].origin, "allow");
    let json = serde_json::to_string(&input).unwrap();
    for value in ["L-3123", "not-shared", "privateField", "token", "sensitive"] {
        assert!(!json.contains(value));
    }
    assert_eq!(
        lab.request(3, "PATCH", "/rooms/22", "{}", None).targets[0].origin,
        "deny"
    );
}

#[test]
fn current_enabled_reports_retain_both_deny_and_revoked_origin_states() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        2,
        "/orders",
        r#"[{"id":11,"canEdit":false},{"id":12,"revoked":true}]"#,
    );
    for (i, (id, expected)) in [("11", "deny"), ("12", "revoked")].iter().enumerate() {
        let page = report(1, u32::try_from(i).unwrap() + 1, 2, id, "enabled");
        let result = lab.request(
            3 + i as u128,
            "PATCH",
            &format!("/orders/{id}"),
            "{}",
            Some(&page),
        );
        assert_eq!(result.targets[0].origin, *expected);
        assert_eq!(result.targets[0].page, "enabled");
        assert!(result.targets[0].conflict);
        assert!(confirmed_denial(&result));
    }
}

#[test]
fn changed_write_set_is_checked_for_each_target_before_dispatch() {
    let mut lab = Lab::new();
    lab.fetch(1,"/orders",r#"[{"id":11,"canEdit":true,"editableFields":["title"]},{"id":12,"canEdit":true,"write_fields":["amount"]}]"#);
    assert_eq!(lab.edit(2, 11).targets[0].origin, "allow");
    assert!(lab.valid(2));
    let input = lab.request(
        3,
        "POST",
        "/save",
        r#"{"items":[{"id":11,"title":"draft"},{"id":12,"title":"other"}]}"#,
        None,
    );
    assert_eq!(input.targets[0].origin, "allow");
    assert_eq!(input.targets[1].origin, "deny");
    assert!(confirmed_denial(&input));
    lab.fetch(
        4,
        "/orders",
        r#"[{"id":11,"canEdit":true,"editableFields":["notes"]}]"#,
    );
    assert!(!lab.valid(2));
    assert!(confirmed_denial(&lab.edit(5, 11)));
    let mixed = lab.request(
        6,
        "POST",
        "/save",
        r#"{"items":[{"id":11,"notes":"note"},{"id":12,"amount":7}]}"#,
        None,
    );
    assert!(!confirmed_denial(&mixed));
    assert!(mixed.targets.iter().all(|t| t.origin == "allow"));
    assert!(lab.valid(6));
}

#[test]
fn unqualified_target_cannot_borrow_another_collections_decision() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.fetch(2, "/rooms", r#"[{"id":11,"canEdit":false}]"#);
    let input = lab.edit(3, 11);
    assert!(input.incomplete);
    assert!(!confirmed_denial(&input));
    assert_eq!(
        lab.request(4, "PATCH", "/orders/11", "{}", None).targets[0].origin,
        "allow"
    );
    assert!(confirmed_denial(&lab.request(
        5,
        "PATCH",
        "/rooms/11",
        "{}",
        None
    )));
}

#[test]
fn version_change_retains_new_facts_when_a_prior_release_finishes_late() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.request(2, "GET", "/orders", "", None);
    let before = lab.site.clone();
    lab.site = lab.site.with_policy_version(22);
    assert_eq!(lab.edit(3, 11).targets[0].origin, "absent");
    lab.fetch(4, "/orders", r#"[{"id":11,"canEdit":false}]"#);
    let after = std::mem::replace(&mut lab.site, before);
    lab.response(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.site = after;
    assert!(confirmed_denial(&lab.edit(5, 11)));
}

#[test]
fn multi_source_and_link_actions_remain_local_to_the_referenced_object() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(2,"/orders",r#"[{"id":11,"_links":{"edit":{"href":"/orders/11/edit"}}},{"id":12,"actions":[{"rel":"edit","href":"/orders/11/edit"}]}]"#);
    assert_eq!(lab.edit(3, 11).targets[0].origin, "allow");
    assert_eq!(lab.edit(4, 12).targets[0].origin, "unknown");
    lab.fetch(5, "/orders", r#"[{"id":11}]"#);
    let disabled = report(1, 1, 5, "11", "disabled");
    let input = lab.request(6, "PATCH", "/orders/11", "{}", Some(&disabled));
    assert!(input.targets[0].conflict);
    assert_eq!(input.targets[0].source, Some(rid(2)));
    assert!(!confirmed_denial(&input));
    assert!(!lab.valid(3));
}

#[test]
fn preloaded_write_limits_hold_after_display() {
    let mut lab = Lab::new();
    lab.fetch(1, "/", "<html></html>");
    lab.fetch(
        2,
        "/orders?prefetch=1",
        r#"[{"id":11,"canEdit":true,"writableFields":["title"]}]"#,
    );
    let page = report(1, 1, 2, "11", "enabled");
    let input = lab.request(
        3,
        "PATCH",
        "/orders/11",
        r#"{"title":"accepted"}"#,
        Some(&page),
    );
    assert_eq!(input.targets[0].origin, "allow");
    let other = lab.request(4, "PATCH", "/orders/11", r#"{"cost":4}"#, None);
    assert!(confirmed_denial(&other));
}

#[test]
fn unlabelled_rpc_does_not_guess_edit_and_nested_query_ids_are_all_retained() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canEdit":false},{"id":12,"canEdit":true}]"#,
    );
    let unknown = lab.request(2, "POST", "/rpc", r#"{"id":11}"#, None);
    assert_eq!(unknown.action, "unknown");
    assert!(!confirmed_denial(&unknown));
    let list = lab.request(
        3,
        "GET",
        "/orders?action=edit&ids[0]=11&ids[1]=12",
        "",
        None,
    );
    assert_eq!(list.targets.len(), 2);
    assert_eq!(list.targets[0].origin, "deny");
    assert_eq!(list.targets[1].origin, "allow");
}

#[test]
fn a_new_alphabetic_detail_is_a_candidate_even_before_its_first_listing() {
    let mut lab = Lab::new();
    let first = lab.request(1, "GET", "/api/orders/alpha", "", None);
    assert_eq!(first.action, "view");
    assert_eq!(first.targets[0].origin, "absent");
    lab.fetch(2, "/orders", r#"[{"id":"alpha","canView":true}]"#);
    let second = lab.request(3, "GET", "/api/orders/alpha", "", None);
    assert_eq!(second.targets[0].origin, "allow");
    assert_eq!(first.targets[0].object, second.targets[0].object);
}

#[test]
fn an_evicted_grant_cannot_be_recreated_by_an_older_inflight_page() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canEdit":true},{"id":12,"canEdit":false}]"#,
    );
    lab.request(2, "GET", "/orders", "", None);
    for (id, from) in (6..).zip((100..5220).step_by(1024)) {
        let rows = (from..from + 1024)
            .map(|i| format!(r#"{{"id":{i}}}"#))
            .collect::<Vec<_>>()
            .join(",");
        lab.fetch(id, "/orders", &format!("[{rows}]"));
    }
    lab.response(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    let input = lab.edit(14, 11);
    assert_eq!(input.targets[0].origin, "absent");
    assert!(input.incomplete);
    assert!(confirmed_denial(&lab.edit(15, 12)));
}

#[test]
fn direct_identity_change_retires_responses_even_before_the_next_request() {
    let mut lab = Lab::new();
    let rows = r#"[{"id":11,"canEdit":true}]"#;
    lab.fetch(1, "/orders", rows);
    lab.request(2, "GET", "/orders", "", None);
    let key = ContextKey::new(vec![8; 32]);
    lab.session()
        .declare_identity(&key, &[(IdentityRole::Org, "next")]);
    lab.response(2, "/orders", rows);
    assert_eq!(lab.edit(3, 11).targets[0].origin, "absent");
    lab.fetch(4, "/orders", rows);
    assert_eq!(lab.edit(5, 11).targets[0].origin, "allow");
}

#[test]
fn configured_claim_change_keeps_only_the_declaring_responses_own_rows() {
    let mut lab = Lab::new();
    lab.fetch(1, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    lab.request(2, "GET", "/orders", "", None);
    lab.request(3, "GET", "/orders", "", None);
    let claims =
        crate::context::SessionIdentity::prepare_claims(&lab.key, &[(IdentityRole::Org, "next")]);
    assert!(
        lab.session()
            .refresh_identity(&claims, &[IdentityRole::Org])
    );
    assert!(!lab.valid(2));
    lab.response(3, "/orders", r#"[{"id":12,"canEdit":true}]"#);
    lab.response(2, "/orders", r#"[{"id":11,"canEdit":true}]"#);
    assert_eq!(lab.edit(4, 11).targets[0].origin, "absent");
    assert_eq!(lab.edit(5, 12).targets[0].origin, "allow");
}

#[test]
fn identical_parallel_rows_with_unknown_actions_preserve_the_original_expiry() {
    let mut lab = Lab::new();
    let rows = r#"[{"id":11}]"#;
    lab.fetch(1, "/orders", rows);
    assert_eq!(lab.edit(2, 11).targets[0].origin, "unknown");
    lab.now += MINUTE / 2;
    lab.fetch(3, "/orders", rows);
    assert!(lab.valid(2));
    lab.now += MINUTE / 2;
    assert!(!lab.valid(2));
    assert_eq!(lab.edit(4, 11).targets[0].origin, "unknown");
    lab.fetch(5, "/orders", r#"[{"id":11,"canEdit":false}]"#);
    assert!(!lab.valid(4));
}

#[test]
fn edit_recheck_distinguishes_repeated_fields_from_restriction_and_restoration() {
    let mut lab = Lab::new();
    let grant = r#"[{"id":11,"canEdit":true,"writableFields":["title","amount"]}]"#;
    lab.fetch(1, "/orders", grant);
    lab.edit(2, 11);
    lab.fetch(
        3,
        "/orders",
        r#"[{"id":11,"canEdit":true,"writableFields":["amount","title"]}]"#,
    );
    assert!(lab.valid(2));
    lab.fetch(
        4,
        "/orders",
        r#"[{"id":11,"canEdit":true,"writableFields":["amount"]}]"#,
    );
    assert!(!lab.valid(2));
    lab.fetch(5, "/orders", grant);
    assert!(!lab.valid(2));
    assert_eq!(lab.edit(6, 11).targets[0].origin, "allow");
}

#[test]
fn withdrawing_a_record_also_retires_declared_operations_and_in_flight_grants() {
    let mut lab = Lab::new();
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canArchive":true,"canPublish":false}]"#,
    );
    let archive = r#"{"id":11,"action":"archive"}"#;
    let ready = lab.request(2, "POST", "/save", archive, None);
    assert_eq!(ready.declared_operation.as_deref(), Some("archive"));
    assert!(lab.valid(2));
    assert!(confirmed_denial(&lab.request(
        3,
        "POST",
        "/save",
        r#"{"id":11,"action":"publish"}"#,
        None
    )));
    lab.fetch(4, "/orders", r#"[{"id":11,"revoked":true}]"#);
    assert!(!lab.valid(2));
    assert!(confirmed_denial(
        &lab.request(5, "POST", "/save", archive, None)
    ));
    lab.fetch(6, "/orders", r#"[{"id":11,"canArchive":true}]"#);
    assert!(!lab.valid(2));
    assert_eq!(
        lab.request(7, "POST", "/save", archive, None)
            .declared_operation
            .as_deref(),
        Some("archive")
    );
}

#[test]
fn a_single_revoked_action_does_not_withdraw_other_offers_but_a_negative_prefetch_does() {
    let mut lab = Lab::new();
    let archive = r#"{"id":11,"action":"archive"}"#;
    lab.fetch(
        1,
        "/orders",
        r#"[{"id":11,"canArchive":true,"canEdit":true}]"#,
    );
    lab.fetch(
        2,
        "/orders",
        r#"[{"id":11,"actions":[{"action":"edit","revoked":true}]}]"#,
    );
    assert!(confirmed_denial(&lab.edit(3, 11)));
    assert_eq!(
        lab.request(4, "POST", "/save", archive, None)
            .declared_operation
            .as_deref(),
        Some("archive")
    );
    assert!(lab.valid(4));
    lab.fetch(5, "/orders?prefetch=1", r#"[{"id":11,"canArchive":false}]"#);
    assert!(!lab.valid(4));
    assert!(confirmed_denial(
        &lab.request(6, "POST", "/save", archive, None)
    ));
    lab.fetch(7, "/orders?prefetch=1", r#"[{"id":11,"canArchive":true}]"#);
    assert!(confirmed_denial(
        &lab.request(8, "POST", "/save", archive, None)
    ));
}
