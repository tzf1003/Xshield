use super::*;

const LIST: &str = "req_00000000000000000000000000000002";
const AGAIN: &str = "req_00000000000000000000000000000003";
const EDIT: &str = "req_00000000000000000000000000000004";
const SID: &str = "test-session-before";
const NEXT: &str = "test-session-after";
const ROW: &[u8] = br#"[{"orderId":1001,"canEdit":true}]"#;

fn policy(mode: &str, unknown: &str) -> SiteSpec {
    SiteSpec::from_value(&json!({
        "name":"forms", "hosts":["forms.test"], "origin":"http://o:1",
        "session":{"cookie":"SID"}, "entries":["GET /account/session","POST /account/session"],
        "mode":mode, "business_ai":{"on_unknown":unknown}
    }))
    .unwrap()
}

fn login<'a>(id: &'a str, old: Option<&'a str>, now: u64) -> RequestFacts<'a> {
    RequestFacts {
        request_id: id,
        method: "POST",
        content_type: Some("application/x-www-form-urlencoded"),
        body: b"user=editor&passwd=synthetic",
        ..get("/account/session", None, old, now)
    }
}

fn edit(sid: &str) -> RequestFacts<'_> {
    RequestFacts {
        request_id: EDIT,
        method: "PATCH",
        content_type: Some("application/json"),
        body: br#"{"title":"revised"}"#,
        ..get("/orders/1001", None, Some(sid), 40)
    }
}

fn respond(
    judge: &Judge<FakeJev>,
    site: &SiteSpec,
    req: &RequestFacts<'_>,
    decision: &Judgement,
    status: u16,
    issued: Option<&str>,
    body: &[u8],
) -> ObservationSummary {
    assert!(decision.forward);
    judge.observe_bound(
        site,
        &Observation {
            request_id: req.request_id,
            credential: req.credential,
            issued_credential: issued,
            method: req.method,
            path: req.path,
            client: req.client,
            status,
            body,
            would_block: decision.record.outcome == Outcome::WouldBlock,
            skip_learning: decision.skip_learning,
            password: decision.password,
            delivery: crate::engine::Delivery::Answer,
            sent: &decision.sent,
            typed: &decision.typed,
            echo: &decision.echo,
            ..list_response("", req.now_ms + 1)
        },
        None,
        false,
        decision.bound,
    )
}

#[tokio::test]
async fn form_redirect_binds_only_after_both_answers_and_origin_issuance() {
    for (access, safety, unknown, issued, outcome) in [
        ("ALLOW", "BENIGN", "deny", Some(SID), Outcome::Allowed),
        ("ALLOW", "BENIGN", "deny", None, Outcome::Allowed),
        ("ALLOW", "UNKNOWN", "deny", Some(SID), Outcome::WouldBlock),
        ("UNKNOWN", "BENIGN", "deny", Some(SID), Outcome::WouldBlock),
        ("UNKNOWN", "UNKNOWN", "deny", Some(SID), Outcome::WouldBlock),
        ("ALLOW", "UNKNOWN", "allow", Some(SID), Outcome::Unjudged),
    ] {
        let model = FakeJev::new();
        let judge = judge(&model);
        let site = policy("observe", unknown);
        model.answer(access, safety);
        let req = login(RID, None, 10);
        let first = judge.judge(&site, &req).await;
        assert_eq!(first.record.outcome, outcome);
        assert!(first.password);
        let observed = respond(&judge, &site, &req, &first, 302, issued, ROW);
        let bound = issued.is_some() && outcome == Outcome::Allowed;
        assert_eq!(observed.entry_passed, bound);
        assert_eq!(observed.new_values, 0);
        assert_eq!(observed.skip, Some(Skip::Status));
        model.answer("ALLOW", "BENIGN");
        let list = RequestFacts {
            request_id: LIST,
            ..get("/orders", None, Some(SID), 20)
        };
        let second = judge.judge(&site, &list).await;
        if !bound {
            assert_eq!(second.record.decision_path, DecisionPath::NoSession);
            assert!(second.record.trace.unrecognized_credential);
            assert_eq!(model.calls(), 1);
            continue;
        }
        assert_eq!(second.record.context, Some(ContextKind::Session));
        assert_eq!(second.record.outcome, Outcome::Allowed);
        assert_eq!(
            Some(&second.record.session),
            observed.issued_session.as_ref()
        );
        respond(&judge, &site, &list, &second, 200, None, ROW);
        let update = judge.judge(&site, &edit(SID)).await;
        assert_eq!(update.record.outcome, Outcome::Allowed);
        assert_eq!(
            update.record.trace.business_ai.unwrap().targets[0]
                .source
                .as_deref(),
            Some(LIST)
        );
        assert_eq!(model.calls(), 3);
    }
}

#[tokio::test]
async fn cache_revalidation_does_not_count_as_a_login_redirect() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    let req = RequestFacts {
        request_id: RID,
        ..get("/account/session", None, None, 10)
    };
    let first = judge.judge(&site, &req).await;
    let reply = respond(&judge, &site, &req, &first, 304, Some(SID), b"");
    assert!(!reply.entry_passed);
    let next = judge.judge(&site, &edit(SID)).await;
    assert_eq!(next.record.decision_path, DecisionPath::NoSession);
}

#[tokio::test]
async fn a_list_with_unknown_safety_cannot_supply_rows_after_a_valid_login() {
    let model = FakeJev::new();
    let judge = judge(&model);
    let site = policy("observe", "deny");
    let req = login(RID, None, 10);
    let first = judge.judge(&site, &req).await;
    respond(&judge, &site, &req, &first, 302, Some(SID), b"");
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    model.answer("ALLOW", "UNKNOWN");
    let second = judge.judge(&site, &list).await;
    assert_eq!(second.record.context, Some(ContextKind::Session));
    assert_eq!(second.record.outcome, Outcome::WouldBlock);
    let reply = respond(&judge, &site, &list, &second, 200, None, ROW);
    assert_eq!(reply.new_values, 0);
    model.answer("ALLOW", "BENIGN");
    let update = judge.judge(&site, &edit(SID)).await;
    assert_eq!(update.record.outcome, Outcome::WouldBlock);
    let audit = update.record.trace.business_ai.unwrap();
    assert_eq!(audit.policy, "missing_evidence");
    assert!(audit.targets[0].source.is_none());
}

#[tokio::test]
async fn ordinary_redirect_renews_the_session_and_finishes_its_request() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    let req = login(RID, None, 10);
    let first = judge.judge(&site, &req).await;
    respond(&judge, &site, &req, &first, 200, Some(SID), ROW);
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let pending = judge.judge(&site, &list).await;
    let reply = respond(&judge, &site, &list, &pending, 302, Some(NEXT), b"");
    assert!(reply.fresh.is_none());
    assert!(!judge.recheck_business(&site, pending.bound, Some(SID), LIST, 22));
    let update = judge.judge(&site, &edit(NEXT)).await;
    assert!(update.forward);
    assert_eq!(update.record.session, pending.record.session);
    let audit = update.record.trace.business_ai.unwrap();
    assert_eq!(audit.targets[0].source.as_deref(), Some(RID));
}

async fn establish(judge: &Judge<FakeJev>, site: &SiteSpec, id: &str, sid: &str, now: u64) {
    let req = login(id, None, now);
    let first = judge.judge(site, &req).await;
    assert!(respond(judge, site, &req, &first, 200, Some(sid), ROW).entry_passed);
}

fn owner(judge: &Judge<FakeJev>, site: &SiteSpec, sid: &str) -> Option<Digest16> {
    let key = judge.session_key(site.policy_scope(), sid);
    judge.site(site.name()).lock().store.owner_of(&key, 45)
}

async fn check_edit(judge: &Judge<FakeJev>, site: &SiteSpec, sid: &str, source: &str) {
    let update = judge.judge(site, &edit(sid)).await;
    assert_eq!(update.record.outcome, Outcome::Allowed);
    assert_eq!(
        update.record.trace.business_ai.unwrap().targets[0]
            .source
            .as_deref(),
        Some(source)
    );
}

#[tokio::test]
async fn a_late_authentication_failure_or_logout_belongs_to_the_previous_login() {
    for (path, status) in [("/orders", 401), ("/logout", 200)] {
        let judge = judge(&FakeJev::new());
        let site = policy("enforce", "deny");
        establish(&judge, &site, RID, SID, 10).await;
        let prior = RequestFacts {
            request_id: LIST,
            ..get(path, None, Some(SID), 20)
        };
        let pending = judge.judge(&site, &prior).await;
        let again = login(AGAIN, Some(SID), 30);
        let second = judge.judge(&site, &again).await;
        respond(&judge, &site, &again, &second, 200, Some(SID), ROW);
        let late = RequestFacts {
            now_ms: 33,
            ..prior
        };
        respond(&judge, &site, &late, &pending, status, None, b"");
        check_edit(&judge, &site, SID, AGAIN).await;
    }
}

#[tokio::test]
async fn protected_response_rejection_checks_the_dispatched_login() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    establish(&judge, &site, RID, SID, 10).await;
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let pending = judge.judge(&site, &list).await;
    let again = login(AGAIN, Some(SID), 30);
    let second = judge.judge(&site, &again).await;
    respond(&judge, &site, &again, &second, 200, Some(SID), ROW);
    judge.revoke_response(&site, Some(SID), pending.bound, LIST, 33);
    let current = judge.judge(&site, &edit(SID)).await;
    assert_eq!(current.record.outcome, Outcome::Allowed);
    assert_eq!(current.bound, pending.bound);
    judge.revoke_response(&site, Some(SID), current.bound, EDIT, 41);
    assert_eq!(owner(&judge, &site, SID), None);
}

#[tokio::test]
async fn current_logout_and_unauthorized_responses_retire_every_alias() {
    for (path, status) in [("/orders", 401), ("/logout", 200)] {
        let judge = judge(&FakeJev::new());
        let site = policy("enforce", "deny");
        establish(&judge, &site, RID, SID, 10).await;
        let list = RequestFacts {
            request_id: LIST,
            ..get("/orders", None, Some(SID), 20)
        };
        let pending = judge.judge(&site, &list).await;
        respond(&judge, &site, &list, &pending, 200, Some(NEXT), ROW);
        let req = RequestFacts {
            request_id: AGAIN,
            ..get(path, None, Some(NEXT), 30)
        };
        let current = judge.judge(&site, &req).await;
        assert_eq!(current.bound, pending.bound);
        respond(&judge, &site, &req, &current, status, None, b"");
        assert_eq!(owner(&judge, &site, SID), None);
        assert_eq!(owner(&judge, &site, NEXT), None);
        let after = judge.judge(&site, &edit(SID)).await;
        assert_eq!(after.record.decision_path, DecisionPath::NoSession);
    }
}

#[tokio::test]
async fn an_unbound_entry_cannot_join_a_login_completed_during_its_flight() {
    for status in [200, 401] {
        let judge = judge(&FakeJev::new());
        let site = policy("enforce", "deny");
        let req = RequestFacts {
            request_id: RID,
            ..get("/account/session", None, Some(SID), 10)
        };
        let first = judge.judge(&site, &req).await;
        assert!(first.bound.is_none());
        establish(&judge, &site, LIST, SID, 20).await;
        let late = RequestFacts { now_ms: 30, ..req };
        let reply = respond(&judge, &site, &late, &first, status, Some(NEXT), ROW);
        assert_eq!(reply.new_values, 0);
        let other = RequestFacts {
            request_id: AGAIN,
            ..get("/orders", None, Some(NEXT), 35)
        };
        let next = judge.judge(&site, &other).await;
        assert_eq!(next.record.decision_path, DecisionPath::NoSession);
        check_edit(&judge, &site, SID, LIST).await;
    }
}

#[tokio::test]
async fn a_delayed_issuance_preserves_another_logins_cookie_and_alias() {
    for issued in [SID, NEXT] {
        let judge = judge(&FakeJev::new());
        let site = policy("enforce", "deny");
        let req = login(RID, None, 10);
        let pending = judge.judge(&site, &req).await;
        establish(&judge, &site, LIST, SID, 20).await;
        let list = RequestFacts {
            request_id: AGAIN,
            ..get("/orders", None, Some(SID), 30)
        };
        let current = judge.judge(&site, &list).await;
        respond(&judge, &site, &list, &current, 200, Some(NEXT), ROW);
        let late = RequestFacts { now_ms: 33, ..req };
        let reply = respond(&judge, &site, &late, &pending, 302, Some(issued), b"");
        assert!(!reply.entry_passed);
        check_edit(&judge, &site, NEXT, AGAIN).await;
    }
}

#[tokio::test]
async fn a_concurrent_login_keeps_its_credential_when_an_earlier_renewal_finishes() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    establish(&judge, &site, RID, SID, 10).await;
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let pending = judge.judge(&site, &list).await;
    establish(&judge, &site, AGAIN, NEXT, 30).await;
    let late = RequestFacts { now_ms: 33, ..list };
    let reply = respond(&judge, &site, &late, &pending, 200, Some(NEXT), ROW);
    assert_eq!(reply.new_values, 0);
    assert_ne!(owner(&judge, &site, NEXT), pending.bound);
    assert!(!judge.recheck_business(&site, pending.bound, Some(SID), LIST, 35));
    check_edit(&judge, &site, NEXT, AGAIN).await;
}

#[tokio::test]
async fn a_reissued_alias_can_start_its_own_login_after_retiring_its_owner() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    establish(&judge, &site, RID, SID, 10).await;
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let current = judge.judge(&site, &list).await;
    respond(&judge, &site, &list, &current, 200, Some(NEXT), ROW);
    let again = login(AGAIN, Some(NEXT), 30);
    let second = judge.judge(&site, &again).await;
    assert_eq!(current.bound, second.bound);
    let reply = respond(&judge, &site, &again, &second, 200, Some(NEXT), ROW);
    assert_eq!(reply.fresh, Some(Fresh::Login));
    assert_eq!(owner(&judge, &site, SID), None);
    check_edit(&judge, &site, NEXT, AGAIN).await;
}

#[tokio::test]
async fn revalidation_renews_only_the_existing_login_and_learns_no_body() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    establish(&judge, &site, RID, SID, 10).await;
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let pending = judge.judge(&site, &list).await;
    let reply = respond(&judge, &site, &list, &pending, 304, Some(NEXT), ROW);
    assert_eq!(reply.skip, Some(Skip::Status));
    assert_eq!(reply.new_values, 0);
    assert!(reply.issued_session.is_none());
    assert!(!judge.recheck_business(&site, pending.bound, Some(SID), LIST, 22));
    assert_eq!(owner(&judge, &site, NEXT), pending.bound);
    check_edit(&judge, &site, NEXT, RID).await;
}

#[tokio::test]
async fn updating_a_profile_with_cookie_renewal_keeps_the_current_login() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    let req = login(RID, None, 10);
    let first = judge.judge(&site, &req).await;
    let profile = br#"{"profileId":1001,"canEdit":true}"#;
    respond(&judge, &site, &req, &first, 200, Some(SID), profile);
    let update = RequestFacts {
        request_id: LIST,
        path: "/profiles/1001",
        body: br#"{"displayName":"Editor"}"#,
        now_ms: 20,
        ..edit(SID)
    };
    let pending = judge.judge(&site, &update).await;
    let reply = respond(&judge, &site, &update, &pending, 200, Some(NEXT), profile);
    assert!(reply.fresh.is_none() && reply.issued_session.is_none());
    let next = RequestFacts {
        request_id: AGAIN,
        credential: Some(NEXT),
        now_ms: 30,
        ..update
    };
    let second = judge.judge(&site, &next).await;
    assert_eq!(second.record.outcome, Outcome::Allowed);
    assert_eq!(second.bound, pending.bound);
}

#[tokio::test]
async fn repeated_form_login_retires_old_rows_and_outstanding_responses() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    let req = login(RID, None, 10);
    let first = judge.judge(&site, &req).await;
    respond(&judge, &site, &req, &first, 200, Some(SID), ROW);
    let list = RequestFacts {
        request_id: LIST,
        ..get("/orders", None, Some(SID), 20)
    };
    let pending = judge.judge(&site, &list).await;
    let again = login(AGAIN, Some(SID), 30);
    let second = judge.judge(&site, &again).await;
    let observed = respond(&judge, &site, &again, &second, 302, Some(SID), ROW);
    assert!(!judge.recheck_business(&site, pending.bound, Some(SID), LIST, 32));
    assert_eq!(observed.fresh, Some(Fresh::Login));
    let late = RequestFacts { now_ms: 33, ..list };
    respond(&judge, &site, &late, &pending, 200, None, ROW);
    let update = judge.judge(&site, &edit(SID)).await;
    assert_eq!(update.record.context, Some(ContextKind::Session));
    assert!(!update.forward);
    assert_eq!(
        update.record.trace.business_ai.unwrap().targets[0].source,
        None
    );
}

#[tokio::test]
async fn issued_login_rows_belong_only_to_the_new_session() {
    let judge = judge(&FakeJev::new());
    let site = policy("enforce", "deny");
    let req = login(RID, Some(SID), 10);
    let first = judge.judge(&site, &req).await;
    assert!(first.record.trace.unrecognized_credential);
    respond(&judge, &site, &req, &first, 200, Some(NEXT), ROW);
    let old = judge
        .judge(
            &site,
            &RequestFacts {
                request_id: AGAIN,
                ..edit(SID)
            },
        )
        .await;
    assert_eq!(old.record.decision_path, DecisionPath::NoSession);
    let update = judge.judge(&site, &edit(NEXT)).await;
    assert!(update.forward);
    assert_eq!(
        update.record.trace.business_ai.unwrap().targets[0]
            .source
            .as_deref(),
        Some(RID)
    );
}

#[tokio::test]
async fn a_new_sign_in_on_the_same_credential_starts_without_the_old_evidence() {
    // The status and the answer of the second sign-in, and whether it is one.
    for (again, status, kept) in [(true, 200, false), (true, 302, false), (false, 200, true)] {
        let model = FakeJev::new();
        let judge = judge(&model);
        let site = policy("enforce", "deny");
        model.answer("ALLOW", "BENIGN");
        let first = login(RID, None, 10);
        let entered = judge.judge(&site, &first).await;
        respond(&judge, &site, &first, &entered, 302, Some(SID), b"");
        let list = RequestFacts {
            request_id: LIST,
            ..get("/orders", None, Some(SID), 20)
        };
        let listed = judge.judge(&site, &list).await;
        respond(&judge, &site, &list, &listed, 200, None, ROW);
        let next = if again {
            login(AGAIN, Some(SID), 30)
        } else {
            RequestFacts {
                request_id: AGAIN,
                ..get("/orders", None, Some(SID), 30)
            }
        };
        let second = judge.judge(&site, &next).await;
        respond(&judge, &site, &next, &second, status, None, b"[]");
        let update = judge.judge(&site, &edit(SID)).await;
        assert_eq!(
            update.record.outcome == Outcome::Allowed,
            kept,
            "{again} {status}"
        );
    }
}
