use super::*;

fn site() -> SiteSpec {
    SiteSpec::from_value(&json!({
        "name":"reading", "hosts":["desk.test"], "origin":"http://o:1",
        "session":{"cookie":"SID"}, "entries":["GET /home", "POST /home"],
        "mode":"observe","business_ai":{"on_unknown":"deny"}
    }))
    .unwrap()
}

fn issued() -> Observation<'static> {
    Observation {
        request_id: A,
        credential: None,
        issued_credential: Some("desk-session"),
        method: "POST",
        path: "/home",
        status: 303,
        body: b"",
        ..list_response("desk-session", 100)
    }
}

#[tokio::test]
async fn only_an_accepted_entry_issuing_a_new_context_is_its_start() {
    let site = site();
    let judge = Judge::new(ContextKey::new(vec![3; 32]), FakeJev::new());
    let summary = judge.observe(&site, &issued());
    assert!(summary.entry_passed);
    assert!(summary.issued_session.is_some());
    let next = judge.judge(&site, &read(B, "/home", 110)).await;
    let trace = next.record.trace.session.unwrap();
    assert_eq!(trace.context_start_ref.as_deref(), Some(A));
    assert_eq!(trace.login_request_id, None);
    assert!(
        judge
            .jev
            .sent()
            .iter()
            .all(|s| !s.contains("context_start_ref"))
    );
    // A same-context renewal must not relabel the original creation.
    judge.observe(
        &site,
        &Observation {
            request_id: C,
            credential: Some("desk-session"),
            now_ms: 130,
            ..issued()
        },
    );
    let repeated = judge.judge(&site, &read(D, "/home", 140)).await;
    assert_eq!(
        repeated
            .record
            .trace
            .session
            .unwrap()
            .context_start_ref
            .as_deref(),
        Some(A)
    );
}

#[tokio::test]
async fn an_entry_appearance_or_a_discarded_response_is_not_a_creation() {
    let site = site();
    for response in [
        Observation {
            method: "GET",
            status: 200,
            body: b"{}",
            ..issued()
        },
        Observation {
            would_block: true,
            ..issued()
        },
        Observation {
            status: 304,
            ..issued()
        },
        Observation {
            issued_credential: None,
            credential: Some("desk-session"),
            status: 200,
            body: b"{}",
            ..issued()
        },
    ] {
        let judge = Judge::new(ContextKey::new(vec![3; 32]), FakeJev::new());
        judge.observe(&site, &response);
        let next = judge.judge(&site, &read(B, "/home", 110)).await;
        assert!(
            next.record
                .trace
                .session
                .and_then(|s| s.context_start_ref)
                .is_none()
        );
    }
}
