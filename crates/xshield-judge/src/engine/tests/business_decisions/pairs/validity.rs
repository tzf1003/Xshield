use super::*;

#[tokio::test]
async fn the_comparison_is_retired_on_withdrawal_or_policy_change() {
    let headers = headers();
    let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
    radio::fetch_as(
        &judge,
        &site,
        read(D, "/books", 130),
        "application/json",
        r#"[{"id":7,"revoked":true}]"#,
    )
    .await;
    let result = judge.judge(&site, &post(E, &headers, BODY)).await;
    let audit = result.record.trace.business_ai.unwrap();
    assert!(audit.form_pair.is_none());
    assert_eq!(audit.targets[0].source.as_deref(), Some(D));
    let read = judge
        .judge(
            &site,
            &read("req_00000000000000000000000000000036", BOOK, 160),
        )
        .await;
    assert_eq!(
        read.record.trace.business_ai.unwrap().targets[0].origin,
        "revoked"
    );

    let (site, judge) = open("enforce", LINK, DETAIL, MARKUP).await;
    let result = judge
        .judge(&site.with_policy_version(2), &post(D, &headers, BODY))
        .await;
    assert_eq!(result.record.decision_path, DecisionPath::NoSession);
    assert!(result.record.trace.business_ai.unwrap().form_pair.is_none());
}

#[tokio::test]
async fn the_history_must_be_an_unambiguous_foreground_document() {
    for phase in ["history", "submit", "expired", "background"] {
        let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
        let mut headers = headers();
        if phase == "history" {
            headers.push(("sec-purpose".to_owned(), "prefetch".to_owned()));
            radio::fetch(
                &judge,
                &site,
                RequestFacts {
                    query: Some(HISTORY),
                    headers: &headers,
                    ..read(D, BOOK, 125)
                },
                MARKUP,
            )
            .await;
            headers.pop();
        }
        if phase == "background" {
            headers[0].1 = "empty".into();
        }
        if phase == "submit" {
            headers.push(("purpose".to_owned(), "prefetch".to_owned()));
        }
        let mut req = post(E, &headers, BODY);
        if phase == "expired" {
            req.now_ms += 60_000;
        }
        let out = judge.judge(&site, &req).await;
        assert_eq!(out.record.outcome, Outcome::WouldBlock);
        assert!(
            out.record.trace.business_ai.unwrap().form_pair.is_none(),
            "{phase}"
        );
    }
}
