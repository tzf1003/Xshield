use super::*;

const F: &str = "req_00000000000000000000000000000036";
const G: &str = "req_00000000000000000000000000000037";
const H: &str = "req_00000000000000000000000000000038";
const ARTICLE: &str = "/library.php/shelf07/guide";

#[tokio::test]
async fn a_nested_document_uses_the_collection_on_its_exact_link() {
    let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
    let headers = headers();
    let page = |id, path, query, now| RequestFacts {
        headers: &headers,
        query,
        ..read(id, path, now)
    };
    radio::fetch(
        &judge,
        &site,
        page(D, "/books", None, 131),
        &LINK.replace(BOOK, ARTICLE),
    )
    .await;
    for (id, path) in [
        (E, "/library.php/shelf07/another"),
        (F, "/manual.php/shelf07/guide"),
    ] {
        let out = judge.judge(&site, &page(id, path, None, 133)).await;
        assert_eq!(out.record.outcome, Outcome::WouldBlock);
        assert!(
            out.record.trace.business_ai.unwrap().targets[0]
                .source
                .is_none()
        );
    }
    let detail = page(G, ARTICLE, None, 134);
    let out = judge.judge(&site, &detail).await;
    let audit = out.record.trace.business_ai.as_ref().unwrap();
    assert_eq!(audit.targets.len(), 1);
    assert_eq!(audit.targets[0].origin, "allow");
    assert_eq!(audit.targets[0].source.as_deref(), Some(D));
    assert_eq!(out.record.outcome, Outcome::Allowed);
    assert!(judge.recheck_business(&site, out.bound, Some("desk-session"), G, 135));
    // A replaced index ends the exact-link qualification, even when its
    // replacement no longer mentions the directory at all.
    radio::fetch(&judge, &site, page(H, "/books", None, 136), "<p>End</p>").await;
    assert!(!judge.recheck_business(&site, out.bound, Some("desk-session"), G, 140));
}

#[tokio::test]
async fn a_nested_document_keeps_its_origin_when_the_pair_cannot_be_audited() {
    let headers = headers();
    let mut seen = None;
    for (page, inputs, annotated) in [
        (MARKUP.to_owned(), BODY.to_owned(), true),
        (
            MARKUP.replace("<form ", r#"<form target="_self" "#),
            BODY.to_owned(),
            false,
        ),
        (MARKUP.to_owned(), BODY.replace("oldC", "currentB"), true),
        (
            MARKUP.to_owned(),
            BODY.replace("&items%5B%5D=oldC", ""),
            false,
        ),
    ] {
        let (site, judge) = open_at(
            "observe",
            ARTICLE,
            &LINK.replace(BOOK, ARTICLE),
            &DETAIL.replace(BOOK, ARTICLE),
            &page.replace(BOOK, ARTICLE),
        )
        .await;
        let result = judge
            .judge(
                &site,
                &RequestFacts {
                    path: ARTICLE,
                    ..post(D, &headers, &inputs)
                },
            )
            .await;
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(audit.form_pair.is_some(), annotated);
        assert_eq!(audit.policy, "unknown_deny");
        assert_eq!(audit.targets[0].source.as_deref(), Some(A));
        let projection = (audit.action, audit.hook, audit.targets, audit.assessment);
        assert_eq!(seen.get_or_insert_with(|| projection.clone()), &projection);
    }
}

#[tokio::test]
async fn the_index_budget_counts_distinct_destinations() {
    use std::fmt::Write as _;

    for (distinct, expected) in [(1, true), (63, true), (64, false)] {
        let mut index = String::new();
        for n in 0u8..64 {
            let label = n % distinct;
            let a = char::from(b'a' + label / 26);
            let b = char::from(b'a' + label % 26);
            write!(index, r#"<a href="/help/{a}{b}">Help</a>"#).unwrap();
        }
        index.push_str(&LINK.replace(BOOK, ARTICLE));
        let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
        let headers = headers();
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers,
                ..read(D, "/books", 130)
            },
            &index,
        )
        .await;
        let out = judge
            .judge(
                &site,
                &RequestFacts {
                    headers: &headers,
                    ..read(E, ARTICLE, 140)
                },
            )
            .await;
        let audit = out.record.trace.business_ai.unwrap();
        assert_eq!(audit.targets[0].source.as_deref(), expected.then_some(D));
        assert_eq!(out.record.outcome == Outcome::Allowed, expected);
    }
}

#[tokio::test]
async fn an_old_menu_changes_only_the_certainty_of_the_pair() {
    let headers = headers();
    let mut previous = None;
    for (first, second, selected) in [
        ("<p>Read only</p>", MARKUP, true),
        (MARKUP, MARKUP, false),
        (MARKUP, "<p>Read only</p>", false),
    ] {
        let (site, judge) = open_at(
            "observe",
            ARTICLE,
            &LINK.replace(BOOK, ARTICLE),
            &DETAIL.replace(BOOK, ARTICLE),
            &first.replace(BOOK, ARTICLE),
        )
        .await;
        for (id, query, html, now) in [(D, None, DETAIL, 130), (E, Some(HISTORY), second, 140)] {
            radio::fetch(
                &judge,
                &site,
                RequestFacts {
                    headers: &headers,
                    query,
                    ..read(id, ARTICLE, now)
                },
                &html.replace(BOOK, ARTICLE),
            )
            .await;
        }
        let result = judge
            .judge(
                &site,
                &RequestFacts {
                    path: ARTICLE,
                    ..post(F, &headers, BODY)
                },
            )
            .await;
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(audit.form_pair.is_some(), selected);
        assert_eq!(audit.targets[0].source.as_deref(), Some(A));
        let projection = (audit.action, audit.targets, audit.assessment, audit.policy);
        assert_eq!(
            previous.get_or_insert_with(|| projection.clone()),
            &projection
        );
    }
}

#[tokio::test]
async fn a_nested_pair_needs_the_entire_chain_in_the_same_session() {
    for article in [ARTICLE, "/library.php/shelf07/help/guide"] {
        let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
        let headers = headers();
        for (id, path, query, text, now) in [
            (D, "/books", None, LINK, 130),
            (E, article, None, DETAIL, 135),
            (F, article, Some(HISTORY), MARKUP, 140),
        ] {
            radio::fetch(
                &judge,
                &site,
                RequestFacts {
                    headers: &headers,
                    query,
                    ..read(id, path, now)
                },
                &text.replace(BOOK, article),
            )
            .await;
        }
        let result = judge
            .judge(
                &site,
                &RequestFacts {
                    path: article,
                    ..post(G, &headers, BODY)
                },
            )
            .await;
        assert_eq!(result.record.outcome, Outcome::WouldBlock);
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(audit.form_pair.as_ref().map(|p| p.selected), Some([0, 2]));
        assert_eq!(audit.targets[0].source.as_deref(), Some(D));
        assert_eq!(audit.targets[0].origin, "unknown");
        assert_eq!(audit.action, "unknown");
        assert!(judge.recheck_form_pair(&site, result.bound, Some("desk-session"), G, 151));
        assert!(!judge.recheck_form_pair(&site, None, Some("desk-session"), G, 151));
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers,
                ..read(H, "/books", 153)
            },
            "<p>New index</p>",
        )
        .await;
        assert!(!judge.recheck_form_pair(&site, result.bound, Some("desk-session"), G, 155));
    }
}
