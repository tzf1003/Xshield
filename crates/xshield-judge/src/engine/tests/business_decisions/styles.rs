use super::*;
use crate::engine::PageFetch;

const HOST: &str = "https://desk.test:443";
const STYLE: &str = "/assets/forms.css";
const HTML: &[u8] = br#"<html><head><link rel="stylesheet" href="/assets/forms.css?spring1"></head><body></body></html>"#;

fn client(case: &'static str) -> Judge<FormReader> {
    Judge::new(
        ContextKey::new(vec![1; 32]),
        FormReader {
            fake: FakeJev::new(),
            case,
            generation: AtomicUsize::new(1),
        },
    )
}

fn page(
    judge: &Judge<FormReader>,
    site: &SiteSpec,
    visitor: Visitor,
    rid: &str,
    html: &[u8],
    time: u64,
) {
    judge.observe_with_visitor(
        site,
        &Observation {
            request_id: rid,
            path: "/login",
            credential: None,
            content_type: Some("text/html"),
            body: html,
            ..list_response("", time)
        },
        Some(visitor.with_request_origin(HOST, true, PageFetch::Document)),
        true,
    );
}

fn style(headers: &[(String, String)]) -> RequestFacts<'_> {
    RequestFacts {
        headers,
        request_id: B,
        ..get(STYLE, Some("spring1"), None, 120)
    }
}

fn referer() -> Vec<(String, String)> {
    vec![
        ("referer".into(), "https://desk.test/login".into()),
        ("sec-fetch-site".into(), "same-origin".into()),
        ("sec-fetch-dest".into(), "style".into()),
        ("sec-fetch-mode".into(), "no-cors".into()),
    ]
}

#[tokio::test]
async fn checked_style_is_judged_each_time_and_rechecked_before_delivery() {
    let site = policy("deny", "deny");
    let judge = client("ok");
    let (visit, opaque) = judge.issue_visitor(site.name(), 1, A);
    page(&judge, &site, visit, A, HTML, 100);
    let headers = referer();
    let mut req = style(&headers);
    let mut last = None;
    for id in [B, C] {
        req.request_id = id;
        let live = judge
            .visitor(site.name(), 1, &opaque, &req)
            .unwrap()
            .with_request_origin(HOST, false, PageFetch::Stylesheet);
        let mut result = judge
            .judge_with_inspection(
                &site,
                &req,
                Some(live),
                None,
                "missing",
                Some(SafetyVerdict::Benign),
            )
            .await;
        assert!(result.forward, "{:?}", result.record.decision_path);
        assert!(result.skip_learning);
        assert!(result.bound.is_none());
        assert_eq!(result.record.trace.asset_source.as_deref(), Some(A));
        assert_eq!(result.record.decision_path, DecisionPath::JevAllow);
        let business = result.record.trace.business_ai.as_ref().unwrap();
        assert_eq!(business.mode, "sync");
        assert_eq!(business.attempts, 1);
        assert!(judge.recheck_forwarding(&site, Some(live), &mut result.record, 125));
        last = Some((live, result.record));
    }
    assert_eq!(judge.jev.fake.sent().len(), 2);
    let (live, mut record) = last.unwrap();
    page(&judge, &site, visit, D, b"<html><head></head></html>", 140);
    assert!(!judge.recheck_forwarding(&site, Some(live), &mut record, 145));
}

#[tokio::test]
async fn checked_style_requires_current_link_and_full_review() {
    let site = policy("allow", "allow");
    for case in [
        "ordinary",
        "unchecked",
        "unknown",
        "partial_style",
        "version",
        "referer",
        "site",
        "aged",
        "header",
    ] {
        let judge = client(case);
        let (visit, opaque) = judge.issue_visitor(site.name(), 1, A);
        page(&judge, &site, visit, A, HTML, 100);
        let mut headers = referer();
        if case == "referer" {
            headers[0].1 = "https://desk.test/".into();
        }
        let mut req = style(&headers);
        if case == "version" {
            req.query = Some("winter");
        }
        if case == "aged" {
            req.now_ms = 30_100;
        }
        let inspection = match case {
            "unchecked" => None,
            "unknown" => Some(SafetyVerdict::Unknown),
            _ => Some(SafetyVerdict::Benign),
        };
        let current = judge
            .visitor(
                site.name(),
                if case == "site" { 2 } else { 1 },
                &opaque,
                &req,
            )
            .map(|v| {
                v.with_request_origin(
                    HOST,
                    false,
                    if case == "header" {
                        PageFetch::Other
                    } else {
                        PageFetch::Stylesheet
                    },
                )
            });
        let result = judge
            .judge_with_inspection(&site, &req, current, None, "missing", inspection)
            .await;
        assert!(!result.forward, "{case}");
    }
}

#[tokio::test]
async fn a_checked_style_is_bound_to_the_foreground_document_and_visitor() {
    let site = policy("deny", "deny");
    let judge = client("ok");
    let (visit, opaque) = judge.issue_visitor(site.name(), 1, A);
    let html = br#"<html><head><title>Desk</title>
        <link rel=" StyleSheet " type=" TEXT/CSS " href="/assets/edit.css?spring1">
        <link rel="stylesheet" href="/assets/view.css?spring1">
        </head><body><p>First<p>Second</body></html>"#;
    page(&judge, &site, visit, A, html, 100);
    // A background document is distinct from a new foreground navigation.
    judge.observe_with_visitor(
        &site,
        &Observation {
            request_id: B,
            path: "/",
            credential: None,
            content_type: Some("text/html"),
            body: HTML,
            ..list_response("", 110)
        },
        Some(visit.with_origin(HOST, true)),
        true,
    );
    let headers = referer();
    for (id, path) in [(C, "/assets/edit.css"), (D, "/assets/view.css")] {
        let req = RequestFacts {
            request_id: id,
            path,
            ..style(&headers)
        };
        let live = judge
            .visitor(site.name(), 1, &opaque, &req)
            .unwrap()
            .with_request_origin(HOST, false, PageFetch::Stylesheet);
        let result = judge
            .judge_with_inspection(
                &site,
                &req,
                Some(live),
                None,
                "missing",
                Some(SafetyVerdict::Benign),
            )
            .await;
        assert!(result.forward, "{path}");
        assert_eq!(result.record.trace.asset_source.as_deref(), Some(A));
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert_eq!((&*audit.action, &*audit.mode), ("list", "sync"));
        let mut record = result.record;
        if id == C {
            assert!(!judge.recheck_forwarding(&site, None, &mut record, 121));
        } else {
            judge.forget_visitor(site.name(), live);
            assert!(!judge.recheck_forwarding(&site, Some(live), &mut record, 122));
        }
        assert_eq!(
            record.trace.business_ai.as_ref().unwrap().policy,
            "stale_evidence"
        );
    }
    let requests = judge.jev.fake.sent();
    assert_eq!(requests.len(), 2);
    for wire in requests {
        let packet: serde_json::Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(packet["state"]["request"]["business_ai"]["action"], "list");
        assert!(!wire.contains(&opaque));
        assert!(!wire.contains("spring1"));
    }
}

#[tokio::test]
async fn a_style_source_has_a_bounded_document_order_and_no_inactive_links() {
    use std::fmt::Write;
    let site = policy("deny", "deny");
    let judge = client("ok");
    let (visit, opaque) = judge.issue_visitor(site.name(), 1, A);
    let mut html = String::from(
        r#"<html><head><link disabled rel="stylesheet" href="/assets/disabled.css?spring1">"#,
    );
    for index in (0..65).chain([0]) {
        write!(
            html,
            r#"<link rel="stylesheet" href="/assets/file.css?spring{index}">"#
        )
        .unwrap();
    }
    html.push_str("</head><body></body></html>");
    page(&judge, &site, visit, A, html.as_bytes(), 100);
    let headers = referer();
    for (id, path, query, allowed) in [
        (B, "/assets/file.css", "spring63", true),
        (C, "/assets/file.css", "spring64", false),
        (D, "/assets/disabled.css", "spring1", false),
    ] {
        let req = RequestFacts {
            path,
            query: Some(query),
            request_id: id,
            ..style(&headers)
        };
        let live = judge
            .visitor(site.name(), 1, &opaque, &req)
            .unwrap()
            .with_request_origin(HOST, false, PageFetch::Stylesheet);
        let result = judge
            .judge_with_inspection(
                &site,
                &req,
                Some(live),
                None,
                "missing",
                Some(SafetyVerdict::Benign),
            )
            .await;
        assert_eq!(result.forward, allowed, "{path} {query}");
    }
}

#[tokio::test]
async fn a_document_link_cannot_remove_an_object_from_the_style_request() {
    let judge = client("ok");
    let site = policy("deny", "deny");
    let (visit, opaque) = judge.issue_visitor(site.name(), 1, A);
    page(
        &judge,
        &site,
        visit,
        A,
        br#"<head><link rel="stylesheet" href="/assets/item63.css?spring1"></head>"#,
        100,
    );
    let headers = referer();
    let req = RequestFacts {
        path: "/assets/item63.css",
        ..style(&headers)
    };
    let live = judge
        .visitor(site.name(), 1, &opaque, &req)
        .unwrap()
        .with_request_origin(HOST, false, PageFetch::Stylesheet);
    let result = judge
        .judge_with_inspection(
            &site,
            &req,
            Some(live),
            None,
            "missing",
            Some(SafetyVerdict::Benign),
        )
        .await;
    assert!(!result.forward);
    assert_eq!(
        result
            .record
            .trace
            .business_ai
            .as_ref()
            .unwrap()
            .targets
            .len(),
        1
    );
    assert!(result.record.trace.asset_source.is_none());
}
