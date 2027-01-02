use super::*;

mod creation;
mod nested;
mod qualified;
mod validity;

const BOOK: &str = "/books/7";
const HISTORY: &str = "do=revisions";
const LINK: &str = r#"<a href="/books/7">Guide</a>"#;
const DETAIL: &str = r#"<a href="/books/7?do=revisions">History</a>"#;
const MARKUP: &str = r#"<form method="post" action="/books/7?do=revisions">
    <input type="hidden" name="marker" value="sampleStamp">
    <ul>
      <li><input type="checkbox" name="items[]" value="oldA"><a href="/books/7?rev=oldA">First</a></li>
      <li><input type="checkbox" name="items[]" value="currentB"><a href="/books/7">Current</a></li>
      <li><input type="checkbox" name="items[]" value="oldC"><a href="/books/7?rev=oldC">Second</a></li>
    </ul><button type="submit" name="do[compare]" value="1">Compare</button></form>"#;
const BODY: &str = "marker=sampleStamp&items%5B%5D=oldA&items%5B%5D=oldC&do%5Bcompare%5D=1";
const E: &str = "req_00000000000000000000000000000035";

fn headers() -> Vec<(String, String)> {
    [
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "same-origin"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into()
}

async fn open(
    mode: &str,
    index: &str,
    detail: &str,
    history: &str,
) -> (SiteSpec, Judge<FormReader>) {
    open_at(mode, BOOK, index, detail, history).await
}

async fn open_at(
    mode: &str,
    path: &str,
    index: &str,
    detail: &str,
    history: &str,
) -> (SiteSpec, Judge<FormReader>) {
    let site = SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","GET /books"], "mode":mode,
        "advanced":{"secret_fields":["body","privatefield"]},
        "business_ai":{"evidence_ttl_minutes":1,"on_unknown":"deny"}
    }))
    .unwrap();
    let judge = Judge::new(
        ContextKey::new(vec![1; 32]),
        FormReader {
            fake: FakeJev::new(),
            case: "ok",
            generation: AtomicUsize::new(1),
        },
    );
    let login = judge.observe(
        &site,
        &Observation {
            path: "/login",
            body: b"{}",
            ..list_response("desk-session", 0)
        },
    );
    assert!(login.entry_passed);
    let headers = headers();
    for (id, path, query, now, html) in [
        (A, "/books", None, 100, index),
        (B, path, None, 110, detail),
        (C, path, Some(HISTORY), 120, history),
    ] {
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers,
                query,
                ..read(id, path, now)
            },
            html,
        )
        .await;
    }
    (site, judge)
}

fn post<'a>(id: &'a str, headers: &'a [(String, String)], body: &'a str) -> RequestFacts<'a> {
    RequestFacts {
        path: BOOK,
        query: Some(HISTORY),
        headers,
        content_type: Some("application/x-www-form-urlencoded"),
        ..save(id, body.as_bytes())
    }
}

#[tokio::test]
async fn a_private_body_does_not_make_an_additional_object_disappear_from_a_comparison() {
    for field in ["project_id", "projectNumber", "projectKey"] {
        let page = MARKUP.replace("marker", field);
        let (site, judge) = open("observe", LINK, DETAIL, &page).await;
        let body = BODY.replace("marker", field);
        let result = judge.judge(&site, &post(D, &headers(), &body)).await;
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(audit.policy, "unknown_deny");
        assert!(audit.form_pair.is_none(), "{field}");
    }
}

#[tokio::test]
async fn a_private_fixed_control_stays_local_and_must_match_the_issued_form() {
    let page = MARKUP.replace("marker", "privateField");
    let body = BODY.replace("marker", "privateField");
    for (submitted, matched) in [
        (&body, true),
        (&body.replace("sampleStamp", "other"), false),
    ] {
        let (site, judge) = open("observe", LINK, DETAIL, &page).await;
        let result = judge.judge(&site, &post(D, &headers(), submitted)).await;
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert_eq!(audit.form_pair.is_some(), matched);
        assert_eq!(audit.policy, "unknown_deny");
        let trace = serde_json::to_string(&result.record).unwrap();
        for text in ["sampleStamp", "privateField"] {
            assert!(!trace.contains(text));
            assert!(
                judge
                    .jev
                    .fake
                    .sent()
                    .iter()
                    .all(|call| !call.contains(text))
            );
        }
    }
    for (name, protected) in [
        ("items", "privateField"),
        ("do", "privateField"),
        ("marker", "privateFieldRoleId"),
        ("marker", "permissions"),
        ("marker", "action"),
        ("marker", "privateFieldToken"),
        ("marker", "access_key"),
        ("marker", "passcode"),
    ] {
        let page = MARKUP.replace(name, protected);
        let body = BODY.replace(name, protected);
        let (site, judge) = open("observe", LINK, DETAIL, &page).await;
        let result = judge.judge(&site, &post(D, &headers(), &body)).await;
        assert!(result.record.trace.business_ai.unwrap().form_pair.is_none());
    }
}

#[tokio::test]
async fn an_icon_does_not_hide_the_link_that_contains_it() {
    let with_icon = DETAIL.replace(">History", r#"><svg><path d="M0 0h5v1z" /></svg>History"#);
    let (site, judge) = open("observe", LINK, &with_icon, MARKUP).await;
    let result = judge.judge(&site, &post(D, &headers(), BODY)).await;
    assert!(result.record.trace.business_ai.unwrap().form_pair.is_some());
    let hidden = format!("<svg>{DETAIL}</svg>");
    let (site, judge) = open("observe", LINK, &hidden, MARKUP).await;
    let result = judge.judge(&site, &post(D, &headers(), BODY)).await;
    assert!(result.record.trace.business_ai.unwrap().form_pair.is_none());
}

#[tokio::test]
async fn comparison_positions_only_annotate_the_current_submission() {
    for mode in ["observe", "enforce"] {
        let (site, judge) = open(mode, LINK, DETAIL, MARKUP).await;
        let headers = headers();
        let result = judge.judge(&site, &post(D, &headers, BODY)).await;
        assert_eq!(result.forward, mode == "observe");
        let audit = result.record.trace.business_ai.as_ref().unwrap();
        assert_eq!(audit.action, "unknown");
        assert_eq!(audit.hook, "missing");
        assert_eq!(audit.model, Some(Conclusion::Unknown));
        assert_eq!(audit.policy, "unknown_deny");
        let expected = json!({"view_source":A, "detail_source":B, "source":C,
                                "options":3, "current":1,"selected":[0,2]});
        assert_eq!(json!(audit.form_pair), expected);
        assert_eq!(
            json!(result.record.trace)["business_ai"]["form_pair"],
            expected
        );
        let sent = judge.jev.fake.sent();
        let packet = sent.last().unwrap();
        let audit_text = serde_json::to_string(&result.record).unwrap();
        for text in ["sampleStamp", "currentB", "oldA", "oldC", "do%5Bcompare%5D"] {
            assert!(!packet.contains(text) && !audit_text.contains(text));
        }
        assert!(!packet.contains("form_pair"));
        assert_eq!(
            judge.recheck_form_pair(&site, result.bound, Some("desk-session"), D, 151),
            result.forward,
            "{mode}"
        );
        assert!(!judge.recheck_form_pair(&site, result.bound, Some("desk-session"), D, 60_102));
        let second = judge.judge(&site, &post(E, &headers, BODY)).await;
        assert!(second.record.trace.business_ai.unwrap().form_pair.is_none());
        assert!(!judge.recheck_form_pair(&site, result.bound, Some("desk-session"), D, 152));
    }
}

#[tokio::test]
async fn the_original_history_and_both_exact_links_are_required() {
    let headers = headers();
    for (index, detail, page) in [
        (r#"<a href="/books/7/v1">Other</a>"#, DETAIL, MARKUP),
        (
            LINK,
            r#"<form action="/books/7"><input type="hidden" name="do" value="revisions">
                <button>Other</button></form>"#,
            MARKUP,
        ),
        (
            LINK,
            r#"<div hidden><a href="/books/7?do=revisions">Unavailable</a></div>"#,
            MARKUP,
        ),
        (LINK, DETAIL, "<p>Unavailable</p>"),
    ] {
        let (site, judge) = open("observe", index, detail, page).await;
        let result = judge.judge(&site, &post(D, &headers, BODY)).await;
        assert!(result.record.trace.business_ai.unwrap().form_pair.is_none());
    }
    let (site, judge) = open("observe", LINK, DETAIL, MARKUP).await;
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            query: Some(HISTORY),
            headers: &headers,
            ..read(D, BOOK, 131)
        },
        MARKUP,
    )
    .await;
    let result = judge.judge(&site, &post(E, &headers, BODY)).await;
    assert!(result.record.trace.business_ai.unwrap().form_pair.is_none());
}
