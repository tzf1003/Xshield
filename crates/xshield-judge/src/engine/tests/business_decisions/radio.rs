use super::*;
use xshield_core::context::trace::{SafetyScope, TraceAssessment};

const JOB: &str = "/jobs/7";
const JOB_LINK: &str = r#"<a href="/jobs/7">Open</a>"#;
const PAGE: &str = r#"<form method="post" action="/jobs/7#work">
    <input type="hidden" name="start_time" value="1766643201">
    <input type="hidden" name="view_time" value="1766643201">
    <input type="hidden" name="revision" value="sampleRevision">
    <input type="radio" name="action" value="leave" checked>Leave
    <input type="radio" name="action" value="accept">Accept
    <input type="radio" name="action" value="resolve">Resolve
    <input type="submit" name="submit" value="Save">
</form>"#;
const POST: &str = "start_time=1766643201&view_time=1766643201&revision=sampleRevision\
                    &action=ac%63ept&submit=Save";

pub(super) async fn fetch(
    judge: &Judge<FormReader>,
    site: &SiteSpec,
    req: RequestFacts<'_>,
    html: &str,
) {
    fetch_as(judge, site, req, "text/html", html).await;
}

pub(super) async fn fetch_as(
    judge: &Judge<FormReader>,
    site: &SiteSpec,
    req: RequestFacts<'_>,
    media: &str,
    body: &str,
) {
    let result = judge.judge(site, &req).await;
    assert_eq!(result.record.outcome, Outcome::Allowed);
    assert_eq!(result.record.context, Some(ContextKind::Session));
    judge.observe_bound(
        site,
        &Observation {
            request_id: req.request_id,
            path: req.path,
            content_type: Some(media),
            body: body.as_bytes(),
            sent: &result.sent,
            typed: &result.typed,
            echo: &result.echo,
            ..list_response("desk-session", req.now_ms + 1)
        },
        None,
        false,
        result.bound,
    );
}

async fn open_job() -> (SiteSpec, Judge<FormReader>) {
    open_with(PAGE).await
}

async fn open_with(page: &str) -> (SiteSpec, Judge<FormReader>) {
    let (site, judge) = open_list().await;
    fetch(&judge, &site, read(B, JOB, 120), page).await;
    (site, judge)
}

async fn open_list() -> (SiteSpec, Judge<FormReader>) {
    listed("enforce").await
}

async fn listed(mode: &str) -> (SiteSpec, Judge<FormReader>) {
    listed_with_words(mode, &[]).await
}

async fn listed_with_words(mode: &str, words: &[&str]) -> (SiteSpec, Judge<FormReader>) {
    let site = SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","GET /jobs"], "mode":mode,
        "advanced":{"secret_fields":words},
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
    fetch(&judge, &site, read(A, "/jobs", 100), JOB_LINK).await;
    (site, judge)
}

fn submit<'a>(id: &'a str, body: &'a str) -> RequestFacts<'a> {
    RequestFacts {
        path: JOB,
        content_type: Some("application/x-www-form-urlencoded"),
        ..save(id, body.as_bytes())
    }
}

fn unknown(result: &Judgement) -> &TraceBusinessAi {
    assert!(!result.forward);
    assert_eq!(result.refuse_status, 403);
    assert_eq!(result.record.outcome, Outcome::Blocked);
    assert_eq!(result.record.decision_path, DecisionPath::JevUnavailable);
    let audit = result.record.trace.business_ai.as_ref().unwrap();
    assert_eq!(audit.action, "unknown");
    assert_eq!(audit.hook, "missing");
    assert_eq!(audit.model, Some(Conclusion::Unknown));
    assert_eq!(audit.policy, "unknown_deny");
    assert!(audit.partial && !audit.references_complete);
    audit
}

#[tokio::test]
async fn submitted_position_is_audited_separately_from_the_list_permission() {
    let (site, judge) = open_job().await;
    let result = judge.judge(&site, &submit(C, POST)).await;
    let audit = unknown(&result);
    assert_eq!(audit.targets.len(), 1);
    assert_eq!(audit.targets[0].source.as_deref(), Some(A));
    assert_eq!(audit.targets[0].origin, "unknown");
    assert_eq!(
        json!(audit.form_choice),
        json!({"source":B,"options":3,"selected":1,
            "submission":{"previewed":false,"hint":"take_ownership"}})
    );
    assert_eq!(
        audit.assessment,
        Some(TraceAssessment {
            access: Conclusion::Allow,
            safety: SafetyVerdict::Benign,
            scope: SafetyScope::Request,
        })
    );

    let sent = judge.jev.fake.sent();
    let post: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
    let input = &post["state"]["request"]["business_ai"];
    assert_eq!(input["action"], "unknown");
    assert_eq!(input["hook"], "missing");
    assert_eq!(input["incomplete"], true);
    assert_eq!(input["targets"], json!(audit.targets));
    for key in [
        "form_choice",
        "submission",
        "hint",
        "detail",
        "previewed",
        "options",
        "selected",
        "selected_state",
        "declared_operation",
    ] {
        assert!(input.get(key).is_none(), "{key}");
    }
    let record = serde_json::to_string(&result.record).unwrap();
    for marker in [
        "1766643201",
        "sampleRevision",
        "ac%63ept",
        "\"accept\"",
        "\"leave\"",
        "\"resolve\"",
    ] {
        assert!(!record.contains(marker) && !sent.iter().any(|body| body.contains(marker)));
    }
}

#[tokio::test]
async fn a_form_match_cannot_complete_an_independent_check() {
    for (answer, local, scope) in [
        ("BENIGN", Some(SafetyVerdict::Unknown), SafetyScope::Partial),
        ("UNKNOWN", None, SafetyScope::Unverified),
    ] {
        let (site, judge) = open_job().await;
        judge.jev.fake.answer("ALLOW", answer);
        let result = judge
            .judge_with_inspection(&site, &submit(C, POST), None, None, "missing", local)
            .await;
        let audit = unknown(&result);
        assert_eq!(audit.form_choice.as_ref().unwrap().selected, 1);
        let check = audit.assessment.unwrap();
        assert_eq!(check.safety, SafetyVerdict::Unknown);
        assert_eq!(check.scope, scope);
    }
}

#[tokio::test]
async fn the_choice_requires_the_issued_controls_and_one_target() {
    for (case, body, targets) in [
        (
            "missing start",
            POST.replace("start_time=1766643201&", ""),
            1,
        ),
        (
            "older view",
            POST.replace("view_time=1766643201", "view_time=1766643200"),
            1,
        ),
        (
            "missing revision",
            POST.replace("&revision=sampleRevision", ""),
            1,
        ),
        ("missing button", POST.replace("&submit=Save", ""), 1),
        ("extra field", format!("{POST}&notes=draft"), 1),
        ("second job", format!("{POST}&job_id=8"), 2),
    ] {
        let (site, judge) = open_job().await;
        let result = judge.judge(&site, &submit(C, &body)).await;
        let audit = unknown(&result);
        assert_eq!(audit.targets.len(), targets, "{case}");
        assert!(audit.form_choice.is_none(), "{case}");
    }
}

#[tokio::test]
async fn issued_codes_distinguish_identical_positions_and_captions() {
    for (code, hint) in [
        ("accept", Some("take_ownership")),
        ("unassign", Some("release_ownership")),
        ("reassign", Some("transfer")),
        ("accept_later", None),
    ] {
        let (site, judge) = open_with(&PAGE.replace("accept", code)).await;
        let body = POST.replace("ac%63ept", code);
        let result = judge.judge(&site, &submit(C, &body)).await;
        let choice = unknown(&result).form_choice.as_ref().unwrap();
        assert_eq!((choice.options, choice.selected), (3, 1));
        let evidence = json!(choice.submission.unwrap());
        assert_eq!(evidence.get("hint"), hint.map(|h| json!(h)).as_ref());
        assert_eq!(evidence["previewed"], false);
        assert!(evidence.get("detail").is_none());
    }
}

#[tokio::test]
async fn a_refreshed_form_accounts_for_only_its_first_submission() {
    let page = PAGE.replace("sampleRevision", "nextRevision");
    let fresh = POST
        .replace("sampleRevision", "nextRevision")
        .replace("ac%63ept", "resolve");
    let (site, judge) = open_job().await;
    fetch(&judge, &site, read(C, JOB, 140), &page).await;
    let old = judge.judge(&site, &submit(D, POST)).await;
    assert!(unknown(&old).form_choice.is_none());
    let retry = submit("req_00000000000000000000000000000035", &fresh);
    let repeated = judge.judge(&site, &retry).await;
    assert!(unknown(&repeated).form_choice.is_none());

    let (site, judge) = open_job().await;
    fetch(&judge, &site, read(C, JOB, 140), &page).await;
    let first = judge.judge(&site, &submit(D, &fresh)).await;
    assert_eq!(
        json!(unknown(&first).form_choice),
        json!({"source":C,"options":3,"selected":2,
            "submission":{"previewed":false,"hint":"resolve_item"}})
    );
}

#[tokio::test]
async fn a_head_fallback_is_distinct_from_unavailable_controls_in_the_form() {
    let form = r#"<head><noscript><style>.hint {display:none}</style></noscript></head>
        <form method="post" action="/jobs/7#save">
        <input type="hidden" name="version" value="v2">
        <input type="text" name="summary" value="Deadline">
        <textarea name="note"></textarea>
        <fieldset>
            <div><input type="radio" name="action" value="leave" checked></div>
            <div><input type="radio" name="action" value="resolve">
                <select name="action_resolve_reason">
                    <option value="done">Done</option><option value="later">Later</option>
                </select>
            </div>
            <div><input type="radio" name="action" value="accept"></div>
        </fieldset>
        <input type="submit" name="preview" value="Preview">
        <input type="submit" name="submit" value="Save">
        </form>"#;
    let body =
        "version=v2&summary=Deadline&note=&action=resolve&action_resolve_reason=done&submit=Save";
    let (site, judge) = open_with(form).await;
    let result = judge.judge(&site, &submit(C, body)).await;
    assert_eq!(
        json!(unknown(&result).form_choice),
        json!({"source":B,"options":3,"selected":1,
            "submission":{"previewed":false,"hint":"resolve_item",
                "detail":{"options":2,"selected":0}}})
    );
    for html in [
        form.replace("<fieldset>", "<fieldset disabled>"),
        form.replace("<fieldset>", "<fieldset><noscript></noscript>"),
        form.replace("name=\"version\"", "name=\"other\""),
        format!("{form}{form}"),
    ] {
        let (site, judge) = open_with(&html).await;
        let result = judge.judge(&site, &submit(C, body)).await;
        assert!(unknown(&result).form_choice.is_none());
    }
    for changed in [
        body.replace("done", "unlisted"),
        body.replace("Deadline", "Estimate"),
        body.replace("action=resolve", "action=accept"),
        format!("{body}&preview=Preview"),
    ] {
        let (site, judge) = open_with(form).await;
        let result = judge.judge(&site, &submit(C, &changed)).await;
        assert!(unknown(&result).form_choice.is_none());
    }
}

#[tokio::test]
async fn only_one_reportable_menu_in_the_selected_row_has_a_position() {
    let menu = |name: &str| {
        format!(
            r#"<select name="action_resolve_{name}"><option value="later">Later</option><option value="done">Done</option></select>"#
        )
    };
    for (menus, post, detail) in [
        (menu("reason"), "resolve&action_resolve_reason=done", true),
        (menu("reason"), "leave", false),
        (menu("token"), "resolve&action_resolve_token=done", false),
        (
            menu("private-key-type"),
            "resolve&action_resolve_private-key-type=done",
            false,
        ),
        (
            menu("cost_center"),
            "resolve&action_resolve_cost_center=done",
            false,
        ),
        (
            menu("reason") + &menu("step"),
            "resolve&action_resolve_reason=done&action_resolve_step=later",
            false,
        ),
    ] {
        let page = PAGE.replace(">Resolve", &format!(">Resolve{menus}"));
        let (site, judge) = listed_with_words("enforce", &["costcenter"]).await;
        fetch(&judge, &site, read(B, JOB, 120), &page).await;
        let body = POST.replace("ac%63ept", post);
        let result = judge.judge(&site, &submit(C, &body)).await;
        let evidence = unknown(&result)
            .form_choice
            .as_ref()
            .unwrap()
            .submission
            .unwrap();
        assert_eq!(
            evidence.detail.map(|d| (d.options, d.selected)),
            detail.then_some((2, 1))
        );
    }
}

#[tokio::test]
async fn a_preview_can_only_narrow_the_original_observation() {
    let preview = POST.replace("submit=Save", "preview=1");
    let headers = [
        ("Host".into(), "desk.test".into()),
        ("Referer".into(), "https://desk.test/jobs/7".into()),
        ("Sec-Fetch-Site".into(), "same-origin".into()),
        ("Sec-Fetch-Mode".into(), "cors".into()),
        ("Sec-Fetch-Dest".into(), "empty".into()),
        ("X-Requested-With".into(), "XMLHttpRequest".into()),
    ];
    for (caption, same_page, twice, submitted, matched) in [
        ("Preview", true, false, POST.to_owned(), true),
        ("1", true, false, POST.to_owned(), true),
        ("预览", true, false, POST.to_owned(), true),
        ("", true, false, POST.to_owned(), false),
        ("1", false, false, POST.to_owned(), false),
        ("预览", true, true, POST.to_owned(), false),
        (
            "Preview",
            true,
            false,
            POST.replace("ac%63ept", "resolve"),
            false,
        ),
        (
            "Preview",
            true,
            false,
            POST.replace("sampleRevision", "nextRevision"),
            false,
        ),
    ] {
        let page = PAGE.replace(
            "</form>",
            &format!(r#"<input type="submit" name="preview" value="{caption}"></form>"#),
        );
        let (site, judge) = listed("observe").await;
        fetch(&judge, &site, read(B, JOB, 120), &page).await;
        for id in if twice { &[C, D][..] } else { &[C][..] } {
            let req = RequestFacts {
                headers: if same_page { &headers } else { &headers[2..] },
                ..submit(id, &preview)
            };
            let result = judge.judge(&site, &req).await;
            assert_eq!(result.record.outcome, Outcome::WouldBlock);
            assert!(
                result
                    .record
                    .trace
                    .business_ai
                    .unwrap()
                    .form_choice
                    .is_none()
            );
        }
        let req = submit("req_00000000000000000000000000000035", &submitted);
        let result = judge.judge(&site, &req).await;
        assert_eq!(result.record.outcome, Outcome::WouldBlock);
        let audit = result.record.trace.business_ai.unwrap();
        assert_eq!(audit.model, Some(Conclusion::Unknown));
        assert_eq!(
            audit
                .form_choice
                .as_ref()
                .map(|choice| choice.source.as_str()),
            matched.then_some(B),
            "preview caption {caption:?}"
        );
        assert_eq!(
            audit
                .form_choice
                .and_then(|c| c.submission)
                .map(|s| s.previewed),
            matched.then_some(true)
        );
    }
}

#[tokio::test]
async fn identical_revisions_from_two_tabs_have_no_unique_form_source() {
    let (site, judge) = open_job().await;
    let page = PAGE.replace("Leave", "Keep current status");
    fetch(&judge, &site, read(C, JOB, 140), &page).await;
    let result = judge.judge(&site, &submit(D, POST)).await;
    assert!(unknown(&result).form_choice.is_none());
}

#[tokio::test]
async fn the_form_expires_while_the_login_is_still_current() {
    let (site, judge) = open_job().await;
    let mut req = submit(C, POST);
    req.now_ms += 60_000;
    let result = judge.judge(&site, &req).await;
    assert_eq!(result.record.context, Some(ContextKind::Session));
    assert!(unknown(&result).form_choice.is_none());
}

fn check_job(result: &Judgement, list: &str, page: Option<&str>) {
    let audit = unknown(result);
    assert_eq!(result.record.context, Some(ContextKind::Session));
    assert_eq!(audit.targets.len(), 1);
    assert_eq!(audit.targets[0].source.as_deref(), Some(list));
    assert_eq!(audit.targets[0].origin, "unknown");
    let check = audit.assessment.unwrap();
    assert_eq!(check.scope, SafetyScope::Request);
    assert_eq!(check.safety, SafetyVerdict::Benign);
    assert_eq!(
        json!(audit.form_choice),
        json!(
            page.map(|source| json!({"source":source,"options":3,"selected":1,
            "submission":{"previewed":false,"hint":"take_ownership"}}))
        )
    );
}

#[tokio::test]
async fn a_site_revision_requires_a_new_list_and_form_for_the_same_job() {
    let (site, judge) = open_job().await;
    let next = site.with_policy_version(2);
    let expired = judge.judge(&next, &submit(C, POST)).await;
    assert!(!expired.forward);
    assert_eq!(expired.refuse_status, 401);
    assert_eq!(expired.record.decision_path, DecisionPath::NoSession);
    let audit = expired.record.trace.business_ai.unwrap();
    assert_eq!(audit.policy, "expired_session");
    assert!(audit.form_choice.is_none());

    let login = judge.observe(
        &next,
        &Observation {
            request_id: D,
            path: "/login",
            body: b"{}",
            ..list_response("desk-session", 160)
        },
    );
    assert!(login.entry_passed);
    let list = "req_00000000000000000000000000000035";
    let page = "req_00000000000000000000000000000037";
    fetch(&judge, &next, read(list, "/jobs", 170), JOB_LINK).await;
    for (id, now_ms, source) in [
        ("req_00000000000000000000000000000036", 180, None),
        ("req_00000000000000000000000000000038", 200, Some(page)),
    ] {
        if source.is_some() {
            fetch(&judge, &next, read(page, JOB, 190), PAGE).await;
        }
        let req = RequestFacts {
            now_ms,
            ..submit(id, POST)
        };
        check_job(&judge.judge(&next, &req).await, list, source);
    }
}

#[tokio::test]
async fn a_prefetch_and_a_foreground_page_share_no_unique_revision_in_either_order() {
    let headers = [("Sec-Purpose".to_owned(), "prefetch".to_owned())];
    for prefetch_first in [true, false] {
        let (site, judge) = open_list().await;
        let mut first = read(B, JOB, 120);
        let mut second = read(C, JOB, 140);
        if prefetch_first {
            first.headers = &headers;
        } else {
            second.headers = &headers;
        }
        fetch(&judge, &site, first, PAGE).await;
        fetch(&judge, &site, second, PAGE).await;
        check_job(&judge.judge(&site, &submit(D, POST)).await, A, None);
    }
}

#[tokio::test]
async fn a_later_revocation_retires_the_form_and_the_read_permission() {
    let (site, judge) = open_job().await;
    fetch_as(
        &judge,
        &site,
        read(C, "/jobs", 140),
        "application/json",
        r#"[{"id":7,"revoked":true}]"#,
    )
    .await;
    check_job(&judge.judge(&site, &submit(D, POST)).await, C, None);

    // A separate read verifies that the withdrawal reached the same object.
    let req = read("req_00000000000000000000000000000035", JOB, 160);
    let blocked = judge.judge(&site, &req).await;
    assert!(!blocked.forward);
    assert_eq!(
        blocked.record.decision_path,
        DecisionPath::AuthorizationDenied
    );
    let audit = blocked.record.trace.business_ai.unwrap();
    assert_eq!(audit.targets[0].source.as_deref(), Some(C));
    assert_eq!(audit.targets[0].origin, "revoked");
}

#[tokio::test]
async fn an_evicted_form_still_makes_the_same_revision_ambiguous() {
    for (first, unique) in [(PAGE, false), ("<main>Job</main>", true)] {
        let (site, judge) = open_with(first).await;
        // Navigate within the original one-minute evidence window.
        for second in 1..=40 {
            let id = format!("req_{:032x}", 0x40 + second);
            fetch(
                &judge,
                &site,
                read(&id, "/jobs", 1000 * second),
                "<main>Jobs</main>",
            )
            .await;
        }
        let old = PageReport {
            button: None,
            v: 1,
            page: B.into(),
            seq: 1,
            ..PageReport::default()
        };
        let req = read("req_00000000000000000000000000000070", "/jobs", 41_000);
        let probe = judge
            .judge_with_page(&site, &req, None, Some(&old), "valid")
            .await;
        assert_eq!(probe.record.trace.business_ai.unwrap().hook, "late");

        let page = "req_00000000000000000000000000000071";
        fetch(&judge, &site, read(page, JOB, 42_000), PAGE).await;
        let req = RequestFacts {
            now_ms: 43_000,
            ..submit("req_00000000000000000000000000000072", POST)
        };
        check_job(&judge.judge(&site, &req).await, A, unique.then_some(page));
    }
}
