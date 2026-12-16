use super::*;
use xshield_core::context::trace::TraceFlow;

const CREATED: &str = "req_00000000000000000000000000000031";
const LIST: &str = "req_00000000000000000000000000000030";
const FOLLOW: &str = "req_00000000000000000000000000000032";
const RESULT: &[u8] = br#"{"data":{"id":42}}"#;
const CHOICE: &[u8] = br#"{"data":[{"id":5},{"id":6}]}"#;
const PAYLOAD: &[u8] = br#"{"UserId":42,"QuestionId":5,"answer":"synthetic-private"}"#;

fn configured(mode: &str) -> SiteSpec {
    let base = spec("active", "");
    let from = &base.visitor_actions().unwrap().rules[0].from;
    let actions = json!({"mode":"active","rules":[{"key":"POST /create", "from":from,
        "json":{"fields":[{"path":"choice.id","kind":"number"}]},
        "continuation":{"mode":mode,"key":"POST /share/done","created":"data.id","into":"UserId",
            "fields":[{"path":"UserId","kind":"number"},{"path":"QuestionId","kind":"number"},{"path":"answer","kind":"string"}],
            "selection":{"list":"/share/options","items":"data[].id","chosen":"choice.id","into":"QuestionId"}}
    }]});
    site(&format!(
        r#", "mode":"enforce", "advanced":{{"secret_fields":["answer"]}}, "visitor_actions":{actions}"#
    ))
}

fn follow() -> RequestFacts<'static> {
    RequestFacts {
        request_id: FOLLOW,
        path: "/share/done",
        body: PAYLOAD,
        now_ms: 6_000,
        ..post()
    }
}

async fn publish_list(judge: &Judge<FakeJev>, site: &SiteSpec, visitor: Visitor, options: &[u8]) {
    let list = RequestFacts {
        request_id: LIST,
        ..get("/share/options", None, None, 500)
    };
    let mut read = judge.judge_with_visitor(site, &list, Some(visitor)).await;
    judge.publish_flow(site, visitor, &mut read.record, options, 520);
}

async fn create(
    judge: &Judge<FakeJev>,
    site: &SiteSpec,
    visitor: Visitor,
    options: &[u8],
    response: &[u8],
) -> TraceFlow {
    publish_list(judge, site, visitor, options).await;
    let request = RequestFacts {
        request_id: CREATED,
        path: "/create",
        body: br#"{"choice":{"id":5}}"#,
        ..post()
    };
    let mut parent = judge
        .judge_with_visitor(site, &request, Some(visitor))
        .await;
    if parent.forward {
        assert!(judge.recheck_forwarding(site, Some(visitor), &mut parent.record, 1_100));
        judge.publish_flow(site, visitor, &mut parent.record, response, 5_000);
    } else {
        assert_eq!(parent.refuse_status, 403);
        assert!(matches!(
            parent
                .record
                .trace
                .action
                .as_ref()
                .unwrap()
                .flow
                .as_ref()
                .unwrap()
                .reason
                .as_str(),
            "list_missing" | "choice_missing"
        ));
    }
    parent.record.trace.action.unwrap().flow.unwrap()
}

#[tokio::test]
async fn overlapping_creations_are_selected_by_both_identifiers() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = configured("active");
    let (visitor, _) = load(&judge, &site, RID);
    create(&judge, &site, visitor, CHOICE, RESULT).await;
    let newer = RequestFacts {
        request_id: "req_00000000000000000000000000000034",
        path: "/create",
        body: br#"{"choice":{"id":6}}"#,
        now_ms: 5_100,
        ..post()
    };
    let mut parent = judge.judge_with_visitor(&site, &newer, Some(visitor)).await;
    assert!(judge.recheck_forwarding(&site, Some(visitor), &mut parent.record, 5_150));
    judge.publish_flow(
        &site,
        visitor,
        &mut parent.record,
        br#"{"data":{"id":43}}"#,
        5_200,
    );
    let other = RequestFacts {
        request_id: "req_00000000000000000000000000000035",
        body: br#"{"UserId":43,"QuestionId":6,"answer":"test"}"#,
        ..follow()
    };
    for (request, root) in [(follow(), CREATED), (other, newer.request_id)] {
        let result = judge
            .judge_with_visitor(&site, &request, Some(visitor))
            .await;
        assert!(result.forward);
        assert_eq!(
            result
                .record
                .trace
                .action
                .unwrap()
                .flow
                .unwrap()
                .root
                .as_deref(),
            Some(root)
        );
    }
}

#[tokio::test]
async fn eligible_once_even_for_concurrent_posts_and_upstream_retries() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = configured("active");
    let (visitor, _) = load(&judge, &site, RID);
    let root = create(&judge, &site, visitor, CHOICE, RESULT).await;
    assert_eq!(root.reason, "created");
    let before = fake.calls();
    let first = follow();
    let second = RequestFacts {
        request_id: "req_00000000000000000000000000000033",
        ..follow()
    };
    let (mut ok, busy) = tokio::join!(biased; judge.judge_with_visitor(&site,&first,Some(visitor)),judge.judge_with_visitor(&site,&second,Some(visitor)));
    assert!(ok.forward && ok.skip_learning);
    assert_eq!(busy.refuse_status, 403);
    assert_eq!(
        busy.record.trace.action.unwrap().flow.unwrap().reason,
        "busy"
    );
    assert_eq!(fake.calls(), before + 1);
    let flow = ok
        .record
        .trace
        .action
        .as_ref()
        .unwrap()
        .flow
        .as_ref()
        .unwrap();
    assert_eq!(flow.root.as_deref(), Some(CREATED));
    assert_eq!(flow.list.as_deref(), Some(LIST));
    assert!(ok.record.trace.entry.is_none());
    let state = ok.record.jev.as_ref().unwrap().state.as_ref().unwrap();
    assert!(
        state.contains("data.id @ POST /create")
            && state.contains("data[].id @ GET /share/options")
    );
    assert!(
        !serde_json::to_string(&ok.record)
            .unwrap()
            .contains("synthetic-private")
    );
    assert!(judge.recheck_forwarding(&site, Some(visitor), &mut ok.record, 6_001));
    assert!(!judge.recheck_forwarding(&site, Some(visitor), &mut ok.record, 6_002));
    let used = judge
        .judge_with_visitor(&site, &second, Some(visitor))
        .await;
    assert_eq!(
        used.record.trace.action.unwrap().flow.unwrap().reason,
        "used"
    );
}

#[tokio::test]
async fn preview_leaves_existing_entry_and_model_state_intact() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = configured("preview");
    let (visitor, _) = load(&judge, &site, RID);
    create(&judge, &site, visitor, CHOICE, RESULT).await;
    let result = judge
        .judge_with_visitor(&site, &follow(), Some(visitor))
        .await;
    assert_eq!(result.record.trace.entry.as_deref(), Some("/share/*"));
    assert!(!result.skip_learning);
    assert_eq!(
        result.record.trace.action.unwrap().flow.unwrap().reason,
        "matched"
    );
    assert!(
        !result
            .record
            .jev
            .unwrap()
            .state
            .unwrap()
            .contains("data.id @ POST /create")
    );
}

#[tokio::test]
async fn incomplete_or_ambiguous_sources_never_supply_a_proof() {
    let site = configured("active");
    for (options, response) in [
        (b"".as_slice(), RESULT),
        (br#"{"data":[{"id":6}]}"#, RESULT),
        (CHOICE, b""),
        (CHOICE, br#"{"data":{"id":42,"id":42}}"#),
        (CHOICE, br#"{"data":{"id":"42"}}"#),
        (CHOICE, br#"{"data":{"id":42},"session":true}"#),
    ] {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let (visitor, _) = load(&judge, &site, RID);
        create(&judge, &site, visitor, options, response).await;
        let before = fake.calls();
        let result = judge
            .judge_with_visitor(&site, &follow(), Some(visitor))
            .await;
        assert_eq!(result.refuse_status, 403);
        assert_eq!(fake.calls(), before);
    }
}

#[tokio::test]
async fn origin_visitor_choice_and_deadline_are_enforced() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let site = configured("active");
    let (visitor, _) = load(&judge, &site, RID);
    create(&judge, &site, visitor, CHOICE, RESULT).await;
    let (other, _) = load(&judge, &site, CHAT_ID);
    let before = fake.calls();
    for (current, request) in [
        (other, follow()),
        (visitor.with_origin("other.test", true), follow()),
        (
            visitor,
            RequestFacts {
                credential: Some("unrecognized"),
                ..follow()
            },
        ),
        (
            visitor,
            RequestFacts {
                body: br#"{"UserId":42,"QuestionId":6,"answer":"demo"}"#,
                ..follow()
            },
        ),
        (
            visitor,
            RequestFacts {
                body: br#"{"UserId":43,"QuestionId":5,"answer":"demo"}"#,
                ..follow()
            },
        ),
        (
            visitor,
            RequestFacts {
                now_ms: 35_000,
                ..follow()
            },
        ),
    ] {
        let result = judge
            .judge_with_visitor(&site, &request, Some(current))
            .await;
        assert!(!result.forward);
    }
    assert_eq!(fake.calls(), before);
}

#[tokio::test]
async fn matching_evidence_still_requires_a_model_verdict_and_a_live_visitor() {
    let site = configured("active");
    for fail in ["deny", "unavailable", "retired", "elapsed"] {
        let fake = FakeJev::new();
        let judge = judge(&fake);
        let (visitor, _) = load(&judge, &site, RID);
        create(&judge, &site, visitor, CHOICE, RESULT).await;
        match fail {
            "deny" => fake.answer("DENY", "BENIGN"),
            "unavailable" => fake.fail(JevFailure::Transport),
            _ => (),
        }
        let mut result = judge
            .judge_with_visitor(&site, &follow(), Some(visitor))
            .await;
        if matches!(fail, "retired" | "elapsed") {
            assert!(result.forward);
            if fail == "retired" {
                judge.forget_visitor(site.name(), visitor);
            }
            assert!(!judge.recheck_forwarding(
                &site,
                Some(visitor),
                &mut result.record,
                if fail == "elapsed" { 35_000 } else { 6_001 }
            ));
        } else {
            assert!(!result.forward);
        }
    }
}

const PREVIEWS: [&str; 4] = [
    "req_00000000000000000000000000000041",
    "req_00000000000000000000000000000042",
    "req_00000000000000000000000000000043",
    "req_00000000000000000000000000000044",
];

/// `count` creation rules on one entry sharing one list. The rule at `active` is the formal registration
/// (the same rule as `configured("active")`); the others are previews with their own paths.
fn shared(active: usize, count: usize) -> SiteSpec {
    let base = spec("active", "");
    let from = &base.visitor_actions().unwrap().rules[0].from;
    let rules = (0..count)
        .map(|index| {
            let (key, next, mode) = if index == active {
                ("POST /create".to_owned(), "POST /share/done".to_owned(), "active")
            } else {
                (
                    format!("POST /create-{index}"),
                    format!("POST /share/done-{index}"),
                    "preview",
                )
            };
            json!({"key": key, "from": from,
                "json": {"fields":[{"path":"choice.id","kind":"number"}]},
                "continuation": {"mode": mode, "key": next, "created":"data.id", "into":"UserId",
                    "fields":[{"path":"UserId","kind":"number"},{"path":"QuestionId","kind":"number"},{"path":"answer","kind":"string"}],
                    "selection":{"list":"/share/options","items":"data[].id","chosen":"choice.id","into":"QuestionId"}}})
        })
        .collect::<Vec<_>>();
    site(&format!(
        r#", "mode":"enforce", "advanced":{{"secret_fields":["answer"]}}, "visitor_actions":{}"#,
        json!({"mode":"active","rules":rules})
    ))
}

/// Creates through `path` and publishes the origin's 201 answer, as the edge does after forwarding.
async fn submit(
    judge: &Judge<FakeJev>,
    site: &SiteSpec,
    visitor: Visitor,
    path: &str,
    id: &str,
) -> TraceFlow {
    let request = RequestFacts {
        request_id: id,
        path,
        body: br#"{"choice":{"id":5}}"#,
        ..post()
    };
    let mut parent = judge
        .judge_with_visitor(site, &request, Some(visitor))
        .await;
    assert!(parent.forward, "{path}");
    assert!(judge.recheck_forwarding(site, Some(visitor), &mut parent.record, 1_100));
    judge.publish_flow(site, visitor, &mut parent.record, RESULT, 5_000);
    parent.record.trace.action.unwrap().flow.unwrap()
}

/// The formal registration and its follow-up, as one visitor sees them on `site`.
async fn binding(site: &SiteSpec) -> (TraceFlow, TraceFlow) {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    let (visitor, _) = load(&judge, site, RID);
    publish_list(&judge, site, visitor, CHOICE).await;
    let created = submit(&judge, site, visitor, "/create", CREATED).await;
    let before = fake.calls();
    let result = judge
        .judge_with_visitor(site, &follow(), Some(visitor))
        .await;
    assert!(result.forward);
    assert_eq!(fake.calls(), before + 1);
    (created, result.record.trace.action.unwrap().flow.unwrap())
}

#[tokio::test]
async fn shared_list_keeps_the_formal_binding_in_every_rule_order() {
    let control = binding(&configured("active")).await;
    assert_eq!(control.0.reason, "created");
    assert_eq!(control.1.reason, "matched");
    assert_eq!(control.1.root.as_deref(), Some(CREATED));
    assert_eq!(control.1.list.as_deref(), Some(LIST));
    for active in 0..5 {
        assert_eq!(
            binding(&shared(active, 5)).await,
            control,
            "formal rule at position {active}"
        );
    }
}

#[tokio::test]
async fn pending_registration_survives_preview_creations() {
    let fake = FakeJev::new();
    let judge = judge(&fake);
    // Two rules keep both lists within capacity, so only the creation records are under test.
    let site = shared(1, 2);
    let (visitor, _) = load(&judge, &site, RID);
    publish_list(&judge, &site, visitor, CHOICE).await;
    let before = fake.calls();
    let request = RequestFacts {
        request_id: CREATED,
        path: "/create",
        body: br#"{"choice":{"id":5}}"#,
        ..post()
    };
    let mut formal = judge
        .judge_with_visitor(&site, &request, Some(visitor))
        .await;
    assert!(formal.forward);
    for (index, id) in PREVIEWS.into_iter().enumerate() {
        let flow = submit(&judge, &site, visitor, "/create-0", id).await;
        assert_eq!(flow.reason, "created", "preview creation {index}");
    }
    assert!(judge.recheck_forwarding(&site, Some(visitor), &mut formal.record, 1_100));
    judge.publish_flow(&site, visitor, &mut formal.record, RESULT, 5_000);
    let created = formal.record.trace.action.unwrap().flow.unwrap();
    assert_eq!(created.reason, "created");
    let result = judge
        .judge_with_visitor(&site, &follow(), Some(visitor))
        .await;
    assert!(result.forward);
    let flow = result.record.trace.action.unwrap().flow.unwrap();
    assert_eq!(flow.reason, "matched");
    assert_eq!(flow.root.as_deref(), Some(CREATED));
    assert_eq!(fake.calls(), before + 6);
}
