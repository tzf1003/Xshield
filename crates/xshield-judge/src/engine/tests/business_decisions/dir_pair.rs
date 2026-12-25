use super::*;

const E: &str = "req_00000000000000000000000000000035";
const F: &str = "req_00000000000000000000000000000036";
const G: &str = "req_00000000000000000000000000000037";
const H: &str = "req_00000000000000000000000000000038";
const I: &str = "req_00000000000000000000000000000039";
const EAST: &str = "/catalog.php/room37/east/notes";
const WEST: &str = "/catalog.php/room37/west/notes";
const CARD: &str = r#"<div id="EastBay"></div>
    <article data-id="72"><div><h2>Ferry notice</h2></div>
    <a href="/news/EastBay" rel="bookmark">Read</a></article>"#;
const PLAIN: &str = r#"<a href="/catalog.php/room37/east/notes">Notes</a>"#;
const NAMED: &str =
    r#"<a href="/catalog.php/room37/east/notes" data-document-id="room37:east:notes">Notes</a>"#;

fn headers() -> [(String, String); 3] {
    [
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "same-origin"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
}

async fn directory(index: &str) -> (SiteSpec, Judge<FormReader>) {
    directory_with_table(index, json!({})).await
}

async fn directory_with_table(
    index: &str,
    objects: serde_json::Value,
) -> (SiteSpec, Judge<FormReader>) {
    let site = SiteSpec::from_value(&json!({
        "name":"desk", "hosts":["desk.test"], "origin":"http://o:1", "session":{"cookie":"SID"},
        "entries":["GET /login","POST /login","GET /orders","GET /archive"], "mode":"enforce",
        "objects":objects,
        "business_ai":{"on_unknown":"deny"}, "on_jev_unavailable":"deny"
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
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(A, "/orders", 100)
        },
        index,
    )
    .await;
    (site, judge)
}

async fn detail(
    judge: &Judge<FormReader>,
    site: &SiteSpec,
    id: &str,
    path: &str,
    now: u64,
) -> Judgement {
    judge
        .judge(
            site,
            &RequestFacts {
                headers: &headers(),
                ..read(id, path, now)
            },
        )
        .await
}

fn reference(judge: &Judge<FormReader>, result: &Judgement, source: Option<&str>) -> String {
    let audit = result.record.trace.business_ai.as_ref().unwrap();
    assert_eq!(audit.targets.len(), 1);
    assert!(audit.form_pair.is_none());
    let target = &audit.targets[0];
    assert_eq!(target.source.as_deref(), source);
    assert_eq!(
        target.origin,
        if source.is_some() { "allow" } else { "absent" }
    );
    let sent = judge.jev.fake.sent();
    let packet: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
    let input = &packet["state"]["request"]["business_ai"];
    assert_eq!(input["targets"], json!(audit.targets));
    assert!(!target.object.is_empty());
    target.object.clone()
}

#[tokio::test]
async fn an_individually_typed_link_keeps_its_original_object_kind() {
    let (site, judge) =
        directory(r#"<a data-article-id="B7rWPQ" href="/news/B7rWPQ">Read</a>"#).await;
    let page = detail(&judge, &site, B, "/news/B7rWPQ", 110).await;
    assert_eq!(page.record.outcome, Outcome::Allowed);
    reference(&judge, &page, Some(A));
    assert!(judge.recheck_business(&site, page.bound, Some("desk-session"), B, 111));
}

#[tokio::test]
async fn the_permalink_is_a_live_reference_to_just_the_issued_document() {
    let (site, judge) = directory(CARD).await;
    let first = detail(&judge, &site, B, "/news/EastBay", 110).await;
    assert_eq!(first.record.outcome, Outcome::Allowed);
    reference(&judge, &first, Some(A));
    assert_eq!(first.record.path, "/news/{id}");
    assert!(
        !serde_json::to_string(&first.record)
            .unwrap()
            .contains("EastBay")
    );
    assert!(!judge.jev.fake.sent().last().unwrap().contains("EastBay"));
    assert!(judge.recheck_business(&site, first.bound, Some("desk-session"), B, 111));
    let other = detail(&judge, &site, C, "/journal/EastBay", 112).await;
    assert_eq!(other.record.outcome, Outcome::Blocked);
    reference(&judge, &other, None);
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(D, "/orders", 120)
        },
        "<main>There are no notices.</main>",
    )
    .await;
    assert!(!judge.recheck_business(&site, first.bound, Some("desk-session"), B, 121));
    let removed = detail(&judge, &site, E, "/news/EastBay", 122).await;
    assert_eq!(removed.record.outcome, Outcome::Blocked);
    reference(&judge, &removed, None);
}

#[tokio::test]
async fn a_nested_card_refreshes_its_read_source_without_an_independent_alias_grant() {
    let page = CARD.replace("article", "div").replace("EastBay", "B7rWPQ");
    let (site, judge) = directory(&page).await;
    let first = detail(&judge, &site, B, "/news/B7rWPQ", 110).await;
    assert_eq!(first.record.outcome, Outcome::Allowed);
    let object = reference(&judge, &first, Some(A));
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(C, "/orders", 120)
        },
        &page,
    )
    .await;
    assert!(!judge.recheck_business(&site, first.bound, Some("desk-session"), B, 121));
    let fresh = detail(&judge, &site, D, "/news/B7rWPQ", 122).await;
    assert_eq!(fresh.record.outcome, Outcome::Allowed);
    assert_eq!(reference(&judge, &fresh, Some(C)), object);
    let other = detail(&judge, &site, E, "/journal/B7rWPQ", 123).await;
    assert_eq!(other.record.outcome, Outcome::Blocked);
    reference(&judge, &other, None);
    let background = judge.judge(&site, &read(F, "/news/B7rWPQ", 124)).await;
    assert_eq!(background.record.outcome, Outcome::Blocked);
    reference(&judge, &background, None);
}

#[tokio::test]
async fn a_detail_echo_can_restrict_the_card_but_cannot_renew_its_read() {
    for (html, visible) in [
        (r#"<article data-id="72">Ferry notice</article>"#, true),
        (
            r#"<article data-id="72" data-can-view="false">Withdrawn</article>"#,
            false,
        ),
    ] {
        let (site, judge) = directory(CARD).await;
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers(),
                ..read(B, "/news/EastBay", 110)
            },
            html,
        )
        .await;
        let reload = detail(&judge, &site, C, "/news/EastBay", 120).await;
        assert_eq!(reload.forward, visible);
        reference(&judge, &reload, visible.then_some(A));
    }
}

#[tokio::test]
async fn ambiguous_or_unavailable_cards_cannot_establish_a_permalink_source() {
    for page in [
        CARD.replace("id=\"EastBay\"", "id=\"WestBay\""),
        CARD.replace("<article", "<article hidden"),
        CARD.replace("<article", r#"<article data-can-view="false""#),
        CARD.replace("Read", "Edit"),
        CARD.replace("bookmark", "next"),
        CARD.replace("bookmark\"", "bookmark\" title=\"Delete\""),
        CARD.replace(
            "</article>",
            r#"<a href="/news/WestBay" rel="bookmark">Read</a></article>"#,
        ),
        format!(r#"{CARD}<article data-id="72">Other</article>"#),
        CARD.replace("</div>\n", "</div><hr>\n"),
        CARD.replace("</article>", ""),
        format!("{CARD}{}", CARD.replace("72", "73")),
        format!("{CARD}{}", CARD.replace("EastBay", "WestBay")),
    ] {
        let (site, judge) = directory(&page).await;
        let result = detail(&judge, &site, B, "/news/EastBay", 110).await;
        assert_eq!(result.record.outcome, Outcome::Blocked, "{page}");
        reference(&judge, &result, None);
    }
}

#[tokio::test]
async fn a_bookmark_is_not_a_write_form_or_a_background_grant() {
    let (site, judge) = directory(&CARD.replace(r#"rel="bookmark""#, r#"title="Permalink""#)).await;
    let background = judge.judge(&site, &read(B, "/news/EastBay", 110)).await;
    assert_eq!(background.record.outcome, Outcome::Blocked);
    reference(&judge, &background, None);
    let write = judge
        .judge(
            &site,
            &RequestFacts {
                method: "POST",
                headers: &headers(),
                ..read(C, "/news/EastBay", 112)
            },
        )
        .await;
    assert_eq!(write.record.outcome, Outcome::Blocked);
    let front = detail(&judge, &site, D, "/news/EastBay", 115).await;
    assert_eq!(front.record.outcome, Outcome::Allowed);
    reference(&judge, &front, Some(A));
}

#[tokio::test]
async fn a_mixed_letter_code_with_short_parts_still_needs_its_live_card() {
    let (site, judge) = directory(&CARD.replace("EastBay", "AbCdEf")).await;
    let page = detail(&judge, &site, B, "/news/AbCdEf", 110).await;
    let object = reference(&judge, &page, Some(A));
    assert_eq!(page.record.outcome, Outcome::Allowed);
    assert_eq!(page.record.path, "/news/{id}");
    let other = detail(&judge, &site, C, "/news/GhIjKl", 112).await;
    assert_eq!(other.record.outcome, Outcome::Blocked);
    assert_ne!(reference(&judge, &other, None), object);
    let expired = detail(&judge, &site, D, "/news/AbCdEf", 86_400_120).await;
    assert_eq!(expired.record.outcome, Outcome::Blocked);
    // An expired session has its own unbound target and no synchronous model call.
    assert_eq!(expired.record.decision_path, DecisionPath::NoSession);
    let audit = expired.record.trace.business_ai.unwrap();
    assert_eq!(audit.policy, "expired_session");
    assert_eq!(audit.targets.len(), 1);
    assert_eq!(audit.targets[0].origin, "absent");
    assert!(audit.targets[0].source.is_none());
    assert_ne!(audit.targets[0].object, object);
    assert!(!judge.recheck_business(&site, page.bound, Some("desk-session"), B, 86_400_121));
}

#[tokio::test]
async fn collection_queries_preserve_list_semantics_alongside_a_permalink() {
    let (site, judge) = directory(CARD).await;
    for (i, (route, query)) in [
        ("/orders/listAll", Some("page=2")),
        ("/orders/findAll", None),
        ("/orders/listAll", Some("action=list")),
        ("/orders/Query", Some("action=list")),
        ("/orders/queryList", Some("action=list&page=2")),
        ("/orders/fetchList", Some("page=3")),
        ("/orders/searchList", Some("action=list")),
        ("/orders/toDo", Some("action=list&page=2")),
        ("/orders/toDo", None),
        ("/orders/AllItems", None),
        ("/orders/AllItems", Some("page=2")),
        ("/news/AllItems", None),
        ("/news/AllOrders", None),
        ("/news/ListByDate", None),
        ("/news/listByDate", Some("action=list&page=2")),
        ("/news/listByDate", Some("page=3")),
        ("/news/listByDate", None),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("req_{:032x}", 0x40 + i);
        let req = RequestFacts {
            query,
            ..read(&id, route, 110)
        };
        let result = judge.judge(&site, &req).await;
        let input = result.record.trace.business_ai.unwrap();
        assert_eq!(input.action, "list", "{route}");
        assert!(input.targets.is_empty());
        assert_eq!(result.record.outcome, Outcome::Allowed);
    }
    let explicit = RequestFacts {
        query: Some("action=list&orderId=72"),
        ..read(B, "/orders/listAll", 111)
    };
    let result = judge.judge(&site, &explicit).await;
    assert_eq!(result.record.outcome, Outcome::Allowed);
    assert_eq!(
        result.record.trace.business_ai.as_ref().unwrap().action,
        "view"
    );
    reference(&judge, &result, Some(A));
    let page = detail(&judge, &site, C, "/news/EastBay", 112).await;
    assert_eq!(page.record.outcome, Outcome::Allowed);
    reference(&judge, &page, Some(A));
}

#[tokio::test]
async fn a_fresh_numbered_page_remains_readable_after_older_objects_are_evicted() {
    fn page(index: usize) -> String {
        (0..64)
            .map(|offset| {
                let number = 1000 + index * 64 + offset;
                CARD.replace("EastBay", &format!("Item{number}"))
                    .replace("data-id=\"72\"", &format!("data-id=\"{number}\""))
            })
            .collect()
    }
    let (site, judge) = directory(&page(0)).await;
    for index in 1..16 {
        let id = format!("req_{:032x}", 0x40 + index);
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers(),
                ..read(&id, "/orders", 110 + index as u64)
            },
            &page(index),
        )
        .await;
    }
    let prior = "req_00000000000000000000000000000050";
    let old = detail(&judge, &site, prior, "/news/Item2023", 130).await;
    assert_eq!(old.record.outcome, Outcome::Allowed);
    assert!(judge.recheck_business(&site, old.bound, Some("desk-session"), prior, 131));
    // A different list does not replace /orders merely by being opened.
    let empty = "req_00000000000000000000000000000051";
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(empty, "/archive", 132)
        },
        "<main>No items yet</main>",
    )
    .await;
    assert!(judge.recheck_business(&site, old.bound, Some("desk-session"), prior, 134));
    let fresh = "req_00000000000000000000000000000052";
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(fresh, "/archive", 135)
        },
        &CARD.replace("EastBay", "B7rWPQ"),
    )
    .await;
    assert!(!judge.recheck_business(&site, old.bound, Some("desk-session"), prior, 137));
    let open = "req_00000000000000000000000000000053";
    let item = detail(&judge, &site, open, "/news/B7rWPQ", 138).await;
    assert_eq!(item.record.outcome, Outcome::Allowed);
    reference(&judge, &item, Some(fresh));
    assert!(judge.recheck_business(&site, item.bound, Some("desk-session"), open, 139));
}

#[tokio::test]
async fn a_partial_replacement_keeps_the_revocations_and_confirms_neither_card() {
    // One replaceable object is not enough for the two new records.
    let (site, judge) = directory(CARD).await;
    let revoked: Vec<_> = (2000..3023)
        .map(|id| json!({"id": id, "revoked": true}))
        .collect();
    radio::fetch_as(
        &judge,
        &site,
        read(B, "/orders", 105),
        "application/json",
        &serde_json::to_string(&revoked).unwrap(),
    )
    .await;
    let first = CARD.replace("EastBay", "Item73").replace("72", "73");
    let second = CARD.replace("EastBay", "Item74").replace("72", "74");
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(C, "/orders", 110)
        },
        &format!("{first}{second}"),
    )
    .await;
    for (id, path) in [(D, "/news/Item73"), (E, "/news/Item74")] {
        let out = detail(&judge, &site, id, path, 120).await;
        assert_eq!(out.record.outcome, Outcome::Blocked);
        reference(&judge, &out, None);
    }
    let prior = judge.judge(&site, &read(F, "/orders/2000", 130)).await;
    assert!(!prior.forward);
    let audit = prior.record.trace.business_ai.unwrap();
    assert_eq!(audit.targets[0].source.as_deref(), Some(B));
    assert_eq!(audit.targets[0].origin, "revoked");
}

#[tokio::test]
async fn paging_a_full_directory_does_not_disqualify_an_unrelated_list() {
    fn issue_page(page: u8) -> String {
        (0..64_u8)
            .map(|n| {
                let name = format!(
                    "eastBay{}{}{}",
                    char::from(b'A' + page),
                    char::from(b'A' + n / 26),
                    char::from(b'A' + n % 26)
                );
                CARD.replace("EastBay", &name)
                    .replace("72", &(200 + u16::from(n)).to_string())
            })
            .collect()
    }
    let (site, judge) = directory(&issue_page(0)).await;
    for page in 1..16 {
        let id = format!("req_{:032x}", 0x50 + page);
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers(),
                ..read(&id, "/orders", 110 + u64::from(page))
            },
            &issue_page(page),
        )
        .await;
    }
    let last = detail(
        &judge,
        &site,
        "req_00000000000000000000000000000060",
        "/news/eastBayPCL",
        135,
    )
    .await;
    assert_eq!(last.record.outcome, Outcome::Allowed);
    reference(&judge, &last, Some("req_0000000000000000000000000000005f"));
    let same = judge
        .judge(
            &site,
            &RequestFacts {
                query: Some("page=2"),
                ..read(
                    "req_00000000000000000000000000000061",
                    "/news/listByDate",
                    136,
                )
            },
        )
        .await;
    assert_eq!(same.record.outcome, Outcome::Allowed);
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read("req_00000000000000000000000000000062", "/orders", 137)
        },
        &issue_page(16),
    )
    .await;
    let missing = detail(
        &judge,
        &site,
        "req_00000000000000000000000000000063",
        "/news/eastBayQCL",
        138,
    )
    .await;
    assert_eq!(missing.record.outcome, Outcome::Blocked);
    let next = judge
        .judge(
            &site,
            &RequestFacts {
                query: Some("page=2"),
                ..read("req_00000000000000000000000000000064", "/orders/toDo", 140)
            },
        )
        .await;
    assert_eq!(next.record.outcome, Outcome::Allowed);
    let input = next.record.trace.business_ai.unwrap();
    assert_eq!(input.action, "list");
    assert!(input.targets.is_empty());
    let sent = judge.jev.fake.sent();
    let packet: serde_json::Value = serde_json::from_str(sent.last().unwrap()).unwrap();
    assert_ne!(
        packet["state"]["request"]["business_ai"]["incomplete"],
        true
    );
}

#[tokio::test]
async fn a_lower_camel_bookmark_uses_the_issued_reference_for_that_name() {
    let (site, judge) = directory(&CARD.replace("EastBay", "eastBay")).await;
    let page = detail(&judge, &site, B, "/news/eastBay", 110).await;
    assert_eq!(page.record.outcome, Outcome::Allowed);
    let object = reference(&judge, &page, Some(A));
    let reloaded = judge.judge(&site, &read(C, "/news/eastBay", 111)).await;
    assert_eq!(reloaded.record.outcome, Outcome::Blocked);
    assert_eq!(reference(&judge, &reloaded, None), object);
    let paged = judge
        .judge(
            &site,
            &RequestFacts {
                query: Some("page=2"),
                headers: &headers(),
                ..read(D, "/news/eastBay", 112)
            },
        )
        .await;
    assert_eq!(paged.record.outcome, Outcome::Blocked);
    assert_eq!(reference(&judge, &paged, None), object);
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(E, "/orders", 115)
        },
        "<main>There are no notices.</main>",
    )
    .await;
    let removed = detail(&judge, &site, F, "/news/eastBay", 116).await;
    assert_eq!(removed.record.outcome, Outcome::Blocked);
    assert_eq!(reference(&judge, &removed, None), object);
}

#[tokio::test]
async fn camel_case_endpoints_keep_the_explicit_order_as_the_only_target() {
    let (site, judge) =
        directory(r#"<a href="/orders/1001">View</a><a href="/orders/1001/edit">Edit</a>"#).await;
    let lookup = RequestFacts {
        query: Some("orderId=1001"),
        ..read(B, "/orders/byId", 120)
    };
    let first = judge.judge(&site, &lookup).await;
    assert_eq!(first.record.outcome, Outcome::Allowed);
    let object = reference(&judge, &first, Some(A));
    let update = RequestFacts {
        path: "/orders/byId",
        ..save(C, EDIT)
    };
    let second = judge.judge(&site, &update).await;
    assert_eq!(second.record.outcome, Outcome::Allowed);
    assert_eq!(reference(&judge, &second, Some(A)), object);
    let pair = RequestFacts {
        path: "/orders/B7rWPQ",
        ..save(D, EDIT)
    };
    let both = judge.judge(&site, &pair).await;
    assert_eq!(both.record.outcome, Outcome::Blocked);
    assert_eq!(both.record.trace.business_ai.unwrap().targets.len(), 2);
}

#[tokio::test]
async fn nested_document_names_are_private_but_an_order_keeps_its_route() {
    let (site, judge) = directory_with_table(
        PLAIN,
        json!({
            "ask_unknown_functions":true, "functions":[
                {"key":"GET /orders","source":"rule"},
                {"key":"GET /orders/{id}/summary","source":"rule","tier":"admin","reliability":"high"},
                {"key":"GET /a/{id}","source":"rule"},
                {"key":"GET /a/{name}","source":"rule","tier":"admin","reliability":"high"},
                {"key":"GET /{name}/OldTown","source":"rule","tier":"admin","reliability":"high"},
                {"key":"GET /news/EastBay","source":"rule","tier":"admin","reliability":"high"}
            ]
        }),
    )
    .await;
    for (id, path, expected) in [
        (B, EAST, "/catalog.php/{id}/{id}"),
        (C, WEST, "/catalog.php/{id}/{id}"),
        (D, "/orders/731/summary", "/orders/{id}/summary"),
        (E, "/go/B7rWPQ", "/go/{id}"),
        (F, "/news/B7rWPQ", "/news/{id}"),
        (G, "/news/EastBay", "/news/{id}"),
        (H, "/a/alice", "/a/alice"),
        (I, "/letters/OldTown", "/letters/{id}"),
    ] {
        let before = judge.jev.fake.sent().len();
        let out = detail(&judge, &site, id, path, 110).await;
        assert_eq!(out.record.path, expected);
        let function = out.record.trace.function.as_ref().unwrap();
        assert_eq!(function.key, format!("GET {expected}"));
        // Two lookups can have the same public key and different table results.
        let entry = match path {
            "/news/EastBay" => Some("GET /news/{id}"),
            "/orders/731/summary" => Some("GET /orders/{id}/summary"),
            "/a/alice" => Some("GET /a/{name}"),
            "/letters/OldTown" => Some("GET /{name}/{id}"),
            _ => None,
        };
        assert_eq!(function.entry.as_deref(), entry);
        if entry.is_some() {
            assert_eq!(function.attempt, Some(Attempt::OverPrivilege));
            assert_eq!(function.known, None);
            assert!(!out.forward);
            let update = judge
                .analyze_rejection(*out.analysis.unwrap(), |_| {})
                .await;
            assert_eq!(update.request_id, id);
        } else {
            assert_eq!(function.attempt, None);
            assert_eq!(function.known, Some(false));
        }
        let sent = judge.jev.fake.sent();
        assert_eq!(sent.len(), before + 1);
        let packet: serde_json::Value = serde_json::from_str(&sent[before]).unwrap();
        assert_eq!(packet["state"]["request"]["path"], expected);
        for text in [
            serde_json::to_string(&out.record).unwrap(),
            packet.to_string(),
        ] {
            assert!(!text.contains("room37"));
            assert!(!text.contains("B7rWPQ"));
            assert!(!text.contains("west/notes"));
            assert!(!text.contains("east/notes"));
            assert!(!text.contains("EastBay"));
            assert!(!text.contains("OldTown"));
        }
    }
}

#[tokio::test]
async fn mixed_links_do_not_resolve_a_directory_as_a_named_document() {
    let peer = NAMED.replace("east", "west");
    for index in [
        format!("{PLAIN}{NAMED}{peer}"),
        format!("{NAMED}{peer}{PLAIN}"),
    ] {
        let (site, judge) = directory(&index).await;
        for (id, path, now) in [(B, EAST, 110), (C, WEST, 120)] {
            let outcome = detail(&judge, &site, id, path, now).await;
            assert_eq!(outcome.record.outcome, Outcome::Blocked);
            reference(&judge, &outcome, None);
        }
    }
}

#[tokio::test]
async fn ordinary_documents_with_distinct_names_require_the_same_complete_index() {
    let chapter = "/catalog.php/room37/east/chapter";
    let peer = PLAIN.replace(EAST, chapter);
    for index in [format!("{PLAIN}{peer}"), format!("{peer}{PLAIN}")] {
        let (site, judge) = directory(&index).await;
        let first = detail(&judge, &site, B, EAST, 110).await;
        let second = detail(&judge, &site, C, chapter, 120).await;
        assert_eq!(first.record.outcome, Outcome::Allowed);
        assert_eq!(second.record.outcome, Outcome::Allowed);
        let other = reference(&judge, &second, Some(A));
        assert_ne!(
            first.record.trace.business_ai.unwrap().targets[0].object,
            other
        );
        assert!(judge.recheck_business(&site, second.bound, Some("desk-session"), C, 121));
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers(),
                ..read(D, "/orders", 130)
            },
            &peer,
        )
        .await;
        assert!(!judge.recheck_business(&site, second.bound, Some("desk-session"), C, 132));
    }
    for sibling in [
        peer.replace("<a ", r#"<a data-can-view="false" "#),
        peer.replace("<a ", "<a hidden "),
    ] {
        let (site, judge) = directory(&format!("{PLAIN}{sibling}")).await;
        let outcome = detail(&judge, &site, B, chapter, 110).await;
        assert_eq!(outcome.record.outcome, Outcome::Blocked);
    }
}

#[tokio::test]
async fn a_named_document_can_have_a_read_caption_but_no_write_claim() {
    for (caption, expected) in [
        ("Read article", Outcome::Allowed),
        ("Edit article", Outcome::Blocked),
        ("Delete article", Outcome::Blocked),
        ("Read and edit article", Outcome::Blocked),
    ] {
        let (site, judge) = directory(&NAMED.replace(">Notes<", &format!(">{caption}<"))).await;
        let result = detail(&judge, &site, B, EAST, 110).await;
        assert_eq!(result.record.outcome, expected);
        reference(&judge, &result, (expected == Outcome::Allowed).then_some(A));
    }
}

#[tokio::test]
async fn ordinary_links_cannot_identify_two_documents_by_one_folder_and_leaf() {
    let peer = PLAIN.replace(EAST, WEST);
    for index in [
        format!("{PLAIN}{peer}"),
        format!("{peer}{PLAIN}"),
        "<p>Empty index</p>".to_owned(),
    ] {
        let (site, judge) = directory(&index).await;
        let mut objects = Vec::new();
        for (id, path, now) in [(B, EAST, 110), (C, WEST, 120), (D, EAST, 130)] {
            let outcome = detail(&judge, &site, id, path, now).await;
            assert_eq!(outcome.record.outcome, Outcome::Blocked);
            objects.push(reference(&judge, &outcome, None));
        }
        assert_ne!(objects[0], objects[1]);
        assert_eq!(objects[0], objects[2]);
    }
}

#[tokio::test]
async fn separate_index_refreshes_keep_document_references_and_sources_distinct() {
    let (site, judge) = directory(PLAIN).await;
    let first = detail(&judge, &site, B, EAST, 110).await;
    assert_eq!(first.record.outcome, Outcome::Allowed);
    let east = reference(&judge, &first, Some(A));
    assert!(judge.recheck_business(&site, first.bound, Some("desk-session"), B, 115));
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(C, "/orders", 120)
        },
        &PLAIN.replace(EAST, WEST),
    )
    .await;
    assert!(!judge.recheck_business(&site, first.bound, Some("desk-session"), B, 125));
    let second = detail(&judge, &site, D, WEST, 130).await;
    assert_eq!(second.record.outcome, Outcome::Allowed);
    assert_ne!(east, reference(&judge, &second, Some(C)));
}

#[tokio::test]
async fn loading_the_index_assets_preserves_its_live_permalink() {
    let page = format!(
        r#"<link rel="stylesheet" href="/assets/paper.css">
        <script src="/ui/edit.js"></script>{CARD}"#
    );
    for (path, dest, mime, body, kept) in [
        ("/ui/edit.js", "script", "text/javascript", "init()", true),
        (
            "/assets/paper.css",
            "style",
            "text/css; charset=UTF-8",
            "p {}",
            true,
        ),
        ("/assets/other.css", "style", "text/css", "p {}", false),
        ("/assets/paper.css", "style", "text/css", "", false),
        ("/ui/edit.js", "script", "text/css", "p {}", false),
        ("/ui/edit.js", "script", "application/json", "", false),
    ] {
        let (site, judge) = directory(&page).await;
        let before = detail(&judge, &site, B, "/news/EastBay", 110).await;
        assert!(before.forward);
        let file = RequestFacts {
            headers: &file_headers(dest),
            ..read(C, path, 115)
        };
        let asset = judge
            .judge_with_inspection(
                &site,
                &file,
                None,
                None,
                "missing",
                Some(SafetyVerdict::Benign),
            )
            .await;
        assert!(asset.forward, "{path}");
        assert_eq!(asset.record.trace.business_ai.as_ref().unwrap().attempts, 1);
        judge.observe_bound(
            &site,
            &Observation {
                request_id: C,
                path,
                content_type: Some(mime),
                body: body.as_bytes(),
                sent: &asset.sent,
                typed: &asset.typed,
                echo: &asset.echo,
                ..list_response("desk-session", 116)
            },
            None,
            false,
            asset.bound,
        );
        assert_eq!(
            judge.recheck_business(&site, before.bound, Some("desk-session"), B, 120),
            kept,
            "{path} {mime}"
        );
        let next = detail(&judge, &site, D, "/news/EastBay", 121).await;
        assert_eq!(next.forward, kept, "{path} {mime}");
        reference(&judge, &next, kept.then_some(A));
    }
}

#[tokio::test]
async fn a_card_requires_a_new_complete_index_after_an_unreadable_response() {
    let (site, judge) = directory(CARD).await;
    let previous = detail(&judge, &site, B, "/news/EastBay", 110).await;
    assert_eq!(previous.record.outcome, Outcome::Allowed);
    radio::fetch_as(
        &judge,
        &site,
        read(C, "/orders", 120),
        "application/json",
        "",
    )
    .await;
    assert!(!judge.recheck_business(&site, previous.bound, Some("desk-session"), B, 125));
    let stale = detail(&judge, &site, D, "/news/EastBay", 130).await;
    assert_eq!(stale.record.outcome, Outcome::Blocked);
    reference(&judge, &stale, None);
    radio::fetch(
        &judge,
        &site,
        RequestFacts {
            headers: &headers(),
            ..read(E, "/orders", 140)
        },
        CARD,
    )
    .await;
    let current = detail(&judge, &site, F, "/news/EastBay", 150).await;
    assert_eq!(current.record.outcome, Outcome::Allowed);
    reference(&judge, &current, Some(E));
}

#[tokio::test]
async fn a_relogin_retires_old_navigation_and_starts_a_new_reference_scope() {
    for (index, path) in [(NAMED, EAST), (CARD, "/news/EastBay")] {
        let (site, judge) = directory(index).await;
        let old = detail(&judge, &site, B, path, 110).await;
        assert_eq!(old.record.outcome, Outcome::Allowed);
        let old_reference = reference(&judge, &old, Some(A));

        let login = RequestFacts {
            method: "POST",
            content_type: Some("application/x-www-form-urlencoded"),
            body: b"user=reader&passwd=example",
            ..read(C, "/login", 200)
        };
        let accepted = judge.judge(&site, &login).await;
        assert_eq!(accepted.record.outcome, Outcome::Allowed);
        let issued = judge.observe_bound(
            &site,
            &Observation {
                request_id: login.request_id,
                issued_credential: login.credential,
                method: login.method,
                path: login.path,
                client: login.client,
                password: accepted.password,
                sent: &accepted.sent,
                typed: &accepted.typed,
                echo: &accepted.echo,
                skip_learning: accepted.skip_learning,
                body: b"",
                ..list_response("desk-session", 201)
            },
            None,
            false,
            accepted.bound,
        );
        assert!(issued.entry_passed);
        assert!(issued.issued_session.is_some());

        assert!(!judge.recheck_business(&site, old.bound, Some("desk-session"), B, 205));
        let stale = detail(&judge, &site, D, path, 210).await;
        assert_eq!(stale.record.outcome, Outcome::Blocked);
        reference(&judge, &stale, None);

        let index_id = crate::context::request_text(0x35).unwrap();
        let detail_id = crate::context::request_text(0x36).unwrap();
        radio::fetch(
            &judge,
            &site,
            RequestFacts {
                headers: &headers(),
                ..read(&index_id, "/orders", 220)
            },
            index,
        )
        .await;
        let fresh = detail(&judge, &site, &detail_id, path, 230).await;
        assert_eq!(fresh.record.outcome, Outcome::Allowed);
        let fresh_reference = reference(&judge, &fresh, Some(&index_id));
        assert_ne!(old_reference, fresh_reference);
    }
}

#[tokio::test]
async fn named_documents_in_two_directories_keep_distinct_session_references() {
    let peer = NAMED.replace("east", "west");
    let (site, judge) = directory(&format!("{}{peer}", NAMED.repeat(80))).await;
    let mut objects = Vec::new();
    for (id, path, now) in [(B, EAST, 110), (C, WEST, 120)] {
        let outcome = detail(&judge, &site, id, path, now).await;
        assert_eq!(outcome.record.outcome, Outcome::Allowed);
        objects.push(reference(&judge, &outcome, Some(A)));
        let sent = judge.jev.fake.sent();
        let packet = sent.last().unwrap();
        let audit = json!(outcome.record);
        let key = ContextKey::new(vec![1; 32]);
        let document = crate::context::label(&key.mac("business.document", path.as_bytes()));
        let name = path
            .strip_prefix("/catalog.php/")
            .unwrap()
            .replace('/', ":");
        let owner = crate::context::label(&key.mac("value", name.as_bytes()));
        for text in [
            EAST,
            WEST,
            "room37:east:notes",
            "room37:west:notes",
            "room37",
            &document,
            &owner,
        ] {
            assert!(!packet.contains(text));
            for (name, value) in audit.as_object().unwrap() {
                assert!(!value.to_string().contains(text), "audit field {name}");
            }
        }
    }
    assert_ne!(objects[0], objects[1]);
}

#[tokio::test]
async fn later_conflicts_in_a_full_index_only_disqualify_the_affected_document() {
    use std::fmt::Write as _;

    let mut links = String::new();
    for n in 0u8..62 {
        let a = char::from(b'a' + n / 26);
        let b = char::from(b'a' + n % 26);
        write!(links, r#"<a href="/help/{a}{b}">Help</a>"#).unwrap();
    }
    let separate = NAMED.replace("room37", "room52");
    let conflict = NAMED.replace("data-document-id", "data-article-id");
    for (first, last) in [
        (NAMED, conflict),
        (PLAIN, PLAIN.replace(EAST, WEST)),
        (PLAIN, NAMED.to_owned()),
    ] {
        let (site, judge) = directory(&format!("{first}{links}{separate}{last}{first}")).await;
        let ambiguous = detail(&judge, &site, B, EAST, 110).await;
        assert_eq!(ambiguous.record.outcome, Outcome::Blocked);
        reference(&judge, &ambiguous, None);
        let other = detail(&judge, &site, C, &EAST.replace("room37", "room52"), 120).await;
        assert_eq!(other.record.outcome, Outcome::Allowed);
        reference(&judge, &other, Some(A));
    }
}

#[tokio::test]
async fn a_conflicting_declaration_cannot_be_hidden_by_repeating_a_link() {
    for other in [
        NAMED.replace("room37:east:", "room37:west:"),
        NAMED.replace("data-document-id", "data-article-id"),
        NAMED.replace("<a ", r#"<a data-can-view="false" "#),
        NAMED.replace("<a ", r#"<a data-project-id="18" "#),
    ] {
        for index in [format!("{NAMED}{other}"), format!("{other}{NAMED}")] {
            let (site, judge) = directory(&index).await;
            let outcome = detail(&judge, &site, B, EAST, 110).await;
            assert_eq!(outcome.record.outcome, Outcome::Blocked);
            reference(&judge, &outcome, None);
        }
    }
}
