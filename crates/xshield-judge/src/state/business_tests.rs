use super::tests::{input, response, value};
use super::*;
use xshield_core::context::business::TargetEvidence;

fn operation(rows: usize) -> BusinessInput {
    BusinessInput {
        action: "edit".into(),
        fields: vec!["title".into()],
        targets: (1..=rows)
            .map(|n| TargetEvidence {
                object: format!("{n:032x}"),
                source: Some(format!("req_{:032x}", n + rows)),
                origin: "allow".into(),
                page: "missing".into(),
                conflict: false,
                ..TargetEvidence::default()
            })
            .collect(),
        ..BusinessInput::default()
    }
}

fn batch(context: &BusinessInput) -> String {
    let mut request = input(Vec::new(), None, Vec::new());
    request.method = "POST";
    request.path = "/save";
    build_states_with_business(&request, Some(context))
        .unwrap()
        .states
        .remove(0)
        .0
}

fn allowed() -> Vec<u8> {
    response(("ALLOW", [0.9, 0.05, 0.05]), ("BENIGN", [0.9, 0.05, 0.05]))
}

fn extension(context: &BusinessInput) -> Value {
    let targets: Vec<_> = context.targets.iter().map(|item| json!({
        "object": item.object, "source": item.source, "choice": "ALLOW", "reason": "origin_allow",
    })).collect();
    json!({
        "version": 1, "action": context.action, "fields": context.fields, "incomplete": false,
        "reason": "origin_allow", "targets": targets,
    })
}

fn state_edit(selected: SelectedState) -> BusinessInput {
    let mut edit = operation(1);
    edit.selected_state = Some(selected);
    edit.fields = vec![
        "title[0][value]".into(),
        "moderation_state[0][state]".into(),
    ];
    edit
}

#[test]
fn selected_state_is_a_closed_destination_on_the_same_edit() {
    let legacy = operation(1);
    let serialized = json!(legacy);
    assert!(serialized.get("selected_state").is_none());
    assert_eq!(
        serde_json::from_value::<BusinessInput>(serialized).unwrap(),
        legacy
    );
    for (selected, name) in [
        (SelectedState::Draft, "draft"),
        (SelectedState::Review, "review"),
        (SelectedState::Published, "published"),
    ] {
        let edit = state_edit(selected);
        let wire = batch(&edit);
        let sent: Value = serde_json::from_str(&wire).unwrap();
        let business = &sent["request"]["business_ai"];
        assert_eq!(selected.name(), name);
        assert_eq!(business["selected_state"], name);
        assert_eq!(business["action"], "edit");
        assert!(business.get("declared_operation").is_none());
        assert_eq!(business["hook"], "missing");
        assert_eq!(business["targets"][0]["page"], "missing");
        let mut answer = extension(&edit);
        assert_eq!(
            parse_business_response(&allowed(), &wire)
                .unwrap()
                .conclusion,
            Conclusion::Unknown
        );
        assert_eq!(parsed(&wire, &answer).conclusion, Conclusion::Unknown);
        answer["selected_state"] = json!(selected);
        let reply = parsed(&wire, &answer);
        assert_eq!(reply.conclusion, Conclusion::Allow);
        assert!(reply.references_complete && reply.reason_supported);
        assert_eq!(reply.reason.as_deref(), Some("origin_allow"));
    }
}

#[test]
fn selected_state_needs_the_matching_source_choice_and_both_reasons() {
    let edit = state_edit(SelectedState::Review);
    let wire = batch(&edit);
    let mut answer = extension(&edit);
    answer["selected_state"] = json!("review");
    for (pointer, replacement) in [
        ("/selected_state", json!("draft")),
        ("/selected_state", json!("Review")),
        ("/selected_state", json!(3)),
        ("/selected_state", Value::Null),
        ("/reason", json!("page_enabled")),
        ("/reason", Value::Null),
        ("/targets/0/reason", Value::Null),
        ("/targets/0/reason", json!("missing_action")),
        ("/targets/0/choice", json!("UNKNOWN")),
        (
            "/targets/0/source",
            json!("req_00000000000000000000000000000003"),
        ),
        (
            "/targets/0/object",
            json!("00000000000000000000000000000002"),
        ),
        ("/targets", json!([])),
        ("/fields", json!(["title[0][value]"])),
        ("/incomplete", json!(true)),
    ] {
        let mut changed = answer.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        let reply = parsed(&wire, &changed);
        assert_eq!(reply.conclusion, Conclusion::Unknown, "{pointer}");
        assert!(!reply.references_complete && reply.reason.is_none());
    }
    answer["predicted_action"] = json!("approve");
    assert_eq!(parsed(&wire, &answer).conclusion, Conclusion::Unknown);
    answer["targets"][0]["choice"] = json!("DENY");
    assert_eq!(parsed(&wire, &answer).conclusion, Conclusion::Deny);
    let denial = response(("DENY", [0.05, 0.9, 0.05]), ("BENIGN", [0.9, 0.05, 0.05]));
    assert_eq!(
        parse_business_response(&denial, &wire).unwrap().conclusion,
        Conclusion::Deny
    );
}

#[test]
fn selected_state_is_withheld_when_the_form_binding_is_incomplete() {
    let edit = state_edit(SelectedState::Published);
    let mut declared = edit.clone();
    declared.declared_operation = Some("archive".into());
    let mut extra = edit.clone();
    extra.targets.push(operation(2).targets[1].clone());
    for unsafe_edit in [
        declared,
        extra,
        BusinessInput {
            action: "approve".into(),
            ..edit.clone()
        },
        BusinessInput {
            hook: "valid".into(),
            ..edit.clone()
        },
        BusinessInput {
            fields: vec![],
            ..edit.clone()
        },
        BusinessInput {
            fields: vec!["title".into()],
            ..edit.clone()
        },
        BusinessInput {
            fields: vec!["status".into(), "editor[0][state]".into()],
            ..edit.clone()
        },
        BusinessInput {
            fields: vec!["state".into(), "state".into()],
            ..edit.clone()
        },
        BusinessInput {
            fields: vec!["state".into(), "api_key".into()],
            ..edit.clone()
        },
        BusinessInput {
            incomplete: true,
            ..edit.clone()
        },
    ] {
        let wire = batch(&unsafe_edit);
        assert!(!wire.contains("selected_state"));
        assert_eq!(
            parse_business_response(&allowed(), &wire)
                .unwrap()
                .conclusion,
            Conclusion::Unknown
        );
    }
    for (key, replacement) in [
        ("source", Value::Null),
        ("origin", json!("revoked")),
        ("origin", json!("prefetch")),
        ("origin", json!("unknown")),
        ("page", json!("enabled")),
        ("conflict", json!(true)),
    ] {
        let mut v = json!(edit);
        v["targets"][0][key] = replacement;
        let wire = batch(&serde_json::from_value(v).unwrap());
        let sent: Value = serde_json::from_str(&wire).unwrap();
        assert_eq!(sent["request"]["business_ai"]["incomplete"], true);
        assert!(!wire.contains("selected_state"));
    }
}

#[test]
fn selected_state_is_bound_in_each_batch_and_an_omission_prevents_approval() {
    let edit = state_edit(SelectedState::Draft);
    let mut answer = extension(&edit);
    answer["selected_state"] = json!("draft");
    for (length, omitted) in [(25_000, false), (180_000, true)] {
        let mut request = input(
            vec![value("body.title", &"a".repeat(length), Some("title"), &[])],
            None,
            vec![],
        );
        request.method = "POST";
        let batches = build_states_with_business(&request, Some(&edit)).unwrap();
        assert!(batches.states.len() > 1);
        assert_eq!(batches.left_out > 0, omitted);
        for (state, _) in batches.states {
            assert!(state.len() <= STATE_BYTES_MAX);
            let sent: Value = serde_json::from_str(&state).unwrap();
            assert_eq!(sent["request"]["business_ai"]["selected_state"], "draft");
            assert_eq!(sent["request"]["business_ai"]["incomplete"], omitted);
            let reply = parsed(&state, &answer);
            assert_eq!(reply.references_complete, !omitted);
            assert_eq!(
                reply.conclusion,
                if omitted {
                    Conclusion::Unknown
                } else {
                    Conclusion::Allow
                }
            );
        }
    }
}

#[test]
fn selected_options_require_a_real_action_and_a_matching_reason_for_every_source() {
    let mut context = operation(2);
    context.action = "option".into();
    let wire = batch(&context);
    let mut answer = extension(&context);
    let incomplete = parse_business_response(&allowed(), &wire).unwrap();
    assert_eq!(incomplete.conclusion, Conclusion::Unknown);
    assert_eq!(parsed(&wire, &answer).conclusion, Conclusion::Unknown);
    answer["predicted_action"] = json!("edit");
    assert_eq!(parsed(&wire, &answer).conclusion, Conclusion::Allow);
    for (path, replacement) in [
        ("/reason", json!("page_enabled")),
        ("/targets/0/source", answer["targets"][1]["source"].clone()),
        ("/targets/1/reason", json!("page_enabled")),
        ("/targets/1/reason", Value::Null),
        ("/predicted_action", json!("unknown")),
    ] {
        let mut changed = answer.clone();
        *changed.pointer_mut(path).unwrap() = replacement;
        let read = parsed(&wire, &changed);
        assert_eq!(read.conclusion, Conclusion::Unknown);
        assert!(!read.references_complete);
    }
    context.targets[1].page = "disabled".into();
    context.targets[1].conflict = true;
    assert_eq!(
        parsed(&batch(&context), &answer).conclusion,
        Conclusion::Unknown
    );
    let mut missing: Value = serde_json::from_slice(&allowed()).unwrap();
    missing["answers"]["business_ai"] = answer;
    missing["answers"].as_object_mut().unwrap().remove("attack");
    assert!(parse_business_response(&serde_json::to_vec(&missing).unwrap(), &wire).is_err());
}

fn parsed(state: &str, result: &Value) -> BusinessReply {
    let mut reply: Value = serde_json::from_slice(&allowed()).unwrap();
    reply["answers"]["business_ai"] = result.clone();
    parse_business_response(&serde_json::to_vec(&reply).unwrap(), state).unwrap()
}

#[test]
fn opt_in_preserves_the_choice_wire_and_versions_both_structured_questions() {
    let request = input(vec![], None, vec![]);
    let legacy = build_states(&request).unwrap();
    assert_eq!(legacy, build_states_with_business(&request, None).unwrap());
    assert!(!legacy.states[0].0.contains("business_ai"));
    let context = operation(2);
    let state = batch(&context);
    let make_body = |prompt| -> Value {
        serde_json::from_slice(&request_body("fixture", &state, prompt)).unwrap()
    };
    let old = Prompt::new();
    let new = Prompt::business_ai();
    assert_eq!(old.id(), "jq_255dca506373cf28");
    assert_eq!(new.id(), "jq_834240d261241a62");
    assert_eq!(new.id(), Prompt::business_ai().id());
    let body = make_body(&new);
    let request = &body["state"]["request"];
    assert!(request.get("operation_scope").is_none());
    let mut sent = request["business_ai"].clone();
    assert!(
        sent.as_object_mut()
            .unwrap()
            .remove("operation_scope")
            .unwrap()
            .as_str()
            .unwrap()
            .contains("explicitly offers")
    );
    assert_eq!(sent, json!(context));
    assert_eq!(body["model"], "fixture");
    assert_eq!(body.as_object().unwrap().len(), 3);
    assert_eq!(body["questions"].as_object().unwrap().len(), 2);
    let original = make_body(&old);
    assert_eq!(
        body["questions"]["attack"]["criteria"],
        original["questions"]["attack"]["criteria"]
    );
    assert_ne!(
        body["questions"]["attack"]["instructions"],
        original["questions"]["attack"]["instructions"]
    );
    assert!(
        body["questions"]["attack"]["instructions"]
            .as_str()
            .unwrap()
            .contains("aliases")
    );
    assert_eq!(body["questions"]["access"]["type"], "choice");
    for option in ACCESS_OPTIONS {
        assert!(body["questions"]["access"]["criteria"][option].is_string());
    }
}

#[test]
fn each_batch_retains_the_authenticated_targets_and_marks_omitted_values() {
    let context = operation(4);
    for (chars, omitted) in [(25_000, false), (180_000, true)] {
        let text = "a".repeat(chars);
        let request = input(
            vec![value("body.note", &text, Some("note"), &[])],
            None,
            vec![],
        );
        let result = build_states_with_business(&request, Some(&context)).unwrap();
        assert_eq!(result.left_out > 0, omitted);
        assert!((2..=JEV_BATCHES_MAX).contains(&result.states.len()));
        let mut expected = context.clone();
        expected.incomplete = omitted;
        for (wire, _) in result.states {
            assert!(wire.len() <= STATE_BYTES_MAX);
            let state: Value = serde_json::from_str(&wire).unwrap();
            let mut sent = state["request"]["business_ai"].clone();
            assert!(
                sent.as_object_mut()
                    .unwrap()
                    .remove("operation_scope")
                    .is_some()
            );
            assert_eq!(sent, json!(expected));
            if omitted {
                assert_eq!(
                    parse_business_response(&allowed(), &wire)
                        .unwrap()
                        .conclusion,
                    Conclusion::Unknown
                );
            }
        }
    }
    let request = input(vec![], None, vec![]);
    assert_eq!(
        build_states_with_business(&request, Some(&operation(80))),
        Err(JudgeError::StateTooLarge)
    );
}

#[test]
fn credentials_and_noncanonical_evidence_stay_out_of_the_serialized_body() {
    let marker = "fixture+sample";
    let encoded = "fixture%252Bsample";
    let recent = Recent {
        method: "GET".into(),
        path: format!("/list/{encoded}"),
        status: 200,
        request_id: 1,
        at_ms: 0,
    };
    let mut request = input(
        vec![
            value("body.api_key", "private_fixture", Some("api_key"), &[]),
            value(
                "body.nationalNumber",
                "private_number",
                Some("nationalNumber"),
                &[],
            ),
            value("query.next", encoded, Some("next"), &[]),
            value("header.x-xshield-page", "private_page", None, &[]),
            value("header.x-xshield-action", "private_action", None, &[]),
            value("cookie.preference", "visible_theme", None, &[]),
            value("body.title", "draft", Some("title"), &[encoded]),
        ],
        Some(marker),
        vec![&recent],
    );
    request.path = "/file/fixture%252Bsample";
    let words = ["nationalnumber".to_owned()];
    request.secret_words = &words;
    let mut context = operation(3);
    context
        .fields
        .extend(["api_key".into(), "nationalNumber".into(), marker.into()]);
    context.targets[1].object = "private_object".into();
    context.targets[2].source = Some("private_source".into());
    context.hook = "private_report".into();
    let state = build_states_with_business(&request, Some(&context))
        .unwrap()
        .states
        .remove(0)
        .0;
    let body = String::from_utf8(request_body("fixture", &state, &Prompt::business_ai())).unwrap();
    for hidden in [
        marker,
        encoded,
        "private_fixture",
        "private_number",
        "private_object",
        "private_source",
        "private_report",
        "private_page",
        "private_action",
    ] {
        assert!(!body.contains(hidden));
    }
    let parsed: Value = serde_json::from_str(&state).unwrap();
    let evidence = &parsed["request"]["business_ai"];
    assert_eq!(evidence["incomplete"], true);
    assert_eq!(evidence["fields"], json!(["title"]));
    assert_eq!(evidence["targets"], json!([context.targets[0]]));
    assert!(state.contains(REDACTED));
    assert!(state.contains("draft"));
    assert!(state.contains("visible_theme"));
}

#[test]
fn choice_only_provider_keeps_its_conclusion_and_reports_capability_gaps() {
    let context = operation(1);
    for (wire, expected) in [
        (allowed(), Conclusion::Allow),
        (
            response(("UNKNOWN", [0.1, 0.1, 0.8]), ("BENIGN", [0.9, 0.05, 0.05])),
            Conclusion::Unknown,
        ),
        (
            response(("DENY", [0.1, 0.8, 0.1]), ("BENIGN", [0.9, 0.05, 0.05])),
            Conclusion::Deny,
        ),
    ] {
        let reply = parse_business_response(&wire, &batch(&context)).unwrap();
        assert_eq!(reply.answers, parse_response(&wire).unwrap());
        assert_eq!(reply.conclusion, expected);
        assert!(!reply.references_supported && !reply.references_complete);
        assert!(!reply.reason_supported && reply.reason.is_none());
    }
    for invalid in [b"{}".to_vec(), vec![b' '; RESPONSE_BYTES_MAX + 1]] {
        assert_eq!(
            parse_business_response(&invalid, &batch(&context)),
            Err(JudgeError::ResponseInvalid)
        );
    }
}

#[test]
fn unbound_and_unknown_inputs_cannot_turn_into_choice_only_approval() {
    let mut context = operation(1);
    context.targets[0].source = None;
    let mut duplicate = operation(1);
    duplicate.targets.push(duplicate.targets[0].clone());
    for candidate in [operation(0), context, duplicate, BusinessInput::default()] {
        let wire = batch(&candidate);
        let reply = parse_business_response(&allowed(), &wire).unwrap();
        assert_eq!(reply.conclusion, Conclusion::Unknown);
        assert!(reply.reason.is_none());
    }
    let mut truncated = input(
        vec![value("body", "unstructured_private_fixture", None, &[])],
        None,
        vec![],
    );
    truncated.truncated = true;
    let wire = build_states_with_business(&truncated, Some(&operation(1)))
        .unwrap()
        .states
        .remove(0)
        .0;
    assert!(!wire.contains("unstructured_private_fixture"));
    assert_eq!(
        parse_business_response(&allowed(), &wire)
            .unwrap()
            .conclusion,
        Conclusion::Unknown
    );
}

#[test]
fn results_bind_by_object_source_action_and_changed_fields() {
    let context = operation(2);
    let state = batch(&context);
    let mut result = extension(&context);
    result["targets"].as_array_mut().unwrap().reverse();
    let reply = parsed(&state, &result);
    assert_eq!(reply.conclusion, Conclusion::Allow);
    assert!(reply.references_supported && reply.references_complete && reply.reason_supported);
    assert_eq!(reply.reason.as_deref(), Some("origin_allow"));
    for (pointer, replacement) in [
        ("/targets/0/object", result["targets"][1]["object"].clone()),
        ("/targets/0/source", result["targets"][1]["source"].clone()),
        ("/targets/0/choice", json!("OTHER")),
        ("/version", json!(2)),
        ("/action", json!("approve")),
        ("/fields", json!(["title", "price"])),
        ("/incomplete", json!(true)),
        ("/targets", json!([result["targets"][1]])),
        ("", Value::Null),
    ] {
        let mut changed = result.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        let reply = parsed(&state, &changed);
        assert_eq!(reply.conclusion, Conclusion::Unknown, "{pointer}");
        assert!(reply.references_supported && !reply.references_complete);
        assert!(reply.reason.is_none());
    }
    result["reason"] = json!("provider free text");
    let reply = parsed(&state, &result);
    assert!(reply.references_complete);
    assert!(!reply.reason_supported && reply.reason.is_none());
}

#[test]
fn denial_wins_over_unknown_or_incomplete_references_and_any_item_can_deny() {
    let context = operation(2);
    let state = batch(&context);
    let mut result = extension(&context);
    result["targets"][1]["choice"] = json!("UNKNOWN");
    assert_eq!(parsed(&state, &result).conclusion, Conclusion::Unknown);
    result["targets"][0]["choice"] = json!("DENY");
    result["reason"] = json!("origin_deny");
    let reply = parsed(&state, &result);
    assert_eq!(reply.conclusion, Conclusion::Deny);
    assert_eq!(reply.reason.as_deref(), Some("origin_deny"));
    result["targets"].as_array_mut().unwrap().pop();
    let partial = parsed(&state, &result);
    assert_eq!(partial.conclusion, Conclusion::Deny);
    assert!(!partial.references_complete);
    assert!(partial.reason.is_none());
    result["targets"][0]["source"] = json!(context.targets[1].source);
    assert_eq!(parsed(&state, &result).conclusion, Conclusion::Unknown);
    let mut denied: Value = serde_json::from_slice(&response(
        ("ALLOW", [0.9, 0.05, 0.05]),
        ("ATTACK", [0.05, 0.9, 0.05]),
    ))
    .unwrap();
    denied["answers"]["business_ai"] = json!({"targets":[]});
    let reply = parse_business_response(&serde_json::to_vec(&denied).unwrap(), &state).unwrap();
    assert_eq!(reply.conclusion, Conclusion::Deny);
    assert!(!reply.references_complete);
    assert!(reply.reason.is_none());
}

#[test]
fn an_extended_reply_identifies_the_particular_declared_operation() {
    let mut context = operation(1);
    context.action = "declared".into();
    context.declared_operation = Some("archive".into());
    let state = batch(&context);
    let mut result = extension(&context);
    assert_eq!(parsed(&state, &result).conclusion, Conclusion::Unknown);
    result["declared_operation"] = json!("publish");
    assert_eq!(parsed(&state, &result).conclusion, Conclusion::Unknown);
    result["declared_operation"] = json!("archive");
    assert_eq!(parsed(&state, &result).conclusion, Conclusion::Allow);
    assert_eq!(
        parse_business_response(&allowed(), &state)
            .unwrap()
            .conclusion,
        Conclusion::Allow
    );
}

#[test]
fn a_full_local_selection_and_its_ordinals_are_never_split() {
    let mut context = operation(32);
    context.action = "option".into();
    context.fields = (0..8)
        .map(|i| format!("{}_{}", "x".repeat(61), (b'a' + i) as char))
        .collect();
    let mut submitted = vec![value("body.option", "field_1", Some("option"), &[])];
    for (n, target) in context.targets.iter_mut().enumerate() {
        target.object = format!("{n:016x}");
        target.origin = "prefetch".into();
        target.page = "disabled".into();
        let mut item = value(
            "body.orderIds[]",
            &format!("field_{}", n + 2),
            Some("orderIds"),
            &["prior"],
        );
        item.verified = true;
        item.object = Some("order".into());
        item.whole_kind = Some("reference");
        submitted.push(item);
    }
    for (i, name) in context.fields.iter().enumerate() {
        submitted.push(value(
            &format!("body.fields.{name}"),
            &format!("field_{}", i + 34),
            Some(name),
            &[],
        ));
    }
    let mut request = input(submitted, None, Vec::new());
    request.method = "POST";
    request.path = "/orders/form/reassign";
    let batches = build_states_with_business(&request, Some(&context)).unwrap();
    assert_eq!((batches.states.len(), batches.left_out), (1, 0));
    let text = &batches.states[0].0;
    assert!(text.len() <= STATE_BYTES_MAX);
    let sent: Value = serde_json::from_str(text).unwrap();
    assert_eq!(sent["request"]["business_ai"], json!(context));
    assert_eq!(sent["request"]["values"].as_array().unwrap().len(), 33);
    assert!(!text.contains("prior"));
}
