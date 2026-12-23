//! Local audit of a native radio submission. The producer binds the form
//! and the previously read object to the same login before recording it.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{TraceBusinessAi, valid_request_id, valid_target};

/// Position submitted from one origin form. This carries no permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFormChoice {
    /// Request that supplied the form. The object may have a different source.
    pub source: String,
    /// Number of choices in the original group, from two through eight.
    pub options: u8,
    /// Zero-based index in origin order.
    pub selected: u8,
}

// The judge uses zero for a missing request, even when its text would fit.
fn issued(source: &str) -> bool {
    valid_request_id(source) && source != "req_00000000000000000000000000000000"
}

impl TraceFormChoice {
    fn valid(&self) -> bool {
        issued(&self.source) && (2..=8).contains(&self.options) && self.selected < self.options
    }
}

// Validate the standalone wire value too. Borrow the source on write.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChoiceFields<S> {
    source: S,
    options: u8,
    selected: u8,
}

impl Serialize for TraceFormChoice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.valid() {
            return Err(serde::ser::Error::custom("invalid form choice"));
        }
        ChoiceFields {
            source: &self.source,
            options: self.options,
            selected: self.selected,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TraceFormChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // A derived struct reader also accepts positional arrays. Require
        // named fields so the count and the selected index stay explicit.
        struct ChoiceObject;

        impl<'de> de::Visitor<'de> for ChoiceObject {
            type Value = TraceFormChoice;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a form choice object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                let fields = ChoiceFields::deserialize(de::value::MapAccessDeserializer::new(map))?;
                let choice = TraceFormChoice {
                    source: fields.source,
                    options: fields.options,
                    selected: fields.selected,
                };
                if choice.valid() {
                    Ok(choice)
                } else {
                    Err(de::Error::custom("invalid form choice"))
                }
            }
        }
        deserializer.deserialize_map(ChoiceObject)
    }
}

impl TraceBusinessAi {
    pub(super) fn sanitize_form_choice(&mut self) {
        let Some(choice) = &self.form_choice else {
            return;
        };
        let eligible = self.version == 1
            && self.mode == "sync"
            && self.action == "unknown"
            && self.hook == "missing"
            && self.targets_omitted == 0
            && !matches!(
                self.policy.as_str(),
                "expired_session" | "stale_evidence" | "release_changed" | "body_not_inspectable"
            )
            && matches!(self.targets.as_slice(), [target]
                if valid_target(target)
                    && target.source.as_deref().is_some_and(|source| {
                        issued(source) && source < choice.source.as_str()
                    })
                    && matches!(target.origin.as_str(), "allow" | "unknown")
                    && target.page == "missing"
                    && !target.conflict);
        if !eligible || !choice.valid() {
            self.form_choice = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::context::business::{BusinessInput, TargetEvidence};
    use crate::context::log::Conclusion;
    use crate::context::trace::{BUSINESS_TARGETS_MAX, Trace, TraceBusinessAi, TraceFormChoice};

    fn submission() -> TraceBusinessAi {
        let input = BusinessInput {
            targets: vec![TargetEvidence {
                object: "obj_0123456789abcdef".into(),
                source: Some(format!("req_{:032x}", 1)),
                origin: "unknown".into(),
                page: "missing".into(),
                conflict: false,
            }],
            incomplete: true,
            ..BusinessInput::default()
        };
        let mut audit = TraceBusinessAi::from_input(&input, "sync");
        audit.form_choice = Some(TraceFormChoice {
            source: format!("req_{:032x}", 2),
            options: 2,
            selected: 0,
        });
        audit
    }

    fn emitted(audit: &TraceBusinessAi) -> Value {
        let mut trace = Trace::new();
        trace.business_ai = Some(audit.clone());
        serde_json::to_value(&trace).unwrap()["business_ai"].take()
    }

    #[test]
    fn position_round_trips_separately_from_the_object_and_model_input() {
        let mut audit = submission();
        for (options, selected, origin) in [(2, 0, "unknown"), (8, 7, "allow")] {
            let choice = audit.form_choice.as_mut().unwrap();
            choice.options = options;
            choice.selected = selected;
            audit.targets[0].origin = origin.into();
            let raw = emitted(&audit);
            assert_eq!(raw["targets"][0]["source"], format!("req_{:032x}", 1));
            assert_eq!(
                raw["form_choice"],
                json!({"source": format!("req_{:032x}", 2), "options": options, "selected": selected})
            );
            let mut loaded: TraceBusinessAi = serde_json::from_value(raw).unwrap();
            loaded.sanitize();
            assert_eq!(loaded, audit);
            assert!(loaded.partial);
            assert_eq!(loaded.action, "unknown");
            assert_eq!(loaded.hook, "missing");
            assert!(loaded.assessment.is_none());
        }
        let mut legacy = emitted(&audit);
        legacy.as_object_mut().unwrap().remove("form_choice");
        let old: TraceBusinessAi = serde_json::from_value(legacy.clone()).unwrap();
        assert!(old.form_choice.is_none());
        assert_eq!(emitted(&old), legacy);
        let mut input = serde_json::to_value(BusinessInput::default()).unwrap();
        input["form_choice"] = emitted(&audit)["form_choice"].take();
        assert!(serde_json::from_value::<BusinessInput>(input).is_err());
    }

    #[test]
    fn invalid_positions_and_sources_are_discarded_before_fit_and_rejected_on_import() {
        let mut audit = submission();
        let baseline = emitted(&audit);
        for (options, selected) in [(0, 0), (1, 0), (9, 0), (2, 2), (8, u8::MAX)] {
            let choice = audit.form_choice.as_mut().unwrap();
            choice.options = options;
            choice.selected = selected;
            assert!(emitted(&audit).get("form_choice").is_none());
            let mut raw = baseline.clone();
            raw["form_choice"]["options"] = json!(options);
            raw["form_choice"]["selected"] = json!(selected);
            assert!(serde_json::from_value::<TraceBusinessAi>(raw).is_err());
        }
        for source in [
            "synthetic_form_text",
            "req_123",
            "req_00000000000000000000000000000000",
            "req_0000000000000000000000000000000A",
        ] {
            let mut bad = submission();
            source.clone_into(&mut bad.form_choice.as_mut().unwrap().source);
            let clean = emitted(&bad);
            assert!(clean.get("form_choice").is_none());
            assert_eq!(clean["targets"], baseline["targets"]);
            assert!(serde_json::to_string(&bad).is_err());
            let mut raw = baseline.clone();
            raw["form_choice"]["source"] = json!(source);
            assert!(serde_json::from_value::<TraceBusinessAi>(raw).is_err());
            let mut bad_object = submission();
            bad_object.targets[0].source = Some(source.into());
            assert!(emitted(&bad_object).get("form_choice").is_none());
        }
        let mut extra = baseline;
        extra["form_choice"]["label"] = json!("synthetic_form_text");
        assert!(serde_json::from_value::<TraceBusinessAi>(extra).is_err());
        let array = json!([format!("req_{:032x}", 2), 2, 0]);
        assert!(serde_json::from_value::<TraceFormChoice>(array).is_err());
    }

    #[test]
    fn original_action_hook_and_live_single_target_are_required() {
        let baseline = emitted(&submission());
        for (path, value) in [
            ("/version", json!(2)),
            ("/mode", json!("static")),
            ("/mode", json!("async")),
            ("/targets/0/source", json!(format!("req_{:032x}", 2))),
            ("/targets/0/source", json!(format!("req_{:032x}", 3))),
            ("/mode", json!("invalid")),
            ("/action", json!("edit")),
            ("/action", json!("unrecognized")),
            ("/hook", json!("valid")),
            ("/hook", json!("conflict")),
            ("/targets", json!([])),
            ("/targets_omitted", json!(1)),
            ("/targets/0/source", Value::Null),
            ("/targets/0/object", json!("synthetic_object")),
            ("/targets/0/conflict", json!(true)),
            ("/targets/0/page", json!("disabled")),
            ("/targets/0/page", json!("hidden")),
            ("/targets/0/origin", json!("deny")),
            ("/targets/0/origin", json!("expired")),
            ("/targets/0/origin", json!("prefetch")),
            ("/targets/0/origin", json!("revoked")),
            ("/targets/0/origin", json!("absent")),
            ("/policy", json!("stale_evidence")),
            ("/policy", json!("expired_session")),
            ("/policy", json!("release_changed")),
        ] {
            let mut raw = baseline.clone();
            *raw.pointer_mut(path).unwrap() = value;
            let mut audit: TraceBusinessAi = serde_json::from_value(raw).unwrap();
            let mut expected = audit.clone();
            expected.form_choice = None;
            expected.sanitize();
            assert_eq!(emitted(&audit), emitted(&expected), "{path}");
            audit.sanitize();
            assert_eq!(audit, expected, "{path}");
        }
        let mut audit = submission();
        audit.targets.push(audit.targets[0].clone());
        assert!(emitted(&audit).get("form_choice").is_none());
        audit
            .targets
            .resize(BUSINESS_TARGETS_MAX + 1, TargetEvidence::default());
        audit.targets[1] = TargetEvidence::default();
        audit.sanitize();
        assert_eq!(audit.targets.len(), 1);
        assert_eq!(audit.targets_omitted, BUSINESS_TARGETS_MAX);
        assert!(audit.form_choice.is_none());
    }

    #[test]
    fn late_analysis_cannot_supply_or_restore_a_form_position() {
        let mut queued = TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            policy: "gateway_deny".into(),
            batches: 1,
            ..submission()
        };
        let event = TraceBusinessAi {
            status: "completed".into(),
            attempts: 1,
            started_batches: 1,
            finished_batches: 1,
            model: Some(Conclusion::Unknown),
            ..queued.clone()
        };
        assert!(emitted(&event).get("form_choice").is_none());
        assert!(queued.merge_analysis(&event));
        assert!(queued.form_choice.is_none());
        assert_eq!(queued.model, Some(Conclusion::Unknown));
        assert_eq!(queued.policy, "gateway_deny");
    }
}
