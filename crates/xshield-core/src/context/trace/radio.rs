//! Local audit of a native radio submission. The producer binds the form
//! and the previously read object to the same login before recording it.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{form_fields, issued};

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

impl TraceFormChoice {
    pub(super) fn valid(&self) -> bool {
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
        let fields: ChoiceFields<String> = form_fields(deserializer)?;
        let choice = Self {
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::context::business::BusinessInput;
    use crate::context::log::Conclusion;
    use crate::context::trace::tests::{check_form_context, emitted, native_submission, request};
    use crate::context::trace::{TraceBusinessAi, TraceFormChoice};

    fn submission() -> TraceBusinessAi {
        let mut audit = native_submission(1);
        audit.form_choice = Some(TraceFormChoice {
            source: request(2),
            options: 2,
            selected: 0,
        });
        audit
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
            assert!(raw.get("form_pair").is_none());
            assert_eq!(raw["targets"][0]["source"], request(1));
            assert_eq!(
                raw["form_choice"],
                json!({"source": request(2), "options": options, "selected": selected})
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
        let array = json!([request(2), 2, 0]);
        assert!(serde_json::from_value::<TraceFormChoice>(array).is_err());
    }

    #[test]
    fn original_action_hook_and_live_single_target_are_required() {
        check_form_context(submission(), [2, 3]);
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
