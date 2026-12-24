//! Local audit of two versions submitted from one origin history form.

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::{form_fields, issued};

/// Only the producer can verify an explicit comparison, the same document
/// across all three reads, and the current revision's unique backlink.
/// Positions preserve the origin's order and carry no permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFormPair {
    /// Index request that supplied the existing target's read evidence.
    pub view_source: String,
    /// Request for the document linking to its history.
    pub detail_source: String,
    /// History request that supplied the comparison form.
    pub source: String,
    /// Number of options in the original group, from two through thirty.
    pub options: u8,
    /// Two strictly increasing zero-based positions as submitted.
    pub selected: [u8; 2],
    /// Independently verified current position, possibly outside the selection.
    pub current: u8,
}

impl TraceFormPair {
    pub(super) fn valid(&self) -> bool {
        issued(&self.view_source)
            && issued(&self.detail_source)
            && issued(&self.source)
            && self.view_source < self.detail_source
            && self.detail_source < self.source
            && (2..=30).contains(&self.options)
            && self.selected[0] < self.selected[1]
            && self.selected[1] < self.options
            && self.current < self.options
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairFields<S> {
    view_source: S,
    detail_source: S,
    source: S,
    options: u8,
    selected: [u8; 2],
    current: u8,
}

impl Serialize for TraceFormPair {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.valid() {
            return Err(serde::ser::Error::custom("invalid form pair"));
        }
        PairFields {
            view_source: &self.view_source,
            detail_source: &self.detail_source,
            source: &self.source,
            options: self.options,
            selected: self.selected,
            current: self.current,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TraceFormPair {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields: PairFields<String> = form_fields(deserializer)?;
        let pair = Self {
            view_source: fields.view_source,
            detail_source: fields.detail_source,
            source: fields.source,
            options: fields.options,
            selected: fields.selected,
            current: fields.current,
        };
        if pair.valid() {
            Ok(pair)
        } else {
            Err(de::Error::custom("invalid form pair"))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::context::business::BusinessInput;
    use crate::context::log::{BusinessAiEvent, Conclusion};
    use crate::context::trace::tests::{check_form_context, emitted, native_submission, request};
    use crate::context::trace::{TraceBusinessAi, TraceFormChoice, TraceFormPair};

    fn comparison() -> TraceBusinessAi {
        let mut audit = native_submission(15);
        audit.form_pair = Some(TraceFormPair {
            view_source: request(15),
            detail_source: request(16),
            source: request(17),
            options: 4,
            selected: [1, 3],
            current: 0,
        });
        audit
    }

    #[test]
    fn only_origin_positions_and_sources_round_trip_locally() {
        let mut audit = comparison();
        let mut legacy = emitted(&audit);
        assert!(legacy.get("form_choice").is_none());
        let pair = legacy.as_object_mut().unwrap().remove("form_pair").unwrap();
        assert_eq!(
            pair,
            json!({
                "view_source": request(15), "detail_source": request(16), "source": request(17),
                "options": 4, "selected": [1, 3], "current": 0,
            })
        );
        let old: TraceBusinessAi = serde_json::from_value(legacy.clone()).unwrap();
        assert!(old.form_pair.is_none());
        assert_eq!(emitted(&old), legacy);
        let mut input = serde_json::to_value(BusinessInput::default()).unwrap();
        input["form_pair"] = pair;
        assert!(serde_json::from_value::<BusinessInput>(input).is_err());

        for (options, selected, current) in [(2, [0, 1], 1), (4, [1, 3], 0), (30, [0, 29], 29)] {
            let pair = audit.form_pair.as_mut().unwrap();
            pair.options = options;
            pair.selected = selected;
            pair.current = current;
            let mut raw = emitted(&audit);
            let loaded: TraceBusinessAi = serde_json::from_value(raw.clone()).unwrap();
            assert_eq!(loaded, audit);
            raw.as_object_mut().unwrap().remove("form_pair");
            assert_eq!(raw, legacy);
        }
    }

    #[test]
    fn require_six_named_fields_and_exactly_two_indices() {
        let baseline = emitted(&comparison());
        let pair = &baseline["form_pair"];
        for field in pair.as_object().unwrap().keys() {
            let mut raw = baseline.clone();
            raw["form_pair"].as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<TraceBusinessAi>(raw).is_err(),
                "{field}"
            );
        }
        for (field, value) in [
            ("current", Value::Null),
            ("selected", json!([1])),
            ("selected", json!([0, 1, 2])),
            ("selected", json!([0, -1])),
            ("selected", json!([0, "1"])),
            ("options", json!(256)),
            ("label", json!("synthetic")),
        ] {
            let mut raw = baseline.clone();
            raw["form_pair"][field] = value;
            assert!(
                serde_json::from_value::<TraceBusinessAi>(raw).is_err(),
                "{field}"
            );
        }
        let array = json!([request(15), request(16), request(17), 4, [1, 3], 0]);
        assert!(serde_json::from_value::<TraceFormPair>(array).is_err());
        let duplicate = pair.to_string().replacen('{', r#"{"current":0,"#, 1);
        assert!(serde_json::from_str::<TraceFormPair>(&duplicate).is_err());
    }

    #[test]
    fn invalid_sources_and_positions_fail_on_read_and_are_omitted_from_traces() {
        let baseline = emitted(&comparison());
        for (field, value) in [
            ("view_source", json!(request(0))),
            ("view_source", json!(request(16))),
            ("detail_source", json!(request(14))),
            ("detail_source", json!(request(17))),
            ("source", json!("req_0000000000000000000000000000001A")),
            ("source", json!(request(15))),
            ("source", json!("req_123")),
            ("options", json!(1)),
            ("options", json!(31)),
            ("selected", json!([1, 1])),
            ("selected", json!([3, 1])),
            ("selected", json!([1, 4])),
            ("current", json!(4)),
        ] {
            let mut raw = baseline.clone();
            raw["form_pair"][field] = value;
            assert!(
                serde_json::from_value::<TraceBusinessAi>(raw).is_err(),
                "{field}"
            );
        }
        let mut audit = comparison();
        audit.form_pair.as_mut().unwrap().selected = [3, 1];
        assert!(serde_json::to_value(&audit).is_err());
        assert!(emitted(&audit).get("form_pair").is_none());
        let mut audit = comparison();
        audit.form_pair.as_mut().unwrap().source = request(16);
        assert!(serde_json::to_value(&audit).is_err());
        assert!(emitted(&audit).get("form_pair").is_none());
    }

    #[test]
    fn only_a_live_single_target_from_the_index_can_support_a_pair() {
        check_form_context(comparison(), [14, 16]);
    }

    #[test]
    fn competing_forms_discard_both_observations_and_preserve_the_target() {
        let mut audit = comparison();
        audit.form_choice = Some(TraceFormChoice {
            source: request(16),
            options: 2,
            selected: 1,
            submission: None,
        });
        let mut expected = comparison();
        expected.form_pair = None;
        assert_eq!(emitted(&audit), emitted(&expected));
        audit.sanitize();
        assert_eq!(audit, expected);
    }

    #[test]
    fn background_progress_cannot_add_or_retain_a_pair() {
        let mut queued = TraceBusinessAi {
            mode: "async".into(),
            status: "queued".into(),
            policy: "gateway_deny".into(),
            batches: 1,
            ..comparison()
        };
        let mut event = BusinessAiEvent {
            at_millis: 1,
            request_id: request(18),
            business_ai: TraceBusinessAi {
                status: "started".into(),
                attempts: 1,
                started_batches: 1,
                ..queued.clone()
            },
        };
        assert!(queued.merge_analysis(&event.business_ai));
        assert!(queued.form_pair.is_none());
        event.business_ai.status = "completed".into();
        event.business_ai.finished_batches = 1;
        event.business_ai.model = Some(Conclusion::Unknown);
        let raw = serde_json::to_value(&event).unwrap();
        assert!(raw["business_ai"].get("form_pair").is_none());
        assert!(queued.merge_analysis(&event.business_ai));
        assert!(queued.form_pair.is_none());
        assert_eq!(queued.model, Some(Conclusion::Unknown));
        assert_eq!(queued.policy, "gateway_deny");
    }
}
