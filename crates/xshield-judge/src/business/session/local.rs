//! Project only facts available before this submission. No verdict cache,
//! provider output or application answer is part of the model snapshot.
use super::{Evidence, Object, Permission, Proof, Right, Ui};
use crate::business::Target;
use crate::business::local::{Offer, Selection, alias};
use crate::context::{ContextKey, request_text};
use serde_json::{Value, json};
use xshield_core::context::business::BusinessInput;

impl Object {
    fn offer(&self, selection: &Selection) -> Option<&Offer> {
        self.offers.as_ref()?.0.get(&selection.op)
    }
}

impl Evidence {
    pub(super) fn option_proof(
        &self,
        target: Target,
        row: &Object,
        selected: &Selection,
        document: Option<u128>,
        now: u64,
    ) -> Proof {
        let source = row.latest;
        let offer = row.offer(selected);
        let permission = match offer.map(|o| o.right) {
            Some("yes") => Some(Permission::Allow),
            Some("no") => Some(Permission::Deny),
            Some("withdrawn") => Some(Permission::Revoked),
            _ => None,
        };
        // This report belongs only to this selection on this document and
        // source revision. Unrelated controls may change during inference.
        let ui = selected.display.get(&target.id).and_then(|d| {
            let page = self.documents.get(&d.page)?;
            (offer.is_some()
                && !source.mixed
                && source.document == Some(d.page)
                && document == Some(d.page)
                && d.source == source.request
                && page
                    .selections
                    .get(&target.id)
                    .is_some_and(|&(_, since)| (since..=page.seq).contains(&d.seq))
                && now < page.expires)
                .then_some(Ui {
                    document: d.page,
                    source: d.source,
                    seq: d.seq,
                    at: selected.at,
                    control: d.control,
                    verified: false,
                })
        });
        Proof {
            kind: row.kind,
            scope: row.scope,
            right: Some(Right {
                source,
                interval: source.request,
                permission,
                ui,
                place: row.latest_place,
            }),
            // The narrow adapter cannot infer a safe mapping from other
            // explicitly restricted actions or writable-field policies.
            ambiguous: source.request <= self.option_gap
                || source.mixed
                || row.write_fields.is_some()
                || row.rights.values().any(|r| r.prohibited()),
            expired: offer.is_some() && !source.live(now),
            option_missing: offer.is_none(),
            ..Proof::default()
        }
    }

    pub(super) fn snapshot(
        &self,
        key: &ContextKey,
        selected: &Selection,
        checks: &[(Target, Proof)],
        input: &BusinessInput,
    ) -> Value {
        // Preserve millisecond distances. The three ranks break ties in
        // processing order (accepted response, hook read, submitted action).
        // The model expects a positive relative timestamp below 10^12.
        const SUBMIT: u64 = 500_000_000_000;
        let visit = format!(
            "vis_{}",
            alias(key, "local.visit", self.generation, [0; 16])
        );
        let op = format!(
            "op_{}",
            alias(key, "local.choice", self.generation, selected.op)
        );
        let app = alias(key, "local.app", self.generation, [0; 16]);
        let route = format!("/app_{}/{{id}}/{}", &app[..12], selected.command);
        let mut origin = Vec::new();
        let mut display = Vec::new();
        let mut partial = input.incomplete;
        for ((target, proof), evidence) in checks.iter().zip(&input.targets) {
            let Some(right) = proof.right else { continue };
            let source = right.source;
            if selected.at < source.acquired || source.expires <= source.acquired {
                partial = true;
                continue;
            }
            let at = SUBMIT
                .saturating_sub(2)
                .saturating_sub((selected.at - source.acquired).saturating_mul(3));
            let until = at
                .saturating_add(2)
                .saturating_add((source.expires - source.acquired).saturating_mul(3));
            // A standalone JSON response is its own document, with no UI.
            let doc = request_text(source.document.unwrap_or(source.request));
            let offer = self
                .objects
                .get(&target.id)
                .and_then(|rows| {
                    rows.iter()
                        .find(|r| r.kind == proof.kind && r.latest == source)
                })
                .and_then(|row| row.offer(selected));
            let options = offer
                .map(|o| json!({"ref":op,"description":o.description,"right":o.right}))
                .into_iter()
                .collect::<Vec<_>>();
            origin.push(json!({"visit":visit, "ref":evidence.source, "doc":doc,
                "object":evidence.object, "at":at, "valid_until":until, "options":options,
                "kind": if source.prefetch {"prefetch"} else {"list"}}));
            if let (Some(ui), Some(item)) = (right.ui, selected.display.get(&target.id)) {
                display.push(
                    json!({"visit":visit,"at":SUBMIT-1,"ref":evidence.source,"doc":doc,
                    "object":evidence.object,"op":op,"state":ui.control.name(),
                    "label":item.label,"panel":item.panel,"hint":item.hint}),
                );
            }
        }
        json!({"origin":origin,"display":display,"submit":{"method":"POST","route":route,
            "fields":input.fields, "op":op, "visit":visit, "at":SUBMIT, "partial":partial,
            "targets":input.targets.iter().map(|t|&t.object).collect::<Vec<_>>()}})
    }
}
