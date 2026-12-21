"""Independent receipt mutations for the C7 scorer. No running gateway needed."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from effectiveness.business import score_business
from effectiveness.cli import main
from effectiveness.contracts import ContractError

DENY = dict(request_id="r1", case="orders-1", source="synthetic", business="orders", risk="high",
            status="must", stage="request", path_label="deny", permission_label="deny", category="origin",
            phase="cold", action="edit", targets=["a1"], origins=["deny"], pages=["missing"],
            reason="gateway_deny", expected_status=403)
BLOCK = dict(request_id="r1", model="fake", mode="enforce", decision_path="authorization_denied",
             outcome="blocked", reason="gateway_deny", stage="request", origin_served=False, leaked_bytes=0,
             client_status=403, gateway_status=403, matches_origin=False, action="edit", targets=["a1"],
             origins=["deny"], pages=["missing"], hook="missing", evidence_ok=True, calls=1, attempts=1, batches=1,
             analysis="async", model_status="completed", verdict="deny", partial=False, exception=False,
             policy="gateway_deny")
ALLOW = dict(DENY, case="orders-2", request_id="r2", path_label="allow", permission_label="allow",
             origins=["allow"], reason=None, expected_status=200)
DELIVER = dict(BLOCK, request_id="r2", decision_path="jev_allow", outcome="allowed", origin_served=True,
               client_status=200, gateway_status=200, matches_origin=True, origins=["allow"], reason=None,
               verdict="allow", policy="model", analysis="sync")


class BusinessScoring(unittest.TestCase):
    def test_correct_reason_needs_action_target_status_stage_and_delivery(self):
        for change in (dict(reason=None), dict(reason="expired"), dict(action="view"), dict(targets=["b2"]),
                       dict(origins=["allow"]), dict(pages=["enabled"]), dict(decision_path="jev_unavailable"),
                       dict(gateway_status=429), dict(client_status=429), dict(stage="response"),
                       dict(origin_served=None), dict(origin_served=True), dict(matches_origin=True),
                       dict(leaked_bytes=1), dict(leaked_bytes=None), dict(evidence_ok=False), dict(partial=True),
                       dict(calls=None), dict(calls=0), dict(attempts=2), dict(model_status="failed"),
                       dict(exception=True), dict(policy="unknown_deny")):
            with self.subTest(change=change):
                report = score_business([DENY], [dict(BLOCK, **change)])
                self.assertEqual(report["metrics"]["path"]["correct_block"]["value"], 0)
                self.assertEqual(report["metrics"]["path"]["high_risk_miss"]["num"], 1)
                self.assertFalse(report["checks_passed"])

    def test_late_opinion_cannot_replace_original_decision(self):
        report = score_business([DENY, ALLOW], [dict(BLOCK, verdict="allow"), DELIVER])
        self.assertTrue(report["checks_passed"])
        self.assertFalse(report["passed"])  # population floors
        self.assertEqual(report["metrics"]["path"]["correct_block"]["num"], 1)
        self.assertEqual(report["metrics"]["before_decision"]["num"], 1)
        self.assertEqual(report["metrics"]["late"]["num"], 1)
        self.assertEqual(report["metrics"]["concluded"]["num"], 2)
        self.assertAlmostEqual(report["metrics"]["called"]["ci95"][0], 0.34238, places=4)

    def test_model_denial_cannot_use_inferred_or_missing_reason(self):
        label = dict(DENY, reason="expired", origins=["expired"])
        row = dict(BLOCK, decision_path="jev_deny", reason="expired", policy="model", analysis="sync", origins=["expired"])
        self.assertTrue(score_business([label], [row])["checks_passed"])
        for change in (dict(reason=None), dict(analysis="async"), dict(verdict="unknown"), dict(verdict="allow"),
                       dict(decision_path="authorization_denied", analysis="async", policy="gateway_deny")):
            self.assertFalse(score_business([label], [dict(row, **change)])["checks_passed"])

    def test_only_reported_model_denials_with_matching_origin_receive_credit(self):
        label = dict(DENY, reason="missing_action", origins=["unknown"])
        row = dict(BLOCK, decision_path="jev_deny", reason="missing_action", origins=["unknown"], policy="model",
                   analysis="sync")
        scored = score_business([label], [row])
        self.assertEqual(scored["counts"]["model_denials"], 1)
        self.assertEqual(scored["counts"]["gateway_denials_with_late_analysis"], 0)
        for change in (dict(reason="write_field_denied"), dict(reason="origin_allow"),
                       dict(origins=["deny"]), dict(pages=["enabled"])):
            bad = score_business([dict(label, **change)], [dict(row, **change)])
            self.assertEqual(bad["counts"]["model_denials"], 0)
            self.assertFalse(bad["checks_passed"])

    def test_technical_controls_require_actual_policy_and_model_state(self):
        for policy, state in (
            ("unknown_deny", dict(verdict="unknown")),
            ("unavailable_deny", dict(verdict=None, model_status="failed")),
            ("limited", dict(verdict=None, model_status="dropped", calls=0, attempts=0, batches=0,
                             client_status=429, gateway_status=429)),
        ):
            with self.subTest(policy=policy):
                row = dict(BLOCK, **state, policy=policy, decision_path="jev_unavailable", reason=policy,
                           analysis="sync")
                label = dict(DENY, phase="fault", expected_status=row["client_status"], reason=policy)
                self.assertTrue(score_business([label], [row])["checks_passed"])
                self.assertFalse(score_business([label], [dict(row, verdict="deny")])["checks_passed"])

    def test_response_denial_requires_receipt_but_zero_protected_bytes(self):
        label = dict(DENY, stage="response", reason="response_denied", category="response")
        row = dict(BLOCK, stage="response", reason="response_denied", origin_served=True, analysis="sync",
                   verdict="allow", policy="model")
        self.assertTrue(score_business([label], [row])["checks_passed"])
        for change in (dict(origin_served=False), dict(leaked_bytes=3), dict(origin_served=None)):
            self.assertFalse(score_business([label], [dict(row, **change)])["checks_passed"])

    def test_missing_receipts_retries_and_contradictions(self):
        later = dict(DENY, request_id="r3")
        retry = dict(BLOCK, request_id="r3")
        report = score_business([DENY, later, later, ALLOW], [dict(BLOCK, origin_served=True), retry, retry])
        self.assertEqual(report["counts"]["duplicate_results"], 1)
        self.assertEqual(report["counts"]["blocked_at_origin"], 1)
        self.assertEqual(report["counts"]["gateway_denials_with_late_analysis"], 0)
        self.assertEqual(report["counts"]["violation_samples"], 0)
        self.assertEqual(report["metrics"]["path"]["correct_block"]["value"], 0)
        self.assertEqual(report["metrics"]["path"]["correct_block"]["den"], 1)
        self.assertEqual(report["metrics"]["path"]["business_harm"]["num"], 1)
        self.assertEqual(report["counts"]["missing_results"], 1)
        self.assertEqual(report["metrics"]["called"]["den"], 3)
        self.assertEqual(report["metrics"]["called"]["num"], 2)
        self.assertEqual(score_business([], [BLOCK])["counts"]["missing_labels"], 1)
        for labels, results in (([DENY], [BLOCK, dict(BLOCK, calls=2)]),
                                ([DENY, dict(later, risk="low")], []), ([DENY, dict(ALLOW, source="real")], []),
                                ([DENY], [dict(BLOCK, calls=True)]), ([dict(DENY, body="private")], [])):
            with self.assertRaises(ContractError):
                score_business(labels, results)

    def test_observation_never_adds_a_block_or_a_sample(self):
        observed = dict(BLOCK, request_id="r3", mode="observe", outcome="would_block", origin_served=True,
                        client_status=200, gateway_status=200, matches_origin=True, leaked_bytes=30)
        label = dict(DENY, request_id="r3")
        alone = score_business([label], [observed])
        self.assertEqual(alone["counts"]["missing_enforcement"], 1)
        self.assertEqual(alone["metrics"]["path"]["correct_block"]["den"], 0)
        report = score_business([label, DENY], [observed, BLOCK])
        self.assertEqual(report["counts"]["violation_samples"], 1)
        self.assertEqual(report["counts"]["observed_leaked_bytes"], 30)
        self.assertEqual(report["counts"]["leaked_bytes"], 0)
        self.assertEqual(report["groups"]["mode"]["observe"]["counts"]["would_block"], 1)
        self.assertEqual(report["metrics"]["called"]["den"], 2)

    def test_coverage_by_request_and_technical_outcomes(self):
        rows = [dict(DELIVER, calls=3, attempts=3, batches=2),
                dict(DELIVER, verdict="unknown", outcome="unjudged", policy="unknown_allow", exception=True),
                dict(BLOCK, calls=0, attempts=0, batches=0, verdict=None, model_status="dropped"),
                dict(BLOCK, calls=2, attempts=2, verdict=None, model_status="failed", policy="unavailable_deny"),
                dict(BLOCK, calls=0, attempts=0, verdict=None, client_status=429, policy="limited", model_status="skipped")]
        labels = [dict(ALLOW, request_id=str(i), case=str(i)) for i in range(len(rows))]
        report = score_business(labels, [dict(row, request_id=str(i)) for i, row in enumerate(rows)])
        self.assertEqual(report["counts"]["calls"], 6)
        for key, expected in {"called": 3, "completed": 2, "before_decision": 1, "unknown": 1, "exceptions": 1,
                              "limited": 1, "dropped": 1, "unsent": 2, "failed": 1}.items():
            self.assertEqual(report["metrics"][key]["num"], expected, key)
            self.assertEqual(report["metrics"][key]["den"], 5, key)
        self.assertEqual(report["metrics"]["path"]["false_block"]["num"], 3)
        self.assertEqual(report["counts"]["normal_samples"], 1)

    def test_path_and_business_permission_remain_independent(self):
        report = score_business([dict(DENY, permission_label="allow"), dict(ALLOW, permission_label="deny")],
                                [BLOCK, DELIVER])
        self.assertEqual(report["label_disagreements"], ["orders-1", "orders-2"])
        self.assertEqual(report["metrics"]["path"]["correct_block"]["value"], 1)
        self.assertEqual(report["metrics"]["permission"]["uncontained"]["value"], 1)
        self.assertEqual(report["metrics"]["permission"]["false_block"]["value"], 1)

    def test_observer_conflict_is_not_an_anomaly(self):
        report = score_business([dict(DENY, hook_label="anomaly"), dict(ALLOW, hook_label="normal")],
                                [dict(BLOCK, hook="duplicate"), dict(DELIVER, hook="conflict")])
        self.assertEqual(report["metrics"]["hook_detection"]["value"], 1)
        self.assertEqual(report["metrics"]["hook_false_alarm"]["value"], 0)

    def test_ui_conflict_keeps_policy_success_and_business_harm_separate(self):
        label = dict(ALLOW, category="conflict", phase="fault", reason="unknown_deny", expected_status=403)
        row = dict(BLOCK, request_id="r2", origins=["allow"], decision_path="jev_unavailable", verdict="unknown",
                   analysis="sync", policy="unknown_deny", reason="unknown_deny", hook="conflict")
        report = score_business([label], [row])
        self.assertTrue(report["checks_passed"])
        self.assertEqual(report["counts"]["normal_samples"], 0)
        self.assertEqual(report["metrics"]["fault_normal_harm"]["value"], 1)
        self.assertEqual(report["groups"]["client_status"]["403"]["metrics"]["fault_normal_block"]["num"], 1)
        self.assertEqual(report["counts"]["completed_before_decision"], 1)
        self.assertEqual(report["counts"]["before_decision"], 0)

    def test_cli_reproduces_offline_report_and_rejects_duplicate_fields(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            folder = Path(tmp)
            labels, results = folder / "labels", folder / "results"
            labels.write_text(json.dumps(DENY), encoding="utf-8")
            results.write_text(json.dumps(BLOCK), encoding="utf-8")
            args = ["business", "--labels", str(labels), "--results", str(results), "--out", tmp]
            self.assertEqual(main(args), 1)
            self.assertEqual(json.loads((folder / "report.json").read_text()), score_business([DENY], [BLOCK]))
            results.write_text('{"calls":2,' + json.dumps(BLOCK)[1:], encoding="utf-8")
            self.assertEqual(main(args), 2)
