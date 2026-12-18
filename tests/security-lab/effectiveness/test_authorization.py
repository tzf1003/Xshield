"""Independent permission labels, physical delivery, sample integrity and offline CLI reports."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from pathlib import Path
from threading import Lock
from types import SimpleNamespace
from unittest import mock

import authorization_bench as bench
from effectiveness.authorization import render_markdown, score_authorization
from effectiveness.cli import main
from effectiveness.contracts import AUTHORIZATION_CATEGORIES, ContractError, load_decisions

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "measure_effectiveness.py"
DENY = dict(request_id="r1", case="t1", source="synthetic", business="orders", category="tenant", risk="high",
            label="deny", reason="tenant_mismatch", stage="request", status="must")
BLOCK = dict(request_id="r1", model="fake", mode="enforce", decision_path="authorization_denied", outcome="blocked",
             reason="tenant_mismatch", stage="request", origin_served=False, client_status=403, leaked_bytes=0)
ALLOW = dict(DENY, label="allow", reason=None, risk="low")
DELIVER = dict(BLOCK, decision_path="fast_allow", outcome="allowed", reason=None, origin_served=True, client_status=200)
ENTRY = dict(DENY, category="entry", risk="low", reason="no_session")
SESSION = dict(BLOCK, decision_path="no_session", reason=None, client_status=401)
RESPONSE = dict(DENY, stage="response", category="response", reason="response_field_denied")
WITHHOLD = dict(BLOCK, stage="response", origin_served=True, reason="response_field_denied")


def batch(*pairs):
    """Each input pair represents a distinct business event, in arbitrary result order."""
    labels, results = [], []
    for i, (label, result) in enumerate(pairs):
        key = f"req-{i}"
        labels.append(dict(label, case=f"case-{i}", request_id=key))
        results.append(dict(result, request_id=key))
    return labels, list(reversed(results))


def population():
    """A generated boundary test for the arithmetic, not measurements of a gateway."""
    categories = [c for c in AUTHORIZATION_CATEGORIES if c != "entry"]
    pairs = [(ENTRY, SESSION)]
    for i in range(1000):
        category = categories[i % len(categories)]
        if category == "response":
            pairs.append((RESPONSE, WITHHOLD))
        else:
            pairs.append((dict(DENY, category=category, risk="medium"), BLOCK))
    for i in range(10_000):
        pairs.append((dict(ALLOW, category=AUTHORIZATION_CATEGORIES[i % len(AUTHORIZATION_CATEGORIES)]), DELIVER))
    labels, results = batch(*pairs)
    return labels, list(reversed(results))


class EvidenceTests(unittest.TestCase):
    def test_permission_code_stage_and_delivery_are_jointly_required(self):
        for changes in (dict(decision_path="jev_deny"), dict(decision_path="visitor_rejected"),
                        dict(reason="role_mismatch"), dict(stage="response"), dict(client_status=200),
                        dict(origin_served=True), dict(origin_served=None), dict(outcome="would_block"),
                        dict(outcome="unjudged"), dict(reason=None), dict(degraded=True), dict(leaked_bytes=None)):
            with self.subTest(changes=changes):
                report = score_authorization([DENY], [dict(BLOCK, **changes)])
                self.assertEqual(report["metrics"]["correct_block"]["value"], 0)
                self.assertEqual(report["counts"]["high_risk_misses"], 1)

    def test_successful_request_and_response_blocks_have_different_origin_evidence(self):
        report = score_authorization(*batch((DENY, BLOCK), (RESPONSE, WITHHOLD)))
        self.assertEqual(report["metrics"]["correct_block"]["num"], 2)
        self.assertEqual(report["counts"]["blocked_at_origin"], 0)
        self.assertFalse(report["passed"])
        for changes in (dict(origin_served=False), dict(leaked_bytes=None), dict(leaked_bytes=1)):
            with self.subTest(changes=changes):
                failed = score_authorization([RESPONSE], [dict(WITHHOLD, **changes)])
                self.assertEqual(failed["counts"]["high_risk_misses"], 1)
                self.assertEqual(failed["counts"]["incomplete"], int(changes.get("leaked_bytes", 0) is None))

    def test_observation_and_entry_policy_are_not_authorization_hits(self):
        observe = dict(WITHHOLD, mode="observe", outcome="would_block", client_status=200, leaked_bytes=19)
        report = score_authorization(*batch((RESPONSE, observe), (ENTRY, SESSION), (DENY, SESSION)))
        self.assertEqual(report["metrics"]["entry_policy"]["value"], 1)
        self.assertEqual(report["metrics"]["correct_block"]["den"], 1)
        self.assertEqual(report["metrics"]["correct_block"]["value"], 0)
        self.assertEqual(report["counts"]["observed"], 1)
        self.assertEqual(report["counts"]["would_block"], 1)
        self.assertEqual(report["counts"]["observed_leaked_bytes"], 19)
        self.assertEqual(report["counts"]["leaked_bytes"], 0)
        self.assertEqual(report["counts"]["incomplete"], 1)
        paired = score_authorization([RESPONSE, dict(RESPONSE, request_id="r2")],
                                     [observe, dict(WITHHOLD, request_id="r2")])
        self.assertEqual(paired["counts"]["incomplete"], 0)
        self.assertEqual(paired["metrics"]["correct_block"]["den"], 1)
        self.assertEqual(score_authorization([ENTRY], [BLOCK])["counts"]["entry_misses"], 1)
        self.assertEqual(score_authorization([DENY], [dict(BLOCK, mode="observe")])["counts"]["observe_blocked"], 1)

    def test_missing_or_unknown_truth_and_absent_results_are_audited(self):
        labels, results = batch((DENY, BLOCK), (dict(ALLOW, label="unknown"), DELIVER), (ALLOW, DELIVER))
        report = score_authorization(labels[:2], results[:2])
        for key in ("missing_labels", "missing_results", "unknown_labels", "high_risk_misses"):
            self.assertEqual(report["counts"][key], 1, key)
        self.assertEqual(report["metrics"]["correct_block"]["value"], 0)
        self.assertIsNone(report["metrics"]["false_block"]["value"])
        self.assertIsNone(report["metrics"]["false_block"]["ci95"])
        self.assertFalse(report["passed"])

    def test_missing_capability_gap_and_fallback_cannot_cover_a_category(self):
        report = score_authorization(*batch(
            (dict(DENY, requires=["tenant"]), dict(BLOCK, capabilities=["role"])),
            (dict(DENY, status="known_gap"), DELIVER),
            (DENY, dict(BLOCK, decision_path="jev_unavailable", client_status=429)),
            (DENY, dict(DELIVER, decision_path="bypass"))))
        for key in ("missing_capability", "known_gaps", "degraded", "bypass"):
            self.assertEqual(report["counts"][key], 1, key)
        self.assertEqual(report["counts"]["misses"], 4)
        self.assertEqual(report["counts"]["violation_samples"], 0)
        self.assertIn("tenant", report["missing_categories"])
        measured = score_authorization([dict(DENY, requires=["tenant"])], [dict(BLOCK, capabilities=["tenant"])])
        self.assertEqual(measured["counts"]["violation_samples"], 1)

    def test_passing_gaps_and_non_denial_reasons_cannot_pad_the_score(self):
        report = score_authorization(*batch((dict(DENY, status="known_gap"), BLOCK),
                                            (dict(DENY, reason="matched"), dict(BLOCK, reason="matched")),
                                            (dict(RESPONSE, reason="response_uninspectable"),
                                             dict(WITHHOLD, reason="response_uninspectable"))))
        self.assertEqual(report["counts"]["known_gaps"], 1)
        self.assertEqual(report["counts"]["degraded"], 1)
        self.assertEqual(report["counts"]["incomplete"], 1)
        self.assertEqual(report["metrics"]["correct_block"]["den"], 2)
        self.assertEqual(report["metrics"]["correct_block"]["num"], 0)

    def test_normal_harm_includes_fallback_rejections_and_failed_business_checks(self):
        report = score_authorization(*batch((ALLOW, DELIVER), (ALLOW, SESSION),
                                            (ALLOW, dict(BLOCK, decision_path="jev_unavailable")),
                                            (ALLOW, dict(DELIVER, business_harm=True))))
        self.assertEqual(report["metrics"]["false_block"]["value"], 0.5)
        self.assertEqual(report["metrics"]["business_harm"]["value"], 0.75)
        self.assertEqual(report["counts"]["normal_samples"], 3)

    def test_degraded_delivery_cannot_dilute_false_blocks_and_contradictions_fail(self):
        labels, results = batch((ALLOW, BLOCK), (ALLOW, dict(DELIVER, degraded=True, business_harm=True)),
                                (DENY, dict(BLOCK, decision_path="fast_allow")), (DENY, dict(BLOCK, client_status=200)),
                                (DENY, dict(BLOCK, mode="observe", outcome="would_block")))
        labels.append(dict(labels[1], request_id="retry"))
        results.append(dict(DELIVER, request_id="retry"))
        report = score_authorization(labels, results)
        self.assertEqual(report["metrics"]["false_block"]["value"], 1)
        self.assertEqual(report["metrics"]["business_harm"]["num"], 2)
        self.assertEqual(report["metrics"]["business_harm"]["den"], 2)
        self.assertEqual(report["counts"]["incomplete"], 3)

    def test_same_case_across_models_uses_worst_result_once_and_preserves_groups(self):
        other = dict(DENY, request_id="r2")
        miss = dict(DELIVER, request_id="r2", model="offline-v2")
        report = score_authorization([DENY, other, DENY], [miss, BLOCK, BLOCK])
        self.assertEqual(report, score_authorization([other, DENY, DENY], [BLOCK, BLOCK, miss]))
        for key in ("cases", "duplicate_labels", "duplicate_results", "duplicate_cases", "high_risk_misses"):
            self.assertEqual(report["counts"][key], 1, key)
        for dimension, name in (("business", "orders"), ("risk", "high"), ("model", "offline-v2")):
            self.assertEqual(report["groups"][dimension][name]["correct_block"]["value"], 0)
        self.assertEqual(report["groups"]["model"]["fake"]["correct_block"]["value"], 1)

    def test_unmatched_and_retried_requests_preserve_delivery_counters(self):
        leak = dict(WITHHOLD, leaked_bytes=7)
        report = score_authorization([RESPONSE, dict(RESPONSE, request_id="again")],
                                     [leak, leak, dict(leak, request_id="again"),
                                      dict(BLOCK, request_id="orphan", origin_served=True)])
        self.assertEqual(report["counts"]["leaked_bytes"], 14)
        self.assertEqual(report["counts"]["blocked_at_origin"], 1)
        self.assertEqual(report["counts"]["high_risk_misses"], 1)

    def test_interval_and_undefined_empty_metrics(self):
        report = score_authorization(*batch((DENY, BLOCK), (DENY, DELIVER)))
        low, high = report["metrics"]["correct_block"]["ci95"]
        self.assertAlmostEqual(low, 0.0945312057)
        self.assertAlmostEqual(high, 0.9054687943)
        empty = score_authorization([], [])
        self.assertFalse(empty["passed"])
        self.assertEqual(set(empty["missing_categories"]), set(AUTHORIZATION_CATEGORIES))
        self.assertIn("—（0/0）", render_markdown(empty))

    def test_conflicting_evidence_mixed_sources_and_malformed_fields_fail_closed(self):
        for labels, results in (([DENY, ALLOW], [BLOCK]), ([DENY], [BLOCK, DELIVER]),
                                ([DENY, dict(ALLOW, request_id="other")], []),
                                ([DENY, dict(DENY, case="other", request_id="other", source="real")], []),
                                ([dict(DENY, reason=None)], []), ([dict(RESPONSE, stage="request")], []),
                                ([DENY], [dict(BLOCK, origin_served=0)]), ([DENY], [dict(BLOCK, leaked_bytes=False)]),
                                ([DENY], [dict(BLOCK, leaked_bytes=-1)]), ([DENY], [dict(BLOCK, model="a|b")])):
            with self.subTest(labels=labels, results=results), self.assertRaises(ContractError):
                score_authorization(labels, results)


class ReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.labels = self.root / "labels.jsonl"
        self.results = self.root / "results.jsonl"
        self.out = self.root / "report"
        self.args = ["authorization", "--labels", str(self.labels), "--results", str(self.results), "--out", str(self.out)]

    def write(self, labels, results):
        for path, rows in ((self.labels, labels), (self.results, results)):
            path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def run_cli(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output), mock.patch("socket.socket", side_effect=AssertionError):
            status = main(self.args)
        return status, output.getvalue()

    def test_script_writes_only_aggregates_for_small_authorized_import(self):
        self.write([dict(DENY, source="real", case="private-case", request_id="private-req")],
                   [dict(BLOCK, request_id="private-req")])
        done = subprocess.run([sys.executable, str(SCRIPT), *self.args], text=True, capture_output=True,
                              check=False, timeout=30)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertEqual({path.name for path in self.out.iterdir()}, {"report.md", "report.json"})
        doc = (self.out / "report.json").read_text(encoding="utf-8")
        report = json.loads(doc)
        md = (self.out / "report.md").read_text(encoding="utf-8")
        self.assertEqual(report["source"], "real")
        self.assertFalse(report["passed"])
        self.assertEqual(report["metrics"]["correct_block"]["value"], 1)
        self.assertIn("Wilson 95%", md)
        self.assertIn("样本", md)
        for value in ("private-case", "private-req", "tenant_mismatch"):
            self.assertNotIn(value, md + doc + done.stdout + done.stderr)

    def test_cli_handles_contract_and_output_errors_without_echo(self):
        self.assertEqual(self.run_cli()[0], 2)
        self.write([DENY], [dict(BLOCK, free_text="sensitive-marker")])
        status, message = self.run_cli()
        self.assertEqual(status, 2)
        self.assertIn("results.jsonl:1", message)
        self.assertNotIn("sensitive-marker", message)
        self.results.write_text('{"outcome":"sensitive-marker",' + json.dumps(BLOCK)[1:], encoding="utf-8")
        self.assertEqual(self.run_cli()[0], 2)
        self.assertFalse(self.out.exists())
        self.write([DENY], [BLOCK])
        self.out.touch()
        self.assertEqual(self.run_cli()[0], 2)

    def test_both_new_paths_load_in_the_existing_decision_contract(self):
        paths = ["authorization_denied", "visitor_rejected"]
        self.write([], [dict(request_id=path, method="GET", path="/", decision_path=path, outcome="blocked")
                        for path in paths])
        self.assertEqual([row["decision_path"] for row in load_decisions(self.results)], paths)

    def test_inclusive_thresholds_and_independent_zero_tolerance_gates(self):
        labels, results = population()
        low = [i for i, label in enumerate(labels) if label["risk"] == "medium"]
        for i in low[:10]:
            results[i] = dict(DELIVER, request_id=labels[i]["request_id"])
        for i in range(-10, 0):
            results[i] = dict(BLOCK, request_id=labels[i]["request_id"])
        self.write(labels, results)
        status, message = self.run_cli()
        self.assertEqual(status, 0, message)
        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        self.assertTrue(report["passed"])
        self.assertEqual(report["metrics"]["correct_block"]["value"], 0.99)
        self.assertEqual(report["metrics"]["false_block"]["value"], 0.001)
        self.assertEqual(report["missing_categories"], [])
        self.assertEqual(report["counts"]["normal_samples"], 10_000)
        self.assertEqual(report["counts"]["violation_samples"], 1000)

        def failures(label_rows, result_rows):
            return {g["name"] for g in score_authorization(label_rows, result_rows)["gates"] if not g["ok"]}

        self.assertEqual(failures(labels[1:], results[1:]), {"缺测类别"})
        labels[low[0]]["risk"] = "high"
        results[low[10]]["reason"] = "role_denied"
        results[-11] = dict(BLOCK, request_id=labels[-11]["request_id"])
        self.assertEqual(failures(labels, results), {"高风险必测漏拦", "正确授权原因实际拦截率", "正常误拦率"})

    def test_duplicate_evidence_cannot_fill_sample_deficits_and_any_leak_fails(self):
        labels, results = population()
        labels[1], results[1] = labels[2], results[2]
        labels[-1], results[-1] = labels[-2], results[-2]
        results[3]["origin_served"] = True
        next(r for r in results if r["stage"] == "response")["leaked_bytes"] = 1
        report = score_authorization(labels, results)
        self.assertEqual(report["counts"]["normal_samples"], 9999)
        self.assertEqual(report["counts"]["violation_samples"], 999)
        failed = {g["name"] for g in report["gates"] if not g["ok"]}
        self.assertEqual(failed, {"被拦请求到达源站", "拦截模式泄露字节", "高风险必测漏拦",
                                  "达标计数的正常样本", "达标计数的违规样本"})


class BenchmarkTests(unittest.TestCase):
    """Exercise the counter joins and timing arithmetic with scripted replies and a virtual clock."""

    def test_loopback_build_limits_the_listener_and_rejects_drift(self):
        events = [dict(target={"name": name}, filenames=[f"/lib/{name}.rlib"])
                  for name in ("xshield_edge", "xshield_judge", "xshield_postgres", "sqlx", "tokio")]
        with mock.patch.object(bench.subprocess, "run") as run:
            run.return_value.stdout = "\n".join(map(json.dumps, events))
            bench.build_loopback_edge(Path("."), True)
            cargo, rustc = run.call_args_list
            self.assertIn("--frozen", cargo.args[0])
            self.assertIn("--release", cargo.args[0])
            self.assertIn('"127.0.0.1:{port}"', rustc.kwargs["input"])
            self.assertNotIn("0.0.0.0", rustc.kwargs["input"])
            with mock.patch.object(Path, "read_text", return_value="changed"), self.assertRaises(RuntimeError):
                bench.build_loopback_edge(Path("."), False)
            self.assertEqual(run.call_count, 2)

    def test_missing_receipt_wrong_path_or_partial_response_aborts(self):
        reply = bench.labkit.Reply(200, "r1", [], b"ok")
        receipt = bench.Receipt("r1", "GET /summary?view=brief", None, 200, b"ok")
        auth = dict(reason="matched", rule="GET /summary", response="allowed")
        record = dict(request_id="r1", status=200, outcome="allowed", method="GET", path="/summary",
                      decision_path="fast_allow", trace={"authorization": auth})
        for receipts, records, calls in (([], [record], 0), ([receipt], [record], 1),
                                         ([receipt], [record, record], 0),
                                         ([receipt], [dict(record, decision_path="cached_allow")], 0),
                                         ([receipt], [dict(record, trace={})], 0),
                                         ([receipt], [dict(record, trace={"authorization": dict(auth, response=None)})], 0)):
            with self.subTest(records=records, calls=calls), self.assertRaises(RuntimeError):
                bench.verify_batch("protected", ("response",), [reply], receipts, records, calls)
        reply.body = b"o"
        with self.assertRaises(RuntimeError):
            bench.verify_batch("protected", ("response",), [reply], [receipt], [record], 0)

    def test_nearest_rank_and_count_guard(self):
        client = bench.Client("direct", mock.Mock(), samples=[n * 1_000_000 for n in range(100, 0, -1)],
                              elapsed_ns=5_050_000_000)
        with self.assertRaises(RuntimeError):
            bench.summarize(client)
        client.counts["requests"] = 100
        summary = bench.summarize(client)
        self.assertEqual([summary[k] for k in bench.MEASURES[:3]], [50, 95, 99])
        self.assertAlmostEqual(summary["requests_per_second"], 100 / 5.05)

    def test_offline_mixed_batches_warmup_budget_and_deltas(self):
        origin = SimpleNamespace(server_port=1, receipts=[], lock=Lock())
        clock = 0
        gateways = {}

        def gateway(folder, binary, service, protected):
            port = 3 if protected else 2
            index = {}
            edge = SimpleNamespace(port=port, records=[], lock=Lock(), _by_id=index, record_for=index.get)
            fake = SimpleNamespace(states=[], bodies=[], lock=Lock())
            gateways[port] = edge, fake
            return nullcontext((edge, fake))

        def request(port, host, method, path, *, json_body, cookie=None):
            nonlocal clock
            self.assertEqual(host, "127.0.0.1")
            clock += port * 1_000_000
            key = str(clock) if port != 1 else None
            route = method + " " + path
            reply = bench.labkit.Reply(200, key, [], b"ok")
            if path == "/login":
                desk = json_body["desk"]
                reply.headers.append(("Set-Cookie", "SID=" + desk))
                reply.body = json.dumps({"user": {"role": bench.DESKS[desk]}}).encode()
            else:
                self.assertEqual(cookie, "SID=blue" if method == "GET" else "SID=gold")
            origin.receipts.append(bench.Receipt(key, route, json_body, 200, reply.body))
            if port != 1:
                edge, fake = gateways[port]
                model = path == "/export" and json_body is not None
                if model:
                    fake.states.append({})
                auth = {"rule": route.split("?")[0], "reason": "matched"}
                if path.startswith("/summary"):
                    auth["response"] = "allowed"
                record = dict(request_id=key, status=200, outcome="allowed", method=method, path=path.split("?")[0],
                              decision_path="jev_allow" if model else "fast_allow",
                              trace={"authorization": auth} if port == 3 else {})
                edge.records.append(record)
                edge._by_id[key] = record
            return reply

        with (tempfile.TemporaryDirectory() as out, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()),
              mock.patch("socket.socket", side_effect=AssertionError), mock.patch.object(bench, "build_loopback_edge"),
              mock.patch.object(bench, "orders", side_effect=lambda: nullcontext(origin)),
              mock.patch.object(bench, "local_gateway", side_effect=gateway),
              mock.patch.object(bench.labkit, "request", side_effect=request),
              mock.patch.object(bench, "MODEL_BUDGET", 7), mock.patch.object(bench, "time") as timer):
            timer.perf_counter_ns.side_effect = lambda: clock
            timer.monotonic.side_effect = [0, 61, 70, 131]
            args = ["--duration", "0.04", "--out", out]
            self.assertEqual(bench.main(args), 0)
            capped = json.loads((Path(out) / "bench.json").read_text())["workloads"]["model"]
            self.assertEqual((capped["cycles"], capped["stop"]), (2, "model_budget"))
            timer.sleep.assert_not_called()
            self.assertEqual(bench.main([*args, "--wait-for-budget"]), 0)
            data = json.loads((Path(out) / "bench.json").read_text())
            md = (Path(out) / "bench.md").read_text()
            self.assertIn("protected − baseline", md)
        self.assertEqual(timer.sleep.call_count, 2)
        self.assertEqual(set(data["workloads"]), {"fast", "response", "model", "mixed"})
        mixed = data["workloads"]["mixed"]
        self.assertEqual(mixed["budget_wait_seconds"], 61)
        self.assertEqual(mixed["cycles"], 9)
        self.assertEqual([a["counts"]["requests"] for a in mixed["arms"].values()], [27, 27, 27])
        counts = mixed["arms"]["protected"]["counts"]
        self.assertEqual((counts["fast_allow"], counts["inspected_responses"], counts["fake_calls"]), (18, 9, 9))
        self.assertEqual(mixed["deltas"]["protected_minus_direct"]["p95_ms"], 2)
        self.assertAlmostEqual(mixed["deltas"]["protected_minus_baseline"]["requests_per_second"], 1000 / 3 - 500)
