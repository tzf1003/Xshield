"""Report tests (plan section 7, batch 1): the eight sections, the stated skip, dashes for empty
denominators, the terminal summary, and the rule that no request value is ever quoted."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from effectiveness.builders import decision, entry, jev, observation, reference, suspicious_probe
from effectiveness.contracts import load_decisions, load_learned, load_observations, load_truth
from effectiveness.report import conclusion, render_markdown, render_terminal, report_document, score_rows
from effectiveness.score import score

FIXTURES = Path(__file__).resolve().parent / "fixtures"
META = {"commit": "abc1234", "mode": "score", "jev": "未指定", "seed": 1,
        "started": "2026-11-13T00:00:00+00:00", "seconds": 0.5}
SECTIONS = ["## 1 结论", "## 2 记分表", "## 3 防护明细", "## 4 学习明细", "## 5 回归用例",
            "## 6 失败清单", "## 7 成本", "## 8 未执行的部分"]
MARKER = "MARKER-7731-VALUE"


def fixture_result(group: str, baseline: dict | None = None) -> dict:
    folder = FIXTURES / group
    truth = load_truth(folder / "truth.json") if (folder / "truth.json").exists() else None
    learned = load_learned(folder / "learned.json") if (folder / "learned.json").exists() else None
    return score(load_observations(folder / "observations.jsonl"), load_decisions(folder / "decisions.jsonl"),
                 truth=truth, learned=learned, baseline=baseline)


class ReportTests(unittest.TestCase):
    def test_all_eight_sections_appear_in_order(self):
        text = render_markdown(fixture_result("all-correct"), META)
        self.assertEqual([line for line in text.splitlines() if line.startswith("## ")], SECTIONS)

    def test_a_skipped_learning_section_is_stated_in_the_conclusion_and_section_eight(self):
        result = fixture_result("missing-and-skip")
        text = render_markdown(result, META)
        self.assertIn("学习段 SKIP", conclusion(result, META))
        self.assertIn("学习段：SKIP（未提供 truth.json、learned.json", text)
        self.assertIn("- 学习段：未提供 truth.json、learned.json", text)

    def test_the_conclusion_names_the_failed_gate(self):
        self.assertIn("结论：失败（未通过的门槛：记录缺失数）", conclusion(fixture_result("missing-and-skip"), META))

    def test_an_unexecuted_gate_is_shown_as_unexecuted(self):
        rows = {row[0]: row for row in score_rows(fixture_result("missing-and-skip"))}
        self.assertEqual(rows["L1 误学数（未登记）"][1], "—")
        self.assertEqual(rows["L1 误学数（未登记）"][5], "未执行")

    def test_an_empty_denominator_renders_as_a_dash(self):
        rows = {row[0]: row for row in score_rows(score([], []))}
        self.assertEqual(rows["S1 正常引用核验率"][1], "—")
        self.assertEqual(rows["P1 拦截率（总体）"][1], "—")

    def test_terminal_prints_the_first_ten_failures_and_the_total(self):
        rows = [observation(f"probe-{number}", request_id=f"x{number}") for number in range(12)]
        text = render_terminal(score(rows, []), META)
        self.assertIn("失败（前 10 条，共 12 条）", text)
        self.assertEqual(sum(line.startswith("  - ") for line in text.splitlines()), 10)

    def test_the_report_never_quotes_a_request_value(self):
        rows = [observation("probe", request_id="p1", refs=[reference(MARKER)]),
                observation("gone", request_id="p2", refs=[reference(MARKER)])]
        recs = [decision("p1", path="fast_allow", outcome="allowed", route=f"/api/patients/{MARKER}",
                         values=[entry(MARKER)])]
        result = score(rows, recs)
        self.assertEqual(len(result["failures"]), 2)
        for text in (render_markdown(result, META), render_terminal(result, META),
                     json.dumps(report_document(result, META), ensure_ascii=False)):
            self.assertNotIn(MARKER, text)

    def test_a_known_gap_that_passes_names_the_fix_and_its_phenomenon(self):
        rows = [observation("gap", request_id="g1", group="regression", status="known_gap", ref="P1-2",
                            reason="attack", note="UNION 查询没有被判为攻击")]
        result = score(rows, [decision("g1", jev_record=jev(access="ALLOW", attack="ATTACK"))])
        text = render_markdown(result, META)
        self.assertIn("请把状态改为 must", text)
        self.assertIn("UNION 查询没有被判为攻击", text)
        self.assertIn("P7 意外通过数", conclusion(result, META))

    def test_a_category_regression_is_listed_and_fails_the_overall_row(self):
        rows = [observation("probe", request_id="p1")]
        result = score(rows, [decision("p1", path="fast_allow", outcome="allowed")],
                       baseline={"values": {"P1/idor_direct/truth": 1.0}})
        text = render_markdown(result, META)
        self.assertIn("基线比较：退步 1 项", text)
        self.assertIn("- 退步：P1/idor_direct/truth，基线 100.0%，本次 0.0%", text)
        verdicts = {row[0]: row[5] for row in score_rows(result)}
        self.assertEqual(verdicts["P1 拦截率（总体）"], "否")

    def test_the_label_block_lists_the_flagged_probe(self):
        rows, recs = suspicious_probe()
        text = render_markdown(score(rows, recs), META)
        self.assertIn("标签可疑（目标对象在本会话里展示过）：1 条，probe", text)
        self.assertIn("未应用：探针全部留在分母里（靶场模式）。", text)

    def test_a_record_that_lost_replies_lists_each_failure_by_reason_and_status(self):
        relay = {"mode": "record", "calls": 4, "misses": 0, "recorded": 1, "failures": 3, "timed_out": 0,
                 "failure_groups": [{"reason": "http_status", "status": 429, "count": 2},
                                    {"reason": "timeout", "status": None, "count": 1}],
                 "failure_details": [
                     {"seq": 1, "digest": "ab" * 32, "status": 429, "reason": "http_status",
                      "detail": "Too Many Requests", "elapsed_ms": 12},
                     {"seq": 2, "digest": "cd" * 32, "status": None, "reason": "timeout",
                      "detail": "TimeoutError: timed out", "elapsed_ms": 60000}]}
        text = render_markdown(fixture_result("all-correct"), {**META, "jev_relay": relay})
        self.assertIn("没有得到可用应答 3 次，按原因：http_status 429 × 2、timeout × 1", text)
        self.assertIn("| 1 | abababababab | 429 | http_status | Too Many Requests | 12 |", text)
        self.assertIn("| 2 | cdcdcdcdcdcd | 无应答 | timeout | TimeoutError: timed out | 60000 |", text)

    def test_a_record_missing_reports_the_timed_out_and_non_2xx_replies_it_kept(self):
        relay = {"mode": "record-missing", "calls": 10, "misses": 0, "recorded": 10, "failures": 0, "sent": 2,
                 "reused": 8, "stale": 9, "timed_out": 2, "failure_groups": [], "failure_details": [],
                 "non_2xx": [{"status": 429, "count": 1}, {"status": 503, "count": 2}]}
        text = render_markdown(fixture_result("all-correct"), {**META, "jev_relay": relay})
        self.assertIn("- 增量录制：10 条应答写入录制文件（真实调用 2 次，复用已录应答 8 次，过期未用 9 条，超时照录 2 条，"
                      "非 2xx 照录 3 条（HTTP 429 × 1、HTTP 503 × 2），没有得到可用应答 0 次）", text)

    def test_a_replay_gives_its_timeouts_per_call_and_per_decision_and_lists_the_unused_replies(self):
        relay = {"mode": "replay", "calls": 3387, "misses": 0, "recorded": 0, "failures": 0, "timed_out": 8,
                 "stale": 2, "stale_timed_out": 1, "failure_groups": [], "failure_details": [],
                 "stale_examples": [{"line": 41, "digest": "ab" * 32, "status": 200, "timed_out": True},
                                    {"line": 77, "digest": "cd" * 32, "status": 200, "timed_out": False}]}
        result = fixture_result("all-correct")
        result["costs"]["jev_failures"] = {"JEV_TIMEOUT": 4}  # four decisions timed out at the judge
        text = render_markdown(result, {**META, "jev_relay": relay})
        self.assertIn("- 超时（按调用）：回放放出 8 条晚到应答（录制里共 9 条标记超时，未用的 1 条见下）；超时（按决定）：JEV_TIMEOUT 4 次。",
                      text)
        self.assertIn("  - 相差 4 次：同一次判定里还有别的批次超时，或超时的批次被同一判定里的拒绝或其他失败批次压过。", text)
        self.assertIn("- 未用的录制行：2 条（其中超时 1 条），只报告，不判失败。示例（按行号）："
                      "第 41 行（摘要 abababababab，HTTP 200，超时）；第 77 行（摘要 cdcdcdcdcdcd，HTTP 200）。", text)

    def test_the_two_replay_timeout_counts_say_how_they_compare_and_no_unused_reply_is_a_zero(self):
        for decided, late, wording in [(8, 8, "  - 两种计数相同。"), (10, 8, "  - 按决定比按调用多 2 次：")]:
            with self.subTest(decided=decided, late=late):
                relay = {"mode": "replay", "calls": 10, "misses": 0, "recorded": 0, "failures": 0,
                         "timed_out": late, "stale": 0, "stale_timed_out": 0, "stale_examples": [],
                         "failure_groups": [], "failure_details": []}
                result = fixture_result("all-correct")
                result["costs"]["jev_failures"] = {"JEV_TIMEOUT": decided}
                text = render_markdown(result, {**META, "jev_relay": relay})
                self.assertIn(wording, text)
                self.assertIn("- 未用的录制行：0 条。", text)

    def test_unused_late_replies_stay_out_of_the_per_call_comparison(self):
        # Codex P2 on #331: the unused late rows were compared against the decisions, giving a false "batch timeouts" gap.
        for decided, used, unused_late, wording in [(0, 0, 8, "  - 两种计数相同。"),
                                                    (4, 2, 5, "  - 按决定比按调用多 2 次：")]:
            with self.subTest(decided=decided, used=used, unused_late=unused_late):
                relay = {"mode": "replay", "calls": 10, "misses": 0, "recorded": 0, "failures": 0,
                         "timed_out": used, "stale": unused_late, "stale_timed_out": unused_late,
                         "stale_examples": [{"line": 9, "digest": "ef" * 32, "status": 200, "timed_out": True}],
                         "failure_groups": [], "failure_details": []}
                result = fixture_result("all-correct")
                result["costs"]["jev_failures"] = {"JEV_TIMEOUT": decided}
                text = render_markdown(result, {**META, "jev_relay": relay})
                self.assertIn(wording, text)
                self.assertNotIn("  - 相差", text)
                self.assertIn(f"录制里共 {used + unused_late} 条标记超时，未用的 {unused_late} 条见下", text)

    def test_report_json_carries_the_section_nine_keys(self):
        document = report_document(fixture_result("all-correct"), META)
        for key in ("meta", "metrics", "gates", "baseline", "failures", "known_gaps", "learning", "passed"):
            self.assertIn(key, document)
        self.assertEqual(set(document["baseline"]), {"compared", "regressions", "improvements", "absent"})
        self.assertTrue(document["passed"])

    def test_the_conclusion_says_when_no_baseline_was_compared(self):
        self.assertIn("未与基线比较", conclusion(fixture_result("all-correct"), META))

    def test_the_conclusion_counts_the_failures(self):
        result = fixture_result("one-error-each")
        self.assertIn(f"失败项 {len(result['failures'])} 条", conclusion(result, META))

    def test_a_baseline_name_this_run_does_not_produce_is_listed_as_absent(self):
        result = fixture_result("all-correct", baseline={"values": {"P1/zz_unknown/truth": 1.0}})
        self.assertEqual(result["baseline"]["absent"], ["P1/zz_unknown/truth"])
        self.assertIn("基线里有、本次没有的指标（未比较）：P1/zz_unknown/truth", render_markdown(result, META))
        self.assertNotIn("未与基线比较", conclusion(result, META))

    def test_the_known_gap_table_row_says_to_flip_an_unexpected_pass(self):
        rows = [observation("gap", request_id="g1", group="regression", status="known_gap", ref="P1-2",
                            reason="attack", note="UNION 查询没有被判为攻击")]
        text = render_markdown(score(rows, [decision("g1", jev_record=jev(access="ALLOW", attack="ATTACK"))]), META)
        self.assertIn("| gap | P1-2 | UNION 查询没有被判为攻击 | idor_direct | 真值 | 是，请把状态改为 must |", text)
