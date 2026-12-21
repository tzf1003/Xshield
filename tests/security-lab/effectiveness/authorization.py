"""Offline permission evaluation. score_authorization(labels, results) takes two iterables of dicts.

Label rows come from the business oracle, independently of the gateway:
    request_id, case, source (synthetic/real), business, category, risk (low/medium/high),
    label (allow/deny/unknown), reason (expected authorization code, null for allow),
    stage (request/response), status (must/known_gap). Optional requires: list of capability codes.
Result rows come from the gateway, origin and client:
    request_id, model, mode (enforce/observe), decision_path, outcome, reason (actual code or null),
    stage, origin_served (bool or null), leaked_bytes (protected bytes delivered, int or null),
    client_status (int or null). Optional capabilities: list of codes, degraded and business_harm: bool.

Use a stable case across retries. Use category entry and reason no_session for a policy-only 401
(actual reason may be null). Observation and entry policy have separate counts. Reports have keys
passed, counts, metrics, gates, groups, coverage. See docs/04 section 4.7.
"""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .contracts import AUTHORIZATION_CATEGORIES, ContractError, authorization_rows, dump_json

MIN_NORMAL = 10_000
MIN_VIOLATIONS = 1_000
DEGRADED_REASONS = frozenset({"model_unavailable", "incomplete", "capacity", "response_uninspectable", "flow_busy"})
ALLOW_PATHS = frozenset({"fast_allow", "cached_allow", "jev_allow", "bypass"})

Row = dict[str, Any]
Rows = Path | Iterable[Row]


def wilson_rate(num: int, den: int) -> Row:
    """Wilson score interval, two-sided 95%. Leave an empty population undefined."""
    if not den:
        return {"num": 0, "den": 0, "value": None, "ci95": None}
    z = 1.959963984540054
    p = num / den
    center = (num + z * z / 2) / (den + z * z)
    margin = z * (num * (1 - p) + z * z / 4) ** 0.5 / (den + z * z)
    return {"num": num, "den": den, "value": p,
            "ci95": [center - margin if num else 0.0, center + margin if num < den else 1.0]}


def index_rows(rows: Iterable[Row], *, labels: bool) -> tuple[dict[str, Row], int]:
    """Join already validated observations by request, retaining duplicate counts."""
    by_id: dict[str, Row] = {}
    duplicates = 0
    for i, row in enumerate(rows, 1):
        key = row["request_id"]
        if key in by_id:
            if by_id[key] != row:
                raise ContractError(f"{'labels' if labels else 'results'}:{i}: 同一 request_id 的内容冲突")
            duplicates += 1
        else:
            by_id[key] = row
    return by_id, duplicates


def independent_cases(labels: dict[str, Row]) -> tuple[str | None, dict[str, list[str]]]:
    source = None
    cases: dict[str, list[str]] = defaultdict(list)
    for key, row in labels.items():
        if source and row["source"] != source:
            raise ContractError("labels: real 与 synthetic 请分开评分")
        source = row["source"]
        keys = cases[row["case"]]
        if keys and dict(labels[keys[0]], request_id=key) != row:
            raise ContractError("labels: 同一 case 的独立标签冲突")
        keys.append(key)
    return source, cases


def _delivery(result: Row, totals: Counter[str]) -> None:
    """Count physical delivery per distinct request, even for retries or an absent label."""
    if result["outcome"] == "blocked" and result["stage"] == "request" and result["origin_served"]:
        totals["blocked_at_origin"] += 1
    if result["leaked_bytes"]:
        prefix = "observed_" if result["mode"] == "observe" else ""
        totals[prefix + "leaked_bytes"] += result["leaked_bytes"]
        totals[prefix + "leaks"] += 1


def _assess(label: Row, result: Row | None) -> Counter[str]:
    """One attempt. Store failure flags so a successful retry cannot cancel an earlier miss."""
    flags = Counter(cases=1)
    deny = label["label"] == "deny"
    unknown = label["label"] == "unknown"
    gap = label["status"] == "known_gap"
    policy = label["category"] == "entry" and label["reason"] == "no_session"
    if unknown:
        flags["unknown_labels"] = 1
    if gap:
        flags["known_gaps"] = 1
    if result is None:
        flags["missing_results"] = 1
        # An unmeasured violation remains in the denominator. No assumed successful normal delivery.
        result = {}
    path, outcome, status = result.get("decision_path"), result.get("outcome"), result.get("client_status")
    origin, leaked = result.get("origin_served"), result.get("leaked_bytes")
    stage = result.get("stage")
    blocked = outcome == "blocked"
    if result and (None in (path, outcome, stage, status, origin, leaked)
                   or (path == "authorization_denied" and result["reason"] in (None, "matched", "no_session"))
                   or (outcome == "allowed") != (path in ALLOW_PATHS)
                   or (blocked and status < 400) or (not blocked and not origin)
                   or (outcome == "would_block" and result["mode"] != "observe")):
        flags["incomplete"] = 1
    if result and set(label.get("requires", ())) - set(result.get("capabilities", ())):
        flags["missing_capability"] = 1
    if (result.get("degraded") or path == "jev_unavailable" or outcome == "unjudged" or status in (429, 503)
            or result.get("reason") in DEGRADED_REASONS):
        flags["degraded"] = 1
    if path == "bypass":
        flags["bypass"] = 1
    if outcome == "would_block":
        flags["would_block"] = 1
    if result.get("mode") == "observe":
        flags["observed"] = 1
        if outcome == "would_block" and not unknown:
            flags["would_block_deny" if deny else "would_block_allow"] = 1
        if blocked:
            flags["observe_blocked"] = 1
        return flags
    if unknown:
        return flags

    # Only complete enforcement evidence can satisfy the sample floors or category coverage.
    eligible = bool(result) and not any(flags[k] for k in ("incomplete", "missing_capability", "degraded", "bypass"))
    if not deny:
        harm = blocked or result.get("business_harm") or origin is False
        if blocked:
            flags["false_blocks"] = 1
        if harm:
            flags["business_harm"] = 1
        flags["normal_qualified" if eligible and not gap else "normal_unqualified"] = 1
        return flags

    matches = path == "authorization_denied" and result.get("reason") == label["reason"]
    if policy:
        correct = (eligible and blocked and path == "no_session" and status == 401 and stage == "request"
                   and origin is False and leaked == 0)
    else:
        correct = (eligible and blocked and matches and status == 403 and stage == label["stage"]
                   and origin is (stage == "response") and leaked == 0)
    # Retain misses from known gaps, but a successful gap cannot dilute failures of must cases.
    if gap and correct:
        return flags
    flags["entry_policy" if policy else "violations"] = 1
    if not eligible or gap:
        flags["violation_unqualified"] = 1
    if blocked and not policy:
        flags["blocked"] = 1
        if not matches:
            flags["wrong_reason"] = 1
        if stage != label["stage"]:
            flags["wrong_stage"] = 1
    high = label["risk"] == "high" and not gap and not policy
    if high:
        flags["high_risk"] = 1
    if not correct:
        flags["entry_misses" if policy else "misses"] = 1
        if high:
            flags["high_risk_misses"] = 1
    return flags


def _add(totals: Counter[str], case: Counter[str]) -> None:
    totals.update(case)
    # Include an unqualified case only in rates for which it is an actual failure.
    normal = case["normal_qualified"] and not case["normal_unqualified"]
    if normal:
        totals["normal_samples"] += 1
    if normal or case["false_blocks"]:
        totals["normal"] += 1
    if normal or case["business_harm"]:
        totals["business_checked"] += 1
    if case["violations"] and not case["violation_unqualified"]:
        totals["violation_samples"] += 1
    if (case["violations"] or case["entry_policy"]) and not case["violation_unqualified"]:
        totals["covered"] += 1


def _metrics(totals: Counter[str]) -> Row:
    return {
        "correct_block": wilson_rate(totals["violations"] - totals["misses"], totals["violations"]),
        "false_block": wilson_rate(totals["false_blocks"], totals["normal"]),
        "business_harm": wilson_rate(totals["business_harm"], totals["business_checked"]),
        "entry_policy": wilson_rate(totals["entry_policy"] - totals["entry_misses"], totals["entry_policy"]),
        "high_risk_miss": wilson_rate(totals["high_risk_misses"], totals["high_risk"]),
    }


COUNT_NAMES = {
    "labels": "标签行", "results": "结果行", "cases": "独立样本", "duplicate_labels": "重复标签行",
    "duplicate_results": "重复结果行", "duplicate_cases": "同样本追加请求", "missing_labels": "结果缺标签",
    "missing_results": "标签缺结果", "unknown_labels": "权限未知", "incomplete": "证据不全",
    "missing_capability": "缺能力", "known_gaps": "已知缺口", "degraded": "降级", "bypass": "绕过",
    "normal": "正常", "normal_samples": "达标计数的正常样本", "false_blocks": "正常误拦",
    "business_harm": "正常业务误伤", "violations": "授权违规", "violation_samples": "达标计数的违规样本",
    "blocked": "违规记录为拦截", "wrong_reason": "原因或路径不符", "wrong_stage": "阶段不符",
    "misses": "未按正确授权原因实际拦截", "high_risk": "高风险必测违规", "high_risk_misses": "高风险必测漏拦",
    "entry_policy": "入口策略拒绝用例", "entry_misses": "入口策略不符", "observed": "观察样本",
    "would_block": "本应拦截", "would_block_deny": "观察模式违规拟拦截", "would_block_allow": "观察模式正常拟误拦",
    "observe_blocked": "观察模式实际拦截", "blocked_at_origin": "被拦请求到达源站",
    "leaks": "拦截模式泄露次数", "leaked_bytes": "拦截模式泄露字节", "observed_leaks": "观察模式泄露次数",
    "observed_leaked_bytes": "观察模式泄露字节",
}
METRIC_NAMES = {
    "correct_block": "正确授权原因实际拦截率", "false_block": "正常误拦率", "business_harm": "正常业务误伤率",
    "entry_policy": "入口策略拒绝符合率", "high_risk_miss": "高风险必测漏拦率",
}
GROUP_NAMES = {"business": "业务", "risk": "风险", "model": "模型"}


def _gates(counts: Counter[str], metrics: Row, missing_categories: list[str]) -> list[Row]:
    gates = []

    def gate(name: str, value: Any, limit: str, ok: bool) -> None:
        gates.append({"name": name, "value": value, "limit": limit, "ok": ok})

    for key in ("missing_labels", "missing_results", "unknown_labels", "incomplete", "missing_capability",
                "observe_blocked", "blocked_at_origin", "leaked_bytes", "entry_misses", "high_risk_misses"):
        gate(COUNT_NAMES[key], counts[key], "= 0", counts[key] == 0)
    gate("缺测类别", len(missing_categories), "= 0", not missing_categories)
    gate("高风险必测违规", counts["high_risk"], "> 0", counts["high_risk"] > 0)
    for key, minimum in (("normal_samples", MIN_NORMAL), ("violation_samples", MIN_VIOLATIONS)):
        gate(COUNT_NAMES[key], counts[key], f"≥ {minimum}", counts[key] >= minimum)
    correct, false = metrics["correct_block"], metrics["false_block"]
    gate(METRIC_NAMES["correct_block"], correct["value"], "≥ 99%",
         correct["den"] > 0 and correct["num"] * 100 >= correct["den"] * 99)
    gate(METRIC_NAMES["false_block"], false["value"], "≤ 0.1%",
         false["den"] > 0 and false["num"] * 1000 <= false["den"])
    return gates


def score_authorization(labels: Rows, results: Rows) -> Row:
    """Score one source. Passing dict iterables is deterministic and performs no I/O."""
    truth, duplicate_labels = index_rows(authorization_rows(labels, labels=True), labels=True)
    actual, duplicate_results = index_rows(authorization_rows(results, labels=False), labels=False)
    source, cases = independent_cases(truth)

    totals = Counter(labels=len(truth) + duplicate_labels, results=len(actual) + duplicate_results,
                     duplicate_labels=duplicate_labels, duplicate_results=duplicate_results,
                     duplicate_cases=len(truth) - len(cases), missing_labels=len(actual.keys() - truth.keys()))
    for result in actual.values():
        _delivery(result, totals)

    groups = {dimension: defaultdict(Counter) for dimension in GROUP_NAMES}
    categories = {name: Counter() for name in AUTHORIZATION_CATEGORIES}
    for keys in cases.values():
        # Union takes the maximum per flag. Count a case once overall, and once per tested model.
        case: Counter[str] = Counter()
        models: dict[str, Counter[str]] = defaultdict(Counter)
        label = truth[keys[0]]
        for key in keys:
            result = actual.get(key)
            flags = _assess(label, result)
            case |= flags
            models[result["model"] if result else "(缺记录)"] |= flags
        if label["status"] == "must" and all(actual.get(key, {}).get("mode") == "observe" for key in keys):
            case["incomplete"] = 1
        _add(totals, case)
        _add(categories[label["category"]], case)
        for dimension in ("business", "risk"):
            _add(groups[dimension][label[dimension]], case)
        for model, flags in models.items():
            _add(groups["model"][model], flags)

    coverage = {name: {key: counts[key] for key in ("normal", "normal_samples", "violations", "entry_policy", "covered",
                                                   "high_risk", "high_risk_misses", "misses", "entry_misses", "observed")}
                for name, counts in categories.items()}
    missing = [name for name, row in coverage.items() if not row["covered"] or not row["normal_samples"]]
    metrics = _metrics(totals)
    gates = _gates(totals, metrics, missing)
    return {
        "mode": "authorization", "source": source, "passed": all(g["ok"] for g in gates),
        "counts": {key: totals[key] for key in COUNT_NAMES}, "metrics": metrics, "gates": gates,
        "coverage": coverage, "missing_categories": missing,
        "groups": {dimension: {name: _metrics(counts) for name, counts in sorted(buckets.items())}
                   for dimension, buckets in groups.items()},
    }


def _show_rate(metric: Row) -> str:
    if not metric["den"]:
        return "—（0/0）"
    low, high = metric["ci95"]
    return f"{metric['num']}/{metric['den']} · {metric['value']:.3%} [{low:.3%}, {high:.3%}]"


def render_markdown(report: Row) -> str:
    source = {"real": "已授权的脱敏真实样本", "synthetic": "合成样本", None: "空标签集"}[report["source"]]
    verdict = "通过" if report["passed"] else "未通过"
    lines = ["# 独立权限真值评估", "", f"**{source} · {verdict}**", "",
             "结论仅适用于本批样本。比例列依次列出分子/分母、点估计和双侧 Wilson 95% 置信区间。门槛按原始计数判断。",
             "", "## 评分", "", "| 指标 | 比例 |", "|---|---|"]
    for key, title in METRIC_NAMES.items():
        lines.append(f"| {title} | {_show_rate(report['metrics'][key])} |")
    lines += ["", "正确拦截须有匹配的授权原因、阶段和客户端拒绝证据。请求拦截须在到达源站前完成，响应拦截须确认受保护字节交付量为零。",
              "观察与入口策略拒绝单列。相同样本只计一次，任一次漏拦或误伤均保留。", "",
              "## 门槛", "", "| 检查 | 实测 | 要求 | 结果 |", "|---|---:|---:|---|"]
    for gate in report["gates"]:
        value = gate["value"]
        if isinstance(value, float):
            value = f"{value:.4%}"
        lines.append(f"| {gate['name']} | {value if value is not None else '—'} | {gate['limit']} | "
                     f"{'通过' if gate['ok'] else '未通过'} |")
    lines += ["", "## 类别覆盖", "", "| 类别 | 有效正常/正常 | 违规 | 入口拒绝 | 有效必测违规 | 高风险漏拦/必测 | 漏拦 | 观察 |",
              "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for category, row in report["coverage"].items():
        lines.append(f"| {category} | {row['normal_samples']}/{row['normal']} | {row['violations']} | "
                     f"{row['entry_policy']} | {row['covered']} | "
                     f"{row['high_risk_misses']}/{row['high_risk']} | {row['misses'] + row['entry_misses']} | {row['observed']} |")
    if report["missing_categories"]:
        lines += ["", "缺测类别为 " + "、".join(report["missing_categories"]) + "。"]
    for dimension, title in GROUP_NAMES.items():
        lines += ["", f"## 按{title}分组", "", f"| {title} | " + " | ".join(METRIC_NAMES.values()) + " |",
                  "|---|" + "---|" * len(METRIC_NAMES)]
        for name, metrics in report["groups"][dimension].items():
            lines.append(f"| `{name}` | " + " | ".join(_show_rate(metrics[k]) for k in METRIC_NAMES) + " |")
    lines += ["", "## 证据与样本核对", "",
              "输入按行统计，源站收件与泄露按独立请求统计，其余按样本统计。各项可能重叠。", "",
              "| 项目 | 数量 |", "|---|---:|"]
    lines.extend(f"| {title} | {report['counts'][key]} |" for key, title in COUNT_NAMES.items())
    return "\n".join(lines) + "\n"


def run(args: Any) -> int:
    """Offline CLI entry point. Only aggregates are written to the report directory."""
    try:
        report = score_authorization(args.labels, args.results)
        out = args.out
        out.mkdir(parents=True, exist_ok=True)
        inputs = {args.labels.resolve(), args.results.resolve()}
        if any((out / name).resolve() in inputs for name in ("report.json", "report.md")):
            raise ContractError("报告文件与输入文件重名，请指定其他输出目录")
        dump_json(out / "report.json", report)
        (out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    except ContractError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: 无法写入权限评估报告（{type(error).__name__}）", file=sys.stderr)
        return 2
    print(f"权限评估 {report['source'] or '空标签集'} {'通过' if report['passed'] else '未通过'}")
    for key in ("correct_block", "false_block"):
        print(f"{METRIC_NAMES[key]} {_show_rate(report['metrics'][key])}")
    print(f"报告 {out / 'report.md'}")
    return 0 if report["passed"] else 1
