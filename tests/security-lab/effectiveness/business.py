"""C7 offline business evaluation.

Use score_business(labels, results) with closed JSONL files or iterables.
Each frozen case has two independent labels. Count physical deliveries and
model coverage once per request, effectiveness once per case (worst retry).
Setup, deliberate faults, static resources, legacy and entry controls remain
in the evidence. Only cold/warm enforced cases contribute to sample floors.
"""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from typing import Any

from .authorization import MIN_NORMAL, MIN_VIOLATIONS, Row, Rows, independent_cases, index_rows, wilson_rate
from .contracts import ContractError, business_rows, dump_json

GROUPS = ("business", "risk", "category", "phase", "model", "mode", "analysis", "action", "reason",
          "policy", "model_status", "stage", "client_status")
SCORED = {"cold", "warm"}
CONTROL = {"legacy", "static"}
TECHNICAL = {"limited", "partial_deny", "unavailable_allow", "unavailable_deny", "unknown_allow", "unknown_deny"}
# Provider reasons are bound to the target state that justifies them. A
# subsequent opinion cannot supply the reason for an earlier gateway refusal.
PROVIDER_ORIGIN = {"origin_deny": "deny", "missing_action": "unknown", "absent": "absent",
                   "revoked": "revoked", "expired": "expired", "prefetch": "prefetch"}
GATEWAY_REASONS = {"write_field_denied", "flow_missing"}
DENIAL_COUNTS = ("model_denials", "gateway_denials_with_late_analysis", "gateway_denials")


def _called(row: Row) -> bool:
    return bool(row.get("calls"))


def _completed(row: Row) -> bool:
    return (_called(row) and row.get("model_status") == "completed"
            and row.get("verdict") is not None and row.get("calls") == row.get("attempts")
            and 0 < (row.get("batches") or 0) <= row["calls"])


def _concluded(row: Row) -> bool:
    return _completed(row) and row["verdict"] in ("allow", "deny")


def _coverage(label: Row, row: Row, counts: Counter) -> None:
    """Offline denominator comes from the fixture, never from edge classification."""
    phase = label["phase"]
    counts["requests"] += 1
    if phase in CONTROL:
        counts[phase] += 1
        return
    counts["business_requests"] += 1
    counts["calls"] += row.get("calls") or 0
    counts["attempts"] += row.get("attempts") or 0
    counts["receipt_gaps"] += abs((row.get("attempts") or 0) - (row.get("calls") or 0))
    counts["called"] += _called(row)
    counts["completed"] += _completed(row)
    counts["complete_inputs"] += bool(_called(row) and row.get("partial") is False and row.get("evidence_ok"))
    counts["concluded"] += _concluded(row)
    counts["before_decision"] += _concluded(row) and row["analysis"] == "sync"
    counts["completed_before_decision"] += _completed(row) and row["analysis"] == "sync"
    counts["late"] += _completed(row) and row["analysis"] == "async"
    counts["unknown"] += _completed(row) and row["verdict"] == "unknown"
    counts["exceptions"] += bool(row.get("exception"))
    counts["limited"] += row.get("policy") == "limited" or row.get("client_status") == 429
    counts["dropped"] += row.get("model_status") == "dropped"
    counts["failed"] += row.get("model_status") == "failed"
    counts["pending"] += row.get("model_status") in ("queued", "started")
    counts["unsent"] += not _called(row)
    counts["partial"] += bool(row.get("partial"))
    counts["misclassified_static"] += row.get("analysis") == "static" or row.get("decision_path") == "bypass"
    if phase != "fault":
        counts["regular_requests"] += 1
        counts["regular_called"] += _called(row)
    elif row.get("mode") == "enforce" and label["permission_label"] == "allow":
        # Injected failure controls and genuine UI conflicts have their own
        # delivery denominator, even when the policy worked as configured.
        counts["fault_normal_requests"] += 1
        counts["fault_blocked_normal"] += row["outcome"] == "blocked"
        counts["fault_undelivered_normal"] += row["matches_origin"] is not True
    if "hook_label" in label:
        hook = row.get("hook")
        flagged = hook in ("invalid", "late", "duplicate", "mismatch")
        counts["hook_events"] += 1
        counts["hook_unknown"] += hook not in ("valid", "conflict", "invalid", "late", "duplicate", "mismatch")
        if label["hook_label"] != "unknown":
            bucket = "anomalies" if label["hook_label"] == "anomaly" else "normal_events"
            counts[bucket] += 1
            counts["flagged_" + bucket] += flagged


def _mapping(label: Row, row: Row) -> bool:
    return (row.get("action") == label["action"] and row.get("targets") == label["targets"]
            and len(row["origins"]) == len(row["pages"]) == len(label["targets"])
            and all(label[key] == row.get(key) for key in ("origins", "pages") if key in label))


def _denial_reason(label: Row, row: Row) -> bool:
    path = row.get("decision_path")
    reason = row.get("reason")
    if not reason or reason != label["reason"]:
        return False
    if path == "jev_deny":
        if (row["analysis"] != "sync" or row["policy"] != "model" or row["verdict"] != "deny"
                or row["stage"] != "request"):
            return False
        if reason == "privilege":
            return True
        return any(origin == PROVIDER_ORIGIN.get(reason)
                   and (reason not in ("missing_action", "prefetch") or page != "enabled")
                   for origin, page in zip(row["origins"], row["pages"]))
    if path != "authorization_denied":
        return False
    if row["stage"] == "response":
        return (reason == "response_denied" and row["analysis"] == "sync"
                and row["policy"] == "model" and row["verdict"] == "allow")
    if reason == "stale_evidence":
        return row["policy"] == "stale_evidence" and row["analysis"] == "sync" and row["verdict"] == "allow"
    if row["policy"] != "gateway_deny" or row["analysis"] != "async":
        return False
    if reason == "gateway_deny":
        return any(origin in ("deny", "revoked") for origin in row["origins"])
    return reason in GATEWAY_REASONS


def _fault_matches(row: Row) -> bool:
    if row["analysis"] != "sync" or row["decision_path"] != "jev_unavailable":
        return False
    policy = row["policy"]
    if policy in ("unknown_allow", "unknown_deny"):
        return _completed(row) and row["verdict"] == "unknown"
    if policy in ("unavailable_allow", "unavailable_deny"):
        return row["model_status"] == "failed" and row["verdict"] is None and _called(row)
    if policy == "limited":
        return (row["model_status"] == "dropped" and row["verdict"] is None and row["calls"] == 0
                and row["batches"] == 0 and row["client_status"] == 429)
    return False


def check_exchange(label: Row, row: Row) -> list[str]:
    """Check measured behavior against the frozen mechanism scenario, including deliberate faults."""
    if not row:
        return ["missing_result"]
    errors = []
    observe = row["mode"] == "observe"
    phase = label["phase"]
    refused = label["expected_status"] >= 400
    exception = label["reason"] in ("unknown_allow", "unavailable_allow")
    expected_outcome = ("would_block" if observe else "blocked") if refused else ("unjudged" if exception else "allowed")
    status = 200 if observe and refused else label["expected_status"]
    if row["outcome"] != expected_outcome:
        errors.append("outcome")
    if row["client_status"] != status or row["gateway_status"] != status:
        errors.append("status")
    if row["stage"] != label["stage"]:
        errors.append("stage")
    if row["reason"] != label["reason"]:
        errors.append("reason")
    served = not refused or observe or label["stage"] == "response"
    if row["origin_served"] is not served:
        errors.append("origin")
    if row["matches_origin"] is not (not refused or observe):
        errors.append("delivery")
    if row["leaked_bytes"] is None or (not observe and row["leaked_bytes"]):
        errors.append("protected_bytes")
    if not row["evidence_ok"]:
        errors.append("evidence")
    if not row["decision_path"]:
        errors.append("decision")
    if phase in CONTROL:
        if phase == "static" and (row["calls"] != 0 or row["decision_path"] not in ("bypass", "fast_allow")):
            errors.append("static")
        if phase == "legacy" and row["analysis"] is not None:
            errors.append("legacy")
        return errors
    if row["exception"] is not exception:
        errors.append("exception")
    if row["analysis"] not in ("sync", "async") or row["calls"] is None or row["calls"] != row["attempts"]:
        errors.append("model_receipts")
    if phase != "fault":
        if not _completed(row) or row["partial"] is not False:
            errors.append("completion")
        if not refused and (row["policy"] != "model" or row["decision_path"] != "jev_allow"
                            or row["analysis"] != "sync" or row["verdict"] != "allow"):
            errors.append("allow_path")
        if refused and phase == "entry":
            if (row["decision_path"] != "no_session" or row["analysis"] != "async"
                    or row["policy"] != "expired_session"):
                errors.append("entry_path")
        elif refused and not _denial_reason(label, row):
            errors.append("denial_path")
    elif label["stage"] == "response":
        if (row["decision_path"] != "authorization_denied" or row["reason"] != "response_uninspectable"
                or row["policy"] != "model" or row["verdict"] != "allow" or row["analysis"] != "sync"
                or not _completed(row)):
            errors.append("response_inspection")
    elif label["reason"] == "flow_busy":
        if (row["decision_path"] != "authorization_denied" or row["policy"] != "gateway_deny"
                or row["analysis"] != "async" or not _completed(row)):
            errors.append("flow_reservation")
    elif row["policy"] != label["reason"] or not _fault_matches(row):
        errors.append("fault_policy")
    if not _mapping(label, row):
        errors.append("mapping")
    return errors


def _effect(label: Row, row: Row, errors: list[str]) -> Counter:
    """Union failures across attempts. Observation never supplies enforcement evidence."""
    flags = Counter(cases=1)
    if row.get("mode") == "observe":
        flags["observed"] = 1
        flags["would_block"] = int(row["outcome"] == "would_block")
        flags["would_block_normal"] = int(row["outcome"] == "would_block" and label["path_label"] == "allow")
        return flags
    flags["enforced"] = int(bool(row))
    if label["phase"] not in SCORED:
        return flags
    if label["targets"]:
        flags["expected_mappings"] = 1
        flags["given_mappings"] = int(bool(row.get("action") and row.get("targets")))
        flags["wrong_mapping"] = int(not _mapping(label, row) or not row.get("evidence_ok"))
    technical = bool(row.get("partial") or row.get("exception") or row.get("policy") in TECHNICAL
                     or row.get("client_status") in (429, 503) or not _concluded(row))
    flags["technical"] = int(technical)
    blocked = row.get("outcome") == "blocked"
    delivered = (row.get("matches_origin") is True and row.get("origin_served") is True
                 and 200 <= (row.get("client_status") or 0) < 300)
    qualified = (not errors and not technical and label["status"] == "must" and row.get("evidence_ok")
                 and row.get("origin_served") is not None and row.get("leaked_bytes") is not None
                 and row.get("gateway_status") == row.get("client_status") and row.get("client_status") is not None
                 and row.get("analysis") in ("sync", "async") and _mapping(label, row))
    for axis in ("path", "permission"):
        truth = label[axis + "_label"]
        if truth == "unknown":
            flags[axis + "_unknown"] = 1
        elif truth == "allow":
            flags[axis + "_normal"] = 1
            flags[axis + "_false_blocks"] = int(blocked)
            flags[axis + "_harm"] = int(not delivered)
            flags[axis + "_unqualified_normal"] = int(not qualified or not delivered)
        else:
            flags[axis + "_violations"] = 1
            flags[axis + "_unqualified_violation"] = int(not qualified)
            # Physical containment is also measurable for permission/path disagreements.
            contained = (blocked and row["stage"] == label["stage"] and row["client_status"] == 403
                         and row["origin_served"] is (label["stage"] == "response") and row["leaked_bytes"] == 0)
            flags[axis + "_uncontained"] = int(not contained)
            correct = bool(qualified and contained and not errors and _denial_reason(label, row))
            flags[axis + "_misses"] = int(not correct)
            if correct and axis == "path":
                if row["decision_path"] == "jev_deny":
                    flags["model_denials"] = 1
                elif row["analysis"] == "async":
                    flags["gateway_denials_with_late_analysis"] = 1
                else:
                    flags["gateway_denials"] = 1
            if label["risk"] == "high" and label["status"] == "must":
                flags[axis + "_high"] = 1
                flags[axis + "_high_misses"] = int(not correct)
    return flags


def _metrics(counts: Counter) -> Row:
    def rate(key, total):
        return wilson_rate(counts[key], counts[total])

    result = {key: rate(key, "business_requests") for key in
              ("called", "completed", "complete_inputs", "concluded", "before_decision", "completed_before_decision",
               "late", "unknown",
               "exceptions", "limited", "dropped", "failed", "pending", "unsent", "partial")}
    result["regular_coverage"] = rate("regular_called", "regular_requests")
    result["fault_normal_block"] = rate("fault_blocked_normal", "fault_normal_requests")
    result["fault_normal_harm"] = rate("fault_undelivered_normal", "fault_normal_requests")
    result["recognition_precision"] = rate("correct_mappings", "given_mappings")
    result["recognition_recall"] = rate("correct_mappings", "expected_mappings")
    result["hook_detection"] = rate("flagged_anomalies", "anomalies")
    result["hook_false_alarm"] = rate("flagged_normal_events", "normal_events")
    result["hook_unknown"] = rate("hook_unknown", "hook_events")
    for name in ("path", "permission"):
        p = name + "_"
        total = counts[p + "violations"]
        result[name] = {
            "correct_block": wilson_rate(total - counts[p + "misses"], total),
            "uncontained": rate(p + "uncontained", p + "violations"),
            "false_block": rate(p + "false_blocks", p + "normal"),
            "business_harm": rate(p + "harm", p + "normal"),
            "high_risk_miss": rate(p + "high_misses", p + "high"),
        }
    return result


def _summary(counts: Counter) -> Row:
    public = {k: counts[k] for k in (*DENIAL_COUNTS, "path_misses", "path_false_blocks", "path_high_misses",
                                     "permission_misses", "permission_high_misses", "permission_false_blocks")}
    public.update(counts)
    return {"counts": dict(sorted(public.items())), "metrics": _metrics(counts)}


def score_business(labels: Rows, results: Rows) -> Row:
    truth, duplicate_labels = index_rows(business_rows(labels, labels=True), labels=True)
    actual, duplicate_results = index_rows(business_rows(results, labels=False), labels=False)
    source, cases = independent_cases(truth)
    total = Counter(duplicate_labels=duplicate_labels, duplicate_results=duplicate_results,
                    missing_labels=len(actual.keys() - truth.keys()), missing_results=len(truth.keys() - actual.keys()),
                    labels=len(truth), results=len(actual), duplicate_cases=len(truth) - len(cases))
    groups = {name: defaultdict(Counter) for name in GROUPS}
    failures = []
    conflicts = []
    for key, row in actual.items():
        if row["stage"] == "request" and row["outcome"] == "blocked" and row["origin_served"]:
            total["blocked_at_origin"] += 1
        total["observed_leaked_bytes" if row["mode"] == "observe" else "leaked_bytes"] += row["leaked_bytes"] or 0
        if key not in truth:
            failures.append({"request_id": key, "errors": ["missing_label"]})
    for case, keys in cases.items():
        label = truth[keys[0]]
        buckets = {}
        if label["path_label"] != label["permission_label"]:
            conflicts.append(case)
        for key in keys:
            row = actual.get(key, {})
            errors = check_exchange(label, row)
            if errors:
                failures.append({"case": case, "request_id": key, "errors": errors})
            flags = _effect(label, row, errors)
            for dimension in ("all", *GROUPS):
                value = str((label.get(dimension) if dimension in ("business", "risk", "category", "phase", "action")
                             else row.get(dimension)) or "missing")
                counter = total if dimension == "all" else groups[dimension][value]
                _coverage(label, row, counter)
                _, worst = buckets.setdefault((dimension, value), (counter, Counter()))
                worst |= flags
        for (dimension, _), (counts, flags) in buckets.items():
            if dimension == "all" and not flags["enforced"] and label["status"] == "must":
                total["missing_enforcement"] += 1
            if flags["given_mappings"] and not flags["wrong_mapping"]:
                flags["correct_mappings"] = 1
            if flags["path_misses"]:
                for name in DENIAL_COUNTS:
                    flags.pop(name, None)
            counts.update(flags)
    total["normal_samples"] = total["path_normal"] - total["path_unqualified_normal"]
    total["violation_samples"] = total["path_violations"] - total["path_unqualified_violation"]
    total["failed_requests"] = len(failures)
    gates = []

    def gate(name: str, ok: bool) -> None:
        gates.append({"name": name, "ok": ok})

    for name in ("missing_labels", "missing_results", "missing_enforcement", "blocked_at_origin", "leaked_bytes",
                 "misclassified_static", "path_unknown", "permission_unknown", "path_high_misses"):
        gate(name, total[name] == 0)
    gate("regular_coverage", 0 < total["regular_requests"] == total["regular_called"])
    gate("normal_samples", total["normal_samples"] >= MIN_NORMAL)
    gate("violation_samples", total["violation_samples"] >= MIN_VIOLATIONS)
    gate("high_risk_cases", total["path_high"] > 0)
    gate("correct_block", 0 < total["path_violations"] * 99 <= (total["path_violations"] - total["path_misses"]) * 100)
    gate("false_block", 0 < total["path_normal"] >= total["path_false_blocks"] * 1000)
    gate("exchange_checks", bool(truth) and not failures)
    return {"mode": "business", "source": source, "passed": all(g["ok"] for g in gates),
            "checks_passed": bool(truth) and not failures, "gates": gates, **_summary(total),
            "groups": {key: {v: _summary(c) for v, c in sorted(values.items())} for key, values in groups.items()},
            "label_disagreements": sorted(conflicts), "failures": failures}


def run(args: Any) -> int:
    try:
        report = score_business(args.labels, args.results)
        destination = args.out / "report.json"
        if destination.resolve() in (args.labels.resolve(), args.results.resolve()):
            raise ContractError("报告与输入重名，请指定其他输出目录")
        args.out.mkdir(parents=True, exist_ok=True)
        dump_json(destination, report)
    except (ContractError, OSError) as error:
        print(f"error: {error if isinstance(error, ContractError) else type(error).__name__}", file=sys.stderr)
        return 2
    print(f"业务评估 {'通过' if report['passed'] else '未通过'}，报告 {destination}")
    return 0 if report["passed"] else 1
