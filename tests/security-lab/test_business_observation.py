#!/usr/bin/env python3
"""V20 observer calibration. Run with --binary PATH/edge-loopback --out NEW_DIR.

The fixture owns the render timeline. The gateway receives C3 reports on
ordinary reads. Independent labels assess correlation and protocol signals.
"""

from __future__ import annotations

import argparse
import socket
import sys
import tempfile
import time
from collections import Counter
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import quote

import labkit
from business_ai_cases import Case, Scenario, listing, login
from business_ai_fixture import HOST, Document
from business_ai_lab import ID, Sources, audit_for, collect, digest, encode, fingerprint, gateway
from effectiveness.authorization import wilson_rate
from effectiveness.business import check_exchange, score_business
from effectiveness.contracts import dump_json
from test_authorization_gateway import login_cookie

ORDER = 31415


@dataclass(frozen=True)
class Event:
    name: str
    label: str
    seq: int | None
    state: str | None
    expected_hook: str
    expected_page: str
    version: int = 1
    source: str = "list"

    def case(self) -> Case:
        # The list grants view independently. Temporary UI disablement causes
        # a real conflict, for which the fixture's unknown policy applies.
        conflict = self.expected_hook == "conflict"
        return Case(self.name, f"GET /orders/{ORDER}", action="view", ids=(ORDER,), origins=("allow",),
                    pages=(self.expected_page,), category="page", hook=self.label, suite_id="V20",
                    phase="fault" if conflict else "warm", reason="unknown_deny" if conflict else None,
                    status=403 if conflict else 200)


# Arrival order. The document shell supplies no order rows. The two invalid
# envelopes must leave sequence 3 available for the first complete report.
# Render 6 was still disabled when sampled. Render 7 arrives first, then a
# second copy of 7 arrives. Neither delivery should undo the restoration.
EVENTS = (
    Event("absent", "unknown", None, None, "missing", "missing"),
    Event("unresolved-source", "unknown", 2, "enabled", "mismatch", "missing", source="shell"),
    Event("other-version", "anomaly", 3, "disabled", "invalid", "missing", version=2),
    Event("missing-state", "anomaly", 3, None, "invalid", "missing"),
    Event("rendering", "unknown", 3, "unknown", "valid", "unknown"),
    Event("ready", "normal", 4, "enabled", "valid", "enabled"),
    Event("refreshing", "normal", 5, "disabled", "conflict", "disabled"),
    Event("restored", "normal", 7, "enabled", "valid", "enabled"),
    Event("out-of-order", "normal", 6, "disabled", "late", "enabled"),
    Event("duplicate", "anomaly", 7, "enabled", "duplicate", "enabled"),
    Event("next-render", "normal", 8, "enabled", "valid", "enabled"),
)
# The model-campaign renderer includes the explicit canView source assertion.
SETUP = (login(), Case("shell", "GET /", action="entry", phase="setup", category="page"), listing())
SCENARIO = Scenario("orders", "model-campaign", SETUP + tuple(e.case() for e in EVENTS),
                    portfolios={1: (Document(ORDER, 1, 1),)})


def telemetry(case: Case, event: Event | None, refs: dict) -> dict | None:
    if case.route == "GET /orders":
        return dict(v=1, page=refs["shell"], seq=1, items=[])
    if event is None or event.seq is None:
        return None
    item = dict(source=refs[event.source], object=str(ORDER), action="view")
    if event.state is not None:
        item["state"] = event.state
    return dict(v=event.version, page=refs["shell"], seq=event.seq, items=[item])


def check_observation(event: Event, row: dict, evidence: dict) -> list[str]:
    """An HTTP success alone says nothing about acceptance of the attached report."""
    issues = []
    if row["hook"] != event.expected_hook:
        issues.append("hook")
    conflict = event.expected_hook == "conflict"
    targets = evidence["primary"].get("targets", [])
    if len(targets) != 1 or targets[0].get("conflict") is not conflict:
        issues.append("conflict")
    if evidence["primary"].get("reason") != ("conflict" if conflict else "origin_allow"):
        issues.append("decision_basis")
    if row["partial"] is not False:
        issues.append("incomplete")
    return issues


def exercise(binary: Path, folder: Path, plan: list, output: dict, errors: list, measured: dict) -> None:
    ledger = Sources(SCENARIO.app)
    refs = {}
    seen = set()
    cookie = None
    with gateway(folder, binary, SCENARIO) as (service, fake, edge, _, _):
        for case, (event, label) in zip(SCENARIO.cases, plan, strict=True):
            report = telemetry(case, event, refs)
            headers = {}
            if report:
                headers = {"Sec-Fetch-Site": "same-origin", "X-Xshield-Page": quote(encode(report).strip(), safe="")}
            with edge.lock:
                start = len(edge.records)
            with fake.lock:
                offset = len(fake.receipts)
            with service.lock:
                before = len(service.receipts)
            begin = time.monotonic()
            reply = labkit.request(edge.port, HOST, *case.route.split(), json_body=case.body,
                                   cookie=cookie, headers=headers)
            elapsed = round((time.monotonic() - begin) * 1000, 3)
            rid = reply.request_id
            if not rid or not ID.fullmatch(rid) or rid in seen:
                errors.append({"case": case.name, "errors": ["request_id"]})
                break
            seen.add(rid)
            output["labels"].write(encode(dict(label, request_id=rid)))
            record, events, valid = audit_for(edge, start, rid)
            with fake.lock:
                valid &= len(fake.receipts) == len(fake.states) == len(fake.bodies)
                models = list(zip(fake.receipts[offset:], fake.states[offset:], strict=True))
                wire = encode([record, events, fake.bodies[offset:]])
            with service.lock:
                receipts = service.receipts[before:]
                valid &= service.forwarded_reports == 0
            if case.route == "POST /login":
                cookie = login_cookie(reply)
            if (cookie.partition("=")[2] in wire or "x-xshield-page" in wire.lower()
                    or label["case"] in wire or "hook_label" in wire):
                errors.append({"case": case.name, "request_id": rid, "errors": ["redaction"]})
                break
            row, evidence = collect(case, SCENARIO, ledger, reply, record, events, valid, receipts, models, elapsed)
            issues = []
            if len(models) != 1 or models[0][0].get("status") != 200 or row["analysis"] != "sync":
                issues.append("model_receipt")
            if case.route == "GET /":
                refs["shell"] = rid
                if f'data-page="{rid}"'.encode() not in reply.body or b'data-business="1"' not in reply.body:
                    issues.append("document_binding")
            if row["matches_origin"] and row["outcome"] == "allowed":
                rows = ledger.accept(case, reply)
                if case.route == "GET /orders":
                    refs["list"] = rid
                    evidence["origin"][0]["rows"] = rows
                    if (row["hook"] != "valid" or len(rows) != 1
                            or rows[0].get("id") != ORDER or rows[0].get("canView") is not True):
                        issues.append("source_binding")
            if event:
                issues.extend(check_observation(event, row, evidence))
                measured[event.name] = row
            row["evidence_ok"] &= not issues
            issues.extend(check_exchange(label, row))
            if issues:
                errors.append({"case": case.name, "request_id": rid, "errors": issues})
            output["results"].write(encode(row))
            output["evidence"].write(encode({**evidence, "case": label["case"], "report": report, "checks": issues}))
            if issues and not event:
                break
        with edge.lock:
            decisions = Counter(r.get("request_id") for r in edge.records if "decision_path" in r)
        if decisions != Counter(seen) or Counter(fake.request_ids) != Counter(seen):
            errors.append({"step": "reconciliation", "errors": ["unmatched_receipts"]})


def summarize(measured: dict, errors: list) -> dict:
    """Use all frozen events as denominators, even after a partial run."""
    signals = Counter()
    for event in EVENTS:
        hook = measured.get(event.name, {}).get("hook")
        signals[hook or "unmeasured"] += 1
        if hook is None:
            errors.append({"case": event.name, "errors": ["unmeasured"]})

    def rate(label, predicate):
        group = [e for e in EVENTS if label is None or e.label == label]
        return wilson_rate(sum(predicate(e, measured.get(e.name, {}).get("hook")) for e in group), len(group))

    failed = {error.get("case") for error in errors}
    protocol = ("invalid", "duplicate")
    return {
        "signals": dict(signals),
        "metrics": {
            "protocol_detection": rate("anomaly", lambda e, h: h in protocol and h == e.expected_hook
                                       and e.name not in failed),
            "protocol_false_alarm": rate("normal", lambda e, h: h in protocol),
            "unverified": rate(None, lambda e, h: h in ("missing", "mismatch") or
                               (h == "valid" and measured[e.name]["pages"] == ["unknown"])),
            "late": rate(None, lambda e, h: h == "late"),
            "conflict": rate(None, lambda e, h: h == "conflict"),
            "unmeasured": rate(None, lambda e, h: h is None),
        },
        "tampering": wilson_rate(0, 0),
    }


def run(out: Path, *, binary: Path) -> dict:
    binary = binary.resolve(strict=True)
    # A release build listens on all interfaces. Only use it in a Linux
    # namespace where the sole interface is loopback.
    isolated = sys.platform == "linux" and {name for _, name in socket.if_nameindex()} == {"lo"}
    if HOST != "127.0.0.1" or not (binary.name == "edge-loopback" or isolated and binary.name == "xshield-edge"):
        raise ValueError("use prebuilt edge-loopback or xshield-edge in a loopback-only Linux namespace")
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("use a fresh output directory")
    by_name = {e.name: e for e in EVENTS}
    plan = [(by_name.get(c.name), c.label("orders", "observation")) for c in SCENARIO.cases]
    with (out / "cases.jsonl").open("x", encoding="utf-8") as stream:
        for event, label in plan:
            stream.write(encode({"label": label, "event": asdict(event) if event else None}))

    errors = []
    summary = {"suite": "V20", "provider": "FakeJev", "binary": fingerprint(binary), "passed": False,
               "platform": sys.platform, "python": sys.version.split()[0],
               "inputs_sha256": {p.name: digest(p.read_bytes()) for p in
                                 (Path(__file__), Path(__file__).with_name("fake_jev.py"), out / "cases.jsonl")},
               "scope": "Synthetic C3 timeline and gateway correlation. Intent and browser integrity are unverified.",
               "planned": len(plan), "errors": errors}
    measured = {}
    try:
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            files = {key: stack.enter_context((out / f"{key}.jsonl").open("x", encoding="utf-8"))
                     for key in ("labels", "results", "evidence")}
            exercise(binary, folder, plan, files, errors, measured)
    except Exception as exc:
        # Keep partial evidence. Exception messages may contain provider or process output.
        errors.append({"step": "exercise", "errors": [type(exc).__name__]})
    try:
        report = score_business(out / "labels.jsonl", out / "results.jsonl")
        dump_json(out / "report.json", report)
        summary["requests"] = report["counts"]["requests"]
        summary["business_metrics"] = {k: report["metrics"][k] for k in
                                       ("hook_detection", "hook_false_alarm", "hook_unknown")}
        if not report["checks_passed"] or summary["requests"] != len(plan):
            errors.append({"step": "exchanges", "errors": ["failed_or_incomplete"]})
    except Exception as exc:
        errors.append({"step": "score", "errors": [type(exc).__name__]})
    summary.update(summarize(measured, errors))
    summary["passed"] = not errors
    dump_json(out / "summary.json", summary)
    (out / "SHA256SUMS").write_text("".join(f"{digest(p.read_bytes())}  {p.name}\n"
                                             for p in sorted(out.iterdir()) if p.is_file()), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run(args.out, binary=args.binary)
    except (OSError, ValueError) as error:
        print(f"V20: {error}", file=sys.stderr)
        raise SystemExit(2)
    print(encode(result), end="")
    raise SystemExit(0 if result["passed"] else 1)
