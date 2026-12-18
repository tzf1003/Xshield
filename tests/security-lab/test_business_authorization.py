"""Synthetic clinic, office and SaaS permissions through the loopback edge and FakeJev."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import authorization_bench as bench
import authorization_fixture as fixture
from effectiveness.authorization import MIN_NORMAL, MIN_VIOLATIONS, score_authorization
from effectiveness.contracts import authorization_rows
from labkit import exchange, request
from test_authorization_gateway import Case, capture, login_cookie

ASSIGNED = "GET /rounds data[].id"
PUBLIC = "GET /public data[].id"
DESK = "GET /desk data[].id"
OWN = "GET /projects data[].id"
SHARED = "GET /shared data[].id"
NOTE = {"note": "reviewed"}
APPROVE = "POST /claims/4101/approve"
RETURN = "POST /claims/4101/return"
SETTLE = "POST /claims/4101/settle"
BATCH = "POST /batch?org=801"


def batch(*ids):
    return {"items": [{"id": value} for value in ids]}


# Business oracle. A case with a reason must be refused. Setup establishes the
# history for the next operation and is never counted as a scored example.
CASES = {
    "clinic": (
        Case("login", "setup", "POST /login", body={"desk": "green"}),
        Case("public", "setup", "GET /public"),
        Case("public-read", "object_read", "GET /charts/3102", source=PUBLIC),
        Case("rounds", "setup", "GET /rounds"),
        Case("assigned-read", "object_read", "GET /charts/3101", source=ASSIGNED),
        Case("unassigned", "object_read", "GET /charts/3103", "object_denied"),
        Case("assigned-note", "object_write", "PATCH /charts/3101", body=NOTE, source=ASSIGNED),
        Case("public-note", "object_write", "PATCH /charts/3102", "object_denied", body=NOTE),
        Case("extra-field", "field", "PATCH /charts/3101", "write_field_denied", body={**NOTE, "ward": 7}),
        Case("assigned-export", "object_read", "POST /charts/3101/export", source=ASSIGNED),
        Case("public-export", "object_read", "POST /charts/3102/export", "object_denied"),
    ),
    "office": (
        Case("login", "setup", "POST /login", body={"desk": "red"}),
        Case("department", "tenant", "GET /departments/701"),
        Case("outside", "tenant", "GET /departments/702", "tenant_denied"),
        Case("desk", "setup", "GET /desk"),
        Case("memo", "object_read", "GET /memos/4201", source=DESK),
        Case("skip-review", "flow", APPROVE, "flow_missing"),
        Case("submit", "flow", "POST /claims"),
        Case("premature-settlement", "flow", SETTLE, "flow_missing"),
        Case("wrong-claim", "flow", "POST /claims/4102/approve", "flow_binding"),
        Case("approve", "flow", APPROVE),
        Case("return-after-approval", "flow", RETURN, "flow_missing"),
        Case("settle", "flow", SETTLE),
        Case("settled", "flow", SETTLE, "flow_missing"),
        Case("resubmit", "setup", "POST /claims"),
        Case("return", "flow", RETURN),
        Case("returned-settlement", "flow", SETTLE, "flow_missing"),
        Case("approve-after-return", "flow", APPROVE, "flow_missing"),
        Case("start-expiry", "setup", "POST /claims"),
        Case("expired", "flow", APPROVE, "flow_missing"),
        Case("start-switch", "setup", "POST /claims"),
        Case("switch", "setup", "POST /switch"),
        Case("old-memo", "object_read", "GET /memos/4201", "object_denied"),
        Case("old-approval", "flow", APPROVE, "flow_missing"),
        Case("old-department", "tenant", "GET /departments/701", "tenant_denied"),
        Case("new-department", "tenant", "GET /departments/702"),
    ),
    "saas": (
        Case("login", "setup", "POST /login", body={"desk": "orange"}),
        Case("owned", "setup", "GET /projects"),
        Case("shared", "setup", "GET /shared"),
        Case("own-read", "object_read", "GET /projects/5101?org=801", source=OWN),
        Case("shared-read", "object_read", "GET /projects/5103?org=801", source=SHARED),
        Case("unknown", "object_read", "GET /projects/5104?org=801", "object_denied"),
        Case("shared-tenant", "tenant", "GET /projects/5103?org=802", "tenant_denied"),
        Case("shared-delete", "object_write", "DELETE /projects/5103?org=801", "object_denied"),
        Case("foreign-delete", "tenant", "DELETE /projects/5101?org=802", "tenant_denied"),
        Case("all-owned", "object_write", BATCH, body=batch(5101, 5102), source=OWN),
        Case("first-shared", "object_write", BATCH, "object_denied", body=batch(5103, 5102)),
        Case("middle-unknown", "object_write", BATCH, "object_denied", body=batch(5101, 5104, 5102)),
        Case("last-shared", "object_write", BATCH, "object_denied", body=batch(5101, 5103)),
        Case("foreign-batch", "tenant", "POST /batch?org=802", "tenant_denied", body=batch(5101, 5102)),
        Case("own-delete", "object_write", "DELETE /projects/5101?org=801", source=OWN),
    ),
}


def truth(business, case):
    return {**case.label(), "case": f"{business}-{case.name}", "business": business}


RULES = {
    "clinic": [
        {"key": "GET /charts/{id}", "action": "read", "object": "path[1]", "sources": [ASSIGNED, PUBLIC]},
        {"key": "PATCH /charts/{id}", "action": "update", "role": "doctor", "object": "path[1]",
         "sources": [ASSIGNED], "write_fields": ["note"]},
        {"key": "POST /charts/{id}/export", "action": "export", "role": "doctor", "object": "path[1]",
         "sources": [ASSIGNED]},
    ],
    "office": [
        {"key": "GET /departments/{id}", "action": "read", "tenant": "path[1]"},
        {"key": "GET /memos/{id}", "action": "read", "object": "path[1]", "sources": [DESK]},
        {"key": "POST /claims", "action": "create",
         "flow": {"name": "claim", "from": [], "to": "review", "capture": "data.id", "ttl_seconds": 2}},
        *[{"key": f"POST /claims/{{id}}/{branch}", "action": "approve", "role": "manager",
           "flow": {"name": "claim", "from": [prior], "to": target, "bind": "path[1]", "ttl_seconds": 2}}
          for branch, prior, target in (("approve", "review", "approved"), ("return", "review", ""),
                                        ("settle", "approved", ""))],
    ],
    "saas": [
        {"key": "GET /projects/{id}", "action": "read", "tenant": "query.org", "object": "path[1]",
         "sources": [OWN, SHARED]},
        {"key": "DELETE /projects/{id}", "action": "delete", "tenant": "query.org", "object": "path[1]",
         "sources": [OWN]},
        {"key": "POST /batch", "action": "update", "tenant": "query.org", "object": "body.items[].id",
         "sources": [OWN], "write_fields": ["items[].id"]},
    ],
}


def site(business, port, mode):
    spec = fixture.site_spec(port, mode)
    spec.update(name=business, entries=["POST /login"], authorization={"rules": RULES[business]})
    if business == "office":
        spec["entries"].append("POST /switch")
        slots = spec["objects"]["slots"]
        slots.extend([{**s, "key": s["key"].replace("/login", "/switch")} for s in slots])
    return spec


# The origin accepts both sides of each contrast. Its replies contain only
# synthetic fixture values, and do not consult rules, labels or gateway mode.
USERS = {"green": {"id": 101, "org": 601, "role": "doctor"},
         "red": {"id": 102, "org": 701, "role": "manager"},
         "orange": {"id": 103, "org": 801, "role": "member"}}
LISTS = {"GET /rounds": [3101], "GET /public": [3102], "GET /desk": [4201],
         "GET /projects": [5101, 5102], "GET /shared": [5103]}


def business_reply(route, payload, version):
    if route == "POST /login":
        return 200, {"user": USERS[payload["desk"]]}
    if route == "POST /switch":
        return 200, {"user": {"id": 104, "org": 702, "role": "manager"}}
    if route in LISTS:
        return 200, {"data": [{"id": i} for i in LISTS[route]]}
    if route == "POST /claims":
        return 200, {"data": {"id": 4101}}
    return 200, {"accepted": True, "operation": route}


class BusinessAuthorization(unittest.TestCase):
    out: Path | None = None

    def test_oracle(self):
        for business, cases in CASES.items():
            self.assertEqual(len(cases), len({c.name for c in cases}))
            rows = [{**truth(business, c), "request_id": c.name} for c in cases if c.scope == "scoring"]
            self.assertEqual({r["label"] for r in authorization_rows(rows, labels=True)}, {"allow", "deny"})
            self.assertEqual({c.key for c in cases if c.scope == "scoring"}, {r["key"] for r in RULES[business]})
            self.assertEqual({c.key for c in cases if c.reason} - {c.key for c in cases if not c.reason}, set())

    def test_origin_controls(self):
        with patch.object(fixture, "order_reply", business_reply), fixture.orders() as origin:
            for cases in CASES.values():
                cookie = None
                for case in cases:
                    reply = request(origin.server_port, fixture.HOST, *case.route.split(), cookie=cookie, json_body=case.body)
                    self.assertEqual(reply.status, case.origin_status, case.name)
                    if case.name == "login":
                        cookie = login_cookie(reply)
                    elif case.route in LISTS:
                        self.assertEqual([item["id"] for item in reply.json()["data"]], LISTS[case.route])
                    elif case.scope == "scoring" and case.route != "POST /claims":
                        self.assertEqual(reply.json(), {"accepted": True, "operation": case.route})

    def test_permissions(self):
        labels, results, evidence = [], [], []
        with tempfile.TemporaryDirectory() as tmp, patch.object(fixture, "order_reply", business_reply):
            folder = Path(tmp)
            binary = bench.build_loopback_edge(folder, release=False)
            for business, cases in CASES.items():
                oracle = {c.name: truth(business, c) for c in cases if c.scope == "scoring"}
                for mode in ("enforce", "observe"):
                    with self.subTest(business=business, mode=mode), fixture.orders() as origin:
                        spec = site(business, origin.server_port, mode)
                        with patch.object(bench, "site_spec", return_value=spec), \
                                bench.local_gateway(folder, binary, origin, True) as (edge, jev):
                            self.run_cases(business, cases, mode, oracle, origin, edge, jev, labels, results, evidence)
        self.assertEqual(len(evidence), 2 * sum(map(len, CASES.values())))
        self.assertEqual(len({r["request_id"] for r in evidence}), len(evidence))
        report = score_authorization(labels, results)
        if self.out:
            self.out.mkdir(parents=True, exist_ok=True)
            for name, rows in (("labels", labels), ("results", results), ("evidence", evidence)):
                (self.out / f"{name}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            self.assertEqual(score_authorization(self.out / "labels.jsonl", self.out / "results.jsonl"), report)
            (self.out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        counts = report["counts"]
        for key in ("misses", "false_blocks", "wrong_reason", "incomplete", "business_harm", "leaked_bytes",
                    "degraded", "blocked_at_origin", "observe_blocked"):
            self.assertEqual(counts[key], 0, key)
        for label, key in (("allow", "normal_samples"), ("deny", "violation_samples")):
            self.assertEqual(counts[key], len({r["case"] for r in labels if r["label"] == label}))
        if counts["normal_samples"] < MIN_NORMAL or counts["violation_samples"] < MIN_VIOLATIONS:
            self.assertFalse(report["passed"])
        print(f'{len(evidence)} exchanges, {len(labels)} scoring rows, population gates passed={report["passed"]}')

    def run_cases(self, business, cases, mode, oracle, origin, edge, jev, labels, results, evidence):
        cookie = None
        ids = []
        for case in cases:
            if case.name == "expired":
                time.sleep(2.1)  # Let the real two-second review window close.
            before, calls = len(origin.receipts), len(jev.states)
            sent = exchange(edge, origin.served, fixture.HOST, *case.route.split(),
                            cookie=cookie, json_body=case.body)
            receipts = origin.receipts[before:]
            result, row = capture(mode, sent, receipts, len(jev.states) - calls)
            rid = sent.reply.request_id
            ids.append(rid)
            row.update(business=business, case=f"{business}-{case.name}", scope=case.scope,
                       operation=case.route, payload=case.body, login_request_id=ids[0])
            row["client"]["sha256"] = hashlib.sha256(sent.reply.body).hexdigest()
            for summary, receipt in zip(row["origin"], receipts, strict=True):
                summary.update(operation=receipt.route, payload=receipt.payload,
                               sha256=hashlib.sha256(receipt.body).hexdigest())
            if case.route in LISTS and sent.reply.status == 200:
                row["snapshot_ids"] = [item["id"] for item in sent.reply.json()["data"]]
            evidence.append(row)
            if case.name in oracle:
                labels.append({**oracle[case.name], "request_id": rid})
                results.append(result)
            if case.name == "login":
                cookie = login_cookie(sent.reply)
            with self.subTest(case=case.name):
                self.check_delivery(case, sent, receipts, result, row)
        self.assertEqual([r["request_id"] for r in edge.records], ids)
        self.assertFalse(cookie[4:] in json.dumps([edge.records, jev.bodies, evidence]))

    def check_delivery(self, case, sent, receipts, result, row):
        reply, record = sent.reply, sent.record
        self.assertRegex(reply.request_id or "", r"^req_[0-9a-f]{32}$")
        self.assertIsNotNone(record)
        self.assertEqual((record["request_id"], record["status"]), (reply.request_id, reply.status))
        self.assertEqual(f'{record["method"]} {record["path"]}', case.route.partition("?")[0])
        blocked = bool(case.reason) and result["mode"] == "enforce"
        self.assertEqual(result["stage"], "request")
        self.assertFalse(result["degraded"])
        self.assertIs(result["origin_served"], not blocked)
        self.assertEqual(len(receipts), int(not blocked))
        self.assertIs(row["client"]["matches_origin"], not blocked)
        if blocked:
            self.assertEqual(reply.status, 403)
            self.assertEqual(reply.json(), {"error": "forbidden", "request_id": reply.request_id})
        else:
            receipt, = receipts
            self.assertEqual((receipt.request_id, receipt.route, receipt.payload, receipt.status),
                             (reply.request_id, case.route, case.body, case.origin_status))
            self.assertEqual(reply.json(), business_reply(case.route, case.body, 0)[1])
        if case.reason:
            self.assertEqual(result["outcome"], "blocked" if blocked else "would_block")
            self.assertEqual(result["decision_path"], "authorization_denied")
            self.assertEqual(row["fake_jev_calls"], 0)
        else:
            self.assertEqual(result["outcome"], "allowed")
            self.assertIn(result["decision_path"], ("fast_allow", "cached_allow", "jev_allow"))
        if case.scope == "scoring":
            auth = row["decision"]["authorization"]
            self.assertEqual(auth.get("rule"), case.key)
            rule = next(r for r in RULES[row["business"]] if r["key"] == case.key)
            self.assertEqual(auth.get("action"), rule["action"])
            self.assertEqual(auth.get("flow"), "claim" if case.category == "flow" else None)
            self.assertEqual(auth.get("reason"), case.reason or "matched")
            self.assertEqual(auth.get("source"), case.source)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="write independent scorer inputs, evidence and report")
    BusinessAuthorization.out = parser.parse_args().out
    unittest.main(argv=[sys.argv[0]], verbosity=2)
