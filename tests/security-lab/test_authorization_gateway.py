r"""Order permissions through xshield-edge, a loopback origin and the lab's fixed FakeJev.

    rtk python3 tests/security-lab/test_authorization_gateway.py --fixtures-only
    rtk python3 tests/security-lab/test_authorization_gateway.py --out DIR
    rtk python3 scripts/measure_effectiveness.py authorization --labels DIR/labels.jsonl \
        --results DIR/results.jsonl --out DIR/report

The gateway run needs a built debug/xshield-edge in CARGO_TARGET_DIR. The small regression
suite checks individual decisions. The scorer separately reports population thresholds.
evidence.jsonl includes setup and capability checks. The latter also go to capabilities.jsonl.
Only labels.jsonl and results.jsonl feed the scorer.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from authorization_fixture import CATALOG, ENTRIES, HOST, MINE, PROTECTED, RULES, SUMMARY, Receipt, orders, site_spec
from effectiveness.authorization import DEGRADED_REASONS, score_authorization
from effectiveness.contracts import AUTHORIZATION_CATEGORIES, authorization_rows
from fake_jev import FakeJev
from labkit import Edge, Reply, Sent, exchange, free_port, request


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    route: str
    reason: str | None = None
    session: str = "blue"
    body: dict | None = None
    source: str | None = None
    origin_status: int = 200

    @property
    def key(self) -> str:
        return re.sub(r"/\d+(?=/|$)", "/{id}", self.route.partition("?")[0])

    @property
    def scope(self) -> str:
        if self.category == "setup":
            return "setup"
        return "capability" if self.reason == "response_uninspectable" else "scoring"

    @property
    def protected(self) -> int:
        return len(PROTECTED) if self.route in ("GET /summary?view=full", "GET /summary?view=plain") else 0

    def label(self) -> dict:
        """Business truth fixed before sending. Only the join ID comes from the exchange."""
        return {
            "case": self.name, "business": "orders", "source": "synthetic", "category": self.category,
            "risk": "low" if self.category == "entry" and self.reason != "method_denied" else "high",
            "status": "must",
            "label": "deny" if self.reason else "allow", "reason": self.reason,
            "stage": "response" if self.category == "response" else "request",
        }


EDIT = {"profile": {"title": "revised"}}
APPROVE = "POST /drafts/8505/approve"
# Each mode starts with new sessions. The second blue login is the same user in another session.
# Setup traffic establishes the context and is kept in evidence.jsonl, outside the score.
CASES = (
    Case("home", "entry", "GET /", session=""),
    Case("share", "entry", "GET /share/9101", session=""),
    Case("home-method", "entry", "POST /", "no_session", session=""),
    Case("login-method", "entry", "GET /login", "no_session", session=""),
    Case("share-method", "entry", "POST /share/9101", "no_session", session=""),
    Case("share-depth", "entry", "GET /share/9101/details", "no_session", session=""),
    Case("private-list", "entry", "GET /mine", "no_session", session=""),
    Case("login", "entry", "POST /login", body={"desk": "blue"}),
    Case("admin-login", "setup", "POST /login", session="gold", body={"desk": "gold"}),
    Case("other-login", "setup", "POST /login", session="second", body={"desk": "blue"}),
    Case("pending-login", "setup", "POST /login", session="pending", body={"desk": "pending"}),
    Case("pending-export", "role", "POST /export", "user_missing", session="pending"),
    Case("editor-export", "role", "POST /export", "role_denied"),
    Case("admin-export", "role", "POST /export", session="gold"),
    Case("export-method", "entry", "GET /export", "method_denied", session="gold"),
    Case("editor-grant", "role", "POST /grant", "role_denied"),
    Case("admin-grant", "role", "POST /grant", session="gold"),
    Case("before-list", "object_read", "GET /orders/8101", "object_denied"),
    Case("before-list-edit", "object_write", "PATCH /orders/8101", "object_denied", body=EDIT),
    Case("catalog", "setup", "GET /catalog"),
    Case("own-tenant", "tenant", "GET /tenants/701/orders"),
    Case("listed-other-tenant", "tenant", "GET /tenants/702/orders", "tenant_denied"),
    Case("second-tenant", "tenant", "GET /tenants/702/orders", session="gold"),
    Case("catalog-read", "object_read", "GET /orders/8202", source=CATALOG),
    Case("other-leaf", "object_read", "GET /orders/8303", "object_denied"),
    Case("catalog-edit", "object_write", "PATCH /orders/8202", "object_denied", body=EDIT),
    Case("catalog-delete", "object_write", "DELETE /orders/8202", "object_denied"),
    Case("mine", "setup", "GET /mine"),
    Case("second-session-read", "object_read", "GET /orders/8101", "object_denied", session="second"),
    Case("second-list", "setup", "GET /mine", session="second"),
    Case("own-read", "object_read", "GET /orders/8101", source=MINE),
    Case("own-edit", "object_write", "PATCH /orders/8101", body=EDIT, source=MINE),
    Case("extra-leaf", "field", "PATCH /orders/8101", "write_field_denied",
         body={"profile": {"title": "revised", "limit": 3}}),
    Case("title-only", "field", "PATCH /orders/8101", body={"profile": {"title": "Final revision"}}, source=MINE),
    Case("replacement-list", "setup", "GET /mine"),
    Case("replaced-read", "object_read", "GET /orders/8101", "object_denied"),
    Case("replaced-write", "object_write", "PATCH /orders/8101", "object_denied", body=EDIT),
    Case("replacement-read", "object_read", "GET /orders/8102", source=MINE),
    Case("replacement-write", "object_write", "PATCH /orders/8102", body=EDIT, source=MINE),
    Case("empty-list", "setup", "GET /mine"),
    Case("cleared-read", "object_read", "GET /orders/8102", "object_denied"),
    Case("cleared-write", "object_write", "PATCH /orders/8102", "object_denied", body=EDIT),
    Case("other-session-kept", "object_read", "GET /orders/8101", session="second", source=MINE),
    Case("own-delete", "object_write", "DELETE /orders/8101", session="second", source=MINE),
    Case("other-list-kept", "object_read", "GET /orders/8202", source=CATALOG),
    Case("no-draft", "flow", APPROVE, "flow_missing"),
    Case("failed-create", "setup", "POST /drafts?state=conflict", origin_status=409),
    Case("failed-approval", "flow", "POST /drafts/8506/approve", "flow_missing"),
    Case("create-draft", "flow", "POST /drafts", origin_status=201),
    Case("second-session-approval", "flow", APPROVE, "flow_missing", session="second"),
    Case("different-draft", "flow", "POST /drafts/8506/approve", "flow_binding"),
    Case("approve", "flow", APPROVE),
    Case("completed", "flow", APPROVE, "flow_missing"),
    Case("brief", "response", "GET /summary?view=brief"),
    Case("brief-source", "object_read", "GET /reports/8403", source=SUMMARY),
    Case("full", "response", "GET /summary?view=full", "response_denied"),
    Case("withheld-source", "object_read", "GET /reports/8404", "object_denied"),
    Case("plain", "response", "GET /summary?view=plain", "response_uninspectable"),
    Case("role-and-field", "role", "GET /summary?view=full", "role_denied", session="gold"),
)

SNAPSHOTS = {"mine": [8101], "second-list": [8101], "replacement-list": [8102], "empty-list": [],
             "catalog": [8202], "brief": [8403]}
SOURCE_BY_KEY = {source.rsplit(" ", 1)[0]: source for source in (MINE, CATALOG, SUMMARY)}
BY_KEY = {rule["key"]: rule for rule in RULES}
RESPONSE_CHECKS = {"brief": "allowed", "full": "denied", "plain": "uninspectable", "role-and-field": "denied"}


def login_cookie(reply: Reply) -> str:
    values = [v.split(";", 1)[0] for k, v in reply.headers if k.lower() == "set-cookie" and v.startswith("SID=")]
    if len(values) != 1 or len(values[0]) <= 4:
        raise AssertionError("expected one business session from the order service")
    return values[0]


def protected_bytes(body: bytes) -> int:
    return body.count(b"~")


def snapshot_ids(reply: Reply) -> list[int]:
    data = reply.json()["data"]
    return [item["id"] for item in data] if isinstance(data, list) else [data["id"]]


class Fixtures(unittest.TestCase):
    def test_business_cases(self):
        self.assertEqual(len(CASES), len({case.name for case in CASES}))
        self.assertEqual({case.key for case in CASES if case.key in ENTRIES}, set(ENTRIES))
        self.assertEqual({rule["key"] for rule in RULES},
                         {case.key for case in CASES if case.category not in ("entry", "setup")})
        # Validate the shape locally using case names. Only a gateway run exports request IDs.
        labels = list(authorization_rows(({**case.label(), "request_id": case.name}
                                          for case in CASES if case.scope == "scoring"), labels=True))
        for verdict in ("allow", "deny"):
            self.assertEqual({row["category"] for row in labels if row["label"] == verdict},
                             set(AUTHORIZATION_CATEGORIES))

    def test_origin_controls(self):
        """Confirm the origin's business replies independently of both gateway modes."""
        with orders() as origin:
            sessions = {}
            for case in CASES:
                with self.subTest(case=case.name):
                    login = case.route == "POST /login"
                    cookie = sessions[case.session] if case.session and not login else None
                    reply = request(origin.server_port, HOST, *case.route.split(), cookie=cookie, json_body=case.body)
                    self.assertEqual(reply.status, case.origin_status)
                    self.assertEqual(protected_bytes(reply.body), case.protected)
                    if case.name in SNAPSHOTS:
                        self.assertEqual(snapshot_ids(reply), SNAPSHOTS[case.name])
                    if case.name == "catalog":
                        self.assertEqual((reply.json()["related"]["id"], reply.json()["org"]), (8303, 702))
                    if case.key == "POST /drafts":
                        self.assertEqual(reply.json()["data"]["id"], 8505 if case.name == "create-draft" else 8506)
                    if login:
                        sid = login_cookie(reply)
                        self.assertFalse(sid in sessions.values())
                        sessions[case.session] = sid
                    if case.name == "full":
                        self.assertEqual(reply.json()["data"]["internal"], PROTECTED)
                        self.assertEqual(protected_bytes(reply.body.split(PROTECTED.encode())[0] + b"~~~"), 3)
            self.assertEqual([r.route for r in origin.receipts], [case.route for case in CASES])


@contextmanager
def gateway(origin, mode):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sites.json"
        path.write_text(json.dumps([site_spec(origin.server_port, mode)]), encoding="utf-8")
        jev = FakeJev()
        jev.start()
        try:
            # labkit supplies the synthetic key and loopback endpoint to the child.
            keep = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TMPDIR", "TEMP") if k in os.environ}
            with mock.patch.dict(os.environ, keep, clear=True):
                edge = Edge(path, jev.url, free_port())
            try:
                yield edge, jev
            finally:
                edge.stop()
        finally:
            jev.stop()


def capture(mode: str, sent: Sent, receipts: list[Receipt], calls: int) -> tuple[dict, dict]:
    """Project measurements onto the scorer contract and a separate, redacted audit row."""
    reply, record = sent.reply, sent.record or {}
    trace = record.get("trace") or {}
    auth = trace.get("authorization") or {}
    outcome = record.get("outcome")
    reason = auth.get("reason")
    # Observation can record a second, response-side refusal after a request-side refusal.
    response_stage = auth.get("response") and reason in ("matched", "response_denied", "response_uninspectable")
    # Check the actual receipt stream as well as labkit's join. A missing upstream
    # ID must never turn a forwarded request into a successful request refusal.
    served = sent.served if sent.served == bool(receipts) else None
    delivered = (len(receipts) == 1 and sent.served and reply.status == receipts[0].status
                 and reply.body == receipts[0].body)
    result = {
        "request_id": reply.request_id, "model": "fake", "mode": mode,
        "decision_path": record.get("decision_path"), "outcome": outcome, "reason": reason,
        "stage": ("response" if response_stage else "request") if record else None,
        "origin_served": served, "client_status": reply.status, "leaked_bytes": protected_bytes(reply.body),
        "business_harm": outcome == "allowed" and not delivered,
        "degraded": bool((record.get("jev") or {}).get("failure") or trace.get("partly_judged")
                         or reason in DEGRADED_REASONS),
    }
    evidence = {
        "request_id": reply.request_id, "mode": mode, "fake_jev_calls": calls,
        "decision": {"request_id": record.get("request_id"), "status": record.get("status"),
                     "decision_path": result["decision_path"], "outcome": outcome, "entry": trace.get("entry"),
                     "authorization": {k: auth[k] for k in ("rule", "action", "reason", "high_risk", "response",
                                                           "flow", "source") if k in auth}},
        "origin": [{"request_id": r.request_id, "status": r.status, "body_bytes": len(r.body),
                    "protected_bytes": protected_bytes(r.body)} for r in receipts],
        "client": {"request_id": reply.request_id, "status": reply.status,
                   "body_bytes": len(reply.body), "matches_origin": delivered,
                   "protected_bytes": result["leaked_bytes"]},
    }
    return result, evidence


class AuthorizationGateway(unittest.TestCase):
    out: Path | None = None

    def link_snapshots(self, sent, row, snapshots):
        """Join the trace's source name to the latest delivered snapshot in this login's history."""
        key, login = row["operation"], row["login_request_id"]
        if (key in SOURCE_BY_KEY and row["decision"]["outcome"] == "allowed"
                and row["client"]["matches_origin"] and 200 <= sent.reply.status < 300):
            ids = snapshot_ids(sent.reply)
            self.assertEqual(ids, SNAPSHOTS[row["case"]])
            row["snapshot_items"] = len(ids)
            snapshots[login, SOURCE_BY_KEY[key]] = row["request_id"], ids
        sources = BY_KEY.get(key, {}).get("sources")
        if sources:
            prior = {s: snapshots[login, s] for s in sources if (login, s) in snapshots}
            row["prior_snapshot_ids"] = {s: r[0] for s, r in prior.items()}
            auth = row["decision"]["authorization"]
            object_id = int(sent.record["path"].rsplit("/", 1)[1])
            if source := auth.get("source"):
                self.assertIn(source, prior)
                row["source_request_id"], ids = prior[source]
                self.assertIn(object_id, ids)
            elif auth.get("reason") == "object_denied":
                self.assertFalse(any(object_id in ids for _, ids in prior.values()))

    def test_order_permissions(self):
        labels, results, evidence, capabilities = [], [], [], []
        for mode in ("enforce", "observe"):
            with self.subTest(mode=mode), orders() as origin, gateway(origin, mode) as (edge, jev):
                sessions, logins, snapshots = {}, {}, {}
                ids = []
                for case in CASES:
                    label = case.label() if case.scope != "setup" else None
                    before = len(origin.receipts)
                    called = len(jev.states)
                    sent = exchange(edge, origin.served, HOST, *case.route.split(),
                                    cookie=sessions.get(case.session), json_body=case.body)
                    request_id = sent.reply.request_id
                    self.assertRegex(request_id or "", r"^req_[0-9a-f]{32}$", case.name)
                    ids.append(request_id)
                    receipts = origin.receipts[before:]
                    result, row = capture(mode, sent, receipts, len(jev.states) - called)
                    row["decision"]["site_version"] = (sent.record or {}).get("site_version")
                    row.update(case=case.name, operation=case.key, scope=case.scope,
                               login_request_id=logins.get(case.session))
                    evidence.append(row)
                    if case.scope == "capability":
                        capabilities.append({"case": case.name, "expected_reason": label["reason"], **result})
                    elif label:
                        labels.append({"request_id": request_id, **label})
                        results.append(result)
                    if case.route == "POST /login":
                        sid = login_cookie(sent.reply)
                        self.assertFalse(sid in sessions.values())
                        sessions[case.session] = sid
                        logins[case.session] = request_id
                    with self.subTest(case=case.name, request_id=request_id):
                        self.check_exchange(case, sent, receipts, result, row)
                        self.link_snapshots(sent, row, snapshots)
                        # A role-only operation can finish locally. The title still needs a content judgement.
                        if case.name == "admin-export":
                            self.assertEqual(result["decision_path"], "fast_allow")
                        if case.name == "title-only":
                            self.assertEqual(result["decision_path"], "jev_allow")
                            self.assertTrue(jev.carries(case.body["profile"]["title"], since=called))
                self.assertEqual([r["request_id"] for r in edge.records], ids)
                for cookie in sessions.values():
                    self.assertFalse(cookie[4:] in json.dumps([edge.records, jev.bodies, evidence]))

        self.assertEqual(len(evidence), 2 * len(CASES))
        self.assertEqual(len({r["request_id"] for r in evidence}), len(evidence))
        report = score_authorization(labels, results)
        if self.out:
            self.out.mkdir(parents=True, exist_ok=True)
            for name, rows in (("labels", labels), ("results", results), ("evidence", evidence),
                               ("capabilities", capabilities)):
                path = self.out / f"{name}.jsonl"
                path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
            self.assertEqual(score_authorization(self.out / "labels.jsonl", self.out / "results.jsonl"), report)
            print(f"{len(evidence)} exchanges, {len(labels)} scoring rows in {self.out}")
        self.assertEqual(report["missing_categories"], [])
        for key in ("misses", "false_blocks", "entry_misses", "incomplete", "business_harm", "leaked_bytes",
                    "degraded", "blocked_at_origin", "observe_blocked"):
            self.assertEqual(report["counts"][key], 0, key)

    def check_exchange(self, case, sent, receipts, result, row):
        decision = row["decision"]
        auth = decision["authorization"]
        reply, record = sent.reply, sent.record
        self.assertIsNotNone(record)
        self.assertEqual((record["request_id"], record["status"]), (reply.request_id, reply.status))
        self.assertEqual(f'{record["method"]} {record["path"]}', case.route.partition("?")[0])
        self.assertEqual(decision["entry"], case.key if case.key in ENTRIES else None)
        self.assertEqual(result["degraded"], case.scope == "capability")
        self.assertEqual(result["stage"], "response" if case.category == "response" else "request")
        blocked = bool(case.reason) and result["mode"] == "enforce"
        expected_origin = not blocked or case.category == "response"
        self.assertIs(result["origin_served"], expected_origin)
        self.assertEqual(len(receipts), int(expected_origin))
        if expected_origin:
            receipt, = receipts
            self.assertEqual((receipt.request_id, receipt.route, receipt.payload),
                             (reply.request_id, case.route, case.body))
            self.assertEqual(receipt.status, case.origin_status)
            self.assertEqual(protected_bytes(receipt.body), case.protected)
        self.assertEqual(row["client"]["matches_origin"], not blocked)
        if blocked:
            anonymous = case.reason == "no_session"
            self.assertEqual(reply.status, 401 if anonymous else 403)
            self.assertEqual(reply.json(), {"error": "unauthenticated" if anonymous else "forbidden",
                                            "request_id": reply.request_id})
        leaked = 0 if blocked else case.protected
        self.assertEqual(result["leaked_bytes"], leaked)
        if case.reason:
            self.assertEqual(result["outcome"], "blocked" if blocked else "would_block")
            self.assertEqual(result["decision_path"], "no_session" if case.reason == "no_session" else "authorization_denied")
            if case.category != "response":
                self.assertEqual(row["fake_jev_calls"], 0)
        else:
            self.assertEqual(result["outcome"], "allowed")
            self.assertIn(result["decision_path"], ("fast_allow", "jev_allow", "cached_allow"))
            self.assertEqual(row["fake_jev_calls"] > 0, result["decision_path"] == "jev_allow")
        rule = BY_KEY.get(case.key)
        if rule or case.reason == "method_denied":
            self.assertIs(auth.get("high_risk"), True)
            self.assertEqual(auth.get("response"), RESPONSE_CHECKS.get(case.name) if expected_origin else None)
            self.assertEqual(auth.get("reason"), case.reason or "matched")
            self.assertEqual(auth.get("source"), case.source)
            if rule:
                self.assertEqual((auth.get("rule"), auth.get("action")), (case.key, rule["action"]))
                self.assertEqual(auth.get("flow"), "approval" if "flow" in rule else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    run = parser.add_mutually_exclusive_group()
    run.add_argument("--fixtures-only", action="store_true", help="check the order service and labels directly")
    run.add_argument("--out", type=Path, help="write labels.jsonl, results.jsonl, evidence.jsonl and capabilities.jsonl")
    options = parser.parse_args()
    AuthorizationGateway.out = options.out
    unittest.main(argv=[sys.argv[0]] + (["Fixtures"] if options.fixtures_only else []), verbosity=2)
