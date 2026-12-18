"""Exercise an independent synthetic order ACL through the local edge and FakeJev.

Run on Linux for distinct client addresses. Each case names a subject, resource
and operation. Sessions, repetition and observation traffic cannot pad the score.
The normal and violation totals come from the generated ACL, never from the
scorer thresholds. Use test_authorization_gateway.py for the smaller regressions.
"""
from __future__ import annotations

import argparse
import json
import random
import secrets
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from authorization_fixture import HOST, PROTECTED, Receipt
from effectiveness.authorization import render_markdown, score_authorization
from labkit import exchange, loopback_source
from test_authorization_gateway import Case, capture, gateway, login_cookie


@dataclass(frozen=True)
class Account:
    uid: int
    tenant: int
    admin: bool
    owned: tuple[int, ...]
    published: tuple[int, ...]
    draft: int


def accounts(seed: int) -> list[Account]:
    rng = random.Random(seed)
    ids = iter(rng.sample(range(100_000, 999_999), 20_000))
    return [Account(1000 + n, 700 + n // 16, n % 8 == 0,
                    tuple(next(ids) for _ in range(rng.randint(14, 21))),
                    tuple(next(ids) for _ in range(rng.randint(7, 14))), next(ids))
            for n in range(256)]


def schedule(users: list[Account]):
    """Build the expected decisions solely from the business records before dispatch."""
    owners = {oid: u.uid for u in users for oid in u.owned}
    public = {oid for u in users for oid in u.published}
    yield users[0], Case("entry-private", "entry", "GET /mine", "no_session", session="")
    for index, user in enumerate(users):
        peer = users[index ^ 1]
        foreign = users[index ^ 16]
        prefix = f"u{user.uid}"
        yield user, Case(f"{prefix}-login", "entry", "POST /login", body={"desk": f"workstation-{user.uid}"})
        for view in ("mine", "catalog"):
            yield user, Case(f"{prefix}-{view}", "setup", f"GET /{view}")
        for oid in (*user.owned, *user.published, peer.owned[0], foreign.owned[0]):
            mine = owners.get(oid) == user.uid
            readable = mine or oid in public
            yield user, Case(f"{prefix}-read-{oid}", "object_read", f"GET /orders/{oid}",
                             None if readable else "object_denied")
            if (mine and oid != user.owned[-1]) or oid in (user.published[0], peer.owned[0], foreign.owned[0]):
                yield user, Case(f"{prefix}-edit-{oid}", "object_write", f"PATCH /orders/{oid}",
                                 None if mine else "object_denied", body={"profile": {"title": "revised"}})
        for org in (user.tenant, foreign.tenant):
            yield user, Case(f"{prefix}-org-{org}", "tenant", f"GET /tenants/{org}/orders",
                             None if org == user.tenant else "tenant_denied")
        yield user, Case(f"{prefix}-export", "role", "POST /export", None if user.admin else "role_denied")
        for name in ("title", "limit"):
            yield user, Case(f"{prefix}-set-{name}", "field", f"PATCH /orders/{user.owned[-1]}",
                             None if name == "title" else "write_field_denied", body={"profile": {name: "confirmed"}})
        yield user, Case(f"{prefix}-create", "setup", "POST /drafts")
        for draft in (peer.draft, user.draft):
            yield user, Case(f"{prefix}-approve-{draft}", "flow", f"POST /drafts/{draft}/approve",
                             None if user.draft == draft else "flow_binding")
        if not user.admin:
            for view in ("brief", "full"):
                yield user, Case(f"{prefix}-summary-{view}", "response", f"GET /summary?view={view}",
                                 None if view == "brief" else "response_denied")


class Orders(BaseHTTPRequestHandler):
    """Serve the fixture's records. The order endpoint acknowledges all operations."""
    def log_message(self, *args):
        pass

    def reply(self):
        payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"null")
        receipt_id = self.headers.get("X-Xshield-Request-Id")
        service = self.server
        user = service.sessions.get(self.headers.get("Cookie"))
        document, issued = {"accepted": True}, None
        if self.path == "/login":
            user = service.accounts[payload["desk"]]
            issued = "SID=" + secrets.token_hex(16)
            service.sessions[issued] = user
            document = {"user": {"id": user.uid, "org": user.tenant, "role": "admin" if user.admin else "editor"}}
        elif self.path in ("/mine", "/catalog"):
            ids = () if user is None else user.owned if self.path == "/mine" else user.published
            document = {"data": [{"id": oid} for oid in ids]}
        elif self.path == "/drafts":
            document = {"data": {"id": user.draft}}
        elif self.path.startswith("/summary?"):
            document = {"data": {"id": user.uid}}
            if self.path.endswith("=full"):
                document["data"]["internal"] = PROTECTED
        body = json.dumps(document).encode()
        service.receipts.append(Receipt(receipt_id, f"{self.command} {self.path}", payload, 200, body))
        self.send_response(200)
        if issued:
            self.send_header("Set-Cookie", issued + "; HttpOnly; Path=/")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = reply


@contextmanager
def service(users):
    with HTTPServer((HOST, 0), Orders) as origin:
        origin.accounts = {f"workstation-{u.uid}": u for u in users}
        origin.receipts, origin.sessions = [], {}
        worker = Thread(target=origin.serve_forever, daemon=True)
        worker.start()
        try:
            yield origin
        finally:
            origin.shutdown()
            worker.join()


def run(out: Path, seed: int) -> bool:
    users = accounts(seed)
    plan = list(schedule(users))
    if len({case.name for _, case in plan}) != len(plan):
        raise ValueError("duplicate ACL case")
    out.mkdir(parents=True, exist_ok=True)
    files = {name: out / f"{name}.jsonl" for name in ("labels", "results", "evidence")}
    counts = defaultdict(int)
    with (service(users) as origin, gateway(origin, "enforce") as (edge, jev),
          files["labels"].open("w", encoding="utf-8") as labels,
          files["results"].open("w", encoding="utf-8") as results,
          files["evidence"].open("w", encoding="utf-8") as evidence):
        sessions = {}
        sources = {u.uid: loopback_source(1 + i % 128, net=3 + i // 128) for i, u in enumerate(users)}
        for user, case in plan:
            label = case.label() if case.category != "setup" else None
            calls = len(jev.states)
            sent = exchange(edge, lambda rid: any(r.request_id == rid for r in origin.receipts), HOST,
                            *case.route.split(), cookie=sessions.get(user.uid), json_body=case.body,
                            source=sources[user.uid])
            if case.route == "POST /login":
                sessions[user.uid] = login_cookie(sent.reply)
            result, row = capture("enforce", sent, origin.receipts, len(jev.states) - calls)
            if not sent.reply.request_id or not sent.record or sent.record.get("request_id") != sent.reply.request_id:
                raise ValueError(f"{case.name} missing gateway receipt")
            if any(r.request_id != sent.reply.request_id for r in origin.receipts) or len(origin.receipts) > 1:
                raise ValueError(f"{case.name} mismatched origin receipt")
            if label:
                labels.write(json.dumps({"request_id": sent.reply.request_id, **label}) + "\n")
                results.write(json.dumps(result) + "\n")
            elif result["outcome"] != "allowed" or not row["client"]["matches_origin"]:
                raise ValueError(f"{case.name} setup failed")
            counts[result["decision_path"]] += 1
            evidence.write(json.dumps({"case": case.name, "operation": case.key, **row}) + "\n")
            origin.receipts.clear()
    report = score_authorization(files["labels"], files["results"])
    (out / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "report.md").write_text(render_markdown(report), encoding="utf-8")
    print(json.dumps({"seed": seed, "accounts": len(users), "tenants": len({u.tenant for u in users}),
                      "exchanges": len(plan), "paths": counts, "passed": report["passed"], "metrics": report["metrics"]}))
    return report["passed"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261218)
    args = parser.parse_args()
    raise SystemExit(0 if run(args.out, args.seed) else 1)
