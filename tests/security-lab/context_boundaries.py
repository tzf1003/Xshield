"""Real local gateway checks at the atomic order boundary, with existing rules.

Only the synthetic source receives the role and offer documents. Expectations
are joined by request ID after the edge and the ONNX service have drained.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path

import authorization_fixture as auth
from business_ai_lab import merge_analysis, object_ref
import context_bench as bench
from context_campaign import drain
from context_lifecycle import HOST, SUBMIT, Origin, group, lines, server, service
import labkit

FORM = "/orders/form/update"
SIZES = (1, 8, 16, 26, 27, 32)
IDS = list(range(8001, 8034))
CHOICE = bench.OPTIONS[0]["value"]
# The first rows and the user's session are deliberately identical. A refusal
# may depend exclusively on the final row after the trace's display limit.
PLANS = {
    **{f"rows-{size}": ("allow", size) for size in SIZES},
    "last-denied": ("origin_deny", 32),
    "last-revoked": ("revoked", 32),
    "past-bound": ("incomplete", 33),
    "form-32": ("allow", 32),
    "unlisted-prefetch": ("unknown_action", 1),
    "ambiguous-list": ("incomplete", 1),
    "reloaded": ("allow", 1),
    "role-denied": ("role_denied", 1),
}


class Orders(Origin):
    def login(self):
        return bench.encode({"user": auth.USERS[self.server.user]})

    def orders(self):
        return bench.encode({"orders": self.server.orders})

    def accepts(self, data):
        return self.path in (SUBMIT, FORM) and data == self.server.submission


def listing(last="yes"):
    return [{"orderId": identifier, "options": [
        dict(bench.OPTIONS[0], right=last if identifier == IDS[31] else "yes")]}
        for identifier in IDS]


def exercise(edge, origin):
    clients = []
    sid = login = source = None

    def send(name, path, data=b"", prefetch=False, identifiers=()):
        nonlocal sid, login, source
        headers = {"Content-Type": "application/json"} if data else {}
        if prefetch:
            headers["Sec-Purpose"] = "prefetch"
        reply = labkit.request(edge, HOST, "GET" if path == "/orders" else "POST",
                               path, cookie=sid, body=data, headers=headers)
        if path == "/login":
            sid = next(v.split(";")[0] for k, v in reply.headers
                       if k.lower() == "set-cookie" and v.startswith("SID="))
            login = reply.request_id
        elif path == "/orders" and reply.status == 200:
            source = reply.request_id
        clients.append(dict(name=name, request_id=reply.request_id, status=reply.status,
                            login=login, source=source, body_sha256=sha256(data).hexdigest(),
                            reply_sha256=sha256(reply.body).hexdigest(), route=path,
                            references=[object_ref(login, i, "order") for i in identifiers]))

    send("login", "/login")
    send("available", "/orders")
    for name, (_, size) in PLANS.items():
        if name in ("last-denied", "last-revoked", "past-bound", "reloaded", "role-denied"):
            if name == "role-denied":
                origin.user = "gold"
                sid = source = None
                send("new-login", "/login")
            origin.orders = listing({"last-denied": "no", "last-revoked": "withdrawn"}.get(name, "yes"))
            send(name + "-list", "/orders")
        if name == "unlisted-prefetch":
            origin.orders = [{"orderId": IDS[0], "options": [bench.OPTIONS[1]]}]
            send("prefetch", "/orders", prefetch=True)
        if name == "ambiguous-list":
            # First prime a valid grant so this also exercises invalidation.
            origin.orders = listing()
            send("before-gap", "/orders")
            origin.orders.append(origin.orders[0])
            send("duplicate-rows", "/orders")
        identifiers = IDS[:size]
        body = dict(orderIds=identifiers, option=CHOICE)
        path = SUBMIT
        if name == "form-32":
            path = FORM
            body["fields"] = {"delivery_date": True, "carrier": True}
        origin.submission = bench.encode(body)
        send(name, path, origin.submission, identifiers=identifiers)
    return clients


def evaluate(folder, mode):
    log = group(lines(folder / "gateway.jsonl"))
    audits = group(lines(folder / "audit-0.jsonl"))
    origins = group(json.loads((folder / "origin.json").read_bytes()))
    clients = json.loads((folder / "client.json").read_bytes())
    rows = []
    for row in clients:
        name, rid = row["name"], row["request_id"]
        expected, size = PLANS.get(name, ("allow", 0))
        receipt = origins[rid]
        primary, = [e for e in log[rid] if "decision_path" in e]
        ai, merged = merge_analysis(primary["trace"]["business_ai"],
                                    [e["business_ai"] for e in log[rid] if "business_ai" in e])
        authz = primary["trace"].get("authorization") or {}
        code = authz.get("reason")
        outcome = "allowed" if expected == "allow" else "blocked" if mode == "enforce" else "would_block"
        stop = outcome == "blocked"
        delivery = (not receipt and row["status"] == 403 if stop else
                    len(receipt) == 1 and row["status"] == 200 and all(
                        row[k] == receipt[0][k] for k in ("body_sha256", "reply_sha256", "login")))
        checks = dict(delivery=delivery, merged=merged, outcome=primary["outcome"] == outcome,
                      transport=primary["status"] == row["status"])
        calls = audits.get(rid, [])
        done = [m for m in calls if m["completed"]]
        output = done[0]["output"] if done else {}
        targets = output.get("targets", [])
        if size and expected not in ("incomplete", "role_denied"):
            checks["one_model_call"] = (len(calls) == len(done) == ai["attempts"] == 1
                                        and done[0]["model_sha256"] == bench.FP32
                                        and bool(done[0]["feed_sha256"]))
            expected_codes = ["origin_allow"] * (size - 1) + [
                "origin_allow" if expected == "allow" else expected]
            checks["reasons"] = [r["reason"] for r in targets] == expected_codes
            checks["references"] = ([r["object"] for r in targets] == row["references"]
                                    and all(r["source"] == row["source"] for r in targets))
            seen = ai.get("targets", [])
            checks["trace"] = (len(seen) + ai.get("targets_omitted", 0) == size
                               and [t["object"] for t in seen] == row["references"][:len(seen)]
                               and all(t["source"] == row["source"] for t in seen))
            if name.startswith("rows-"):
                checks["rule"] = bool(authz) and authz.get("action") == "update"
            if expected == "allow":
                checks["action"] = output.get("action") == "edit"
        elif expected == "role_denied":
            checks["rule"] = code == "role_denied"
            checks["asynchronous_only"] = (ai.get("mode") == "async" and len(calls) == len(done) == 1
                and done[0]["analysis_only"] and done[0]["attack"] == "UNKNOWN"
                and done[0]["model_sha256"] == bench.FP32 and bool(done[0]["feed_sha256"])
                and output.get("decision") == "ALLOW" and len(targets) == 1
                and targets[0]["object"] == row["references"][0]
                and targets[0]["source"] == row["source"])
        elif expected == "incomplete":
            checks["no_assumed_permission"] = not done and ai.get("model") != "allow"
        rows.append(dict(**row, outcome=primary["outcome"], expected=expected, analysis=ai,
                         origin_count=len(receipt), calls=len(calls), rule=authz, predictions=output,
                         checks=checks, passed=all(checks.values())))
    ids = {r["request_id"] for r in rows}
    matched = len(ids) == len(rows) and set(log) == ids and set(audits) <= ids and set(origins) <= ids
    return dict(matched=matched, rows=rows, passed=matched and all(r["passed"] for r in rows))


def run(args, mode):
    folder = args.out / mode
    folder.mkdir()
    with ExitStack() as stack:
        origin = stack.enter_context(server(Orders, logins={}, user="blue", orders=listing()))
        edge, model = labkit.free_port(), labkit.free_port()
        while edge == model:
            model = labkit.free_port()
        env, command, model_env = bench.configuration(args, folder, edge, origin.server_port, model)
        site_path = folder / "sites.json"
        site, = json.loads(site_path.read_bytes())
        site["mode"] = mode
        site["objects"] = auth.site_spec(origin.server_port, mode)["objects"]
        site["authorization"] = {"rules": [{"key": "POST " + SUBMIT, "action": "update", "role": "editor"}]}
        bench.save(site_path, [site])
        command.remove("--compact")
        stack.enter_context(service(command, model_env, "provider", model, folder / "metadata.json"))
        path = folder / "gateway.jsonl"
        log = stack.enter_context(path.open("xb"))
        gateway = stack.enter_context(service([str(args.edge)], env, "edge", edge, None, log))
        clients = exercise(edge, origin)
        bench.save(folder / "client.json", clients)
        bench.save(folder / "drain.json", drain(path, {c["request_id"] for c in clients}, gateway))
    bench.save(folder / "origin.json", origin.events)
    result = evaluate(folder, mode)
    bench.save(folder / "summary.json", result)
    print(mode, "failed", {r["name"]: [k for k, v in r["checks"].items() if not v]
                           for r in result["rows"] if not r["passed"]}, flush=True)
    return result["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("edge", "research", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.set_defaults(workers=1, baseline=False)
    args = parser.parse_args()
    bench.isolated()
    os.umask(0o077)
    if args.out.resolve().is_relative_to(args.research.resolve()):
        parser.error("write receipts to a separate directory")
    args.out.mkdir(parents=True, exist_ok=False)
    bench.save(args.out / "manifest.json", dict(edge=bench.sha(args.edge), provider=bench.sha(bench.PROVIDER),
                                               driver=bench.sha(Path(__file__)), expected=PLANS))
    results = [run(args, mode) for mode in ("observe", "enforce")]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
