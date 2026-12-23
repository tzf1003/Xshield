"""Loopback lifecycle and failure checks for the local business model.

Both inference services load the same pinned weights. The second has no lab
safety guard. A local relay can delay or withhold a genuine reply to test the
edge's failure paths. Neither service sees the expected results.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
from threading import Event, Thread
import time

from business_ai_lab import merge_analysis
import context_bench as bench
from context_campaign import drain
import labkit

HOST = bench.HOST
SUBMIT = bench.APPLY.decode()
HEADER = "X-Xshield-Request-Id"


class Reply(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, data, status=200, issue=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if issue:
            self.send_header("Set-Cookie", issue + "; HttpOnly; Path=/")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            # The timeout scenario deliberately abandons an unreturned reply.
            pass


class Origin(Reply):
    def login(self):
        return bench.READY

    def orders(self):
        return bench.encode({"orders": [{"orderId": 8101, "options": [
            dict(option, right=self.server.right) for option in bench.OPTIONS]}]})

    def accepts(self, data):
        return self.path == SUBMIT and data in bench.CHOICES

    def serve(self):
        state = self.server
        rid = self.headers[HEADER]
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        session = self.headers.get("Cookie")
        issued = None
        if self.path == "/login" and self.command == "POST" and not data:
            issued = "SID=" + secrets.token_hex(18)
            state.logins[issued] = rid
            response = self.login()
        elif session in state.logins and self.path == "/orders" and self.command == "GET":
            response = self.orders()
        elif session in state.logins and self.command == "POST" and self.accepts(data):
            response = bench.SAVED
        else:
            self.send(b"{}", 400)
            return
        state.events.append(dict(request_id=rid, method=self.command, route=self.path,
                                 login=state.logins.get(issued or session), body_sha256=sha256(data).hexdigest(),
                                 reply_sha256=sha256(response).hexdigest(), status=200))
        self.send(response, issue=issued)

    do_GET = do_POST = serve


class Relay(Reply):
    def do_POST(self):
        state = self.server
        if self.path != "/judge":
            self.send(b"{}", 404)
            return
        rid = self.headers[HEADER]
        original = self.rfile.read(int(self.headers["Content-Length"]))
        mode = state.mode if json.loads(original)["local_context"]["input"] else "pass"
        state.events.append(dict(request_id=rid, condition=mode))
        if mode == "unavailable":
            self.send(b"{}", 503)
            return
        dest = state.no_guard if mode == "no_guard" else state.model
        backend = HTTPConnection(HOST, dest, timeout=3)
        try:
            backend.request("POST", "/judge", body=original, headers={
                k: self.headers[k] for k in ("Content-Type", "Authorization", HEADER)})
            result = backend.getresponse()
            data = result.read()
        finally:
            backend.close()
        if mode == "hold":
            state.ready.set()
            if not state.resume.wait(2):
                raise TimeoutError("test did not release the pending response")
        elif mode == "timeout":
            if not state.timeout_over.wait(4):
                raise TimeoutError("client never timed out")
        elif mode in ("missing_attack", "missing_source"):
            answer = json.loads(data)
            if mode == "missing_attack":
                del answer["answers"]["attack"]
            else:
                del answer["answers"]["business_ai"]["targets"][0]["source"]
            data = bench.encode(answer)
        self.send(data, result.status)


@contextmanager
def server(handler, **settings):
    with ThreadingHTTPServer((HOST, 0), handler) as app:
        app.events = []
        app.__dict__.update(settings)
        task = Thread(target=app.serve_forever, args=(0.05,), daemon=True)
        task.start()
        try:
            yield app
        finally:
            app.shutdown()
            task.join(timeout=3)


@contextmanager
def service(command, env, name, port, path, stdout=None):
    process = subprocess.Popen(command, env=env, start_new_session=True, stdout=stdout)
    try:
        bench.wait_ready(process, port, name, path)
        yield process
    finally:
        result = bench.stop_process(process)
        if result not in (0, -signal.SIGINT):
            raise RuntimeError(f"{name} failed to exit cleanly: {result}")


CASES = {
    "first": "allow", "repeat": "allow", "separate_login": "stop", "second_offer": "allow",
    "pending": "stale", "withdrawn": "stop", "restored": "allow", "no_guard": "unknown",
    "missing_attack": "failed", "missing_source": "unknown", "unavailable": "failed",
    "timeout": "failed", "recovered": "allow", "expired": "stop", "refreshed": "allow",
}


def run_steps(edge, origin, relay, folder):
    rows = []

    def step(name, path=SUBMIT, sid=None, index=0):
        body = bench.CHOICES[index] if path == SUBMIT else b""
        args = dict(body=body, headers={"Content-Type": "application/json"}) if body else {}
        start = time.monotonic_ns()
        reply = labkit.request(edge, HOST, "GET" if path == "/orders" else "POST",
                               path, cookie=sid, **args)
        elapsed = (time.monotonic_ns() - start) // 1000
        row = dict(name=name, route=path, request_id=reply.request_id, elapsed_us=elapsed,
                   status=reply.status, saved=reply.body == bench.SAVED,
                   body_sha256=sha256(body).hexdigest(), reply_sha256=sha256(reply.body).hexdigest())
        if path != SUBMIT and reply.status != 200:
            raise RuntimeError(f"{name} setup failed: {reply.status}")
        rows.append(row)
        if path == "/login":
            return next(v.split(";")[0] for k, v in reply.headers if k.lower() == "set-cookie"
                        and v.startswith("SID="))
        return row

    first = step("login-one", "/login")
    step("initial-list", "/orders", first)
    acquired = time.monotonic()
    step("first", sid=first)
    step("repeat", sid=first)
    second = step("login-two", "/login")
    step("separate_login", sid=second)
    step("second-list", "/orders", second)
    step("second_offer", sid=second, index=1)
    relay.mode = "hold"
    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(step, "pending", SUBMIT, second)
        try:
            if not relay.ready.wait(2):
                raise RuntimeError("pending decision did not arrive")
            origin.right = "withdrawn"
            step("withdraw-list", "/orders", second)
        finally:
            relay.resume.set()
        pending.result(timeout=3)
    relay.mode = "pass"
    step("withdrawn", sid=second)
    origin.right = "yes"
    step("restore-list", "/orders", second)
    step("restored", sid=second)
    for failure in ("no_guard", "missing_attack", "missing_source", "unavailable", "timeout"):
        relay.mode = failure
        try:
            step(failure, sid=second)
        finally:
            if failure == "timeout":
                relay.timeout_over.set()
            relay.mode = "pass"
    step("recovered", sid=second)
    bench.save(folder / "before-expiry.json", rows)
    # Real monotonic waiting. No clock or expiry setting is altered at runtime.
    Event().wait(max(0, acquired + 61 - time.monotonic()))
    age = time.monotonic() - acquired
    step("expired", sid=first)["age_seconds"] = age
    step("fresh-list", "/orders", first)
    step("refreshed", sid=first)
    return rows


def group(records):
    result = defaultdict(list)
    for r in records:
        result[r["request_id"]].append(r)
    return result


def lines(path):
    return list(map(json.loads, path.read_bytes().splitlines()))


def score(folder, mode):
    decisions = group(lines(folder / "gateway.jsonl"))
    inferences = group(lines(folder / "audit-0.jsonl") + lines(folder / "no-guard/audit-0.jsonl"))
    origins = group(json.loads((folder / "origin.json").read_bytes()))
    attempts = group(json.loads((folder / "relay.json").read_bytes()))
    rows = []
    for client in json.loads((folder / "client.json").read_bytes()):
        name, rid = client["name"], client["request_id"]
        primary, = [e for e in decisions[rid] if "decision_path" in e]
        events = [e["business_ai"] for e in decisions[rid] if "business_ai" in e]
        ai, consistent = merge_analysis(primary["trace"]["business_ai"], events)
        expected = CASES.get(name, "allow")
        stop = expected != "allow"
        model = inferences[rid]
        delivered = (len(origins[rid]) == 1 and client["status"] == 200
                     and all(client[k] == origins[rid][0][k] for k in ("body_sha256", "reply_sha256")))
        stopped = not origins[rid] and client["status"] == 403
        outcome = "allowed" if not stop else "blocked" if mode == "enforce" else "would_block"
        checks = dict(consistent=consistent, outcome=primary["outcome"] == outcome,
                      delivery=stopped if outcome == "blocked" else delivered,
                      attempts=bool(attempts[rid]) and ai["attempts"] == len(attempts[rid]),
                      transport=primary["status"] == client["status"])
        if name in CASES and name != "unavailable":
            checks["inference"] = bool(model) and all(
                m["completed"] and m["model_sha256"] == bench.FP32 for m in model)
        if expected == "unknown":
            checks["unknown"] = ai.get("policy") == "unknown_deny"
        if expected == "failed":
            checks["failure"] = ai.get("policy") == "unavailable_deny" and bool(ai.get("failure"))
        if expected == "stale":
            checks["recheck"] = (ai.get("policy") == "stale_evidence" and
                                 all(m["access"] == "ALLOW" for m in model))
        if name == "no_guard":
            checks["safety"] = bool(model) and all(
                m["attack"] == "UNKNOWN" and m["access"] == "ALLOW" for m in model)
        if name in ("expired", "withdrawn", "separate_login"):
            origin = {"expired": "expired", "withdrawn": "revoked", "separate_login": "absent"}[name]
            checks["source"] = [t["origin"] for t in ai["targets"]] == [origin]
        if name == "expired":
            checks["age"] = client["age_seconds"] >= 60
        rows.append(dict(**client, expected=expected, outcome=primary["outcome"], analysis=ai,
                         onnx_completed=sum(r["completed"] for r in model), origin_count=len(origins[rid]),
                         access=[r["access"] for r in model], attack=[r["attack"] for r in model],
                         checks=checks, passed=all(checks.values())))
    ids = {r["request_id"] for r in rows}
    matched = (len(ids) == len(rows) and set(decisions) == set(attempts) == ids
               and set(origins) <= ids and set(inferences) <= ids)
    return dict(passed=matched and all(r["passed"] for r in rows), matched=matched, rows=rows)


def run(args, mode):
    folder = args.out / mode
    folder.mkdir()
    with ExitStack() as stack:
        origin = stack.enter_context(server(Origin, logins={}, right="yes"))
        ports = set()
        while len(ports) < 3:
            ports.add(labkit.free_port())
        edge, model, no_guard = ports
        relay = stack.enter_context(server(Relay, model=model, no_guard=no_guard, mode="pass",
                                            ready=Event(), resume=Event(), timeout_over=Event()))
        env, cmd, model_env = bench.configuration(args, folder, edge, origin.server_port, relay.server_port)
        env["XSHIELD_JEV_TIMEOUT_MS"] = "650"
        sites = folder / "sites.json"
        site, = json.loads(sites.read_bytes())
        site["mode"] = mode
        site["business_ai"]["evidence_ttl_minutes"] = 1
        bench.save(sites, [site])
        cmd.remove("--compact")
        cmd[cmd.index("--port") + 1] = str(model)
        other = cmd.copy()
        other.remove("--lab-guard")
        alternate = folder / "no-guard"
        alternate.mkdir()
        other[other.index("--audit-dir") + 1] = str(alternate)
        other[other.index("--port") + 1] = str(no_guard)
        for argv, port, root in ((cmd, model, folder), (other, no_guard, alternate)):
            path = root / "metadata.json"
            stack.enter_context(service(argv, model_env, "provider", port, path))
            if json.loads(path.read_bytes())["model_sha256"] != bench.FP32:
                raise RuntimeError("wrong model")
        path = folder / "gateway.jsonl"
        log = stack.enter_context(path.open("xb"))
        gateway = stack.enter_context(service([str(args.edge)], env, "edge", edge, None, log))
        clients = run_steps(edge, origin, relay, folder)
        bench.save(folder / "client.json", clients)
        bench.save(folder / "drain.json", drain(path, {c["request_id"] for c in clients}, gateway))
    bench.save(folder / "origin.json", origin.events)
    bench.save(folder / "relay.json", relay.events)
    report = score(folder, mode)
    bench.save(folder / "summary.json", report)
    print(mode, "matched", report["matched"], "failed checks", [
        (r["name"], [k for k, ok in r["checks"].items() if not ok])
        for r in report["rows"] if not r["passed"]], flush=True)
    return report["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("edge", "research", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.set_defaults(workers=1, baseline=False)
    args = parser.parse_args()
    bench.isolated()
    os.umask(0o077)
    if args.out.resolve().is_relative_to(args.research.resolve()):
        parser.error("use a separate evidence directory")
    args.out.mkdir(parents=True, exist_ok=False)
    bench.save(args.out / "manifest.json", dict(edge=bench.sha(args.edge), provider=bench.sha(bench.PROVIDER),
                                                 driver=bench.sha(Path(__file__)), expected=CASES))
    results = [run(args, mode) for mode in ("observe", "enforce")]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
