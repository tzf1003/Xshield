"""V15/V17/V18 recovery checks using the loopback edge and synthetic order service.

    rtk python3 -B tests/security-lab/test_business_recovery.py --out DIR

In an isolated release container, run(DIR, binary=...) accepts the prebuilt edge.
The barriers exercise delivery and accounting. FakeJev cannot measure Jev accuracy.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import tempfile
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Condition, Event, Lock
from unittest.mock import patch

import labkit
from authorization_bench import build_loopback_edge
from business_ai_cases import planning_notes
from business_ai_fixture import HOST, origin, site
from business_ai_lab import digest, encode, fingerprint, merge_analysis
from fake_jev import ACCESS_OPTIONS, REQUEST_ID, FakeJev, _answer
from test_authorization_gateway import login_cookie

CAPACITY, WORKERS, BURST = 128, 8, 160
CLIENTS = 16
EDIT = {"id": 1001, "action": "edit", "title": "Draft"}
WAIT = 20  # Deadlock watchdog only. Assertions use the state of the barriers.


def check(ok, message):
    if not ok:
        raise AssertionError(message)


class ControlledJev(FakeJev):
    """Hold selected HTTP replies while accepting other calls, including retries."""

    def __init__(self):
        super().__init__()
        # The stdlib listener backlog can be smaller than the eight edge workers.
        # Give every in-flight connection room while the accept thread is asleep.
        self.server.socket.listen(CAPACITY)
        self.changed = Condition(self.lock)
        self.gate = Event()
        self.gate.set()
        self.mode = "normal"
        self.attempts = defaultdict(list)
        self.active = 0
        self.expired = False

    def hold(self, mode):
        with self.changed:
            check(self.active == 0, "previous model handlers still running")
            self.mode = mode
            self.gate.clear()

    def wait_for(self, ids, count):
        with self.changed:
            ready = self.changed.wait_for(
                lambda: sum(len(self.attempts.get(i, ())) for i in ids) >= count, WAIT)
            check(ready and not self.expired, f"waiting for {count} model arrivals")
            return {i for i in ids if self.attempts.get(i)}

    def release(self):
        with self.changed:
            self.mode = "normal"
            self.gate.set()
            check(self.changed.wait_for(lambda: self.active == 0, WAIT), "model gate failed to drain")
            check(not self.expired, "model barrier watchdog expired")

    def receive(self, document, request_id=None):
        # Super records the arrival and prepares the response under its RLock.
        # Hold only the response, releasing the lock before waiting on the gate.
        with self.changed:
            status, reply = super().receive(document, request_id)
            receipt = self.receipts[-1]
            calls = self.attempts[receipt["request_id"]]
            mode = self.mode
            blocked = mode in ("hold", "allow", "timeout") or (mode == "retry" and not calls)
            if mode == "allow":
                # Exercise a late choice-only ALLOW with no invented reason or references.
                reply["answers"].pop("business_ai", None)
                reply["answers"]["access"] = _answer("ALLOW", ACCESS_OPTIONS)
                receipt.update(access="ALLOW", reason=None)
            call = {**receipt, "attempt": len(calls) + 1, "held": blocked,
                    "state_sha256": digest(encode(document["state"]).encode()),
                    "arrived_ns": time.monotonic_ns()}
            calls.append(call)
            self.active += 1
            self.changed.notify_all()
        released = not blocked or self.gate.wait(WAIT * 2)
        with self.changed:
            self.expired |= not released
            call["released_ns"] = time.monotonic_ns()
            self.active -= 1
            self.changed.notify_all()
        return status, reply


def records(edge, ids, status=None, count=None):
    """Wait for a set of decisions or supplemental events, in either arrival order."""
    found = {}

    def ready():
        for row in edge.records:
            key = row.get("request_id")
            if key in ids and ((status is None and "decision_path" in row)
                               or (status and row.get("business_ai", {}).get("status") == status)):
                found[key] = row
        return len(found) >= (len(ids) if count is None else count)

    with edge._arrived:
        ok = edge._arrived.wait_for(ready, WAIT)
    check(ok, f"missing {status or 'primary'} rows, got {len(found)} for {len(ids)} requests")
    return found


def payload_summary(request_id, status, body):
    return {"request_id": request_id, "status": status, "bytes": len(body), "sha256": digest(body)}


class Recovery:
    def __init__(self, folder, binary, service, fake):
        self.folder, self.binary, self.service, self.fake = folder, binary, service, fake
        self.clients = {}
        self.lock = Lock()
        self.edges = []
        self.results = {}

    def start(self, timeout_ms=30_000):
        spec = site(self.service.server_port, "orders", "enforce", "campaign")
        spec["advanced"]["jev_timeout_ms"] = timeout_ms
        config = self.folder / "recovery.json"
        config.write_text(json.dumps([spec]), encoding="utf-8")
        with socket.socket() as probe:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
        keep = {k: os.environ[k] for k in ("PATH", "TMPDIR", "TEMP", "SystemRoot") if k in os.environ}
        with patch.dict(os.environ, keep, clear=True), patch.object(labkit, "EDGE", self.binary):
            self.edge = labkit.Edge(config, self.fake.url, port)
        self.edges.append(self.edge)

    def send(self, case, cookie=None, *, route="POST /save", body=EDIT, status=200):
        method, path = route.split()
        started = time.monotonic_ns()
        reply = labkit.request(self.edge.port, HOST, method, path, cookie=cookie, json_body=body)
        received = time.monotonic_ns()
        key = reply.request_id
        check(REQUEST_ID.fullmatch(key or ""), f"{case} missing edge request ID, HTTP {reply.status}")
        client = payload_summary(key, reply.status, reply.body)
        client.update(received_ns=received, elapsed_ms=round((received - started) / 1e6, 3))
        with self.lock:
            check(key not in self.clients, f"{case} repeated client request ID")
            self.clients[key] = {"case": case, "generation": len(self.edges), "request_id": key,
                                 "route": route, "expected_status": status, "client": client}
        check(reply.status == status, f"{case} expected HTTP {status}, got {reply.status}")
        return reply

    def flush_decisions(self):
        # HTTP completion can precede the stdout write. SIGINT stops the process immediately.
        records(self.edge, {key for key, row in self.clients.items() if row["generation"] == len(self.edges)})

    def session(self, phase):
        cookie = login_cookie(self.send(phase + ".login", route="POST /login", body={"desk": 1}))
        self.send(phase + ".list", cookie, route="GET /orders", body=None)
        return cookie

    def local_denials(self, ids):
        decisions = records(self.edge, ids)
        for row in decisions.values():
            audit = row["trace"]["business_ai"]
            check(row["decision_path"] == "no_session" and row["outcome"] == "blocked"
                  and row["status"] == 401 and audit["mode"] == "async"
                  and audit["policy"] == "expired_session" and audit["attempts"] == 0,
                  "expected an immediate local rejection")
        with self.service.lock:
            check(all(r.request_id not in ids for r in self.service.receipts), "rejected edit reached origin")
        return {key: row["trace"]["business_ai"] for key, row in decisions.items()}

    def late_allow(self):
        cookie = self.session("V15")
        self.send("V15.logout", cookie, route="POST /logout", body=None)
        self.fake.hold("allow")
        key = self.send("V15.late_allow", cookie, status=401).request_id
        ids = {key}
        check(self.local_denials(ids)[key]["status"] == "queued", "late analysis missing")
        self.fake.wait_for(ids, 1)
        records(self.edge, ids, "started")
        with self.fake.lock:
            check("released_ns" not in self.fake.attempts[key][0], "model replied before the 401")
        self.fake.release()
        final = records(self.edge, ids, "completed")[key]["business_ai"]
        check(final["model"] == "allow" and final["attempts"] == 1, "expected a late ALLOW")
        again = self.send("V15.after_allow", cookie, status=401).request_id
        self.local_denials({again})
        records(self.edge, {again}, "completed")
        self.results["V15"] = {"request_id": key, "late_model": final["model"],
                               "follow_up": again, "client_401_before_release": True}

    def backlog(self, phase, size):
        self.fake.hold("hold")

        def submit(index):
            return self.send(f"{phase}.{index:03}", f"SID=fixture-{phase}-{index}", status=401).request_id

        with ThreadPoolExecutor(max_workers=CLIENTS) as pool:
            ids = set(pool.map(submit, range(size)))
        audits = self.local_denials(ids)
        admitted = {key for key, audit in audits.items() if audit["status"] == "queued"}
        dropped = ids - admitted
        check(len(ids) == size and len(admitted) == min(size, CAPACITY),
              f"{phase} admitted {len(admitted)} of {size}")
        check(all(audits[k]["status"] == "dropped" and audits[k].get("failure") == "JEV_QUEUE_FULL"
                  and audits[k]["partial"] for k in dropped), "unexpected queue loss classification")
        active = self.fake.wait_for(ids, WORKERS)
        started = records(self.edge, ids, "started", WORKERS)
        check(set(started) == active <= admitted and len(active) == WORKERS, "unexpected active model count")
        with self.fake.lock:
            check(self.fake.active == WORKERS and all(len(self.fake.attempts[k]) == 1 for k in active),
                  "duplicate or excess model call while queue held")
        self.results[phase] = {"clients": len(ids), "started": len(active), "waiting": len(admitted - active),
                               "dropped": len(dropped), "snapshot_ns": time.monotonic_ns()}
        for key in ids:
            self.clients[key]["at_barrier"] = "started" if key in active else audits[key]["status"]
        return admitted

    def saturation(self):
        phase = "V17.saturation"
        admitted = self.backlog(phase, BURST)
        before = time.monotonic_ns()
        self.fake.release()
        done = records(self.edge, admitted, "completed")
        check(all(r["business_ai"]["attempts"] == 1 for r in done.values()), "unexpected queue retry")
        self.results[phase].update(drained=len(done), drain_ms=round((time.monotonic_ns() - before) / 1e6, 3))
        self.send("V17.drained.edit", self.session("V17.drained"))

    def restart(self):
        phase = "V17.interrupted"
        pending = self.backlog(phase, WORKERS + 4)
        self.flush_decisions()
        self.edge.stop()
        self.results[phase]["stopped_ns"] = time.monotonic_ns()
        self.fake.release()
        self.start()
        self.send("V17.restarted.edit", self.session("V17.restarted"))
        self.flush_decisions()
        with self.edge.lock:
            check(all(row.get("request_id") not in pending for row in self.edge.records), "old request replayed")
        self.edge.stop()

    def retries(self):
        self.start(timeout_ms=750)
        cookie = self.session("V18")
        for mode, expected in (("retry", 200), ("timeout", 403)):
            self.fake.hold(mode)
            key = self.send("V18." + mode, cookie, status=expected).request_id
            self.fake.wait_for({key}, 2)
            audit = records(self.edge, {key})[key]["trace"]["business_ai"]
            self.fake.release()
            calls = self.fake.attempts[key]
            check(audit["batches"] == audit["started_batches"] == 1
                  and audit.get("finished_batches", 0) == int(mode == "retry")
                  and audit["attempts"] == len(calls) == 2
                  and calls[0]["state_sha256"] == calls[1]["state_sha256"], "retry changed the frozen input")
            received = self.clients[key]["client"]["received_ns"]
            check(calls[1]["arrived_ns"] < received < calls[0]["released_ns"], "retry timing mismatch")
            if mode == "retry":
                check(audit["model"] == "allow" and calls[1]["released_ns"] < received, "retry did not win")
            else:
                check(audit.get("failure") == "JEV_TIMEOUT" and calls[1]["released_ns"] > received
                      and audit["status"] == "failed" and not audit.get("model"), "timeout counted as completed")
        for fault in ("unavailable", "invalid", "partial"):
            self.fake.business_fault = fault
            self.send("V18." + fault, cookie, status=403)
        self.fake.business_fault = None
        key = self.send("V18.batch", cookie, body={**EDIT, "title": "Order notes " * 1500,
                                                   "notes": planning_notes()}).request_id
        audit = records(self.edge, {key})[key]["trace"]["business_ai"]
        calls = self.fake.attempts[key]
        check(audit["batches"] == audit["started_batches"] == audit["finished_batches"]
              == audit["attempts"] == len(calls) > 1
              and len({c["state_sha256"] for c in calls}) == len(calls) and not audit["partial"],
              "expected complete distinct model batches")
        self.send("V18.recovered", cookie)
        self.flush_decisions()

    def evidence(self):
        """Join once after all processes stop, retaining the original and every supplemental row."""
        upstream = defaultdict(list)
        decisions = defaultdict(list)
        events = defaultdict(list)
        for r in self.service.receipts:
            upstream[r.request_id].append({**payload_summary(r.request_id, r.status, r.body), "route": r.route})
        for generation, edge in enumerate(self.edges, 1):
            for row in edge.records:
                key = row.get("request_id")
                if "decision_path" in row:
                    decision = {k: row.get(k) for k in ("request_id", "at_millis", "decision_path",
                                                        "outcome", "status", "method", "path")}
                    decisions[key].append({**decision, "generation": generation,
                                           "primary": row.get("trace", {}).get("business_ai") or {}})
                elif "business_ai" in row:
                    events[key].append({"request_id": key, "generation": generation, "at_millis": row["at_millis"],
                                        "business_ai": row["business_ai"]})
        parties = set(upstream) | set(decisions) | set(events) | set(self.fake.attempts)
        self.results["unmatched_ids"] = len(parties - self.clients.keys())
        for key, client in sorted(self.clients.items(), key=lambda item: item[1]["case"]):
            yield {**client, "decisions": decisions[key], "events": events[key],
                   "model": self.fake.attempts.get(key, []), "origin": upstream[key]}


def classify(row):
    """One coverage observation per client ID, irrespective of batches and retries."""
    case = row["case"]
    client, calls, origin_rows = row["client"], row["model"], row["origin"]
    check(len(row["decisions"]) == 1, f"{case} expected one primary decision")
    decision = row["decisions"][0]
    check(decision["generation"] == row["generation"] and decision["status"] == client["status"]
          and f'{decision["method"]} {decision["path"]}' == row["route"], f"{case} decision mismatch")
    check(all(e["generation"] == row["generation"] and e["at_millis"] == decision["at_millis"]
              for e in row["events"]), f"{case} supplemental correlation mismatch")
    allowed = row["expected_status"] == 200
    check(len(origin_rows) == int(allowed), f"{case} origin delivery count {len(origin_rows)}")
    if allowed:
        check(origin_rows[0]["route"] == row["route"] and decision["outcome"] == "allowed"
              and all(client[k] == origin_rows[0][k] for k in ("status", "sha256", "bytes")),
              f"{case} origin delivery mismatch")
    primary = decision["primary"]
    events = [e["business_ai"] for e in row["events"]]
    final, valid = merge_analysis(primary, events)
    status = final["status"]
    check(valid and final["attempts"] == len(calls), f"{case} model attempts or evidence mismatch")
    if primary["mode"] == "async":
        interrupted = case.startswith("V17.interrupted.")
        if interrupted or primary["status"] == "dropped":
            check(status == row["at_barrier"], f"{case} lost pending or dropped state")
        else:
            check(status == "completed", f"{case} missing deferred result")
        expected = {"queued": [], "dropped": [], "started": ["started"], "completed": ["started", "completed"]}
        check([e["status"] for e in events] == expected[status] and len(calls) <= 1,
              f"{case} unexpected analysis events")
    else:
        check(not events, f"{case} unexpected deferred result")
        if allowed:
            check(status == "completed" and final.get("model") == "allow" and not final["partial"]
                  and all(c["access"] == "ALLOW" for c in calls), f"{case} missing explicit allow")
        elif case == "V18.partial":
            check(final.get("model") == "unknown" and final["policy"] == "unknown_deny",
                  f"{case} incomplete references counted as conclusive")
        else:
            fault = {"V18.timeout": "JEV_TIMEOUT", "V18.invalid": "JEV_RESPONSE_INVALID",
                     "V18.unavailable": "JEV_HTTP_ERROR"}[case]
            check(status == "failed" and final["policy"] == "unavailable_deny" and final.get("failure") == fault,
                  f"{case} service failure classification")
    complete = bool(calls) and status == "completed" and not final["partial"]
    explicit = complete and final.get("model") in ("allow", "deny")
    return {"analysis": status, "called": bool(calls), "completed": complete, "explicit": explicit,
            "before_decision": explicit and final["mode"] == "sync",
            "completed_before_decision": complete and final["mode"] == "sync",
            "failure": final.get("failure"), "model": final.get("model")}


def summarize(rows):
    counts = Counter()
    for row in rows:
        classification = row["classification"]
        counts["requests"] += 1
        counts["model_receipts"] += len(row["model"])
        counts["origin_receipts"] += len(row["origin"])
        counts["http_" + str(row["client"]["status"])] += 1
        counts["analysis_" + classification["analysis"]] += 1
        counts["result_" + (classification["failure"] or classification["model"]
                            or classification["analysis"])] += 1
        for name, value in classification.items():
            if isinstance(value, bool):
                counts[name] += int(value)
    return dict(counts)


def run(out: Path, *, binary: Path | None = None) -> dict:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("use an empty recovery output directory")
    check(HOST == "127.0.0.1", "fixture must use IPv4 loopback")
    with tempfile.TemporaryDirectory(prefix="business-recovery-") as folder, origin("orders", {}) as service:
        folder = Path(folder)
        if binary is None:
            binary = build_loopback_edge(folder, release=False)
        fake = ControlledJev()
        test = Recovery(folder, binary, service, fake)
        summary = {"passed": False, "provider": "FakeJev", "binary": fingerprint(binary),
                   "clients": CLIENTS, "observations": test.results}
        rows = []
        fake.start()
        try:
            try:
                test.start()
                test.late_allow()
                test.saturation()
                test.restart()
                test.retries()
            finally:
                fake.gate.set()
                for edge in test.edges:
                    if edge.process.poll() is None:
                        edge.stop()
                fake.stop()
                fake.release()
                rows = list(test.evidence())
            check(test.results["unmatched_ids"] == 0, "orphan model, decision or upstream receipts")
            for row in rows:
                row["classification"] = classify(row)
            summary["totals"] = summarize(rows)
            summary["by_suite"] = {suite: summarize(r for r in rows if r["case"].startswith(suite + "."))
                                   for suite in ("V15", "V17", "V18")}
            summary["passed"] = True
        finally:
            evidence = out / "evidence.jsonl"
            evidence.write_text("".join(encode(row) for row in rows), encoding="utf-8")
            report = out / "summary.json"
            report.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            (out / "SHA256SUMS").write_text("".join(f"{digest(p.read_bytes())}  {p.name}\n"
                                                     for p in (report, evidence)), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    print(json.dumps(run(parser.parse_args().out), indent=2, sort_keys=True))
