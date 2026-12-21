"""Local C7 business lab. From the project root, with CARGO_TARGET_DIR set:

    rtk python3 tests/security-lab/business_ai_lab.py --out DIR [--suite smoke|extended|campaign|model-campaign|ttl|browser|rollout|concurrent]
    rtk python3 scripts/measure_effectiveness.py business --labels DIR/labels.jsonl --results DIR/results.jsonl --out DIR/rescore

Uses authorization_bench's offline loopback-only linker, labkit and FakeJev.
The default smoke stops at the first unexpected exchange. A campaign checks
population gates too. Keep each run in a fresh directory. --suite ttl uses a
real 1-minute evidence lifetime. Browser checks use the console's Playwright.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import labkit
from authorization_bench import build_loopback_edge
from business_ai_cases import TITLE_FRAGMENT, Case, Scenario, default_seed, scenarios
from business_ai_fixture import HOST, MARKER, origin, site
from effectiveness.authorization import MIN_VIOLATIONS
from effectiveness.business import check_exchange, score_business
from effectiveness.contracts import ContractError, dump_json
from fake_jev import FakeJev
from test_authorization_gateway import login_cookie

ID = re.compile(r"req_[0-9a-f]{32}")
TERMINAL = {"completed", "failed", "dropped", "skipped"}
PEER_HOST = "stable.test"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(row: dict) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def fingerprint(binary: Path) -> dict:
    with binary.open("rb") as file:
        stat = os.fstat(file.fileno())
        checksum = hashlib.sha256()
        for block in iter(lambda: file.read(1 << 20), b""):
            checksum.update(block)
    return {"file": binary.name, "sha256": checksum.hexdigest(), "bytes": stat.st_size,
            "modified_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()}


class Browser:
    """Drive the toy application's real DOM. The edge serves the observer script."""
    def __init__(self, port: int):
        self.port = port
        self.observation = {}

    def __enter__(self):
        env = {k: os.environ[k] for k in ("PATH", "TMPDIR", "HOME", "PLAYWRIGHT_BROWSERS_PATH",
                                          "SystemRoot", "TEMP") if k in os.environ}
        self.process = subprocess.Popen(
            ["node", str(Path(__file__).with_name("business_ai_browser.cjs")), str(self.port)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
        return self

    def __exit__(self, *exc):
        self.process.stdin.close()
        try:
            code = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise
        finally:
            self.process.stdout.close()
        if code and not exc[0]:
            raise RuntimeError("browser stopped unexpectedly")

    def exchange(self, case):
        method, path = case.route.split()
        display = {"inline": "inline", "displayed": "second", "back": "back",
                   "disabled": "disabled", "restored": "restored"}.get(case.name)
        self.process.stdin.write(encode({"method": method, "path": path, "data": case.body, "display": display,
                                         "tab": case.tab, "native": case.native}))
        self.process.stdin.flush()
        if not select.select([self.process.stdout], [], [], 15)[0]:
            raise RuntimeError(f"browser timed out at {case.name}")
        data = json.loads(self.process.stdout.readline())
        body = base64.b64decode(data.pop("body"), validate=True)
        self.observation = data
        return labkit.Reply(data["status"], data["id"], [], body)


def object_ref(generation: str, number: int, kind: str | None) -> str:
    """Reproduce the scoped object reference for these known synthetic inputs only."""
    def mac(domain, message):
        return hmac.digest(bytes.fromhex(labkit.CONTEXT_KEY_HEX), domain + b"\0" + message, "sha256")[:16]

    value = mac(b"value", str(number).encode())
    collection = mac(b"business.kind", kind.encode()) if kind else bytes(16)
    return mac(b"business.object", bytes.fromhex(generation[4:]) + value + collection)[:8].hex()


def request_targets(route: str, payload: dict | None) -> list[int]:
    """Client references from the actual fixture protocol, independent of labels."""
    payload = payload or {}
    if "items" in payload:
        return [item["id"] for item in payload["items"]]
    for key in ("id", "loanId", "invoiceNumber"):
        if key in payload:
            return [payload[key]]
    return [int(v) for v in route.split("?")[0].split("/") if v.isdigit()]


def expected_path(case: Case) -> str:
    """Derive the exact path for both privacy boundaries from the original client route."""
    path = case.route.split()[1].partition("?")[0]
    if case.phase == "legacy":
        return path
    return "/".join("{id}" if re.fullmatch("[0-9]+", part) else part for part in path.split("/"))


def private_text_present(case: Case, wire: str) -> bool:
    if case.phase == "legacy" or not case.body:
        return False
    fragments = [case.body[k] for k in ("subject", "title") if k in case.body]
    if case.name == "long-title":
        fragments += [TITLE_FRAGMENT.strip(), *case.body["notes"]]
    return any(text in wire for text in fragments)


def batch_references(models: list) -> dict:
    """Verify the distinct request-local values without exporting the references."""
    values = [v for _, state in models for v in state["request"].get("values", [])]
    notes = [v.get("value") for v in values if v.get("at") == "body.notes[]"]
    title = [v.get("value") for v in values if v.get("at") == "body.title"]
    return {"notes": len(notes), "distinct_notes": len(set(notes)), "titles": len(title),
            "short_refs": all(isinstance(v, str) and re.fullmatch(r"field_(?:0|[1-9][0-9]*)", v) for v in [*notes, *title])}


class Sources:
    """Independent ledger of which synthetic objects this client actually received."""
    def __init__(self, app: str):
        self.app = app
        self.generation = {}
        self.sources = {}

    def accept(self, case: Case, reply: labkit.Reply) -> list[dict]:
        desk = case.desk
        if case.route == "POST /logout":
            self.generation.pop(desk, None)
            self.sources.pop(desk, None)
        elif case.route == "POST /login":
            self.generation[desk] = reply.request_id
            self.sources[desk] = {}
        elif case.route == "POST /drafts":
            self.sources[desk][reply.json()["data"]["id"]] = (reply.request_id, "draft")
        elif case.route.partition("?")[0] == f"GET /{self.app}":
            data = reply.json()
            if self.app == "loans":
                rows = data["result"]["loans"]
            else:
                rows = data["rooms" if self.app == "rooms" else "data"]
            if "poll=" not in case.route:
                for row in rows:
                    number = row.get("id", row.get("loanId", row.get("invoiceNumber")))
                    self.sources[desk][number] = (reply.request_id, self.app[:-1])
            # Persist only synthetic list fields. This lets a reviewer check
            # each source link against the actual response, including omissions.
            fields = {"id", "loanId", "invoiceNumber", "canView", "canEdit", "canApprove", "editable", "revoked"}
            return [{**{k: v for k, v in row.items() if k in fields and type(v) in (bool, int)},
                     **({"permissions": {"edit": row["permissions"]["edit"]}}
                        if type(row.get("permissions", {}).get("edit")) is bool else {})} for row in rows]
        return []

    def resolve(self, case: Case, request_id: str, targets: list[dict]) -> list[str]:
        references = {}
        for number in request_targets(case.route, case.body):
            source, kind = self.sources.get(case.desk, {}).get(number, (None, None))
            if not kind and case.route.startswith(("PATCH /rooms/", "POST /renew")):
                kind = self.app[:-1]
            obj = object_ref(self.generation.get(case.desk, request_id), number, kind)
            references[obj, source] = str(number)
        return [references.get((t.get("object"), t.get("source")), "unmatched") for t in targets]


@contextmanager
def gateway(folder: Path, binary: Path, scenario: Scenario):
    """No inherited credentials, proxy settings, database, or remote endpoint."""
    with ExitStack() as stack:
        service = stack.enter_context(origin(scenario.app, scenario.portfolios or {}, model=scenario.profile == "model-campaign"))
        spec = site(service.server_port, scenario.app, scenario.mode, scenario.profile)
        config = folder / "sites.json"
        peer = {**spec, "name": "stable", "hosts": [PEER_HOST]}
        dump_json(config, [spec, peer] if scenario.profile == "rollout" else [spec])
        fake = FakeJev()
        fake.start()
        stack.callback(fake.stop)
        with socket.socket() as probe:
            probe.bind((HOST, 0))
            port = probe.getsockname()[1]
        keep = {k: os.environ[k] for k in ("PATH", "SystemRoot", "TMPDIR", "TEMP") if k in os.environ}
        with patch.dict(os.environ, keep, clear=True), patch.object(labkit, "EDGE", binary):
            edge = labkit.Edge(config, fake.url, port)
        stack.callback(edge.stop)
        yield service, fake, edge, spec, peer


def audit_for(edge: labkit.Edge, start: int, request_id: str) -> tuple[dict, list[dict], bool]:
    """Supplemental events can arrive before the primary stdout row."""
    deadline = time.monotonic() + 6
    with edge._arrived:
        while True:
            matching = [r for r in edge.records[start:] if r.get("request_id") == request_id]
            decisions = [r for r in matching if "decision_path" in r]
            events = [r for r in matching if "business_ai" in r]
            primary = decisions[0] if decisions else {}
            audit = primary.get("trace", {}).get("business_ai") or {}
            if primary and (audit.get("mode") != "async" or audit.get("status") in TERMINAL
                            or any(r["business_ai"]["status"] in TERMINAL for r in events)):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            edge._arrived.wait(remaining)
    valid = len(decisions) == 1 and all(r["at_millis"] == primary.get("at_millis") for r in events)
    return primary, [r["business_ai"] for r in events], valid


def merge_analysis(primary: dict, events: list[dict]) -> tuple[dict, bool]:
    # Neither receipt order nor a later opinion changes the actual decision.
    frozen = ("mode", "action", "targets", "hook", "policy")
    terminal = [event for event in [primary, *events] if event.get("status") in TERMINAL]
    valid = ((not events or primary.get("mode") == "async")
             and all(all(event.get(k) == primary.get(k) for k in frozen) for event in events)
             and all(event == terminal[0] for event in terminal))
    ordered = {"queued": 0, "started": 1}
    return max([primary, *events], key=lambda e: ordered.get(e.get("status"), 2)), valid


def overlap_pair(edge, fake, start, first: Case, second: Case, cookie: str) -> list:
    """Keep the first operation in FakeJev while dispatching a second ordinary action."""
    def dispatch(case):
        begin = time.monotonic()
        reply = labkit.request(edge.port, HOST, *case.route.split(), json_body=case.body, cookie=cookie)
        end = time.monotonic()
        with fake.lock:
            answered = sum(r["status"] is not None and r["request_id"] == reply.request_id
                           for r in fake.receipts[start:])
        return reply, begin, end, answered

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(dispatch, first)
        deadline = time.monotonic() + 5
        while fake.calls == start and not pending.done() and time.monotonic() < deadline:
            time.sleep(0.005)
        with fake.lock:
            in_flight = fake.calls == start + 1 and fake.receipts[start]["status"] is None
            fake.business_fault = None
        other = dispatch(second)
        with fake.lock:
            in_flight &= fake.calls > start and fake.receipts[start]["status"] is None
        original = pending.result()
        in_flight &= original[1] < other[1] < other[2] < original[2]
    return [(*original, in_flight, other[0].request_id), (*other, in_flight, original[0].request_id)]


def matches(reply: labkit.Reply, receipt) -> bool:
    if receipt.status != reply.status:
        return False
    if receipt.route == "GET /":
        # The edge inserts its own script while preserving the original document.
        clean = re.sub(rb'<script\b[^>]*?/_xshield/visitor-v1\.js[^>]*></script>', b"", reply.body)
        return clean == receipt.body
    return reply.body == receipt.body


def reason_for(primary: dict, auth: dict, path: str) -> str | None:
    if path == "authorization_denied" and auth.get("reason") not in (None, "matched"):
        return auth["reason"]
    if path == "jev_deny":
        return primary.get("reason") if primary.get("reason_source") == "reported" else None
    if path in ("no_session", "authorization_denied", "jev_unavailable"):
        return primary.get("policy")
    return None


def collect(case: Case, scenario: Scenario, ledger: Sources, reply: labkit.Reply, gateway_record: dict,
            events: list[dict], valid: bool, upstream: list, models: list, elapsed_ms: float) -> tuple[dict, dict]:
    rid = reply.request_id
    trace = gateway_record.get("trace") or {}
    primary = trace.get("business_ai") or {}
    audit, consistent = merge_analysis(primary, events)
    auth = trace.get("authorization") or {}
    path = gateway_record.get("decision_path")
    targets = primary.get("targets", [])
    legacy = case.phase == "legacy"
    ids = ledger.resolve(case, rid, targets)
    valid &= consistent and "unmatched" not in ids and len(ids) == len(set(ids))
    method = case.route.split()[0]
    path_template = expected_path(case)
    valid &= gateway_record.get("method") == method
    valid &= gateway_record.get("path") == path_template
    valid &= gateway_record.get("site") == ("stable" if case.peer else scenario.app)
    valid &= len(upstream) <= 1 and all(r.request_id == rid and r.route == case.route
                                       and r.payload == (case.body or {}) for r in upstream)
    if legacy:
        valid &= not primary
        if case.name == "numeric":
            valid &= len(models) == 1 and path == "jev_allow"
    elif primary.get("mode") != "static":
        valid &= primary.get("version") == 1 and not primary.get("targets_omitted")
    if primary.get("mode") == "async":
        valid &= primary["status"] in ("queued", "dropped") and audit["status"] in TERMINAL
    projected = []
    for receipt, state in models:
        req = state["request"]
        context = req.get("business_ai")
        valid &= (receipt["request_id"] == (None if legacy else rid)
                  and req.get("method") == method and req.get("path") == path_template)
        if legacy:
            valid &= context is None
        else:
            valid &= (isinstance(context, dict) and context.get("version") == 1
                      and all(context.get(k) == primary.get(k) for k in ("targets", "action", "hook"))
                      and isinstance(context.get("incomplete"), bool))
            # Input completeness is known before dispatch. A failed delivery
            # makes the final audit partial even when the input was complete.
            if case.phase == "fault" and case.fault in ("unavailable", "invalid", "slow"):
                valid &= (context.get("incomplete") is False and primary.get("partial") is True
                          and primary.get("status") == "failed" and primary.get("batches") == 1
                          and primary.get("started_batches") == 1 and primary.get("finished_batches", 0) == 0)
            else:
                valid &= context.get("incomplete") == primary.get("partial")
        projected.append({**receipt, "state_sha256": digest(encode(state).encode()), "business_ai": context,
                          "method": req.get("method"), "path": req.get("path")})
    if models and audit.get("status") == "completed" and case.fault != "partial":
        valid &= audit.get("references_supported") is True and audit.get("references_complete") is True
        valid &= any(r["access"] == str(audit.get("model")).upper() and r["reason"] == audit.get("reason")
                     and r["attack"] == "BENIGN" for r in projected)
    delivered = len(upstream) == 1 and matches(reply, upstream[0])
    if case.name == "long-title":
        valid &= len(models) > 1 and audit.get("batches") == len(models)
        refs = batch_references(models)
        valid &= (refs["notes"] == refs["distinct_notes"] == len(case.body["notes"])
                  and refs["titles"] == 1 and refs["short_refs"])
        valid &= all(r["status"] == 200 and r["access"] == "ALLOW" and r["attack"] == "BENIGN"
                     and r["reason"] == "origin_allow" for r in projected)
    stage = "response" if auth.get("response") and auth.get("reason") in (
        "matched", "response_denied", "response_uninspectable") else "request"
    result = {
        "request_id": rid, "model": "fake", "mode": scenario.mode, "decision_path": path,
        "outcome": gateway_record.get("outcome"), "reason": reason_for(primary, auth, path),
        "stage": stage if path else None, "origin_served": bool(upstream), "client_status": reply.status,
        "gateway_status": gateway_record.get("status"), "leaked_bytes": reply.body.count(b"~"),
        "matches_origin": delivered, "action": primary.get("action"), "targets": ids if primary else None,
        "origins": [t["origin"] for t in targets], "pages": [t["page"] for t in targets],
        "hook": primary.get("hook"), "evidence_ok": valid, "policy": primary.get("policy"),
        "calls": len(models), "attempts": audit.get("attempts"), "batches": audit.get("batches"),
        "analysis": primary.get("mode"), "model_status": audit.get("status"), "verdict": audit.get("model"),
        "partial": audit.get("partial"), "exception": gateway_record.get("outcome") == "unjudged",
    }
    evidence = {
        "request_id": rid, "case": case.name, "suite_id": case.suite_id, "elapsed_ms": elapsed_ms,
        "client": {"request_id": rid, "status": reply.status, "bytes": len(reply.body),
                   "route": case.route, "objects": request_targets(case.route, case.body),
                   "operation": (case.body or {}).get("action", (case.body or {}).get("op")),
                   "sha256": digest(reply.body), "protected_bytes": result["leaked_bytes"], "matches_origin": delivered},
        "decision": {k: gateway_record.get(k) for k in ("request_id", "at_millis", "site", "site_version",
                                                       "method", "path", "decision_path", "outcome", "status")},
        "primary": primary, "events": events, "authorization": auth, "model": projected,
        "origin": [{"request_id": r.request_id, "route": r.route, "status": r.status, "bytes": len(r.body),
                    "body_sha256": digest(encode(r.payload).encode()),
                    "sha256": digest(r.body), "protected_bytes": r.body.count(b"~")} for r in upstream],
    }
    if case.name == "long-title":
        evidence["batch_references"] = refs
    return result, evidence


def run_scenario(scenario, binary, folder, files, *, fail_fast):
    cookies = {}
    documents_by_tab = {}
    invoice_source = None
    ledger = Sources(scenario.app)
    manifest = {"app": scenario.app, "mode": scenario.mode, "profile": scenario.profile, "requests": 0,
                "first_match_ms": None, "first_match_request": None, "failed": []}
    with ExitStack() as stack:
        service, fake, edge, spec, peer = stack.enter_context(gateway(folder, binary, scenario))
        manifest["config"] = {**spec, "origin": "loopback"}
        versions = {}
        release = "original"
        if scenario.profile == "rollout":
            manifest["peer"] = {**peer, "origin": "loopback"}
        browser = None
        if scenario.profile == "browser":
            browser = stack.enter_context(Browser(edge.port))
        started = time.monotonic()
        model_count = origin_count = 0
        pair = []
        for index, case in enumerate(scenario.cases):
            label = case.label(scenario.app, scenario.profile)
            if case.switch:
                release = case.switch
                # Reload retires all generations for this site, even when
                # the restored file has the same version hash. Keep the peer.
                for prior in scenario.cases:
                    if not prior.peer:
                        ledger.generation.pop(prior.desk, None)
                        ledger.sources.pop(prior.desk, None)
                current = dict(spec)
                if release == "legacy":
                    del current["business_ai"]
                staging = folder / "next.json"
                dump_json(staging, [current, peer])
                staging.replace(folder / "sites.json")
                # A full SiteLoader refresh period. Check actual versions below.
                time.sleep(5.5)
            if case.elapsed > 0:
                time.sleep(max(0, started + case.elapsed - time.monotonic()))
            if not pair:
                with edge.lock:
                    offset = len(edge.records)
                with service.lock:
                    origin_offset = len(service.receipts)
                with fake.lock:
                    call_offset = len(fake.receipts)
                    fake.business_fault = case.fault
            if case.overlap:
                pair = overlap_pair(edge, fake, call_offset, case, scenario.cases[index + 1], cookies[case.desk])
            partner = None
            if pair:
                reply, begin, end, answered, overlapped, partner = pair.pop(0)
            else:
                begin = time.monotonic()
                if browser:
                    reply = browser.exchange(case)
                else:
                    reply = labkit.request(edge.port, PEER_HOST if case.peer else HOST, *case.route.split(),
                                           json_body=case.body, cookie=cookies.get(case.desk))
                end = time.monotonic()
                with fake.lock:
                    answered = sum(r["status"] is not None for r in fake.receipts[call_offset:])
            elapsed = round(1000 * (end - begin), 3)
            rid = reply.request_id
            if not rid or not ID.fullmatch(rid):
                raise RuntimeError(f"{case.name}: missing client request ID")
            files["labels"].write(encode({"request_id": rid, **label}))
            record, events, valid = audit_for(edge, offset, rid)
            analysis_elapsed = round(1000 * (time.monotonic() - begin), 3)
            if scenario.profile == "rollout":
                version = record.get("site_version")
                key = "peer" if case.peer else release
                valid &= version is not None and versions.setdefault(key, version) == version
                if key == "legacy":
                    valid &= version != versions["original"]
                if key == "restore":
                    valid &= version == versions["original"]
                manifest["versions"] = versions
            with fake.lock:
                calls = [i for i in range(call_offset, len(fake.receipts))
                         if not partner or fake.receipts[i]["request_id"] == rid]
                models = [(dict(fake.receipts[i]), fake.states[i]) for i in calls]
                documents = [fake.bodies[i] for i in calls]
                valid &= len(fake.bodies) == len(fake.receipts) == len(fake.states)
            with service.lock:
                upstream = [r for r in service.receipts[origin_offset:] if not partner or r.request_id == rid]
                valid &= service.forwarded_reports == 0
            if case.route in ("POST /login", "POST /refresh") and reply.status == 200 and not browser:
                cookies[case.desk] = login_cookie(reply)
            # Reject privacy regressions before persisting any derived audit fields.
            sensitive = [MARKER, *(item.partition("=")[2] for item in set(service.sessions).union(cookies.values()))]
            wire = json.dumps([record, events, documents])
            if any(value and value in wire for value in sensitive) or private_text_present(case, wire):
                raise RuntimeError(f"{case.name}: redaction check failed")
            result, evidence = collect(case, scenario, ledger, reply, record, events, valid, upstream, models, elapsed)
            evidence["model_responses_at_client_return"] = answered
            evidence["audit_received_ms"] = analysis_elapsed
            if partner:
                result["evidence_ok"] &= overlapped
                evidence["overlap"] = {"request_id": partner, "completed_while_pending": overlapped}
            if case.name == "slow-rejection":
                result["evidence_ok"] &= answered == 0 and result["analysis"] == "async"
            if case.phase == "fault" and case.fault:
                failure, attempts = {"slow": ("JEV_TIMEOUT", 2), "unavailable": ("JEV_HTTP_ERROR", 1),
                                     "invalid": ("JEV_RESPONSE_INVALID", 1), "partial": ("JEV_UNKNOWN", 1)}[case.fault]
                result["evidence_ok"] &= evidence["primary"].get("failure") == failure and len(models) == attempts
            if case.name == "quota":
                result["evidence_ok"] &= evidence["primary"].get("failure") == "JEV_CALL_LIMIT" and not models
            if browser:
                obs = browser.observation
                evidence["browser"] = obs
                result["evidence_ok"] &= not obs["errors"] and obs["headerBytes"] <= 6144 and obs["controlCount"] <= 32
                if case.route == "GET /":
                    result["evidence_ok"] &= len(obs["assets"]) == 1 and obs["assets"][0]["status"] == 200
                    result["evidence_ok"] &= rid not in documents_by_tab.values()
                    documents_by_tab[case.tab] = rid
                elif case.native:
                    result["evidence_ok"] &= obs["headerBytes"] == 0 and result["hook"] == "missing"
                elif case.route != "POST /login":
                    result["evidence_ok"] &= obs["headerBytes"] > 0 and result["hook"] in ("valid", "conflict")
                    result["evidence_ok"] &= obs["document"] == documents_by_tab[case.tab]
                if scenario.app == "invoices":
                    # The button follows the last rendered response. Sources.resolve
                    # separately requires the gateway and model to cite the list.
                    if case.ids:
                        result["evidence_ok"] &= result["hook"] == "valid" and obs.get("items") == [
                            {"object": str(case.ids[0]), "action": case.action,
                             "source": invoice_source, "state": "enabled"}]
                    if case.route == "GET /invoices":
                        result["evidence_ok"] &= reply.json() == {"data": [{"invoiceNumber": 311}]}
                        invoice_source = rid
                    elif case.name == "detail":
                        result["evidence_ok"] &= reply.json() == {"invoiceNumber": 311, "title": "Draft"}
                        invoice_source = rid
            if result["matches_origin"] and result["outcome"] == "allowed":
                rows = ledger.accept(case, reply)
                if rows:
                    evidence["origin"][0]["rows"] = rows
            errors = check_exchange(label, result)
            model_count += len(models)
            origin_count += len(upstream)
            manifest["requests"] += 1
            if not errors and case.ids and not manifest["first_match_request"] and case.phase in ("cold", "warm"):
                manifest["first_match_request"] = manifest["requests"]
                manifest["first_match_ms"] = round(1000 * (time.monotonic() - started), 3)
            if errors:
                manifest["failed"].append({"case": case.name, "request_id": rid, "errors": errors})
            files["results"].write(encode(result))
            files["evidence"].write(encode({**evidence, "case": label["case"], "checks": errors}))
            if errors and fail_fast:
                break
        with edge.lock:
            manifest["decisions"] = sum("decision_path" in row for row in edge.records)
            manifest["analysis_events"] = sum("business_ai" in row for row in edge.records)
        manifest["model_receipts"] = fake.calls
        manifest["origin_receipts"] = len(service.receipts)
        if manifest["decisions"] != manifest["requests"]:
            manifest["failed"].append({"errors": ["decision_count"]})
        if manifest["model_receipts"] != model_count or manifest["origin_receipts"] != origin_count:
            manifest["failed"].append({"errors": ["unmatched_receipt"]})
        return manifest


def run(out: Path, suite: str, seed: int, *, binary: Path | None = None) -> bool:
    plan = scenarios(suite, seed)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise ValueError("use a new output directory to preserve prior evidence")
    frozen = out / "cases.jsonl"
    with frozen.open("x", encoding="utf-8") as file:
        for scenario in plan:
            for case in scenario.cases:
                file.write(encode({"label": case.label(scenario.app, scenario.profile), "route": case.route,
                                   "body_sha256": digest(encode(case.body or {}).encode()), "desk": case.desk,
                                   "suite_id": case.suite_id, "mode": scenario.mode, "fault": case.fault,
                                   "elapsed": case.elapsed, "peer": case.peer, "switch": case.switch,
                                   "tab": case.tab, "native": case.native, "overlap": case.overlap}))
    manifest = {"suite": suite, "seed": seed, "model": "FakeJev", "python": sys.version.split()[0],
                "started_utc": datetime.now(timezone.utc).isoformat(), "scenarios": [],
                "planned_requests": sum(len(s.cases) for s in plan), "complete": False}
    try:
        with ExitStack() as stack:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            if binary is None:
                binary = build_loopback_edge(folder, False)
            manifest["binary"] = fingerprint(binary)
            files = {k: stack.enter_context((out / f"{k}.jsonl").open("x", encoding="utf-8"))
                     for k in ("labels", "results", "evidence")}
            for scenario in plan:
                row = run_scenario(scenario, binary, folder, files, fail_fast=suite == "smoke")
                manifest["scenarios"].append(row)
                if row["failed"] and suite == "smoke":
                    break
        report = score_business(out / "labels.jsonl", out / "results.jsonl")
        dump_json(out / "report.json", report)
        manifest["complete"] = report["counts"]["results"] == manifest["planned_requests"]
        success = (manifest["complete"] and not any(s["failed"] for s in manifest["scenarios"])
                   and report["checks_passed"] and (suite not in ("campaign", "model-campaign") or report["passed"]))
        if suite == "model-campaign":
            counts = report["counts"]
            success &= (counts["model_denials"] == counts.get("path_violations", 0) >= MIN_VIOLATIONS
                        and counts.get("before_decision") == manifest["planned_requests"])
        elif suite == "campaign":
            counts = report["counts"]
            success &= counts["gateway_denials_with_late_analysis"] == counts.get("path_violations", 0) >= MIN_VIOLATIONS
        manifest["suite_passed"] = success
        print(encode({"suite": suite, "suite_passed": success, "population_passed": report["passed"],
                      "requests": report["counts"]["requests"], "failed_requests": len(report["failures"]),
                      "coverage": report["metrics"]["called"], "out": str(out)}), end="")
        return success
    finally:
        manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
        dump_json(out / "manifest.json", manifest)
        checksums = [f"{fingerprint(path)['sha256']}  {path.name}\n" for path in sorted(out.iterdir()) if path.is_file()]
        (out / "SHA256SUMS").write_text("".join(checksums), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--suite", choices=("smoke", "extended", "campaign", "model-campaign", "ttl", "browser", "rollout",
                                           "concurrent"),
                        default="smoke")
    parser.add_argument("--seed", type=int)
    args = parser.parse_args()
    try:
        seed = args.seed if args.seed is not None else default_seed(args.suite)
        return 0 if run(args.out, args.suite, seed) else 1
    except (OSError, ValueError, RuntimeError, ContractError, subprocess.SubprocessError) as error:
        print(f"business lab: {type(error).__name__}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
