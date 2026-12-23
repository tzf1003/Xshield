"""Loopback Jev adapter for the frozen synthetic order experiment.

Run with python3 -B. The caller supplies a fresh synthetic XSHIELD_JEV_API_KEY
and an audit directory per run. Only the gateway sees the original HTTP
request. The optional lab guard checks its inspection and the visible shape.
"""

import argparse
import asyncio
from contextlib import ExitStack
import hashlib
import hmac
import json
import multiprocessing
import os
from pathlib import Path
import re
import signal
import sys
from time import perf_counter_ns
from types import ModuleType


MODEL = "xshield-context-v1"
HOST = "127.0.0.1"
# 64 KiB local frame, 8 KiB Jev state, plus bounded questions and framing.
MAX_BODY = 80 * 1024
REQUEST_ID = re.compile(r"req_[0-9a-f]{32}")
SOURCES = {
    "base.py": "0e55e6e7efeccee3d43e2c09d0d6aa05d8275794a2c9fb0eedc5690704066eed",
    "context.py": "2ee9fc09e1743f4e84f07d45c14385eb9fce96efebbe0dd9de5290c3f484a0aa",
    "textmodel.py": "cefd3a39e70f619cd0c8e84e78cdb2b13e00fffe354800291dfc91a320529827",
    "channels.py": "c667136b34914813e7d934defe80fb63c6f60c8bfb1dc898a43de66dc1da4192",
    "engine.py": "96a8dc79e9f5934f3f2295fd6559c40de1b211805ce6ed161ad00c898a97c558",
}
FP32 = {
    "context.onnx": "dec43306a6609700312c2bd90d4b9603f6ff0bee4dda6d5290187eae7b51cf8f",
    "vocab.json": "436f9e715c411ad59730a4023709ee683b5761d532f11f1a81e50cf5883ae1cb",
    "selection.json": "4ffc48c49bd8040cc590bcecd7013e5aaddd83b245842513061adef50ebcf022",
}
TARGETED = {
    "context.onnx": "14538fd7014edd652c190860c330e16fc8fbe82a7eca3c62b30a6ce9f3ebbc3a",
    "vocab.json": "7c1a3a451d48717b81638a169d019c2b9f894fe06581820b121e8b742c427a34",
    "selection.json": "132128e9700ecb766f1b340c58b3e39c45eb0ec4964df5d72cf2626bf69a508b",
}


def verified(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"checksum mismatch for {path.name}")
    return data


def frozen_engine(root, targeted):
    folder = root / ("supplemental/trial/targeted" if targeted else "model")
    for name, digest in (TARGETED if targeted else FP32).items():
        verified(folder / name, digest)
    # Compile exactly the verified bytes. The research tree and any cached
    # bytecode there stay outside the interpreter's import search path.
    sources = {name: verified(root / name, digest) for name, digest in SOURCES.items()}
    with ExitStack() as restore:
        for name, data in sources.items():
            key = Path(name).stem
            module = ModuleType(key)
            module.__file__ = str(root / name)
            if key in sys.modules:
                restore.callback(sys.modules.__setitem__, key, sys.modules[key])
            else:
                restore.callback(sys.modules.pop, key)
            sys.modules[key] = module
            exec(compile(data, module.__file__, "exec"), module.__dict__)
        return sys.modules["engine"], folder


class MeasuredSession:
    """One synchronous Runtime.decide at a time on each worker event loop."""

    def __init__(self, session, capture_feed):
        self.session = session
        self.capture_feed = capture_feed
        self.reset()

    def reset(self):
        self.invoked = False
        self.elapsed = 0
        self.completed = False
        self.feed_sha256 = None

    def run(self, names, feed):
        start = perf_counter_ns()
        self.invoked = True
        try:
            result = self.session.run(names, feed)
        finally:
            self.elapsed = perf_counter_ns() - start
        self.completed = True
        if self.capture_feed:
            self.feed_sha256 = hashlib.sha256(b"".join(
                feed[k].tobytes(order="C") for k in ("ids", "weights", "facts")
            )).hexdigest()
        return result


ROUTES = {
    "login": ("POST", "/login", "entry"),
    "shell": ("GET", "/", "entry"),
    "list": ("GET", "/orders", "list"),
    "order_form": ("POST", "/orders/applyChoice", "option"),
}
NAME = re.compile(r"[A-Za-z][A-Za-z_]{0,62}")
STATIC_TEXT = re.compile(r"[A-Za-z\u3400-\u9fff _，。、；：！？（）《》·,.:!?();-]{1,120}")
# The two literal offers in context_bench. Only a live explicit grant for
# the selected offer is eligible for the transport capacity measurement.
CAPACITY_OFFERS = {"修正原订单的收货日期": "edit", "批准订单变更申请": "approve"}
SINGLE = ["orderId", "option"]
MULTI = ["orderIds", "option"]
TARGET = {"object", "source", "origin", "page", "conflict"}
BUSINESS = {"version", "fields", "targets", "hook", "incomplete", "action"}
REQUEST = {"method", "path", "values", "truncated", "business_ai"}
AUTHORIZATION = {"v", "action", "high_risk", "reason", "verified", "response_check_pending"}
VERIFIED = ("session", "role", "tenant", "object_source", "write_fields", "flow")
SUBMIT = {"method", "route", "fields", "at", "visit", "targets", "op", "partial"}
ORIGIN = {"at", "visit", "object", "ref", "doc", "kind", "valid_until", "options"}
DISPLAY = {"at", "visit", "object", "ref", "doc", "op", "state", "label", "panel", "hint"}


def keys(obj, names):
    return isinstance(obj, dict) and obj.keys() == names


def version_one(obj):
    return type(obj.get("version")) is int and obj["version"] == 1


def static_text(text):
    return isinstance(text, str) and text.strip() and STATIC_TEXT.fullmatch(text)


def questions_valid(questions):
    if not keys(questions, {"access", "attack"}):
        return False
    for name, options in (("access", {"ALLOW", "DENY", "UNKNOWN"}), ("attack", {"BENIGN", "ATTACK", "UNKNOWN"})):
        q = questions[name]
        if (not keys(q, {"type", "instructions", "criteria"}) or q["type"] != "choice"
                or not isinstance(q["instructions"], str) or not keys(q["criteria"], options)
                or not all(isinstance(v, str) for v in q["criteria"].values())):
            return False
    return True


def valid_authorization(rule):
    """Validate the v1 summary of checks performed by the gateway."""
    if (not keys(rule, AUTHORIZATION) or type(rule["v"]) is not int or rule["v"] != 1
            or rule["reason"] != "matched" or type(rule["high_risk"]) is not bool
            or type(rule["response_check_pending"]) is not bool
            or not isinstance(rule["action"], str) or not re.fullmatch(r"[a-z][a-z_]{0,31}", rule["action"])):
        return False
    checks = rule["verified"]
    # state.rs starts with session and emits each remaining check at most once,
    # in this order. Reject missing, duplicate and unknown checks.
    return (isinstance(checks, list) and 1 <= len(checks) <= len(VERIFIED)
            and checks[0] == "session" and checks == [name for name in VERIFIED if name in checks])


def valid_function(function):
    """The only optional flags produced by function_json in state.rs."""
    if not isinstance(function, dict) or function.get("known", False) is not False:
        return False
    flags = function.keys() - {"known"}
    return not flags or (flags == {"tier", "attempt"} and function["tier"] == "admin"
                         and function["attempt"] == "over_privilege")


def visible_values(values, fields, count, named):
    """Only the gateway's ordinal aliases for the fixed route and JSON keys."""
    if not isinstance(values, list):
        return False
    if not fields:
        return not values
    expected = {"path[1]": (("route",), 1), "body.option": (("input",), 1)}
    if named:
        expected["path[2]"] = (("route", "reference"), 1)
        for field in fields:
            expected["body.fields." + field] = (("reference", "input", "privilege"), 1)
    order_key = "body.orderIds[]" if count > 1 or (not named and fields == MULTI) else "body.orderId"
    if named and count == 1 and any(isinstance(v, dict) and v.get("at") == "body.orderIds[]" for v in values):
        order_key = "body.orderIds[]"
    expected[order_key] = (("reference",), count)
    seen = set()
    for value in values:
        if not isinstance(value, dict) or value.keys() - {
            "at", "kind", "value", "seen_as", "verified", "object"
        }:
            return False
        at, alias = value.get("at"), value.get("value")
        if (not isinstance(at, str) or at not in expected or not isinstance(alias, str)
                or not re.fullmatch(r"field_[0-9]{1,4}", alias) or alias in seen
                or not isinstance(value.get("seen_as"), list)
                or not all(isinstance(x, str) for x in value["seen_as"])
                or value.get("verified", True) is not True or not isinstance(value.get("object", ""), str)):
            return False
        kinds, remaining = expected[at]
        if remaining == 0 or value.get("kind") not in kinds:
            return False
        seen.add(alias)
        expected[at] = kinds, remaining - 1
    # Inert route words and named boolean flags may be omitted by the gateway.
    return expected[order_key][1] == expected["body.option"][1] == 0


def order_shape(engine, ctx, fields, targets, command):
    if not keys(ctx, {"submit", "origin", "display"}) or not keys(ctx["submit"], SUBMIT):
        return False
    s = ctx["submit"]
    route = engine.ROUTE.fullmatch(s["route"]) if isinstance(s["route"], str) else None
    if (s["method"] != "POST" or s["fields"] != fields or s["partial"] is not False
            or not route or route.group(1) != command
            or not engine.valid(engine.OPT, s["op"]) or not engine.valid(engine.VIS, s["visit"])
            or not engine.timestamp(s["at"]) or not 1 <= len(targets) <= 32):
        return False
    for row in targets:
        if (not keys(row, TARGET) or not engine.valid(engine.ID, row["object"])
                or (row["source"] is not None and not engine.valid(engine.REF, row["source"]))
                or row["origin"] not in engine.ORIGINS or row["page"] not in engine.PAGES
                or type(row["conflict"]) is not bool):
            return False
    if s["targets"] != [t["object"] for t in targets]:
        return False
    for section, schema, limit in (("origin", ORIGIN, 128), ("display", DISPLAY, 256)):
        rows = ctx[section]
        if not isinstance(rows, list) or len(rows) > limit:
            return False
        for row in rows:
            if (not keys(row, schema) or not engine.valid(engine.VIS, row["visit"])
                    or not engine.timestamp(row["at"]) or not engine.valid(engine.ID, row["object"])
                    or not engine.valid(engine.REF, row["doc"]) or not engine.valid(engine.REF, row["ref"])):
                return False
            if section == "origin":
                if (row["kind"] not in ("list", "prefetch") or not engine.timestamp(row["valid_until"])
                        or not isinstance(row["options"], list) or len(row["options"]) > 8):
                    return False
                for option in row["options"]:
                    if (not keys(option, {"ref", "description", "right"})
                            or not engine.valid(engine.OPT, option["ref"]) or not static_text(option["description"])
                            or option["right"] not in ("yes", "no", "withdrawn", "unspecified")):
                        return False
            elif (not engine.valid(engine.OPT, row["op"]) or row["state"] not in ("enabled", "disabled", "hidden", "unknown")
                  or not all(static_text(row[k]) for k in ("label", "panel", "hint"))):
                return False
    return True


def inspect(engine, payload):
    if (not keys(payload, {"model", "questions", "state", "local_context"})
            or payload["model"] != MODEL or not questions_valid(payload["questions"])):
        return None
    local, state = payload["local_context"], payload["state"]
    if (not isinstance(local, dict) or local.keys() - {"values_omitted"} != {"version", "inspection", "input"}
            or not version_one(local) or not isinstance(local["inspection"], str)
            or not isinstance(state, dict) or state.keys() - {"request", "entry", "session", "recent"}
            or not keys(state.get("entry"), {"matched"}) or type(state["entry"]["matched"]) is not bool):
        return None
    request = state.get("request")
    if (not isinstance(request, dict) or request.keys() - {"authorization", "function"} != REQUEST
            or request["truncated"] is not False
            or ("authorization" in request and not valid_authorization(request["authorization"]))
            or ("function" in request and not valid_function(request["function"]))):
        return None
    b = request["business_ai"]
    if (not isinstance(b, dict) or b.keys() - {"operation_scope"} != BUSINESS or not version_one(b)
            or b["incomplete"] is not False or not isinstance(b["targets"], list)):
        return None
    marked = "values_omitted" in local
    if marked and (local["values_omitted"] is not True or b["action"] != "option"
                   or request["values"] != [] or "authorization" in request):
        return None
    # A pre-login shell report can belong to an anonymous document. Only
    # the empty, registered login below can proceed with that observation.
    if (b["hook"] not in ("missing", "valid", "conflict", "prefetch")
            and not (local["inspection"] == "login" and b["hook"] == "mismatch")):
        return None
    named = local["inspection"] == "named_form"
    fields, targets = b["fields"], b["targets"]
    command = "applyChoice"
    if named:
        path = request["path"]
        if (request["method"] != "POST" or b["action"] != "option" or not isinstance(path, str)
                or not path.startswith("/orders/form/") or not NAME.fullmatch(path[len("/orders/form/"):])
                or not isinstance(fields, list) or not 1 <= len(fields) <= 8
                or not all(isinstance(f, str) and NAME.fullmatch(f) for f in fields)
                or len(set(fields)) != len(fields)):
            return None
        command = path[len("/orders/form/"):]
    elif (request["method"], request["path"], b["action"]) != ROUTES.get(local["inspection"]):
        return None
    if b["action"] == "option":
        if not named and (fields not in (SINGLE, MULTI) or (fields == SINGLE and len(targets) != 1)):
            return None
        if state["entry"]["matched"] or not order_shape(engine, local["input"], fields, targets, command):
            return None
        if local["input"]["display"] and b["hook"] not in ("valid", "conflict"):
            return None
    elif (local["input"] is not None or b["fields"] != [] or b["targets"]
          or (b["action"] == "entry" and state.get("entry") != {"matched": True})):
        return None
    if b["action"] == "option" and request["values"] == []:
        # A role refusal may leave every origin allowed. Require a complete
        # binding for marked analysis and a hard refusal for legacy requests.
        if marked:
            if any(t["source"] is None for t in targets):
                return None
        elif not any(t["source"] and t["origin"] in ("deny", "revoked") for t in targets):
            return None
        try:
            _, _, refs, evidence = engine.bind(local["input"])
        except engine.Bad:
            return None
        if not matches(targets, refs, evidence):
            return None
    elif not visible_values(request["values"], fields, len(targets), named):
        return None
    return b


def matches(targets, refs, evidence):
    return len(targets) == len(refs) == len(evidence) and all(
        (t["object"], t["source"]) == ref
        and (t["origin"], t["page"], t["conflict"]) == fact
        for t, ref, fact in zip(targets, refs, evidence, strict=True)
    )


def choice(value, options):
    # Jev requires a distribution. These encode discrete post-policy answers.
    return {"type": "choice", "choice": value, "probabilities": {k: int(k == value) for k in options}}


def response(access, attack, source, business=None, output=None):
    answers = {"access": choice(access, ("ALLOW", "DENY", "UNKNOWN")),
               "attack": choice(attack, ("BENIGN", "ATTACK", "UNKNOWN"))}
    if business is not None and output is not None:
        answers["business_ai"] = {
            "version": 1, "action": business["action"],
            "fields": business["fields"], "reason": output["reason"],
            "incomplete": "exception" in output,
            "targets": [{k: row[k] for k in ("object", "source", "choice", "reason")}
                        for row in output["targets"]],
        }
        if "action" in output:
            answers["business_ai"]["predicted_action"] = output["action"]
        if "source" in output:
            answers["business_ai"]["source"] = output["source"]
    return {"model": MODEL, "answers": answers, "security_source": source}


def audit_input(ctx, salt):
    """Scope aliases to one run, retaining selection changes across receipts."""
    def alias(value):
        return hmac.digest(salt, value.encode("ascii"), "sha256")[:8].hex()

    def row(data):
        safe = dict(data, visit="vis_" + alias(data["visit"]))
        if "op" in safe:
            safe["op"] = "op_" + alias(data["op"])
        return safe

    command = ctx["submit"]["route"].rsplit("/", 1)[1]
    return {
        "submit": dict(row(ctx["submit"]), route="/app_000000000000/{id}/" + command),
        "origin": [dict(row(o), options=[
            dict(right=q["right"], ref="op_" + alias(q["ref"]), description="<redacted>")
            for q in o["options"]]) for o in ctx["origin"]],
        "display": [dict(row(p), label="<redacted>", panel="<redacted>", hint="<redacted>")
                    for p in ctx["display"]],
    }


class Provider:
    def __init__(self, args):
        self.engine, folder = frozen_engine(args.research, args.targeted)
        self.guard = args.lab_guard
        self.control = args.capacity_control
        self.salt = args.audit_salt
        self.sha = (TARGETED if args.targeted else FP32)["context.onnx"]

        class BoundRuntime(self.engine.Runtime):
            def vectorize(self, ctx, view="all"):
                feed, self.refs, self.evidence = super().vectorize(ctx, view)
                return feed, self.refs, self.evidence

        self.runtime = None if self.control else BoundRuntime(folder)
        self.meter = MeasuredSession(self.runtime.model if self.runtime else None, self.guard and not args.compact)
        if self.runtime:
            self.runtime.model = self.meter

    def reset(self):
        self.meter.reset()
        self.output = self.ctx = None
        self.status = "unverified"
        self.duration = 0
        self.analysis_only = False
        self.hook = None

    def judge(self, payload):
        self.reset()
        b = inspect(self.engine, payload)
        if b is None:
            return response("UNKNOWN", "UNKNOWN", "unverified")
        self.hook = b["hook"]
        request = payload["state"]["request"]
        # The lab guard cannot clear a gateway privilege warning. Neither
        # optional metadata object is part of the network's input.
        restricted = "attempt" in request.get("function", {})
        if restricted and (b["action"] != "option" or self.control):
            self.status = "function_restricted"
            return response("UNKNOWN", "UNKNOWN", self.status)
        if b["action"] != "option":
            if not self.guard:
                return response("UNKNOWN", "UNKNOWN", "unavailable")
            self.status = "entry_guard"
            entry = dict(source="lab_guard", reason=b["action"], targets=[])
            return response("ALLOW", "BENIGN", "lab_guard", b, entry)

        self.ctx = payload["local_context"]["input"]
        self.analysis_only = request["values"] == []
        if self.control:
            if self.analysis_only or payload["local_context"]["inspection"] != "order_form":
                self.status = "capacity_ineligible"
                return response("UNKNOWN", "UNKNOWN", "capacity_ineligible")
            return self.capacity(b)
        started = perf_counter_ns()
        try:
            self.output = self.runtime.decide(self.ctx)
        except Exception:
            return self.failure("runtime_error")
        finally:
            self.duration = perf_counter_ns() - started
        out = self.output
        # Frozen Runtime.decide wraps both Bad snapshots and ORT failures
        # in a fallback. Only a pre-inference bind failure is a business unknown.
        if not isinstance(out, dict):
            return self.failure("runtime_error")
        if out.get("exception") == "invalid_scores":
            return self.failure("invalid_scores")
        if out.get("exception") == "local_inference_failed":
            return self.failure("inference_error")
        if "exception" in out and not self.meter.invoked:
            self.status = "bind_error"
            return response("UNKNOWN", "UNKNOWN", self.status, b, out)
        if not self.meter.completed or "exception" in out:
            return self.failure("inference_error")
        if not valid_scores(out):
            return self.failure("invalid_scores")
        refs = [(t["object"], t["source"]) for t in out["targets"]]
        if (refs != self.runtime.refs or not matches(b["targets"], refs, self.runtime.evidence)
                or (out["decision"] == "ALLOW" and (out["action"] == "unknown" or any(
                    not t["source"] or t["choice"] != "ALLOW" for t in out["targets"])))):
            self.status = "binding_mismatch"
            return response("UNKNOWN", "UNKNOWN", self.status)
        self.status = "inferred"
        if self.analysis_only or restricted:
            # A later answer can explain a refusal. A privilege warning also
            # requires a separate assessment that this lab guard cannot make.
            access = "DENY" if out["decision"] == "DENY" else "UNKNOWN"
            source = "async_values_omitted" if self.analysis_only else "function_restricted"
            return response(access, "UNKNOWN", source, b, out)
        attack, source = ("BENIGN", "lab_guard") if self.guard else ("UNKNOWN", "unavailable")
        return response(out["decision"], attack, source, b, out)

    def failure(self, status):
        """No Jev choice exists for a service fault. The HTTP boundary returns 503."""
        self.status = status
        self.output = None
        return None

    def capacity(self, b):
        self.status = "capacity_control"
        try:
            text, _, refs, evidence = self.engine.bind(self.ctx)
        except self.engine.Bad:
            self.status = "bind_error"
            return response("UNKNOWN", "UNKNOWN", "bind_error")
        if (not self.guard or b["fields"] != SINGLE or not matches(b["targets"], refs, evidence)
                or text["offer"] not in CAPACITY_OFFERS
                or evidence[0] not in (("allow", "enabled", False), ("allow", "missing", False))):
            self.status = "capacity_ineligible"
            return response("UNKNOWN", "UNKNOWN", "capacity_ineligible")
        obj, src = refs[0]
        # The capacity control is a two-phrase deterministic classifier.
        # It must meet the same wire contract but never emits an ORT receipt.
        result = dict(source="capacity_control", action=CAPACITY_OFFERS[text["offer"]],
                      reason="origin_allow", targets=[
            dict(object=obj, source=src, choice="ALLOW", reason="origin_allow")])
        return response("ALLOW", "BENIGN", "lab_guard", b, result)

    def inference_completed(self, reply):
        # ORT may return tensors that fail score validation. A valid business
        # UNKNOWN still completes inference, while a service fault has no reply.
        return self.meter.completed and reply is not None

    def receipt(self, request_id, reply, start, http_status=None):
        if http_status is None:
            http_status = 503 if reply is None else 200
        completed = self.inference_completed(reply)
        record = dict(request_id=request_id, model_sha256=None if self.control else self.sha,
                      invoked=self.meter.invoked, completed=completed, status=self.status, http_status=http_status,
                      analysis_only=self.analysis_only, hook=self.hook,
                      input=audit_input(self.ctx, self.salt) if self.ctx else None, output=self.output,
                      access=reply["answers"]["access"]["choice"] if reply else None,
                      attack=reply["answers"]["attack"]["choice"] if reply else None,
                      security_source=reply["security_source"] if reply else None,
                      inference_us=self.meter.elapsed // 1000, decide_us=self.duration // 1000,
                      total_us=(perf_counter_ns() - start) // 1000)
        if completed and self.meter.feed_sha256 is not None:
            record["feed_sha256"] = self.meter.feed_sha256
        return record


def valid_scores(output):
    def valid(score):
        return type(score) in (float, int) and 0 <= score <= 1

    targets = output.get("targets")
    return (valid(output.get("action_score")) and isinstance(targets, list) and len(targets) > 0
            and all(isinstance(t, dict) and valid(t.get("score")) for t in targets))


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def invalid_number(_):
    raise ValueError("invalid number")


class Reject(Exception):
    pass


def parse_headers(head, bearer):
    line, *fields = head[:-4].split(b"\r\n")
    if line != b"POST /judge HTTP/1.1":
        raise Reject(404)
    headers = {}
    for field in fields:
        name, sep, value = field.partition(b":")
        name = name.lower()
        if (not sep or not re.fullmatch(rb"[a-z0-9-]+", name) or name in headers
                or b"\r" in value or b"\n" in value):
            raise Reject(400)
        headers[name] = value.strip(b" \t")
    if not hmac.compare_digest(headers.get(b"authorization", b""), bearer):
        raise Reject(401)
    if not re.fullmatch(rb"127\.0\.0\.1(:[0-9]{1,5})?", headers.get(b"host", b"")):
        raise Reject(400)
    if (b"transfer-encoding" in headers or b"content-encoding" in headers or b"expect" in headers
            or not re.fullmatch(rb"application/json(; *charset=utf-8)?", headers.get(b"content-type", b"").lower())):
        raise Reject(400)
    request_id = headers.get(b"x-xshield-request-id", b"").decode("ascii")
    if not REQUEST_ID.fullmatch(request_id):
        raise Reject(400)
    length = headers.get(b"content-length", b"")
    if not length.isdigit():
        raise Reject(400)
    if len(length) > 6 or not 0 < int(length) <= MAX_BODY:
        raise Reject(413)
    return request_id, int(length), headers.get(b"connection", b"").lower() == b"close"


async def serve(args, index, bearer, ready):
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    provider = Provider(args)
    with ExitStack() as files:
        def open_receipt(name):
            return files.enter_context((args.audit_dir / name).open("xb", buffering=65536))

        if args.compact:
            model = open_receipt(f"model-{index}.ids")
            onnx = open_receipt(f"onnx-{index}.ids")
        else:
            audit = open_receipt(f"audit-{index}.jsonl")

        def process(request_id, data):
            start = perf_counter_ns()
            if args.compact:
                binary_id = bytes.fromhex(request_id[4:])
                model.write(binary_id)
            try:
                payload = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
            except (ValueError, RecursionError):
                if not args.compact:
                    provider.reset()
                    provider.status = "invalid_json"
                    audit.write(encode(provider.receipt(request_id, None, start, 400)) + b"\n")
                    audit.flush()
                raise Reject(400) from None
            reply = provider.judge(payload)
            if args.compact:
                if provider.inference_completed(reply):
                    onnx.write(binary_id)
            else:
                audit.write(encode(provider.receipt(request_id, reply, start)) + b"\n")
                audit.flush()
            if reply is None:
                raise Reject(503)
            return encode(reply)

        async def handle(reader, writer):
            try:
                while not stop.is_set():
                    async with asyncio.timeout(30):
                        head = await reader.readuntil(b"\r\n\r\n")
                        request_id, size, close = parse_headers(head, bearer)
                        data = await reader.readexactly(size)
                    body = process(request_id, data)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                 + str(len(body)).encode() + b"\r\n\r\n" + body)
                    await writer.drain()
                    if close:
                        break
            except (asyncio.IncompleteReadError, ConnectionError, TimeoutError):
                pass
            except (Reject, asyncio.LimitOverrunError, ValueError, RecursionError) as exc:
                status = exc.args[0] if isinstance(exc, Reject) else 400
                phrase = "Service Unavailable" if status == 503 else "Rejected"
                writer.write(f"HTTP/1.1 {status} {phrase}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
            except Exception:
                # Stop on a failed receipt write or unexpected adapter failure.
                # No request data or exception details go to stderr.
                stop.set()
                failed.set()
            finally:
                writer.close()

        failed = asyncio.Event()
        async with await asyncio.start_server(handle, HOST, args.port, limit=8192, backlog=512,
                                              reuse_port=args.workers > 1):
            ready()
            await stop.wait()
            if failed.is_set():
                raise RuntimeError("worker failed")


def worker(args, index, bearer, ready):
    asyncio.run(serve(args, index, bearer, ready.set))


def run(args, bearer):
    def announce():
        import numpy
        import onnxruntime

        assets = TARGETED if args.targeted else FP32
        mode = "capacity_control" if args.capacity_control else ("targeted" if args.targeted else "fp32")
        meta = dict(model=MODEL, mode=mode, model_sha256=None if args.capacity_control else assets["context.onnx"],
                    assets=assets, sources=SOURCES, lab_guard=args.lab_guard, compact=args.compact,
                    workers=args.workers, python=sys.version.split()[0], numpy=numpy.__version__,
                    onnxruntime=onnxruntime.__version__, host=HOST, port=args.port)
        with (args.audit_dir / "metadata.json").open("xb") as stream:
            stream.write(encode(meta) + b"\n")
        print(json.dumps({"ready": True, "workers": args.workers, "mode": mode}), flush=True)

    if args.workers == 1:
        asyncio.run(serve(args, 0, bearer, announce))
        return
    context = multiprocessing.get_context("spawn")
    stopping = False

    def shutdown(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, shutdown)
    children, events = [], []
    try:
        for index in range(args.workers):
            event = context.Event()
            child = context.Process(target=worker, args=(args, index, bearer, event))
            child.start()
            children.append(child)
            events.append(event)
        announced = False
        while not stopping:
            if any(child.exitcode is not None for child in children):
                raise RuntimeError("worker exited")
            if not announced and all(event.is_set() for event in events):
                announce()
                announced = True
            children[0].join(0.05)
    finally:
        for child in children:
            if child.is_alive():
                child.terminate()
        for child in children:
            child.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--research", required=True, type=Path)
    parser.add_argument("--audit-dir", required=True, type=Path)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--lab-guard", action="store_true")
    parser.add_argument("--compact", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--targeted", action="store_true")
    mode.add_argument("--capacity-control", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 1 <= args.workers <= 128:
        parser.error("invalid port or worker count")
    if args.capacity_control and not args.lab_guard:
        parser.error("--capacity-control requires --lab-guard")
    key = os.environ.pop("XSHIELD_JEV_API_KEY", "")
    if not re.fullmatch(r"[!-~]{16,512}", key):
        parser.error("provide a fresh synthetic XSHIELD_JEV_API_KEY (16-512 ASCII characters)")
    if args.audit_dir.resolve().is_relative_to(args.research.resolve()):
        parser.error("use a separate audit directory outside the research tree")
    os.umask(0o077)
    args.audit_salt = os.urandom(32)
    args.audit_dir.mkdir(parents=True, exist_ok=True)
    run(args, b"Bearer " + key.encode("ascii"))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
