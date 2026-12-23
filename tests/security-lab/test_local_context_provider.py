"""Run with python3 -B, --research pointing at the frozen bundle and a fresh --out."""

import argparse
from contextlib import contextmanager
from copy import deepcopy
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import local_context as provider


def entry(inspection):
    method, path, action = {
        "login": ("POST", "/login", "entry"),
        "shell": ("GET", "/", "entry"),
        "list": ("GET", "/orders", "list"),
        "order_form": ("POST", "/orders/applyChoice", "option"),
    }[inspection]
    business = dict(version=1, fields=[], action=action, hook="missing", incomplete=False, targets=[])
    request = dict(method=method, path=path, values=[], truncated=False, business_ai=business)
    state = dict(request=request, entry={"matched": action == "entry"}, recent=[],
                 session={"age_seconds": 1, "entries_passed": []})
    questions = {k: {"type": "choice", "instructions": "synthetic", "criteria": dict.fromkeys(names, k)}
                 for k, names in (("access", ("ALLOW", "DENY", "UNKNOWN")), ("attack", ("BENIGN", "ATTACK", "UNKNOWN")))}
    return dict(model="xshield-context-v1", state=state, questions=questions,
                local_context=dict(version=1, inspection=inspection, input=None))


def order(engine, original, *, named=False):
    # Fit the existing synthetic observations to the gateway's single submit
    # route. Bind visible facts only. Scoring references stay in the caller.
    ctx = deepcopy(original)
    s = ctx["submit"]
    batch = len(s["targets"]) > 1
    if not named:
        s["route"] = s["route"].rsplit("/", 1)[0] + "/applyChoice"
        s["fields"] = ["orderIds" if batch else "orderId", "option"]
    _, _, refs, facts = engine.bind(ctx)
    payload = entry("order_form")
    payload["local_context"]["input"] = ctx
    request = payload["state"]["request"]
    targets = [dict(object=obj, source=src, origin=o, page=p, conflict=c)
               for (obj, src), (o, p, c) in zip(refs, facts, strict=True)]
    request["business_ai"].update(fields=s["fields"].copy(), targets=targets,
                                  hook="valid" if ctx["display"] else "missing")
    positions = [("path[1]", "route"), ("body.option", "input")]
    positions += [("body.orderIds[]" if batch else "body.orderId", "reference")] * len(refs)
    if named:
        payload["local_context"]["inspection"] = "named_form"
        command = s["route"].rsplit("/", 1)[1]
        request["path"] = "/orders/form/" + command
        positions = [("path[2]", "reference" if "_" in command else "route"), *positions[1:]]
        positions += [("body.fields." + field, "input") for field in s["fields"]]
    request["values"] = [dict(at=at, kind=kind, value=f"field_{i}", seen_as=[])
                         for i, (at, kind) in enumerate(positions, 1)]
    return payload


def deferred_form(payload):
    sample = deepcopy(payload)
    sample["state"]["request"]["values"] = []
    sample["local_context"]["values_omitted"] = True
    return sample


def rid(index):
    return f"req_{index:032x}"


def fault_server():
    """Exercise the HTTP boundary with faults confined to this test process."""
    import onnxruntime as ort

    original = ort.InferenceSession.run
    faults = iter(("execution", "nan", "infinite", "shape", "runtime"))

    def run(session, names, feed):
        fault = next(faults, None)
        if fault == "execution":
            # Let the real ORT session report missing required input tensors.
            return original(session, names, {})
        outputs = original(session, names, feed)
        if fault == "nan":
            outputs[0][0, 0] = float("nan")
        elif fault == "infinite":
            outputs[1][0, 0] = float("inf")
        elif fault == "shape":
            outputs[2] = outputs[2][:0]
        elif fault == "runtime":
            # Raises while the frozen runtime unpacks the output heads.
            outputs.pop()
        return outputs

    with patch.object(ort.InferenceSession, "run", run):
        provider.main()


@contextmanager
def server(root, folder, *flags, stop=signal.SIGTERM, faults=False):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {k: os.environ[k] for k in ("TMPDIR", "PYTHONPATH") if k in os.environ}
    key = secrets.token_hex(32)
    env.update(XSHIELD_JEV_API_KEY=key, OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1")
    program = [provider.__file__]
    if faults:
        program = ["-c", "import sys; sys.path.insert(0, sys.argv.pop(1)); "
                   "from test_local_context_provider import fault_server; fault_server()",
                   str(Path(__file__).resolve().parent)]
    command = [sys.executable, "-B", *program, "--research", str(root),
               "--audit-dir", str(folder), "--port", str(port), *flags]
    with subprocess.Popen(command, stdout=subprocess.PIPE, env=env) as proc:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

        def post(index, payload, path="/judge", **headers):
            body = payload if isinstance(payload, bytes) else provider.encode(payload)
            fields = {"Authorization": "Bearer " + key, "X-Xshield-Request-Id": rid(index),
                      "Content-Type": "application/json"}
            conn.request("POST", path, body, fields | headers)
            reply = conn.getresponse()
            data = reply.read()
            return reply.status if not data else json.loads(data)

        try:
            if not select.select([proc.stdout], [], [], 30)[0] or not json.loads(proc.stdout.readline())["ready"]:
                raise RuntimeError("provider did not start")
            yield conn, post
        finally:
            conn.close()
            if proc.poll() is None:
                proc.send_signal(stop)
            try:
                status = proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if status:
                raise RuntimeError(f"provider exit {status}")
    if any(key.encode() in path.read_bytes() for path in folder.iterdir()):
        raise AssertionError("synthetic bearer leaked")


def receipts(folder):
    return [json.loads(line) for path in folder.glob("audit-*.jsonl") for line in path.read_bytes().splitlines()]


def ids(folder, prefix):
    result = []
    for path in folder.glob(prefix + "-*.ids"):
        data = path.read_bytes()
        if len(data) % 16:
            raise AssertionError("partial compact receipt")
        result.extend("req_" + data[i:i+16].hex() for i in range(0, len(data), 16))
    return sorted(result)


class Contract(unittest.TestCase):
    def test_gateway_metadata_schema(self):
        rule = dict(v=1, action="update", reason="matched", high_risk=False,
                    verified=["session", "object_source"], response_check_pending=True)
        for patch_values in (
            dict(v=True), dict(v=2), dict(v=1.0), dict(reason="denied"),
            dict(verified=[]), dict(verified=["role"]), dict(verified=["session", "session"]),
            dict(verified=["session", "flow", "tenant"]), dict(verified=["session", "permission"]),
            dict(verified=["session", {}]), dict(high_risk=1), dict(response_check_pending=0),
            dict(action=""), dict(action=None), dict(action="update records"), dict(extra=True),
        ):
            self.assertFalse(provider.valid_authorization(rule | patch_values))
        for name in rule:
            missing = rule.copy()
            del missing[name]
            self.assertFalse(provider.valid_authorization(missing))
        for function in (None, [], {"known": 0}, {"known": True}, {"tier": "admin"},
                         {"attempt": "over_privilege"}, {"tier": "user", "attempt": "over_privilege"},
                         {"tier": "admin", "attempt": "other"}, {"known": False, "extra": False}):
            self.assertFalse(provider.valid_function(function))

    def test_entry_guard(self):
        for route in ("login", "shell", "list"):
            sample = entry(route)
            self.assertIsNotNone(provider.inspect(None, sample))
            for key, value in (("method", "PUT"), ("path", "/other"), ("truncated", True),
                               ("query", {}), ("values", [{"at": "body.option"}])):
                changed = deepcopy(sample)
                changed["state"]["request"][key] = value
                self.assertIsNone(provider.inspect(None, changed))
            for key, value in (("action", "option"), ("fields", ["option"]), ("incomplete", True),
                               ("targets", [{}]), ("version", True)):
                changed = deepcopy(sample)
                changed["state"]["request"]["business_ai"][key] = value
                self.assertIsNone(provider.inspect(None, changed))

    def test_capacity_requires_guard(self):
        args = ["local_context", "--port", "8000", "--research", ".", "--audit-dir", ".", "--capacity-control"]
        with patch.object(sys, "argv", args), patch("argparse.ArgumentParser.error", side_effect=ValueError) as err:
            with self.assertRaises(ValueError):
                provider.main()
            self.assertIn("--lab-guard", err.call_args.args[0])


def integration(root, out, named_inputs):
    engine, folder = provider.frozen_engine(root, False)
    examples = [json.loads(line) for line in (root / "results/examples.jsonl").read_bytes().splitlines()]
    edit, approve = (order(engine, sample["input"]) for sample in examples[-2:])

    class Loopback(unittest.TestCase):
        def test_gateway_metadata(self):
            target = out / "gateway-metadata"
            rule = dict(v=1, action="update", reason="matched", high_risk=True,
                        verified=["session", "role", "tenant", "object_source", "write_fields", "flow"],
                        response_check_pending=True)
            warning = {"tier": "admin", "attempt": "over_privilege"}
            with server(root, target, "--lab-guard") as (_, post):
                baseline = post(0, edit)
                self.assertEqual(baseline["answers"]["access"]["choice"], "ALLOW")
                for i, metadata in enumerate((
                    {"authorization": rule},
                    {"function": {}},
                    {"function": {"known": False}},
                    {"authorization": dict(rule, verified=["session", "write_fields"], high_risk=False,
                                           response_check_pending=False), "function": {"known": False}},
                ), 1):
                    sample = deepcopy(edit)
                    sample["state"]["request"].update(metadata)
                    self.assertEqual(post(i, sample), baseline)
                # Matched gateway checks do not grant the selected operation.
                for i, (index, expected) in enumerate(((2, "DENY"), (6, "UNKNOWN"), (10, "DENY")), 5):
                    sample = order(engine, examples[index]["input"])
                    sample["state"]["request"].update(authorization=rule, function={})
                    self.assertEqual(post(i, sample)["answers"]["access"]["choice"], expected)
                for i, function in enumerate((warning, dict(warning, known=False)), 8):
                    sample = deepcopy(edit)
                    sample["state"]["request"].update(authorization=rule, function=function)
                    answers = post(i, sample)["answers"]
                    self.assertEqual((answers["access"]["choice"], answers["attack"]["choice"]), ("UNKNOWN", "UNKNOWN"))
                for i, metadata in enumerate((
                    {"authorization": dict(rule, reason="denied")},
                    {"authorization": dict(rule, verified=[])},
                    {"authorization": dict(rule, v=2)},
                    {"authorization": None},
                    {"function": {"attempt": "over_privilege"}},
                    {"function": None},
                    {"function": {}, "authorization": rule, "decision": "ALLOW"},
                    {"authorization": rule, "values": []},
                ), 10):
                    sample = deepcopy(edit)
                    sample["state"]["request"].update(metadata)
                    answers = post(i, sample)["answers"]
                    self.assertEqual((answers["access"]["choice"], answers["attack"]["choice"]), ("UNKNOWN", "UNKNOWN"))
            rows = receipts(target)
            self.assertEqual([r["request_id"] for r in rows if r["invoked"]], [rid(i) for i in range(10)])
            for row in rows[1:5] + rows[8:10]:
                self.assertEqual(row["feed_sha256"], rows[0]["feed_sha256"])
                self.assertEqual(row["output"], rows[0]["output"])
            self.assertEqual([row["security_source"] for row in rows[8:10]], ["function_restricted"] * 2)
            self.assertTrue(all(r["status"] == "unverified" for r in rows[10:]))
            self.assertTrue(all(set(r["input"]) == {"origin", "display", "submit"} for r in rows[:10]))

        def test_metadata_preserves_restrictions(self):
            target = out / "restricted"
            with server(root, target, "--lab-guard") as (_, post):
                warning = dict(tier="admin", attempt="over_privilege")
                login = entry("login")
                login["state"]["request"]["function"] = warning
                self.assertEqual(post(0, login)["answers"]["access"]["choice"], "UNKNOWN")
                revoked = order(engine, examples[2]["input"])
                request = revoked["state"]["request"]
                request["function"] = warning
                request["authorization"] = dict(v=1, action="update", reason="matched", high_risk=False,
                                                verified=["session"], response_check_pending=False)
                for i in (1, 2):
                    answers = post(i, revoked)["answers"]
                    self.assertEqual(answers["access"]["choice"], "DENY")
                    self.assertEqual(answers["attack"]["choice"], "UNKNOWN")
                    self.assertEqual(answers["business_ai"]["reason"], "revoked")
                    request["values"] = []
            rows = receipts(target)
            self.assertEqual([r["invoked"] for r in rows], [False, True, True])
            self.assertEqual([r["analysis_only"] for r in rows], [False, False, True])
            self.assertEqual(rows[1]["feed_sha256"], rows[2]["feed_sha256"])

        def test_http_inference_failures_and_recovery(self):
            conflict = order(engine, examples[6]["input"])
            revoked = order(engine, examples[2]["input"])
            completed_ids = []
            for compact in (False, True):
                target = out / ("faults-compact" if compact else "faults")
                flags = ["--lab-guard", "--compact"] if compact else ["--lab-guard"]
                with server(root, target, *flags, faults=True) as (_, post):
                    for i in range(5):
                        self.assertEqual(post(i, edit), 503)
                    self.assertEqual(post(5, edit)["answers"]["access"]["choice"], "ALLOW")
                    answer = post(6, conflict)["answers"]
                    self.assertEqual(answer["access"]["choice"], "UNKNOWN")
                    self.assertEqual(answer["business_ai"]["reason"], "conflict")
                    duplicate = deepcopy(edit)
                    origins = duplicate["local_context"]["input"]["origin"]
                    origins.append(origins[0])
                    self.assertEqual(post(7, duplicate)["answers"]["access"]["choice"], "UNKNOWN")
                    self.assertEqual(post(8, revoked)["answers"]["access"]["choice"], "DENY")
                if compact:
                    self.assertEqual(ids(target, "model"), list(map(rid, range(9))))
                    self.assertEqual(ids(target, "onnx"), completed_ids)
                    self.assertFalse(receipts(target))
                    continue
                rows = receipts(target)
                completed_ids = [r["request_id"] for r in rows if r["completed"]]
                self.assertEqual(completed_ids, [rid(5), rid(6), rid(8)])
                self.assertEqual([r["http_status"] for r in rows], [503] * 5 + [200] * 4)
                self.assertEqual([r["status"] for r in rows], [
                    "inference_error", "invalid_scores", "invalid_scores", "invalid_scores", "runtime_error",
                    "inferred", "inferred", "bind_error", "inferred",
                ])
                for row in rows[:5]:
                    self.assertTrue(row["invoked"])
                    self.assertFalse(row["completed"])
                    self.assertIsNone(row["access"])
                    self.assertIsNone(row["attack"])
                    self.assertIsNone(row["output"])
                    self.assertNotIn("feed_sha256", row)
                self.assertEqual([r["completed"] for r in rows[5:]], [True, True, False, True])
                self.assertFalse(rows[7]["invoked"])

        def test_anonymous_shell_login(self):
            target = out / "anonymous-login"
            with server(root, target, "--lab-guard") as (_, post):
                sample = entry("login")
                sample["state"]["request"]["business_ai"]["hook"] = "mismatch"
                reply = post(1, sample)
                self.assertEqual(reply["answers"]["access"]["choice"], "ALLOW")
                self.assertEqual(reply["answers"]["attack"]["choice"], "BENIGN")
                self.assertEqual(reply["answers"]["business_ai"]["reason"], "entry")
                invalid = [entry("shell"), entry("list"), deepcopy(edit), order(engine, examples[1]["input"], named=True)]
                for field, value in (("fields", ["option"]), ("targets", [{}]), ("incomplete", True)):
                    changed = deepcopy(sample)
                    changed["state"]["request"]["business_ai"][field] = value
                    invalid.append(changed)
                for field, value in (("method", "GET"), ("path", "/"), ("truncated", True), ("values", [{}])):
                    changed = deepcopy(sample)
                    changed["state"]["request"][field] = value
                    invalid.append(changed)
                changed = deepcopy(sample)
                changed["state"]["entry"]["matched"] = False
                invalid.append(changed)
                changed = deepcopy(sample)
                changed["local_context"]["input"] = {}
                invalid.append(changed)
                for i, changed in enumerate(invalid, 2):
                    changed["state"]["request"]["business_ai"]["hook"] = "mismatch"
                    answers = post(i, changed)["answers"]
                    self.assertEqual((answers["access"]["choice"], answers["attack"]["choice"]), ("UNKNOWN", "UNKNOWN"))
            rows = receipts(target)
            self.assertEqual((rows[0]["hook"], rows[0]["status"]), ("mismatch", "entry_guard"))
            self.assertTrue(all(not r["invoked"] and "feed_sha256" not in r for r in rows))

        def test_deferred_role_refusal(self):
            target = out / "deferred-role"
            forms = [edit, order(engine, examples[0]["input"], named=True),
                     order(engine, examples[11]["input"]), order(engine, examples[6]["input"]),
                     order(engine, examples[2]["input"], named=True)]
            with server(root, target, "--lab-guard") as (_, post):
                for i, form in enumerate(forms):
                    control = post(2 * i, form)["answers"]
                    sample = deferred_form(form)
                    if i == 1:
                        sample["state"]["request"]["function"] = dict(tier="admin", attempt="over_privilege")
                    reply = post(2 * i + 1, sample)
                    answers = reply["answers"]
                    self.assertEqual(reply["security_source"], "async_values_omitted")
                    self.assertEqual(answers["attack"]["choice"], "UNKNOWN")
                    expected = "DENY" if control["access"]["choice"] == "DENY" else "UNKNOWN"
                    self.assertEqual(answers["access"]["choice"], expected)
                    self.assertEqual(answers["business_ai"], control["business_ai"])
            rows = receipts(target)
            self.assertEqual(len(rows), 2 * len(forms))
            self.assertEqual(rows[1]["output"]["decision"], "ALLOW")
            for control, row in zip(rows[::2], rows[1::2], strict=True):
                self.assertTrue(row["analysis_only"] and row["invoked"] and row["completed"])
                self.assertEqual(row["status"], "inferred")
                self.assertEqual(row["input"], control["input"])
                self.assertEqual(row["feed_sha256"], control["feed_sha256"])
                self.assertEqual(row["output"], control["output"])

        def test_deferred_marker_scope(self):
            target = out / "deferred-invalid"
            rejected = [deferred_form(entry(name)) for name in ("login", "shell", "list", "order_form")]
            for marker in (False, 1, None, "true"):
                sample = deferred_form(edit)
                sample["local_context"]["values_omitted"] = marker
                rejected.append(sample)
            values = edit["state"]["request"]["values"]
            for items in (values, values[:1], None):
                sample = deferred_form(edit)
                sample["state"]["request"]["values"] = items
                rejected.append(sample)
            sample = deferred_form(edit)
            sample["state"]["request"]["authorization"] = dict(
                v=1, action="update", reason="matched", high_risk=False,
                verified=["session", "role"], response_check_pending=False)
            rejected.append(sample)
            for change in (dict(inspection="unverified"), dict(extra=True), dict(input=None)):
                sample = deferred_form(edit)
                sample["local_context"].update(change)
                rejected.append(sample)
            sample = deferred_form(edit)
            sample["local_context"]["input"]["submit"]["partial"] = True
            rejected.append(sample)
            sample = deferred_form(edit)
            origin = sample["local_context"]["input"]["origin"]
            origin.append(origin[0])
            rejected.append(sample)
            rejected.append(deferred_form(order(engine, examples[9]["input"])))
            for field, value in (("source", rid(101)), ("origin", "deny"), ("source", None)):
                sample = deferred_form(order(engine, examples[11]["input"], named=True))
                sample["state"]["request"]["business_ai"]["targets"][-1][field] = value
                rejected.append(sample)
            with server(root, target, "--lab-guard") as (_, post):
                for i, sample in enumerate(rejected):
                    with self.subTest(case=i):
                        reply = post(i, sample)
                        self.assertEqual(reply["security_source"], "unverified")
                        answers = reply["answers"]
                        self.assertEqual((answers["access"]["choice"], answers["attack"]["choice"]),
                                         ("UNKNOWN", "UNKNOWN"))
            rows = receipts(target)
            self.assertEqual(len(rows), len(rejected))
            self.assertTrue(all(not r["invoked"] and not r["completed"] and "feed_sha256" not in r for r in rows))

        def test_deferred_refusal(self):
            target = out / "deferred"
            with server(root, target, "--lab-guard") as (_, post):
                for i, (index, named) in enumerate(((2, False), (10, False), (2, True), (10, True))):
                    sample = examples[index]
                    payload = order(engine, sample["input"], named=named)
                    payload["state"]["request"]["values"] = []
                    reply = post(i, payload)
                    answers = reply["answers"]
                    self.assertEqual(answers["attack"]["choice"], "UNKNOWN")
                    self.assertEqual(answers["access"]["choice"], "DENY")
                    self.assertEqual(reply["security_source"], "async_values_omitted")
                    ext = answers["business_ai"]
                    self.assertEqual(ext["reason"], sample["reference"]["reason"])
                    self.assertEqual([[t["object"], t["source"]] for t in ext["targets"]], sample["reference"]["refs"])
                    self.assertEqual([[t["choice"], t["reason"]] for t in ext["targets"]], sample["reference"]["targets"])
                rejected = []
                for idx in (0, 1, 3, 4, 5, 6, 7, 9, 11, 12, 13):
                    rejected.append(order(engine, examples[idx]["input"]))
                for index, column, value in ((0, "source", rid(101)), (1, "source", None),
                                             (1, "origin", "revoked"), (2, "page", "hidden")):
                    payload = order(engine, examples[10]["input"])
                    payload["state"]["request"]["business_ai"]["targets"][index][column] = value
                    rejected.append(payload)
                payload = deepcopy(edit)
                payload["state"]["request"]["business_ai"]["targets"][0]["origin"] = "deny"
                rejected.append(payload)
                for i, payload in enumerate(rejected, 100):
                    payload["state"]["request"]["values"] = []
                    answers = post(i, payload)["answers"]
                    self.assertEqual((answers["access"]["choice"], answers["attack"]["choice"]), ("UNKNOWN", "UNKNOWN"))
                payload = order(engine, examples[2]["input"])
                payload["state"]["request"]["values"].pop()
                self.assertEqual(post(200, payload)["answers"]["attack"]["choice"], "UNKNOWN")
                self.assertEqual(post(201, edit)["answers"]["attack"]["choice"], "BENIGN")
            rows = receipts(target)
            self.assertEqual([r["request_id"] for r in rows if r["invoked"]], [rid(i) for i in (0, 1, 2, 3, 201)])
            self.assertTrue(all(r["analysis_only"] and r["completed"] and r["status"] == "inferred"
                                and r["attack"] == "UNKNOWN" and r["access"] == "DENY" for r in rows[:4]))
            self.assertFalse(rows[-1]["analysis_only"])

        def test_named_form(self):
            target = out / "named"
            runtime = engine.Runtime(folder)
            cases = [x["input"] for x in examples if not x["input"]["submit"]["partial"]]
            if named_inputs:
                cases.extend(json.loads(line) for line in named_inputs.read_bytes().splitlines())
            with server(root, target, "--lab-guard") as (_, post):
                for i, ctx in enumerate(cases):
                    payload = order(engine, ctx, named=True)
                    expected = runtime.decide(ctx)
                    answers = post(i, payload)["answers"]
                    with self.subTest(case=i):
                        self.assertEqual(answers["attack"]["choice"], "BENIGN")
                        self.assertEqual(answers["access"]["choice"], expected["decision"])
                        ext = answers["business_ai"]
                        self.assertEqual(ext["predicted_action"], expected["action"])
                        self.assertEqual(ext["fields"], ctx["submit"]["fields"])
                        self.assertEqual(ext["targets"], [
                            {k: t[k] for k in ("object", "source", "choice", "reason")}
                            for t in expected["targets"]])
                for path in ("/orders/form/different", "/orders/form/{id}", "/orders/form/other/cmd"):
                    payload = order(engine, cases[0], named=True)
                    payload["state"]["request"]["path"] = path
                    self.assertEqual(post(200, payload)["answers"]["attack"]["choice"], "UNKNOWN")
                for field in ("other", "invalid.name", "123", "x" * 64):
                    payload = order(engine, cases[0], named=True)
                    payload["state"]["request"]["values"][-1]["at"] = "body.fields." + field
                    self.assertEqual(post(201, payload)["answers"]["attack"]["choice"], "UNKNOWN")
                for fields in ([], ["x"] * 2, ["x", "1"], ["x" * 64], list("abcdefghi")):
                    payload = order(engine, cases[0], named=True)
                    payload["state"]["request"]["business_ai"]["fields"] = fields
                    payload["local_context"]["input"]["submit"]["fields"] = fields
                    self.assertEqual(post(202, payload)["answers"]["attack"]["choice"], "UNKNOWN")
                payload = order(engine, cases[0], named=True)
                payload["state"]["request"]["values"][-1]["value"] = "true"
                self.assertEqual(post(203, payload)["answers"]["attack"]["choice"], "UNKNOWN")
            rows = receipts(target)
            self.assertEqual([r["request_id"] for r in rows if r["invoked"]], list(map(rid, range(len(cases)))))
            for row, ctx in zip(rows[:len(cases)], cases, strict=True):
                feed, _, _ = runtime.vectorize(ctx)
                expected = hashlib.sha256(b"".join(feed[k].tobytes(order="C") for k in ("ids", "weights", "facts")))
                self.assertEqual(row["feed_sha256"], expected.hexdigest())
            self.assertTrue(all("feed_sha256" not in row for row in rows[len(cases):]))

        def test_default_and_http_contract(self):
            target = out / "default"
            with server(root, target) as (_, post):
                self.assertEqual(post(1, edit, path="/other"), 404)
                self.assertEqual(post(1, edit, Authorization=""), 401)
                self.assertEqual(post(1, edit, **{"X-Xshield-Request-Id": "req_short"}), 400)
                self.assertEqual(post(1, edit, **{"Content-Type": "text/plain"}), 400)
                self.assertEqual(post(1, b'{"state":{},"state":{}}'), 400)
                self.assertEqual(post(1, b"{}", **{"Content-Length": str(provider.MAX_BODY + 1)}), 413)
                results = [post(2, entry("login")), post(3, edit)]
                self.assertEqual([x["answers"]["attack"]["choice"] for x in results], ["UNKNOWN", "UNKNOWN"])
                self.assertEqual([x["answers"]["access"]["choice"] for x in results], ["UNKNOWN", "ALLOW"])
            rows = receipts(target)
            self.assertEqual([r["invoked"] for r in rows], [False, False, True])
            self.assertEqual(rows[0]["status"], "invalid_json")
            self.assertEqual(rows[-1]["security_source"], "unavailable")
            self.assertTrue(all("feed_sha256" not in row for row in rows))

        def test_incomplete_and_mismatch(self):
            target = out / "closed"
            with server(root, target, "--lab-guard") as (_, post):
                changed = []
                for path, value in [
                    ("state.request.path", "/orders"),
                    ("state.request.method", "GET"),
                    ("state.request.truncated", True),
                    ("state.request.query", {}),
                    ("state.entry.matched", True),
                    ("state.request.values", []),
                    ("questions.attack", {}),
                    ("state.request.business_ai.fields", ["orderIds", "option"]),
                    ("state.request.business_ai.action", "entry"),
                    ("state.request.business_ai.incomplete", True),
                    ("state.request.business_ai.targets", []),
                    ("local_context.inspection", "unverified"),
                    ("local_context.input.submit.partial", True),
                    ("local_context.input.submit.extra", True),
                    ("local_context.input.truth", {}),
                    ("local_context.input", None),
                    ("model", "unknown"),
                ]:
                    obj = sample = deepcopy(edit)
                    *parents, name = path.split(".")
                    for part in parents:
                        obj = obj[part]
                    obj[name] = value
                    changed.append(sample)
                for key, value in (("at", "query.extra"), ("value", "raw"), ("part", "1/2")):
                    sample = deepcopy(edit)
                    sample["state"]["request"]["values"][1][key] = value
                    changed.append(sample)
                sample = deepcopy(edit)
                sample["local_context"]["input"]["display"][0]["hint"] = "invalid\nlabel"
                changed.append(sample)
                for i, sample in enumerate(changed):
                    reply = post(i, sample)["answers"]
                    self.assertEqual((reply["access"]["choice"], reply["attack"]["choice"]), ("UNKNOWN", "UNKNOWN"))
                sample = deepcopy(edit)
                sample["state"]["request"]["business_ai"]["targets"][0]["source"] = rid(54)
                self.assertEqual(post(54, sample)["answers"]["access"]["choice"], "UNKNOWN")
                sample = deepcopy(edit)
                origin = sample["local_context"]["input"]["origin"]
                origin.append(origin[0])
                self.assertEqual(post(55, sample)["answers"]["access"]["choice"], "UNKNOWN")
            rows = receipts(target)
            self.assertEqual([(r["request_id"], r["status"]) for r in rows if r["invoked"]],
                             [(rid(54), "binding_mismatch")])
            self.assertEqual(rows[-1]["status"], "bind_error")
            self.assertEqual(rows[-1]["output"]["exception"], "duplicate_source")

        def test_inference_exception(self):
            args = argparse.Namespace(research=root, targeted=False, lab_guard=True,
                                      capacity_control=False, compact=False, audit_salt=os.urandom(32))
            service = provider.Provider(args)
            with patch.object(service.meter.session, "run", side_effect=RuntimeError):
                reply = service.judge(edit)
                self.assertTrue(service.meter.invoked)
                self.assertFalse(service.meter.completed)
                self.assertIsNone(service.meter.feed_sha256)
                self.assertEqual(service.status, "inference_error")
                self.assertIsNone(reply)
            self.assertEqual(service.judge(edit)["answers"]["access"]["choice"], "ALLOW")
            self.assertIsNotNone(service.meter.feed_sha256)
            decide = service.runtime.decide
            for name, value in (("action_score", 1.1), ("score", -0.1), ("score", True)):
                def bad_score(ctx):
                    output = decide(ctx)
                    row = output if name == "action_score" else output["targets"][0]
                    row[name] = value
                    return output

                with patch.object(service.runtime, "decide", bad_score):
                    self.assertIsNone(service.judge(edit))
                    self.assertEqual(service.status, "invalid_scores")
                    self.assertIsNone(service.output)
            args.compact = True
            compact = provider.Provider(args)
            self.assertEqual(compact.judge(edit)["answers"]["access"]["choice"], "ALLOW")
            self.assertIsNone(compact.meter.feed_sha256)

        def test_control_eligibility(self):
            target = out / "control-scope"
            with server(root, target, "--lab-guard", "--capacity-control") as (_, post):
                ordinary = deepcopy(examples[-2]["input"])
                ordinary["display"] = []
                reply = post(1, order(engine, ordinary))
                self.assertEqual(reply["answers"]["access"]["choice"], "ALLOW")
                self.assertEqual(reply["answers"]["business_ai"]["source"], "capacity_control")
                self.assertEqual(reply["answers"]["business_ai"]["predicted_action"], "edit")
                reply = post(31, deferred_form(order(engine, ordinary)))
                self.assertEqual(reply["security_source"], "capacity_ineligible")
                self.assertEqual(reply["answers"]["attack"]["choice"], "UNKNOWN")
                for o in ordinary["origin"]:
                    for option in o["options"]:
                        if option["ref"] == ordinary["submit"]["op"]:
                            option["description"] = "批准订单变更申请"
                approval = post(30, order(engine, ordinary))
                self.assertEqual(approval["answers"]["business_ai"]["predicted_action"], "approve")
                self.assertEqual(approval["answers"]["business_ai"]["source"], "capacity_control")
                for idx, item in enumerate((examples[1], examples[2], examples[5], examples[6], examples[11]), 2):
                    self.assertEqual(post(idx, order(engine, item["input"]))["answers"]["access"]["choice"], "UNKNOWN")
            self.assertTrue(all(not row["invoked"] and row["output"] is None for row in receipts(target)))

        def test_compact_workers(self):
            for control in (False, True):
                target = out / ("capacity" if control else "compact")
                flags = ["--lab-guard", "--compact", "--workers", "2"]
                if control:
                    flags.append("--capacity-control")
                with server(root, target, *flags, stop=signal.SIGINT) as (conn, post):
                    for i in range(8):
                        for j, payload in enumerate((entry("login"), edit, approve, order(engine, examples[0]["input"], named=True))):
                            answers = post(i * 4 + j, payload)["answers"]
                            self.assertEqual(answers["access"]["choice"], "UNKNOWN" if control and j > 1 else "ALLOW")
                        conn.close()
                meta = json.loads((target / "metadata.json").read_bytes())
                self.assertEqual(meta["mode"], "capacity_control" if control else "fp32")
                self.assertEqual(meta["model_sha256"], None if control else provider.FP32["context.onnx"])
                self.assertEqual(len(list(target.glob("*.ids"))), 4)
                self.assertFalse(list(target.glob("*.jsonl")))
                self.assertEqual(ids(target, "model"), list(map(rid, range(32))))
                self.assertEqual(ids(target, "onnx"), [] if control else [rid(i) for i in range(32) if i % 4])

        def test_targeted(self):
            target = out / "targeted"
            with server(root, target, "--lab-guard", "--targeted") as (_, post):
                post(1, edit)
            row, = receipts(target)
            self.assertTrue(row["completed"])
            self.assertEqual(row["model_sha256"], provider.TARGETED["context.onnx"])
            self.assertEqual(json.loads((target / "metadata.json").read_bytes())["mode"], "targeted")

        def test_frozen_runtime(self):
            runtime = engine.Runtime(folder)
            for sample in examples:
                with self.subTest(case=sample["case"]):
                    actual = runtime.decide(sample["input"])
                    self.assertEqual(actual, sample["output"])
            for name in ("engine.py", "model/selection.json", "model/vocab.json", "model/context.onnx"):
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    provider.verified(root / name, "0" * 64)

        def test_jev(self):
            target = out / "fp32"
            expected = []
            with server(root, target, "--lab-guard") as (conn, post):
                for i, kind in enumerate(("login", "shell", "list")):
                    result = post(i, entry(kind))
                    self.assertEqual(result["answers"]["attack"]["choice"], "BENIGN")
                    self.assertEqual(result["answers"]["access"]["choice"], "ALLOW")
                    self.assertEqual(result["answers"]["business_ai"]["reason"], "list" if i == 2 else "entry")
                    if i == 0:
                        connection = conn.sock
                for i, sample in enumerate(examples, 3):
                    payload = order(engine, sample["input"])
                    result = post(i, payload)
                    answers = result["answers"]
                    if sample["input"]["submit"]["partial"]:
                        self.assertEqual(answers["attack"]["choice"], "UNKNOWN")
                        self.assertEqual(answers["access"]["choice"], "UNKNOWN")
                        continue
                    reference = sample["reference"]
                    expected.append(rid(i))
                    with self.subTest(case=sample["case"]):
                        self.assertEqual(answers["access"]["choice"], reference["decision"])
                        self.assertEqual(answers["attack"]["choice"], "BENIGN")
                        ext = answers["business_ai"]
                        self.assertEqual(ext["version"], 1)
                        self.assertEqual(ext["action"], "option")
                        self.assertEqual(ext["predicted_action"], reference["action"])
                        self.assertEqual(ext["fields"], payload["local_context"]["input"]["submit"]["fields"])
                        self.assertEqual(ext["reason"], reference["reason"])
                        self.assertEqual([[t["object"], t["source"]] for t in ext["targets"]], reference["refs"])
                        self.assertEqual([[t["choice"], t["reason"]] for t in ext["targets"]], reference["targets"])
                with gzip.open(root / "data/audit_unseen_episodes.jsonl.gz", "rt", encoding="utf-8") as source:
                    unseen = json.loads(next(source))["context"]
                result = post(100, order(engine, unseen))
                expected.append(rid(100))
                self.assertEqual(result["answers"]["access"]["choice"], "UNKNOWN")
                self.assertEqual(result["answers"]["business_ai"]["reason"], "unknown_action")
                self.assertIs(conn.sock, connection)
            rows = receipts(target)
            self.assertEqual([r["request_id"] for r in rows if r["invoked"]], expected)
            first, second = [row["input"]["submit"] for row in rows[-3:-1]]
            self.assertEqual(first["visit"], second["visit"])
            self.assertNotEqual(first["op"], second["op"])
            self.assertTrue(all(r["model_sha256"] == provider.FP32["context.onnx"] for r in rows))
            self.assertTrue(all(r["completed"] and r["total_us"] >= r["decide_us"] >= r["inference_us"] > 0
                                for r in rows if r["invoked"]))
            raw = json.dumps(rows, ensure_ascii=False)
            for sample in examples:
                ctx = sample["input"]
                for value in [ctx["submit"]["visit"], ctx["submit"]["op"],
                              *(p["hint"] for p in ctx["display"]),
                              *(q["description"] for o in ctx["origin"] for q in o["options"])]:
                    self.assertTrue(value not in raw, "audit contains source text or unmasked alias")

    return unittest.defaultTestLoader.loadTestsFromTestCase(Loopback)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--named-inputs", type=Path, help="Optional JSONL of synthetic submit/origin/display objects")
    args = parser.parse_args()
    if args.out.resolve().is_relative_to(args.research.resolve()):
        parser.error("select a separate output directory")
    args.out.mkdir(parents=True, exist_ok=False)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Contract)
    suite.addTests(integration(args.research, args.out, args.named_inputs))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
