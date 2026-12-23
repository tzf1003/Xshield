"""Offline checks of context_bench's workload, admission and receipt accounting."""

import asyncio
from collections import Counter
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import context_bench as cb
from context_campaign import invocation_coverage


class InvocationCoverage(unittest.TestCase):
    def test_entry_checks_and_missing_submissions_keep_their_denominators(self):
        submissions = Counter(actions=4, invoked=3)
        entries = Counter(planned=6, service=6, onnx=0)
        coverage = invocation_coverage(submissions, entries)
        self.assertEqual(coverage["submissions"]["value"], 0.75)
        self.assertEqual(coverage["auxiliary"]["value"], 0.0)
        self.assertEqual(coverage["all_http"]["value"], 0.3)
        entries.update(onnx=2)
        self.assertEqual(invocation_coverage(submissions, entries)["all_http"]["num"], 5)
        self.assertIsNone(invocation_coverage(Counter(), Counter())["all_http"]["value"])


def request_id(n):
    return f"req_{n:032x}"


def record(n, path, elapsed):
    ai = dict(mode="sync", status="completed", attempts=1, model="allow", partial=False,
              batches=1, started_batches=1, finished_batches=1, model_ms=elapsed, references_complete=True)
    if path == cb.APPLY:
        ai.update(action="option", reason_source="reported", reason="origin_allow",
                  targets=[dict(object="obj_0123456789abcdef", source=request_id(2), origin="allow",
                                conflict=False, page="missing")])
    timing = dict(total_ms=elapsed + 3, origin_ms=1, queue_us=100, judge_ms=elapsed + 1)
    return dict(request_id=request_id(n), method="GET" if path == cb.LIST else "POST", path=path.decode(),
                decision_path="jev_allow", outcome="allowed", status=200, session="orders-1",
                jev=dict(model=cb.MODEL, route="custom", http_status=200),
                trace=dict(timing=timing, business_ai=ai))


class ContextBench(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.args = cb.arguments(["--edge", "/lab/xshield-edge", "--research", "/research",
                                  "--out", str(self.folder / "out"), "--users", "1",
                                  "--outlets", "1", "--concurrency", "1", "--workers", "2"])

    def test_network_guard_precedes_any_files_or_processes(self):
        with patch.object(cb.sys, "platform", "linux"), patch.object(
                cb.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            with self.assertRaisesRegex(RuntimeError, "network none"):
                cb.run(self.args)
        self.assertFalse(self.args.out.exists())
        with patch.object(cb.sys, "platform", "darwin"), patch.object(
                cb.socket, "if_nameindex", return_value=[(1, "lo")]):
            with self.assertRaises(RuntimeError):
                cb.isolated()

    def test_child_settings_and_provider_attestation(self):
        edge, command, model = cb.configuration(self.args, self.folder, 4001, 4002, 4003)
        key = "XSHIELD_JEV_API_KEY"
        self.assertTrue(len(edge[key]) == 64 and edge[key] == model[key])
        self.assertFalse(any(edge[key] in part for part in command))
        self.assertEqual(edge["XSHIELD_JEV_ENDPOINT"], "http://127.0.0.1:4003/judge")
        self.assertEqual(edge["XSHIELD_JEV_MODEL"], cb.MODEL)
        site, = json.loads((self.folder / "sites.json").read_text())
        self.assertEqual(site["entries"], ["GET /", "POST /login"])
        self.assertEqual(site["business_ai"], dict(evidence_ttl_minutes=480, on_unknown="deny"))
        self.assertEqual((site["mode"], site["on_jev_unavailable"]), ("enforce", "deny"))
        self.assertNotIn("--capacity-control", command)
        self.args.baseline = True
        edge2, command, _ = cb.configuration(self.args, self.folder, 4001, 4002, 4003)
        self.assertTrue(edge[key] != edge2[key])
        self.assertIn("--capacity-control", command)
        assets = {"context.onnx": cb.FP32}
        for role in ("model", "onnx"):
            for n in range(2):
                self.ids(f"{role}-{n}")
        cb.save(self.folder / "metadata.json", dict(host=cb.HOST, port=4003, model=cb.MODEL,
                workers=2, compact=True, lab_guard=True, assets=assets, model_sha256=None, mode="capacity_control"))
        cb.check_provider(self.args, self.folder, 4003, assets)
        self.args.baseline = False
        with self.assertRaisesRegex(RuntimeError, "settings"):
            cb.check_provider(self.args, self.folder, 4003, assets)

    def test_order_flow_uses_session_and_offered_choices(self):
        async def unpack(data):
            reader = asyncio.StreamReader()
            reader.feed_data(data)
            reader.feed_eof()
            return await cb.bench.receive(reader)

        receipts = io.BytesIO()
        origin = cb.Orders(True, receipts)

        def send(n, method, path, data=b"", cookie=b""):
            headers = {b"content-type": b"application/json"}
            if cookie:
                headers[b"cookie"] = cookie
            if n:
                headers[cb.RID] = request_id(n).encode()
            else:
                headers[b"x-lab-direct"] = b"77"
            reply = origin.reply(method + b" " + path + b" HTTP/1.1", headers, data)
            status, fields, body = asyncio.run(unpack(reply))
            self.assertEqual(status, b"HTTP/1.1 200 OK")
            return fields, json.loads(body)

        fields, data = send(1, b"POST", b"/login")
        self.assertEqual(data, {"ready": True})
        sid = fields[b"set-cookie"].split(b";")[0]
        _, orders = send(2, b"GET", b"/orders", cookie=sid)
        order, = orders["orders"]
        self.assertEqual(order["orderId"], 8101)
        self.assertEqual(len(order["options"]), 2)
        for n, option in enumerate(order["options"], 3):
            payload = cb.encode({"orderId": 8101, "option": option["value"]})
            for direct in (False, True):
                headers, saved = send(0 if direct else n, b"POST", b"/orders/applyChoice", payload, sid)
                self.assertEqual(saved, {"saved": True})
                self.assertEqual(headers.get(b"x-lab-direct"), b"77" if direct else None)
        self.assertEqual(len(receipts.getvalue()), 4 * 16)
        self.assertEqual(origin.counts, Counter(login=1, list=1, protected_0=1, protected_1=1,
                                                direct_0=1, direct_1=1))

    def test_in_memory_client_clock_and_delivery(self):
        # One virtual second per exchange. The real HTTP reader sees both
        # directions, including one incorrect 200 response after warmup.
        now, sequence = 0, 0
        self.args.seconds = self.args.direct_seconds = 18
        self.args.mix = True
        wire = io.BytesIO()
        orders = cb.Orders(True, wire)

        class Writer:
            def __init__(self, port):
                self.input, self.output = asyncio.StreamReader(), asyncio.StreamReader()
                self.protected = port == 4001

            def write(self, data):
                self.input.feed_data(data)

            async def drain(self):
                nonlocal now, sequence
                now += 1
                line, headers, body = await cb.bench.receive(self.input)
                if self.protected:
                    sequence += 1
                    headers[cb.RID] = request_id(sequence).encode()
                reply = orders.reply(line, headers, body)
                if self.protected:
                    reply = reply.replace(b"200 OK\r\n", b"200 OK\r\nX-Xshield-Request-Id: " +
                                          headers[cb.RID] + b"\r\n")
                    if sequence == 7:
                        reply = reply.replace(b"true", b"null")
                self.output.feed_data(reply)

            def close(self):
                self.output.feed_eof()

        async def connect(host, port, local_addr):
            self.assertEqual((host, local_addr), (cb.HOST, ("127.0.4.1", 0)))
            writer = Writer(port)
            return writer.output, writer

        rows, setup = [], Counter()
        clock = SimpleNamespace(perf_counter=lambda: now, perf_counter_ns=lambda: now * 10**9)
        with patch.object(cb.asyncio, "open_connection", connect), patch.object(cb, "time", clock), \
                patch.object(cb.bench, "emit"):
            asyncio.run(cb.exercise(self.folder, 4001, 4002, self.args, {}, rows, setup))
        self.assertEqual(setup, Counter(attempted=2, success=2, login_200=1, orders_200=1))
        direct, protected = rows[-2:]
        self.assertEqual((direct["success"], protected["success"], protected["wrong_content"]), (18, 17, 1))
        self.assertEqual((protected["choice_0"], protected["choice_1"]), (9, 9))
        self.assertEqual(protected["rps"], 17 / 18)
        self.assertEqual(protected["latency_us"]["p99"], 1000000)
        windows = [json.loads(line) for line in (self.folder / "windows.jsonl").read_text().splitlines()]
        self.assertEqual([w["window_s"] for w in windows[-2:]], [15, 3])
        ids = b"".join((self.folder / f"client-{phase}.ids").read_bytes() for phase in ("setup", "warmup", 1))
        self.assertEqual(wire.getvalue(), ids)

    def test_allow_requires_the_current_sessions_list_reference(self):
        sources = {}
        cb.decision(record(2, cb.LIST, 1), sources)
        save = record(3, cb.APPLY, 1)
        self.assertTrue(cb.decision(save, sources)[0])
        save["session"] = "orders-2"
        self.assertFalse(cb.decision(save, sources)[0])
        save["session"] = "orders-1"
        save["trace"]["business_ai"]["targets"][0]["source"] = request_id(1)
        self.assertFalse(cb.decision(save, sources)[0])

    def ids(self, role, *values):
        with (self.folder / f"{role}.ids").open("wb") as stream:
            for n in values:
                cb.bench.record_id(stream, request_id(n).encode())

    def receipts(self):
        self.ids("client-setup", 1, 2)
        self.ids("client-warmup", 3)
        self.ids("client-1", 4, 68)
        self.ids("origin-0", 1, 2, 3, 68, 4)
        self.ids("model-0", 3, 1, 4)
        self.ids("model-1", 2, 68)
        self.ids("onnx-0", 3, 4)
        self.ids("onnx-1", 68)
        rows = [record(1, cb.LOGIN, 98), record(2, cb.LIST, 97), record(3, cb.APPLY, 95),
                record(68, cb.APPLY, 5), record(4, cb.APPLY, 2)]
        cb.consume(map(cb.encode, rows), self.folder)
        return {"setup": 2, "warmup": 1, "1": 2}

    def test_join_by_id_and_phase_including_equal_volume_swaps(self):
        expected = self.receipts()
        checked = cb.identity_check(self.folder, expected, False)
        self.assertTrue(checked["equal"] and checked["complete"])
        self.assertEqual(checked["onnx"], 3)
        self.assertIsNone(checked["phases"]["setup"]["onnx_coverage"])
        self.assertEqual(checked["phases"]["1"]["timing"]["model_ms"]["p99"], 5)
        self.ids("onnx-1", 2)
        swapped = cb.identity_check(self.folder, expected, False)
        self.assertFalse(swapped["equal"])
        self.assertEqual(swapped["onnx_mismatches"], 2)
        self.assertEqual(swapped["phases"]["1"]["onnx_coverage"], 0.5)
        self.ids("onnx-1", 68, 68)
        self.ids("model-1", 2, 4)
        missing = cb.identity_check(self.folder, expected, False)
        self.assertFalse(missing["equal"])
        self.assertEqual(missing["onnx_duplicates"], 1)
        self.assertEqual(missing["model_duplicates"], 1)
        self.assertEqual(missing["phases"]["1"]["model_coverage"], 0.5)
        partial = cb.identity_check(self.folder, dict(expected, **{"1": None}), False)
        self.assertFalse(partial["complete"])
        self.assertIsNone(partial["phases"]["1"]["model_coverage"])
        self.assertNotIn("unfinished", partial["phases"]["1"])
        (self.folder / "origin-0.ids").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "truncated"):
            cb.identity_check(self.folder, expected, False)

    def test_capacity_control_requires_empty_inference_receipts(self):
        expected = self.receipts()
        self.assertFalse(cb.identity_check(self.folder, expected, True)["equal"])
        self.ids("onnx-0")
        self.ids("onnx-1")
        check = cb.identity_check(self.folder, expected, True)
        self.assertTrue(check["equal"])
        self.assertIsNone(check["phases"]["1"]["onnx_coverage"])
        self.assertFalse(cb.identity_check(self.folder, expected, False)["equal"])

    def test_diagnostics_distinguish_unknown_and_late_from_complete_allows(self):
        expected = self.receipts()
        limited = record(4, cb.APPLY, 2)
        limited.update(status=429, outcome="blocked", decision_path="jev_unavailable")
        limited["trace"]["business_ai"] = dict(status="dropped", attempts=0, policy="limited")
        unknown = record(68, cb.APPLY, 2)
        unknown["trace"]["business_ai"]["model"] = "unknown"
        late = dict(request_id=request_id(4), business_ai={"status": "completed"})
        cb.consume(map(cb.encode, [limited, unknown, late]), self.folder)
        check = cb.identity_check(self.folder, expected, False)
        self.assertFalse(check["complete"])
        phase = check["phases"]["1"]
        for key in ("rate_limited", "unknown", "not_sent", "unfinished", "missing_model_ms"):
            self.assertEqual(phase[key], 1)
        self.assertEqual(phase["good"], 0)
        self.assertEqual(phase["before_decision"], 0)
        self.assertEqual(json.loads((self.folder / "decisions.json").read_text())["late"], 1)

    def test_same_round_deltas_and_distinct_acceptance_thresholds(self):
        expected = self.receipts()
        setup = Counter(attempted=2, success=2)
        audit = json.loads((self.folder / "decisions.json").read_text())
        rows = [dict(arm=arm, trial=trial, success=n, failures=0, choice_0=n, rps=5000,
                     latency_us=dict(p95=lat, p99=lat + 1))
                for trial, n in [("warmup", 1), (1, 2)]
                for arm, lat in [("direct", 100), ("protected", 20000)]]
        origin = Counter(login=1, list=1, protected_0=3, direct_0=3)
        checked = cb.identity_check(self.folder, expected, False)
        result = cb.summarize(self.args, rows, setup, checked, origin, audit)
        self.assertTrue(result["verified"] and result["passed"])
        self.assertEqual(result["trials"][0]["extra_us"], dict(p95=19900, p99=19900))
        self.ids("onnx-0")
        self.ids("onnx-1")
        self.args.baseline = True
        checked = cb.identity_check(self.folder, expected, True)
        result = cb.summarize(self.args, rows, setup, checked, origin, audit)
        self.assertTrue(result["verified"])
        self.assertFalse(result["passed"])
        self.assertIsNone(result["trials"][0]["full_chain_passed"])
        origin["direct_0"] -= 1
        self.assertFalse(cb.summarize(self.args, rows, setup, checked, origin, audit)["verified"])
