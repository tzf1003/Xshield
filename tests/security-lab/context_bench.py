"""Measure local order submissions through xshield-edge in Linux --network none.

Use a fresh --out directory. The client, origin, edge and service write 16-byte
request IDs. Client files separate setup, warmup and each timed round. ONNX
receipts cover only the submitted choices. --baseline measures capacity control.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

import business_ai_bench as bench
import labkit

HOST = bench.HOST
MODEL = "xshield-context-v1"
FP32 = "dec43306a6609700312c2bd90d4b9603f6ff0bee4dda6d5290187eae7b51cf8f"
PROVIDER = labkit.ROOT / "scripts" / "local_context.py"
LOGIN, LIST, APPLY = b"/login", b"/orders", b"/orders/applyChoice"
READY, SAVED = b'{"ready":true}', b'{"saved":true}'
OPTIONS = [
    {"value": "op_0123456789abcdef", "description": "修正原订单的收货日期", "right": "yes"},
    {"value": "op_fedcba9876543210", "description": "批准订单变更申请", "right": "yes"},
]
RID = b"x-xshield-request-id"


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


CHOICES = tuple(encode(dict(orderId=8101, option=option["value"])) for option in OPTIONS)


def listing(mix):
    return encode({"orders": [{"orderId": 8101, "options": OPTIONS[:1 + mix]}]})


def save(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def mode(args):
    return "capacity_control" if args.baseline else "fp32_onnx"


def isolated():
    if (sys.platform != "linux" or HOST != "127.0.0.1"
            or {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise RuntimeError("run inside Linux --network none with only lo")


class Orders:
    """An independent origin. Each issued SID must fetch the list before saving."""

    def __init__(self, mix, receipt):
        self.users = set()
        self.listed = set()
        self.orders = bench.pack(listing(mix))
        self.saved = bench.pack(SAVED)
        self.choices = CHOICES[:1 + mix]
        self.receipt = receipt
        self.counts = Counter()

    def reply(self, line, headers, body):
        method, path, _ = line.split()
        sid = headers.get(b"cookie")
        rid = headers.get(RID)
        direct = headers.get(b"x-lab-direct")
        if rid:
            bench.record_id(self.receipt, rid)
        elif not direct or not direct.isdigit() or path != APPLY:
            raise ValueError("missing gateway receipt")
        if path == LOGIN and method == b"POST" and not body and not sid:
            sid = b"SID=" + secrets.token_hex(16).encode()
            self.users.add(sid)
            self.counts["login"] += 1
            return bench.pack(READY, b"Set-Cookie: " + sid + b"; HttpOnly; Path=/\r\n")
        if path == LIST and method == b"GET" and not body and sid in self.users:
            self.listed.add(sid)
            self.counts["list"] += 1
            return self.orders
        if (path != APPLY or method != b"POST" or sid not in self.listed or body not in self.choices
                or headers.get(b"content-type") != b"application/json" or (rid and direct)):
            raise ValueError("unexpected submission")
        arm = "direct" if direct else "protected"
        self.counts[f"{arm}_{self.choices.index(body)}"] += 1
        if direct:
            return self.saved.replace(b"200 OK\r\n", b"200 OK\r\nX-Lab-Direct: " + direct + b"\r\n")
        return self.saved


def origin_server(port, folder, mix, ready):
    async def serve(reader, writer):
        try:
            while True:
                writer.write(orders.reply(*await bench.receive(reader)))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except ValueError:
            orders.counts["invalid"] += 1
        finally:
            writer.close()

    async def run():
        stop = asyncio.Event()
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
        async with await asyncio.start_server(serve, HOST, port, backlog=512):
            ready.set()
            await stop.wait()

    with (folder / "origin-0.ids").open("wb", buffering=65536) as receipt:
        orders = Orders(mix, receipt)
        asyncio.run(run())
        save(folder / "origin.json", orders.counts)


class Client(bench.Outlet):
    def __init__(self, index, edge, origin):
        super().__init__(index, edge, origin)
        self.ordinals = Counter()

    async def exchange(self, arm, path, cookie=b"", data=b"", nonce=b""):
        if arm in self.links and self.links[arm][0].at_eof():
            self.disconnect(arm)
        if arm not in self.links:
            self.links[arm] = await asyncio.open_connection(HOST, self.ports[arm], local_addr=(self.ip, 0))
        reader, writer = self.links[arm]
        method = b"GET " if path == LIST else b"POST "
        marker = b"X-Lab-Direct: " + nonce + b"\r\n" if nonce else b""
        writer.write(method + path + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n" + cookie + marker +
                     b"Content-Type: application/json\r\nContent-Length: " + str(len(data)).encode() +
                     b"\r\n\r\n" + data)
        await writer.drain()
        line, headers, body = await bench.receive(reader)
        if headers.get(b"connection", b"").lower() == b"close":
            self.disconnect(arm)
        return int(line.split()[1]), headers, body

    def disconnect(self, arm):
        if arm in self.links:
            self.links.pop(arm)[1].close()

    async def setup(self, args, receipt, counts):
        for _ in range(args.users):
            cookie = b""
            for path, expected in ((LOGIN, READY), (LIST, listing(args.mix))):
                counts["attempted"] += 1
                async with asyncio.timeout(10):
                    status, headers, body = await self.exchange("protected", path, cookie)
                counts[f"{path.decode()[1:]}_{status}"] += 1
                bench.record_id(receipt, headers.get(RID))
                if status != 200 or body != expected:
                    raise RuntimeError(f"setup {path.decode()} failed, HTTP {status}")
                if path == LOGIN:
                    sid = headers.get(b"set-cookie", b"").split(b";")[0]
                    if not sid.startswith(b"SID=") or len(sid) != 36:
                        raise RuntimeError("missing synthetic login cookie")
                    cookie = b"Cookie: " + sid + b"\r\n"
                counts["success"] += 1
            self.users.append(cookie)


async def trial(folder, clients, arm, label, seconds, args, processes):
    counts, hist, window = Counter(), Counter(), Counter()
    before = bench.resources(processes)
    start = last = time.perf_counter()
    previous = Counter()

    def snapshot(now):
        nonlocal last, previous
        delta = counts - previous
        duration = now - last
        sample = dict(delta, mode=mode(args), arm=arm, trial=label, elapsed_s=round(now - start, 4),
                      window_s=round(duration, 4), rps=round(delta["success"] / duration, 2),
                      latency_us=bench.percentiles(window), resources=bench.resources(processes))
        with (folder / "windows.jsonl").open("a") as output:
            print(json.dumps(sample), file=output)
        hist.update(window)
        window.clear()
        last, previous = now, counts.copy()

    async def worker(lane):
        tick = 0
        while time.perf_counter() < start + seconds:
            client = lane[tick % len(lane)]
            tick += 1
            cycle, index = divmod(client.ordinals[arm], len(client.users))
            client.ordinals[arm] += 1
            choice = cycle % 2 if args.mix else 0
            counts["attempted"] += 1
            counts[f"choice_{choice}"] += 1
            nonce = b""
            if arm == "direct":
                nonce = f"{0 if label == 'warmup' else label}{counts['attempted']:012d}".encode()
            begin = time.perf_counter_ns()
            try:
                async with asyncio.timeout(10):
                    status, headers, body = await client.exchange(
                        arm, APPLY, client.users[index], CHOICES[choice], nonce)
                us = (time.perf_counter_ns() - begin) // 1000
                counts["completed"] += 1
                counts[f"http_{status}"] += 1
                if arm == "protected":
                    bench.record_id(receipt, headers.get(RID))
                elif headers.get(b"x-lab-direct") != nonce or RID in headers:
                    raise ValueError("direct receipt mismatch")
                if status == 200 and body == SAVED:
                    counts["success"] += 1
                    window[us] += 1
                else:
                    counts["failures"] += 1
                    if status == 200:
                        counts["wrong_content"] += 1
            except (asyncio.IncompleteReadError, ConnectionError, TimeoutError, ValueError) as exc:
                counts[type(exc).__name__] += 1
                counts["failures"] += 1
                client.disconnect(arm)
            now = time.perf_counter()
            if now - last >= 15:
                snapshot(now)

    with ExitStack() as files:
        if arm == "protected":
            receipt = files.enter_context((folder / f"client-{label}.ids").open("wb", buffering=65536))
        async with asyncio.TaskGroup() as group:
            for i in range(args.concurrency):
                group.create_task(worker(clients[i::args.concurrency]))
    finish = time.perf_counter()
    if counts != previous:
        snapshot(finish)
    duration = finish - start
    after = bench.resources(processes)
    usage = {name: dict(peak_kib=r["peak_kib"],
                        cpu_cores=round((r["cpu_seconds"] - before[name]["cpu_seconds"]) / duration, 4))
             for name, r in after.items()}
    row = dict(counts, mode=mode(args), arm=arm, trial=label, seconds=duration, resources=usage,
               success=counts["success"], rps=counts["success"] / duration,
               latency_us=bench.percentiles(hist), failures=counts["attempted"] - counts["success"])
    bench.emit(folder, row)
    return row


async def exercise(folder, edge, origin, args, processes, rows, setup):
    clients = [Client(i, edge, origin) for i in range(args.outlets)]
    try:
        with (folder / "client-setup.ids").open("wb") as receipt:
            for i in range(0, len(clients), args.concurrency):
                async with asyncio.TaskGroup() as group:
                    for client in clients[i:i + args.concurrency]:
                        group.create_task(client.setup(args, receipt, setup))
        for label in ["warmup", *range(1, args.rounds + 1)]:
            for arm in ("direct", "protected"):
                seconds = args.seconds if arm == "protected" else args.direct_seconds
                if label == "warmup":
                    seconds = min(seconds, args.warmup) if arm == "direct" else args.warmup
                rows.append(await trial(folder, clients, arm, label, seconds, args, processes))
    finally:
        for client in clients:
            client.close()


# One fixed-size row per edge ID, in the same order. Join after drain so that
# delayed decisions are charged to the client's actual phase.
TIMES = ("queue_us", "judge_ms", "model_ms", "origin_ms", "total_ms")
MISSING = 0xffffffff
FLAGS = ("submission", "good", "sent", "full_input", "completed", "definite", "before_decision",
         "unknown", "rate_limited", "fast", "static", "unjudged", "references_complete", "source_matched")
SAMPLE = struct.Struct("<H5I")


def decision(row, sources):
    trace = row.get("trace") or {}
    ai = trace.get("business_ai") or {}
    jev = row.get("jev") or {}
    path = row["decision_path"]
    route = (row["method"], row["path"])
    submission = route == ("POST", APPLY.decode())
    session = row.get("session")
    targets = ai.get("targets") or []
    matched = (submission and len(targets) == 1 and bool(targets[0].get("object"))
               and session in sources and targets[0].get("source") == sources[session]
               and targets[0].get("origin") == "allow" and targets[0].get("conflict") is False)
    evidence = (matched and ai.get("action") == "option" and ai.get("references_complete") is True
                and ai.get("reason_source") == "reported" and ai.get("reason") == "origin_allow")
    sent = ai.get("attempts", 0) > 0
    full = sent and ai.get("partial") is False and ai.get("started_batches") == ai.get("batches") == 1
    completed = sent and ai.get("status") == "completed" and ai.get("finished_batches") == 1
    definite = completed and ai.get("model") in ("allow", "deny")
    before = definite and ai.get("mode") == "sync"
    good = (before and full and ai["model"] == "allow" and ai["attempts"] == 1
            and row["status"] == 200 and path == "jev_allow" and row["outcome"] == "allowed"
            and jev.get("model") == MODEL and jev.get("route") == "custom" and jev.get("http_status") == 200
            and not ai.get("failure") and not jev.get("failure")
            and (evidence or route in (("POST", LOGIN.decode()), ("GET", LIST.decode()))))
    if good and route == ("GET", LIST.decode()) and session:
        sources[session] = row["request_id"]
    flags = (submission, good, sent, full, completed, definite, before, ai.get("model") == "unknown",
             row["status"] == 429, path in ("fast_allow", "cached_allow"), ai.get("mode") == "static",
             row["outcome"] == "unjudged", ai.get("references_complete") is True, matched)
    timing = trace.get("timing") or {}
    values = [ai.get(k) if k == "model_ms" else timing.get(k) for k in TIMES]
    bits = sum(1 << i for i, flag in enumerate(flags) if flag)
    return good, SAMPLE.pack(bits, *(MISSING if t is None else t for t in values))


def consume(pipe, folder, processed=None):
    counts, errors, sources = Counter(), [], {}
    with (folder / "edge-0.ids").open("wb") as ids, (folder / "edge.samples").open("wb") as samples:
        for line in pipe:
            row = json.loads(line)
            if "decision_path" not in row and "business_ai" in row:
                event = row["business_ai"]
                counts["analysis_" + event["status"]] += 1
                if event["status"] == "completed":
                    counts["late"] += 1
                continue
            good, sample = decision(row, sources)
            bench.record_id(ids, row["request_id"].encode())
            samples.write(sample)
            counts["decisions"] += 1
            if processed is not None:
                processed.value = counts["decisions"]
            counts["good"] += int(good)
            ai = row["trace"].get("business_ai") or {}
            counts["attempts"] += ai.get("attempts", 0)
            counts["status_" + ai.get("status", "missing")] += 1
            counts["policy_" + ai.get("policy", "missing")] += 1
            counts["model_request_bytes"] += (row.get("jev") or {}).get("request_bytes") or 0
            if not good and len(errors) < 8:
                errors.append({k: row.get(k) for k in ("request_id", "status", "path", "decision_path", "outcome")}
                              | {k: ai.get(k) for k in ("policy", "failure", "action", "model", "reason")})
    save(folder / "decisions.json", dict(counts, listed_sessions=len(sources), examples=errors))


def partition(folder, temp, role, phases):
    """Shard the 16-byte receipts just as in business_ai_bench, preserving phase and timing."""
    with ExitStack() as files:
        streams = [files.enter_context((temp / f"{role}-{i}").open("wb")) for i in range(64)]
        if role == "edge":
            samples = files.enter_context((folder / "edge.samples").open("rb"))
        for path in sorted(folder.glob(f"{role}-*.ids")):
            if role == "client":
                tag = bytes([phases.index(path.stem.split("-", 1)[1])])
            with path.open("rb") as source:
                while data := source.read(16 * 65536):
                    if len(data) % 16:
                        raise ValueError(f"truncated {role} receipts")
                    for (rid,) in struct.iter_unpack("16s", data):
                        if role == "edge":
                            tag = samples.read(SAMPLE.size)
                            if len(tag) != SAMPLE.size:
                                raise ValueError("truncated edge samples")
                        streams[rid[-1] % 64].write(rid + tag if role in ("edge", "client") else rid)
        if role == "edge" and samples.read(1):
            raise ValueError("unmatched edge samples")


def identity_check(folder, expected, baseline):
    """Count unique calls even on failed runs. Extra or repeated IDs fail the gate."""
    phases = list(expected)
    roles = ("client", "edge", "origin", "model", "onnx")
    counts = Counter({key: 0 for role in roles for key in (role, role + "_duplicates", role + "_mismatches")})
    totals = {name: Counter(dict.fromkeys((*roles, *FLAGS), 0)) for name in phases}
    hist = {name: {key: Counter() for key in TIMES} for name in phases}
    digest = hashlib.sha256()
    examples = []
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        root = Path(temp)
        for role in roles:
            partition(folder, root, role, phases)
        for i in range(64):
            clients = {}
            for rid, idx in struct.iter_unpack("<16sB", (root / f"client-{i}").read_bytes()):
                if rid in clients:
                    counts["client_duplicates"] += 1
                    continue
                clients[rid] = phases[idx]
                totals[phases[idx]]["client"] += 1
            counts["client"] += len(clients)
            digest.update(b"".join(sorted(clients)))
            for role in roles[1:]:
                target = clients.keys()
                if role == "onnx":
                    target = set() if baseline else {rid for rid, phase in clients.items() if phase != "setup"}
                seen = set()
                fmt = "<16s" + SAMPLE.format[1:] if role == "edge" else "16s"
                for rid, *sample in struct.iter_unpack(fmt, (root / f"{role}-{i}").read_bytes()):
                    if rid in seen:
                        counts[role + "_duplicates"] += 1
                        continue
                    seen.add(rid)
                    if rid not in clients:
                        continue
                    phase = clients[rid]
                    tally = totals[phase]
                    tally[role] += 1
                    if role == "edge":
                        bits, *durations = sample
                        for j, key in enumerate(FLAGS):
                            if bits & (1 << j):
                                tally[key] += 1
                        for key, value in zip(TIMES, durations, strict=True):
                            if value == MISSING:
                                tally["missing_" + key] += 1
                            else:
                                hist[phase][key][value] += 1
                counts[role] += len(seen)
                unmatched = target ^ seen
                counts[role + "_mismatches"] += len(unmatched)
                if unmatched and len(examples) < 8:
                    rid = min(unmatched)
                    examples.append(dict(role=role, request_id="req_" + rid.hex(),
                                         phase=clients.get(rid), observed=rid in seen))
    by_phase = {}
    for phase, tally in totals.items():
        n = expected[phase]
        tally["not_sent"] = tally["edge"] - tally["sent"]
        if n is not None:
            tally["missing_client_ids"] = n - tally["client"]
            tally["missing_edge_ids"] = n - tally["edge"]
            tally["unfinished"] = n - tally["completed"]
        by_phase[phase] = dict(tally, expected=n, model_coverage=tally["model"] / n if n else None,
                               onnx_coverage=tally["onnx"] / n if n and phase != "setup" and not baseline else None,
                               timing={k: bench.percentiles(h) for k, h in hist[phase].items()})
    equal = counts["client"] > 0 and not any(
        v for k, v in counts.items() if k.endswith(("_duplicates", "_mismatches")))
    complete = all(t["expected"] == t["client"] == t["good"] > 0
                   and t["submission"] == (0 if name == "setup" else t["expected"])
                   and not any(t.get("missing_" + k) for k in TIMES) for name, t in by_phase.items())
    return dict(counts, equal=equal, complete=complete, sha256=digest.hexdigest(), phases=by_phase,
                mismatch_examples=examples)


def summarize(args, rows, setup, receipts, origin, audit):
    expected = Counter(login=args.users * args.outlets, list=args.users * args.outlets)
    for row in rows:
        for i in range(2):
            expected[f"{row['arm']}_{i}"] += row.get(f"choice_{i}", 0)
    origin_ok = expected == Counter(origin)
    verified = (origin_ok and receipts["equal"] and receipts["complete"]
                and audit.get("good") == audit.get("decisions") == receipts["client"]
                and audit.get("listed_sessions") == args.users * args.outlets
                and setup["success"] == setup["attempted"] == 2 * args.users * args.outlets
                and len(rows) == (args.rounds + 1) * 2
                and all(r["success"] and not r["failures"] for r in rows))
    trials = []
    for i in range(1, args.rounds + 1):
        pair = {r["arm"]: r for r in rows if r["trial"] == i}
        if set(pair) != {"direct", "protected"}:
            continue
        direct, protected = pair["direct"], pair["protected"]
        latency = protected["latency_us"]
        delta = {k: latency[k] - direct["latency_us"][k] for k in ("p95", "p99")
                 if k in latency and k in direct["latency_us"]}
        extra_ok = delta.get("p95", MISSING) <= 2000 and delta.get("p99", MISSING) <= 10000
        total_ok = latency.get("p95", MISSING) <= 20000 and latency.get("p99", MISSING) <= 50000
        enough = protected["rps"] >= 5000
        passed = verified and enough and (extra_ok if args.baseline else total_ok)
        phase = receipts["phases"][str(i)]
        trials.append(dict(trial=i, rps=protected["rps"], direct_rps=direct["rps"],
                           direct_us=direct["latency_us"], latency_us=latency, extra_us=delta,
                           model_coverage=phase["model_coverage"], onnx_coverage=phase["onnx_coverage"],
                           timing=phase["timing"], rps_passed=enough,
                           baseline_extra_passed=extra_ok if args.baseline else None,
                           full_chain_passed=None if args.baseline else total_ok, passed=passed))
    return dict(mode=mode(args), verified=verified,
                passed=verified and len(trials) == args.rounds and all(r["passed"] for r in trials),
                trials=trials, receipts=receipts, setup=setup, audit=audit, origin=origin,
                origin_expected=expected, origin_ok=origin_ok)


def configuration(args, folder, edge, origin, model):
    site = {"name": "orders", "hosts": [HOST], "origin": f"http://{HOST}:{origin}",
            "mode": "enforce", "session": {"cookie": "SID"}, "entries": ["GET /", "POST /login"],
            "bypass": [], "business_ai": {"evidence_ttl_minutes": 480, "on_unknown": "deny"},
            "on_jev_unavailable": "deny",
            "advanced": {"address_calls_per_minute": 600, "session_calls_per_minute": 600}}
    config = folder / "sites.json"
    save(config, [site])
    identity = secrets.token_hex(32)
    edge_env = {"XSHIELD_EDGE_LISTEN_PORTS": str(edge), "XSHIELD_EDGE_SITES_FILE": str(config),
                "XSHIELD_CONTEXT_KEY_HEX": labkit.CONTEXT_KEY_HEX, "XSHIELD_JEV_API_KEY": identity,
                "XSHIELD_JEV_ROUTE": "direct", "XSHIELD_JEV_MODEL": MODEL,
                "XSHIELD_JEV_ENDPOINT": f"http://{HOST}:{model}/judge"}
    model_env = {"XSHIELD_JEV_API_KEY": identity, "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1",
                 "MKL_NUM_THREADS": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    if "PYTHONPATH" in os.environ:
        model_env["PYTHONPATH"] = os.environ["PYTHONPATH"]
    command = [sys.executable, "-B", str(PROVIDER), "--research", str(args.research), "--port", str(model),
               "--workers", str(args.workers), "--lab-guard", "--compact", "--audit-dir", str(folder)]
    if args.baseline:
        command.append("--capacity-control")
    return edge_env, command, model_env


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def environment(args, folder):
    artifacts = {name: sha(args.research / "model" / name) for name in ("context.onnx", "vocab.json", "selection.json")}
    if artifacts["context.onnx"] != FP32:
        raise ValueError("expected the frozen FP32 context.onnx")
    details = {k: v for k, v in vars(args).items() if not isinstance(v, Path)}
    details.update(model=MODEL, mode=mode(args),
                   artifacts=artifacts, edge_sha256=sha(args.edge), provider_sha256=sha(PROVIDER),
                   script_sha256=sha(Path(__file__)), site_sha256=sha(folder / "sites.json"),
                   edge_binary=args.edge.name, machine=os.uname().machine, python=sys.version.split()[0],
                   cpus=len(os.sched_getaffinity(0)), sessions=args.users * args.outlets,
                   session_limit=600, address_group_limit=6000, connection="HTTP/1.1 keep-alive",
                   loopback_only=True, submission_bytes=len(CHOICES[0]), origin_response_bytes=len(SAVED),
                   samples=dict(format=SAMPLE.format, flags=FLAGS, times=TIMES, missing=MISSING))
    save(folder / "environment.json", details)
    return artifacts


def check_provider(args, folder, port, artifacts):
    meta = json.loads((folder / "metadata.json").read_text())
    required = dict(model=MODEL, workers=args.workers, port=port, host=HOST, lab_guard=True,
                    mode="capacity_control" if args.baseline else "fp32", compact=True,
                    model_sha256=None if args.baseline else FP32, assets=artifacts)
    if any(k not in meta or meta[k] != v for k, v in required.items()):
        raise RuntimeError("model service settings differ from the requested run")
    for role in ("model", "onnx"):
        if set(folder.glob(f"{role}-*.ids")) != {folder / f"{role}-{n}.ids" for n in range(args.workers)}:
            raise RuntimeError(f"incomplete {role} worker receipt files")


def wait_ready(process, port, name, metadata=None):
    deadline = time.monotonic() + 60
    while process.poll() is None and time.monotonic() < deadline:
        if metadata is not None and (not metadata.exists() or not metadata.stat().st_size):
            time.sleep(0.05)
            continue
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{name} did not start, exit={process.poll()}")


def stop_process(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
    try:
        return process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        return process.wait()


def stop_child(child):
    child.join(timeout=10)
    if child.is_alive():
        child.kill()
        child.join()
    return child.exitcode


def run(args):
    isolated()
    args.edge = args.edge.resolve(strict=True)
    args.research = args.research.resolve(strict=True)
    folder = args.out.resolve()
    if folder.is_relative_to(args.research):
        raise ValueError("choose an output directory outside the read-only research tree")
    folder.mkdir(parents=True, exist_ok=False)
    ports = set()
    while len(ports) < 3:
        ports.add(labkit.free_port())
    edge, origin, model = ports
    edge_env, command, model_env = configuration(args, folder, edge, origin, model)
    artifacts = environment(args, folder)
    context = mp.get_context("fork")
    ready = context.Event()
    processed = context.RawValue("Q", 0)
    fixture = context.Process(target=origin_server, args=(origin, folder, args.mix, ready))
    gateway = provider = consumer = None
    rows, setup, exits = [], Counter(), {}
    aborted = None
    fixture.start()
    try:
        if not ready.wait(10):
            raise RuntimeError("origin did not start")
        provider = subprocess.Popen(command, env=model_env, start_new_session=True)
        wait_ready(provider, model, "local_context", folder / "metadata.json")
        check_provider(args, folder, model, artifacts)
        gateway = subprocess.Popen([str(args.edge)], env=edge_env, stdout=subprocess.PIPE, start_new_session=True)
        consumer = context.Process(target=consume, args=(gateway.stdout, folder, processed))
        consumer.start()
        gateway.stdout.close()
        wait_ready(gateway, edge, "xshield-edge")
        processes = dict(client=os.getpid(), origin=fixture.pid, provider=provider.pid,
                         consumer=consumer.pid, edge=gateway.pid)
        children = Path(f"/proc/{provider.pid}/task/{provider.pid}/children").read_text().split()
        processes.update({f"provider-{i}": int(pid) for i, pid in enumerate(children)})
        try:
            asyncio.run(exercise(folder, edge, origin, args, processes, rows, setup))
        except Exception as exc:
            aborted = exc
    finally:
        drain = time.perf_counter()
        expected_count = setup["attempted"] + sum(r["attempted"] for r in rows if r["arm"] == "protected")
        while (processed.value < expected_count and consumer and consumer.is_alive()
               and time.perf_counter() - drain < 5):
            time.sleep(0.01)
        if gateway:
            exits["edge"] = stop_process(gateway)
        if consumer:
            exits["consumer"] = stop_child(consumer)
        if provider:
            exits["provider"] = stop_process(provider)
        if fixture.is_alive():
            fixture.terminate()
        exits["origin"] = stop_child(fixture)
        drain_s = time.perf_counter() - drain
        save(folder / "drain.json", dict(exits=exits, drain_s=drain_s, setup=setup))
    if exits["edge"] not in (0, -signal.SIGINT) or any(exits[k] != 0 for k in ("provider", "origin", "consumer")):
        raise RuntimeError(f"failed to drain participants: {exits}")
    expected = {"setup": setup["attempted"]}
    expected.update({str(r["trial"]): r["attempted"] for r in rows if r["arm"] == "protected"})
    if aborted:
        # An aborted trial has only a lower bound on requests. Keep the
        # partial receipts, and leave that phase's coverage indeterminate.
        for path in folder.glob("client-*.ids"):
            expected.setdefault(path.stem.split("-", 1)[1], None)
    receipts = identity_check(folder, expected, args.baseline)
    result = summarize(args, rows, setup, receipts, json.loads((folder / "origin.json").read_text()),
                       json.loads((folder / "decisions.json").read_text()))
    result["drain_s"] = drain_s
    if aborted:
        result.update(aborted=type(aborted).__name__, verified=False, passed=False)
    save(folder / "summary.json", result)
    print(json.dumps(result), flush=True)
    if aborted:
        raise aborted
    return 0 if result["passed"] else 1


def arguments(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("edge", "research", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    limits = {}
    for name, default, maximum in (("workers", 5, 32), ("seconds", 10, 1800), ("rounds", 1, 3),
                                   ("warmup", 3, 60), ("direct-seconds", 30, 600), ("concurrency", 8, 48),
                                   ("outlets", 192, 384), ("users", 8, 10)):
        option = parser.add_argument("--" + name, type=int, default=default, metavar=f"1..{maximum}")
        limits[option.dest] = maximum
    parser.add_argument("--mix", action="store_true", help="Alternate two offered options for each session")
    parser.add_argument("--baseline", action="store_true", help="Measure capacity control separately from ONNX")
    args = parser.parse_args(argv)
    if any(not 1 <= getattr(args, name) <= limit for name, limit in limits.items()) or args.concurrency > args.outlets:
        parser.error("argument outside the documented range")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
