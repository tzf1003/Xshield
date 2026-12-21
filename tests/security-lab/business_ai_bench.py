"""Fixed synthetic business workload, for an isolated Linux network namespace.

One edge, one local origin, and the project's scripted Jev answers. Each
participant keeps a separate, compact stream of gateway-issued request IDs.
Restricted to loopback: no remote endpoint or business data is accepted.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import resource
import secrets
import signal
import socket
import subprocess
import sys
import struct
import tempfile
import time
from collections import Counter

import fake_jev
import labkit

HOST = "127.0.0.1"
ORDER = "/orders/8101"
UPDATE = b'{"title":"Draft"}'
RESPONSES = {
    "/login": b'{"ready":true}',
    "/orders": b'{"items":[{"id":8101,"canView":true,"canEdit":true}]}',
    ORDER: b'{"state":"recorded"}',
}
MAX_US = 1_000_000


def record_id(stream, value):
    if not value or len(value) != 36 or value[:4] != b"req_":
        raise ValueError("missing request id")
    stream.write(bytes.fromhex(value[4:].decode()))


def pack(data, cookie=b""):
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + cookie +
            b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)


async def receive(reader):
    head = await reader.readuntil(b"\r\n\r\n")
    line, *fields = head[:-4].split(b"\r\n")
    headers = {}
    for field in fields:
        name, _, value = field.partition(b":")
        headers[name.lower()] = value.strip()
    size = int(headers.get(b"content-length", b"0"))
    if not 0 <= size <= 65536 or b"transfer-encoding" in headers:
        raise ValueError("unexpected message framing")
    return line, headers, await reader.readexactly(size)


def server(port, role, folder, index, ready):
    with (folder / f"{role}-{index}.ids").open("wb", buffering=65536) as receipt:
        async def serve(reader, writer):
            try:
                while True:
                    line, headers, data = await receive(reader)
                    rid = headers.get(b"x-xshield-request-id")
                    if role == "model":
                        record_id(receipt, rid)
                        reply = fake_jev.judge(json.loads(data))
                        response = pack(json.dumps(reply, separators=(",", ":")).encode())
                    else:
                        if rid:
                            record_id(receipt, rid)
                        path = line.split()[1].decode()
                        cookie = b""
                        if path == "/login":
                            cookie = b"Set-Cookie: SID=" + secrets.token_hex(24).encode() + b"; HttpOnly; Path=/\r\n"
                        if line.startswith(b"PATCH ") and data != UPDATE:
                            raise ValueError("update mismatch")
                        response = pack(RESPONSES[path], cookie)
                    writer.write(response)
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                writer.close()

        async def run():
            stop = asyncio.Event()
            asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
            async with await asyncio.start_server(serve, HOST, port, reuse_port=True, backlog=512):
                ready.set()
                await stop.wait()

        asyncio.run(run())


def consume(pipe, folder):
    count = Counter()
    queue, judge, model = Counter(), Counter(), Counter()
    with (folder / "edge-0.ids").open("wb") as receipt:
        for line in pipe:
            row = json.loads(line)
            trace = row["trace"]
            ai = trace.get("business_ai", {})
            good = (row["status"] == 200 and row["outcome"] == "allowed"
                    and row["decision_path"] == "jev_allow" and ai.get("mode") == "sync"
                    and ai.get("attempts") == 1 and ai.get("model") == "allow"
                    and ai.get("status") == "completed" and not ai.get("partial"))
            count["decisions"] += 1
            count["complete"] += int(good)
            count["sent"] += int(ai.get("attempts", 0) > 0)
            count["rate_limited"] += int(row["status"] == 429)
            count["bytes_in"] += trace.get("body_bytes", 0)
            count["model_request_bytes"] += (row.get("jev") or {}).get("request_bytes") or 0
            if not good and count["decisions"] - count["complete"] < 4:
                print("Unexpected decision", row.get("status"), ai.get("policy"), ai.get("failure"),
                      ai.get("action"), file=sys.stderr)
            timing = trace.get("timing", {})
            for hist, source, name in ((queue, timing, "queue_us"), (judge, timing, "judge_ms"),
                                       (model, ai, "model_ms")):
                if source.get(name) is None:
                    count["missing_" + name] += 1
                else:
                    hist[source[name]] += 1
            record_id(receipt, row["request_id"].encode())
    summary = dict(count, queue_us=percentiles(queue), judge_ms=percentiles(judge), model_ms=percentiles(model))
    (folder / "decisions.json").write_text(json.dumps(summary))


def percentiles(hist):
    values, n, observed = {}, sum(hist.values()), 0
    for latency, weight in sorted(hist.items()):
        if not weight:
            continue
        observed += weight
        for percent in (50, 95, 99):
            if percent * n <= observed * 100:
                values.setdefault(f"p{percent}", latency)
    return values


class Outlet:
    def __init__(self, index, edge, origin):
        self.ip = f"127.0.{4 + index // 240}.{1 + index % 240}"
        self.ports = {"direct": origin, "protected": edge}
        self.links = {}
        self.users = []
        self.ordinal = 0

    async def request(self, arm, path, cookie=b"", edit=False):
        if arm not in self.links:
            self.links[arm] = await asyncio.open_connection(HOST, self.ports[arm], local_addr=(self.ip, 0))
        reader, writer = self.links[arm]
        method, data = (b"PATCH", UPDATE) if edit else (b"GET", b"")
        writer.write(method + b" " + path.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n" + cookie +
                     b"Content-Type: application/json\r\nContent-Length: " + str(len(data)).encode() +
                     b"\r\n\r\n" + data)
        await writer.drain()
        line, headers, body = await receive(reader)
        ok = line.split()[1] == b"200" and body == RESPONSES[path]
        return ok, headers

    async def prepare(self, count, receipts):
        for _ in range(count):
            ok, headers = await self.request("protected", "/login")
            if not ok:
                raise RuntimeError("login failed")
            record_id(receipts, headers.get(b"x-xshield-request-id"))
            cookie = b"Cookie: " + headers[b"set-cookie"].split(b";")[0] + b"\r\n"
            ok, headers = await self.request("protected", "/orders", cookie)
            if not ok:
                raise RuntimeError("initial list failed")
            record_id(receipts, headers.get(b"x-xshield-request-id"))
            self.users.append(cookie)

    def close(self):
        for _, writer in self.links.values():
            writer.close()


def emit(folder, data):
    line = json.dumps(data)
    print(line, flush=True)
    with (folder / "trials.jsonl").open("a") as output:
        output.write(line + "\n")


def resources(processes):
    """Linux cumulative CPU and high water marks for the actual participants."""
    readings = {}
    for role, pid in processes.items():
        proc = Path("/proc") / str(pid)
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        peak = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmHWM:"))
        readings[role] = dict(cpu_seconds=(int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
                              peak_kib=int(peak.split()[1]))
    return readings


async def trial(folder, clients, receipts, arm, label, seconds, args, processes):
    hist = Counter()
    counts = Counter()
    before = resources(processes)
    begin = time.perf_counter()
    end = begin + seconds
    previous = begin
    prior = Counter()

    def snapshot(now):
        nonlocal previous, prior
        window = now - previous
        delta = counts - prior
        if not delta["completed"] or window <= 0:
            return
        sample = dict(arm=arm, trial=label, elapsed_s=round(now-begin, 3), window_s=round(window, 3),
                      completed=delta["completed"], failures=delta["completed"]-delta["success"],
                      rps=round(delta["success"] / window, 2), resources=resources(processes))
        with (folder / "windows.jsonl").open("a") as output:
            print(json.dumps(sample), file=output)
        prior = counts.copy()
        previous = now

    async def worker(lane):
        tick = 0
        while time.perf_counter() < end:
            client = lane[tick % len(lane)]
            tick += 1
            index = client.ordinal
            client.ordinal += 1
            edit = args.mix and tick % 4 == 0
            cookie = client.users[index % len(client.users)]
            t = time.perf_counter_ns()
            async with asyncio.timeout(8):
                ok, headers = await client.request(arm, ORDER, cookie, edit)
            elapsed = (time.perf_counter_ns() - t) // 1000
            counts["completed"] += 1
            counts["success"] += int(ok)
            counts["edits"] += int(edit)
            if ok:
                hist[min(MAX_US, elapsed)] += 1
            if arm == "protected":
                record_id(receipts, headers.get(b"x-xshield-request-id"))
            if counts["completed"] % 256 == 0 and time.perf_counter() - previous >= 15:
                snapshot(time.perf_counter())

    await asyncio.gather(*(worker(clients[i::args.concurrency]) for i in range(args.concurrency)))
    finish = time.perf_counter()
    elapsed = finish - begin
    snapshot(finish)
    after = resources(processes)
    participants = {role: dict(peak_kib=data["peak_kib"],
                               cpu_cores=round((data["cpu_seconds"] - before[role]["cpu_seconds"]) / elapsed, 4))
                    for role, data in after.items()}
    row = dict(counts, arm=arm, trial=label, seconds=round(elapsed, 4), resources=participants,
               rps=round(counts["success"] / elapsed, 2), latency_us=percentiles(hist),
               failures=counts["completed"] - counts["success"], over_one_second=hist[MAX_US])
    emit(folder, row)
    return row


async def exercise(folder, edge, origin, args, processes):
    clients = [Outlet(i, edge, origin) for i in range(args.outlets)]
    try:
        with (folder / "client-0.ids").open("wb") as receipts:
            for i in range(0, len(clients), 8):
                await asyncio.gather(*(client.prepare(args.users, receipts) for client in clients[i:i+8]))
            await trial(folder, clients, receipts, "protected", "warmup", args.warmup, args, processes)
            for i in range(args.rounds):
                for arm in ("direct", "protected"):
                    seconds = args.seconds if arm == "protected" else min(args.seconds, args.direct_seconds)
                    await trial(folder, clients, receipts, arm, i + 1, seconds, args, processes)
    finally:
        for client in clients:
            client.close()


def identity_check(folder):
    """Match all four ID sets exactly, using bounded-memory partitions."""
    roles = ("client", "origin", "edge", "model")
    counts = {}
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        for role in roles:
            streams = [open(Path(temp) / f"{role}-{i}", "wb") for i in range(64)]
            try:
                for path in folder.glob(f"{role}-*.ids"):
                    with path.open("rb") as source:
                        while chunk := source.read(16 * 65536):
                            if len(chunk) % 16:
                                raise ValueError("truncated evidence")
                            for (value,) in struct.iter_unpack("16s", chunk):
                                streams[value[-1] % 64].write(value)
            finally:
                for stream in streams:
                    stream.close()
        digest = hashlib.sha256()
        for i in range(64):
            observed = {}
            for role in roles:
                data = (Path(temp) / f"{role}-{i}").read_bytes()
                ids = {value for (value,) in struct.iter_unpack("16s", data)}
                observed[role] = ids
                counts[role] = counts.get(role, 0) + len(ids)
                counts[role + "_duplicates"] = counts.get(role + "_duplicates", 0) + len(data) // 16 - len(ids)
            for role in roles[1:]:
                key = role + "_mismatches"
                counts[key] = counts.get(key, 0) + len(observed["client"] ^ observed[role])
            digest.update(b"".join(sorted(observed["client"])))
    counts["equal"] = counts["client"] > 0 and not any(
        v for k, v in counts.items() if k.endswith(("_duplicates", "_mismatches")))
    counts["sha256"] = digest.hexdigest()
    return counts


def run(args):
    folder = args.out.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    if set(os.listdir("/sys/class/net")) != {"lo"}:
        raise RuntimeError("use an isolated Linux network namespace with only loopback")
    engine = labkit.EDGE.resolve()
    context = mp.get_context("fork")
    with tempfile.TemporaryDirectory() as temp:
        ports = {labkit.free_port() for _ in range(3)}
        if len(ports) != 3:
            raise RuntimeError("port allocation")
        edge, origin, model = ports
        site = {"name": "orders", "origin": f"http://{HOST}:{origin}", "hosts": [HOST], "mode": "enforce",
                "session": {"cookie": "SID"}, "entries": ["GET /login", "GET /orders"], "business_ai": {},
                "advanced": {"address_calls_per_minute": 600, "session_calls_per_minute": 600}}
        config = Path(temp) / "sites.json"
        config.write_text(json.dumps([site]))
        env = {"XSHIELD_EDGE_LISTEN_PORTS": str(edge), "XSHIELD_EDGE_SITES_FILE": str(config),
               "XSHIELD_CONTEXT_KEY_HEX": secrets.token_hex(32), "XSHIELD_JEV_ROUTE": "direct",
               "XSHIELD_JEV_API_KEY": secrets.token_hex(24), "XSHIELD_JEV_ENDPOINT": f"http://{HOST}:{model}"}
        details = {k: v for k, v in vars(args).items() if k != "out"}
        details.update(edge_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),
                       fake_sha256=hashlib.sha256(Path(fake_jev.__file__).read_bytes()).hexdigest(),
                       python=sys.version.split()[0], machine=os.uname().machine, sessions=args.outlets * args.users,
                       script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                       site_sha256=hashlib.sha256(config.read_bytes()).hexdigest(),
                       update_bytes=len(UPDATE), order_response_bytes=len(RESPONSES[ORDER]),
                       session_limit=600, users_per_outlet=args.users, address_group_limit=6000,
                       loopback_only=True, model="fake_jev.judge", connection="HTTP/1.1 keep-alive")
        (folder / "environment.json").write_text(json.dumps(details, indent=2))
        children = []
        processes = {"client": os.getpid()}
        gateway = consumer = None
        try:
            for role, port, n in (("origin", origin, 1), ("model", model, args.replicas)):
                for i in range(n):
                    ready = context.Event()
                    child = context.Process(target=server, args=(port, role, folder, i, ready))
                    child.start()
                    children.append(child)
                    processes[f"{role}-{i}"] = child.pid
                    if not ready.wait(5):
                        raise RuntimeError("fixture not ready")
            gateway = subprocess.Popen([str(engine)], stdout=subprocess.PIPE, env=env)
            consumer = context.Process(target=consume, args=(gateway.stdout, folder))
            consumer.start()
            gateway.stdout.close()
            for _ in range(100):
                try:
                    with socket.create_connection((HOST, edge), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("edge not ready")
            processes.update(edge=gateway.pid, consumer=consumer.pid)
            asyncio.run(exercise(folder, edge, origin, args, processes))
        finally:
            drain_start = time.perf_counter()
            if gateway:
                gateway.send_signal(signal.SIGINT)
                try:
                    gateway.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait()
            if consumer:
                consumer.join(timeout=10)
                if consumer.is_alive():
                    consumer.terminate()
                    consumer.join(timeout=5)
            for child in children:
                child.terminate()
                child.join(timeout=5)
        if (not gateway or gateway.returncode not in (0, -signal.SIGINT) or not consumer
                or consumer.exitcode != 0 or any(c.exitcode != 0 for c in children)):
            raise RuntimeError("gateway, fixture or log consumer failed to drain")
    drain_s = time.perf_counter() - drain_start
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    verified = identity_check(folder)
    audit = json.loads((folder / "decisions.json").read_text())
    rows = [json.loads(s) for s in (folder / "trials.jsonl").read_text().splitlines()]
    trials = []
    for i in range(1, args.rounds+1):
        direct, protected = (r for r in rows if r["trial"] == i)
        delta = {p: protected["latency_us"][p] - direct["latency_us"][p] for p in ("p95", "p99")
                 if p in protected["latency_us"] and p in direct["latency_us"]}
        passed = (not protected["failures"] and not direct["failures"] and protected["rps"] >= 5000
                  and delta.get("p95", 1e6) <= 2000 and delta.get("p99", 1e6) <= 10000)
        trials.append(dict(trial=i, rps=protected["rps"], extra_us=delta, passed=passed))
    expected = args.users * args.outlets * 2 + sum(r["completed"] for r in rows if r["arm"] == "protected")
    passed = (verified["equal"] and expected == verified["client"] == audit["complete"] == audit["sent"]
              and not any(v for key, v in audit.items() if key.startswith("missing_"))
              and all(r["passed"] for r in trials) and not rows[0]["failures"])
    result = dict(passed=passed, trials=trials, four_way=verified, audit=audit, expected=expected,
                  drain_s=round(drain_s, 4),
                  child_peak_kib=usage.ru_maxrss, child_cpu_seconds=usage.ru_utime+usage.ru_stime)
    (folder / "summary.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    return 0 if passed else 1


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    limits = {}
    for name, default, maximum in (("outlets", 192, 384), ("users", 8, 10), ("concurrency", 8, 48),
                                   ("warmup", 3, 60), ("seconds", 10, 1800), ("rounds", 1, 3),
                                   ("direct-seconds", 30, 600), ("replicas", 4, 8)):
        option = parser.add_argument("--" + name, type=int, default=default, metavar=f"1..{maximum}")
        limits[option.dest] = maximum
    parser.add_argument("--mix", action="store_true", help="One title update for every three detail reads")
    args = parser.parse_args()
    if any(not 1 <= getattr(args, name) <= limit for name, limit in limits.items()) or args.concurrency > args.outlets:
        parser.error("argument outside the documented range")
    return args


if __name__ == "__main__":
    raise SystemExit(run(arguments()))
