"""Compare delivery of fixed synthetic orders directly and through two local edge configurations.

    rtk python3 tests/security-lab/authorization_bench.py --seconds 3 --out DIR [--release]

Each workload uses one client and equal request counts in all three arms. The reported
rate is completed requests per active client second. See docs/04 section 4.7.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import labkit
from authorization_fixture import HOST, Origin, Receipt, orders, site_spec
from fake_jev import FakeJev

MODEL_BUDGET = 600  # Per session per minute, including warmup. Never time a 429 as a successful request.
WARMUP_CYCLES = 5
BATCH_CYCLES = 16
ARMS = ("direct", "baseline", "protected")
DESKS = {"gold": "admin", "blue": "editor"}
REQUESTS = {
    "fast": ("gold", "POST", "/export", None),
    "response": ("blue", "GET", "/summary?view=brief", None),
    "model": ("gold", "POST", "/export", {"note": "Quarterly review"}),
}
WORKLOADS = {**{key: (key,) for key in REQUESTS}, "mixed": tuple(REQUESTS)}
MEASURES = ("p50_ms", "p95_ms", "p99_ms", "requests_per_second")


def build_loopback_edge(folder: Path, release: bool) -> Path:
    """Link the real edge library to the same main with only its listener narrowed to loopback.

    The shipping binary binds all interfaces. Keep its source, binary and Cargo targets intact.
    Ask Cargo for this build's exact artifacts rather than globbing a shared target directory.
    """
    source = (labkit.ROOT / "crates/xshield-edge/src/main.rs").read_text(encoding="utf-8")
    listener = 'format!("0.0.0.0:{port}")'
    if HOST != "127.0.0.1" or source.count(listener) != 1 or source.count("0.0.0.0") != 1:
        raise RuntimeError("网关监听配置已变化，请先核对回环监听地址")
    source = source.replace(listener, 'format!("127.0.0.1:{port}")')
    binary = folder / ("edge-loopback.exe" if os.name == "nt" else "edge-loopback")
    cargo = ["cargo", "build", "--frozen", "-p", "xshield-edge", "--lib", "--message-format=json-render-diagnostics"]
    rustc = ["rustc", "--edition=2024", "--crate-name", "edge_loopback", "-o", str(binary)]
    if release:
        cargo.append("--release")
        rustc.append("-O")
    build = subprocess.run(cargo, cwd=labkit.ROOT, stdout=subprocess.PIPE, text=True, check=True)
    needed = {"xshield_edge", "xshield_judge", "xshield_postgres", "sqlx", "tokio"}
    for line in build.stdout.splitlines():
        event = json.loads(line)
        for search in event.get("linked_paths", []):
            rustc.extend(["-L", search])
        name = event.get("target", {}).get("name")
        if name in needed:
            (library,) = (path for path in event["filenames"] if path.endswith(".rlib"))
            rustc.extend(["--extern", f"{name}={library}"])
            if name == "xshield_judge":
                rustc.extend(["-L", f"dependency={Path(library).parent}"])
            needed.remove(name)
    if needed:
        raise RuntimeError("缺少网关依赖产物，请核对本地 Cargo 缓存")
    subprocess.run([*rustc, "-"], cwd=labkit.ROOT, input=source, text=True, check=True)
    return binary


@contextmanager
def local_gateway(folder: Path, binary: Path, origin: Origin, protected: bool):
    spec = site_spec(origin.server_port, "enforce")
    if not protected:
        del spec["authorization"]
    spec["advanced"] = {"allow_cache_minutes": 0, "session_calls_per_minute": MODEL_BUDGET}
    config = folder / ("protected.json" if protected else "baseline.json")
    config.write_text(json.dumps([spec]), encoding="utf-8")
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    with ExitStack() as stack:
        fake = FakeJev()
        fake.start()
        stack.callback(fake.stop)
        keep = {k: os.environ[k] for k in ("PATH", "TMPDIR", "TEMP", "SystemRoot") if k in os.environ}
        with patch.object(labkit, "EDGE", binary), patch.dict(os.environ, keep, clear=True):
            edge = labkit.Edge(config, fake.url, port)
        stack.callback(edge.stop)
        yield edge, fake


@dataclass
class Client:
    name: str
    origin: Origin
    edge: labkit.Edge | None = None
    fake: FakeJev | None = None
    cookies: dict[str, str] = field(default_factory=dict, repr=False)
    samples: list[int] = field(default_factory=list, repr=False)
    elapsed_ns: int = 0
    counts: Counter = field(default_factory=Counter)

    @property
    def port(self) -> int:
        return self.edge.port if self.edge else self.origin.server_port

    def login(self) -> None:
        for desk, role in DESKS.items():
            reply = labkit.request(self.port, HOST, "POST", "/login", json_body={"desk": desk})
            cookies = [v.split(";", 1)[0] for k, v in reply.headers if k.lower() == "set-cookie" and v.startswith("SID=")]
            if reply.status != 200 or len(cookies) != 1 or reply.json().get("user", {}).get("role") != role:
                raise RuntimeError(f"{self.name} 合成登录失败")
            if self.edge and (not reply.request_id or not self.edge.record_for(reply.request_id)):
                raise RuntimeError(f"{self.name} 缺少登录判定")
            self.cookies[desk] = cookies[0]
        self.clear_evidence()

    def clear_evidence(self) -> None:
        """Only one arm runs at a time. Retain timings and counts across batches, not request bodies."""
        with self.origin.lock:
            self.origin.receipts.clear()
        if self.edge:
            with self.edge.lock:
                self.edge.records.clear()
                self.edge._by_id.clear()  # labkit's record_for index retains the same records
        if self.fake:
            with self.fake.lock:
                self.fake.states.clear()
                self.fake.bodies.clear()

    def batch(self, kinds: tuple[str, ...], *, warmup: bool = False) -> None:
        """Time complete HTTP exchanges only. Join the three evidence streams after timing."""
        samples, replies = [], []
        port = self.port
        started = time.perf_counter_ns()
        for kind in kinds:
            desk, method, path, payload = REQUESTS[kind]
            begin = time.perf_counter_ns()
            reply = labkit.request(port, HOST, method, path, json_body=payload, cookie=self.cookies[desk])
            samples.append(time.perf_counter_ns() - begin)
            replies.append(reply)
            if reply.status != 200:
                raise RuntimeError(f"{self.name}/{kind} 预期 HTTP 200，收到 {reply.status}")
        elapsed = time.perf_counter_ns() - started
        if self.edge:
            for reply in replies:
                if not reply.request_id or not self.edge.record_for(reply.request_id):
                    raise RuntimeError(f"{self.name} 缺少判定记录")
        records = self.edge.records if self.edge else []
        calls = len(self.fake.states) if self.fake else 0
        counts = verify_batch(self.name, kinds, replies, self.origin.receipts, records, calls)
        self.clear_evidence()
        if not warmup:
            self.samples.extend(samples)
            self.elapsed_ns += elapsed
            self.counts.update(counts)


def verify_batch(arm: str, kinds: tuple[str, ...], replies: list[labkit.Reply], receipts: list[Receipt],
                 records: list[dict], calls: int) -> Counter:
    """Require the same business response and the intended execution path for every sample."""
    proxied = arm != "direct"
    expected_logs = len(kinds) if proxied else 0
    by_id = {record.get("request_id"): record for record in records}
    if (len(replies) != len(kinds) or len(receipts) != len(kinds)
            or len(records) != expected_logs or len(by_id) != expected_logs
            or calls != (kinds.count("model") if proxied else 0)):
        raise RuntimeError(f"{arm} 客户端、源站、判定或 FakeJev 计数不一致")
    counts = Counter(requests=len(kinds), origin=len(receipts), decisions=len(records), fake_calls=calls)
    for kind, reply, receipt in zip(kinds, replies, receipts, strict=True):
        _, method, path, payload = REQUESTS[kind]
        if (receipt.route != f"{method} {path}" or receipt.payload != payload or receipt.request_id != reply.request_id
                or reply.status != 200 or receipt.status != reply.status or receipt.body != reply.body):
            raise RuntimeError(f"{arm}/{kind} 请求或交付内容不符")
        counts[kind] += 1
        if not proxied:
            if reply.request_id is not None:
                raise RuntimeError("直连收到了网关标识")
            continue
        record = by_id.pop(reply.request_id, None)
        decision_path = "jev_allow" if kind == "model" else "fast_allow"
        route = path.partition("?")[0]
        if (not record or not reply.request_id or record.get("status") != 200 or record.get("outcome") != "allowed"
                or record.get("method") != method or record.get("path") != route
                or record.get("decision_path") != decision_path or (record.get("jev") or {}).get("failure")):
            raise RuntimeError(f"{arm}/{kind} 网关判定与预期路径不符")
        trace = record.get("trace") or {}
        if trace.get("partly_judged"):
            raise RuntimeError(f"{arm}/{kind} 判定不完整")
        auth = trace.get("authorization")
        if arm == "protected":
            if (not auth or auth.get("reason") != "matched" or auth.get("rule") != f"{method} {route}"
                    or auth.get("response") != ("allowed" if kind == "response" else None)):
                raise RuntimeError(f"{arm}/{kind} 授权检查证据不符")
            counts["authorized"] += 1
            if kind == "response":
                counts["inspected_responses"] += 1
        elif auth is not None:
            raise RuntimeError("基准配置意外执行了授权规则")
        counts[decision_path] += 1
    return counts


def summarize(client: Client) -> dict:
    ordered = sorted(client.samples)
    n = len(ordered)
    if not n or client.elapsed_ns <= 0 or client.counts["requests"] != n:
        raise RuntimeError(f"{client.name} 计时样本与已核验请求数不符")
    return {
        "counts": dict(client.counts), "seconds": client.elapsed_ns / 1e9,
        "requests_per_second": n * 1e9 / client.elapsed_ns,
        **{f"p{q}_ms": ordered[math.ceil(n * q / 100) - 1] / 1e6 for q in (50, 95, 99)},
    }


def compare(clients: list[Client], cycle: tuple[str, ...], seconds: float, *, wait_for_budget: bool = False) -> dict:
    """Rotate the first arm per batch. Complete an equal number of whole cycles in each arm."""
    for client in clients:
        client.login()
        client.batch(cycle * WARMUP_CYCLES, warmup=True)
    remaining = MODEL_BUDGET - WARMUP_CYCLES if "model" in cycle else None
    cycles = 0
    waited = 0.0
    stop = "duration"
    while sum(c.elapsed_ns for c in clients) < seconds * 1e9:
        if remaining == 0:
            if not wait_for_budget:
                stop = "model_budget"
                break
            print("本轮 FakeJev 调用预算用完，等待一分钟后继续计时。", file=sys.stderr, flush=True)
            start = time.monotonic()
            time.sleep(60.1)
            waited += time.monotonic() - start
            remaining = MODEL_BUDGET
        size = BATCH_CYCLES if remaining is None else min(BATCH_CYCLES, remaining)
        for client in clients:
            client.batch(cycle * size)
        cycles += size
        if remaining is not None:
            remaining -= size
        clients = clients[1:] + clients[:1]
    arms = {c.name: summarize(c) for c in clients}
    if set(arms) != set(ARMS) or any(arms[a]["counts"]["requests"] != cycles * len(cycle) for a in ARMS):
        raise RuntimeError("三组请求数不一致")
    deltas = {f"{after}_minus_{before}": {key: arms[after][key] - arms[before][key] for key in MEASURES}
              for after, before in (("baseline", "direct"), ("protected", "direct"), ("protected", "baseline"))}
    return {"cycles": cycles, "stop": stop, "budget_wait_seconds": waited,
            "arms": {a: arms[a] for a in ARMS}, "deltas": deltas}


def benchmark(seconds: float, release: bool, *, wait_for_budget: bool = False) -> dict:
    workloads = {}
    with tempfile.TemporaryDirectory(prefix="authorization-bench-") as directory:
        folder = Path(directory)
        binary = build_loopback_edge(folder, release)
        for name, cycle in WORKLOADS.items():
            with (orders() as origin, local_gateway(folder, binary, origin, False) as baseline,
                  local_gateway(folder, binary, origin, True) as protected):
                clients = [Client("direct", origin), Client("baseline", origin, *baseline),
                           Client("protected", origin, *protected)]
                workloads[name] = compare(clients, cycle, seconds, wait_for_budget=wait_for_budget)
    return {"profile": "release" if release else "debug", "model": "FakeJev", "concurrency": 1,
            "target_seconds_per_workload": seconds, "warmup_cycles": WARMUP_CYCLES,
            "model_calls_per_minute": MODEL_BUDGET, "workloads": workloads}


def render_bench(report: dict) -> str:
    lines = ["# 本机授权开销", "",
             f"构建 `{report['profile']}`，固定合成订单与 FakeJev，单客户端串行短连接。每种负载三组合计目标 "
             f"{report['target_seconds_per_workload']:g} 秒，每组预热 {report['warmup_cycles']} 轮。",
             "", "direct 为直连，baseline 为基础网关，protected 为启用授权规则的同版网关。差值为前者减后者。",
             "分位数为客户端收完完整响应的耗时。吞吐按每组完成数除以该组计时秒数计算。", "",
             "| 负载 | 组 | 请求 | 源站 | 判定 | Fake 调用 | 授权 | 响应检查 | 秒 | p50 ms | p95 ms | p99 ms | 请求/秒 |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for name, workload in report["workloads"].items():
        for arm, result in workload["arms"].items():
            counts = result["counts"]
            lines.append(f"| {name} | {arm} | {counts['requests']} | {counts['origin']} | {counts['decisions']} | "
                         f"{counts['fake_calls']} | {counts.get('authorized', 0)} | {counts.get('inspected_responses', 0)} | "
                         f"{result['seconds']:.3f} | " + " | ".join(f"{result[k]:.3f}" for k in MEASURES) + " |")
    lines += ["", "| 负载 | 差值 | p50 ms | p95 ms | p99 ms | 请求/秒 |", "|---|---|---:|---:|---:|---:|"]
    for name, workload in report["workloads"].items():
        for comparison, diff in workload["deltas"].items():
            lines.append(f"| {name} | {comparison.replace('_minus_', ' − ')} | "
                         + " | ".join(f"{diff[k]:+.3f}" for k in MEASURES) + " |")
    capped = [k for k, w in report["workloads"].items() if w["stop"] == "model_budget"]
    if capped:
        lines += ["", "、".join(capped) + " 达到本地模型调用预算，三组同步结束，以表中实际计时为准。"]
    for name, workload in report["workloads"].items():
        if workload.get("budget_wait_seconds"):
            lines += ["", f"{name} 另等待模型预算恢复 {workload['budget_wait_seconds']:.3f} 秒，已从计时中扣除。"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="回环授权基准，固定合成订单、同版 edge 和 FakeJev")
    parser.add_argument("--seconds", "--duration", type=float, default=3.0, help="每种负载的三组合计计时秒数")
    parser.add_argument("--wait-for-budget", action="store_true", help="模型预算耗尽时等一分钟继续，默认三组同步结束当前负载")
    parser.add_argument("--release", action="store_true", help="使用 Cargo release 构建，默认复用 debug 构建")
    parser.add_argument("--out", type=Path, default=labkit.TARGET / "effectiveness" / "authorization-bench")
    args = parser.parse_args(argv)
    if not math.isfinite(args.seconds) or args.seconds <= 0:
        parser.error("--seconds 必须为正的有限数")
    try:
        report = benchmark(args.seconds, args.release, wait_for_budget=args.wait_for_budget)
        text = render_bench(report)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "bench.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (args.out / "bench.md").write_text(text, encoding="utf-8")
    except (OSError, ValueError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
        print(f"基准中止，{error}", file=sys.stderr)
        return 1
    print(text)
    print(f"报告 {args.out / 'bench.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
