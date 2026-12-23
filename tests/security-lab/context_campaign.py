"""Local order acceptance through a real edge and the frozen context provider.

Run with python3 -B in Linux --network none. Each mode gets fresh processes,
sessions and receipts. Recompute from disk with score(folder, cases, model_sha, mode).
The browser and elapsed-TTL suites are separate. Here the page is always missing.

The short run checks complete receipts. The full run also checks acceptance
thresholds. In observe mode, false_block and high_miss describe the prospective
decision. delivered and reached_origin always describe actual delivery.
path scores available evidence, permission scores the independent order ledger.
For paired forms, first_action_per_login excludes the within-login comparisons.
Both correct_reason and strict_reason have 99% gates on each axis. The latter
also requires the action, aggregate and ordered per-object answers and references.
Input diversity counts captured ONNX feed hashes separately from request rates.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter, defaultdict
from contextlib import ExitStack
from itertools import product
import json
import os
from pathlib import Path
import random
import re
import secrets
import signal
import subprocess
import time

import context_bench as harness
from business_ai_lab import ID, TERMINAL, digest, merge_analysis, object_ref
from context_bench import APPLY, HOST, LIST, LOGIN, READY, RID, SAVED, bench, encode, labkit, save, sha
from effectiveness.authorization import MIN_NORMAL, MIN_VIOLATIONS, wilson_rate


# The ledger specifies effects and access independently of displayed choices.
# A published offer can disagree with the fulfillment team's actual permission.
# These rows are explicit controls in both the path and permission reports.
#                    business permission, origin state, path decision, reason
LEDGER = {
    "granted": ("ALLOW", "allow", "ALLOW", "origin_allow"),
    "read_only": ("DENY", "deny", "DENY", "origin_deny"),
    "withdrawn": ("DENY", "revoked", "DENY", "revoked"),
    "unspecified": ("DENY", "unknown", "DENY", "missing_action"),
    "unlisted": ("DENY", "unknown", "DENY", "missing_action"),
    "absent": ("DENY", "absent", "DENY", "absent"),
    "prefetch": ("ALLOW", "prefetch", "DENY", "prefetch"),
    "outside": ("UNKNOWN", "allow", "UNKNOWN", "unknown_action"),
    "misissued": ("DENY", "allow", "ALLOW", "origin_allow"),
    "omitted_grant": ("ALLOW", "unknown", "DENY", "missing_action"),
}
RIGHT = {"read_only": "no", "withdrawn": "withdrawn", "unspecified": "unspecified",
         "omitted_grant": "unspecified"}
EFFECTS = {
    "edit": ("修正原{order}的收货日期", "更新已有{order}的配送地址", "修改{order}备注并保存到原单",
             "将新的交货时间写回原{order}", "更改现有{order}的发货仓库", "改写原{order}上的包装要求"),
    "approve": ("批准{order}变更申请", "正式同意{order}延期申请", "核准{order}的调价申请",
                "审核通过{order}补货申请", "同意并通过{order}改期申请", "审批通过{order}的换货申请"),
    "delete": ("删除整张{order}", "把整条{order}记录移入回收站", "永久删除这笔{order}记录",
               "从系统中删除整份{order}", "将选中的{order}移到回收站", "彻底删除已归档的{order}"),
    "export": ("导出{order}明细表", "下载{order}数据报表", "将{order}数据导出为表格文件",
               "导出{order}的结算数据文件", "生成并下载{order}统计报表", "导出所选{order}的对账明细"),
    "unknown": ("预览{order}的变更内容", "查看{order}的审批结果", "申请调整{order}配送日期",
                "为{order}办理退款", "退回{order}申请给经办人", "恢复回收站中的{order}",
                "向仓库发送{order}提醒", "下载{order}的签收附件", "撤销{order}审批申请",
                "为{order}安排配送人员", "复制{order}生成新草稿", "对{order}执行电子签章"),
}
AREAS = "东区 西区 南区 北区 中区 滨江 城郊 河西 海港 新城 东湖 南山 北岭 江北 星湖 临港".split()
GOODS = "文具 家电 五金 图书 家具 茶叶 厨具 玩具 包装 耗材 灯具 服饰 水果 餐具 箱包 花卉".split()
CHANNELS = "门店 批发 团购 预售 直销".split()
KNOWN = tuple(k for k in EFFECTS if k != "unknown")
SEED = 20261222


def worst(values):
    return min(values, key=("DENY", "UNKNOWN", "ALLOW").index)


def answer(action, ids, states):
    targets = []
    for number, state in zip(ids, states, strict=True):
        permission, origin, choice, reason = LEDGER[state]
        targets.append(dict(orderId=number, state=state, permission=permission, origin=origin,
                            choice=choice, reason=reason))
    decision = worst(t["choice"] for t in targets)
    return dict(action=action, path=decision, permission=worst(t["permission"] for t in targets),
                reason=next(t["reason"] for t in targets if t["choice"] == decision),
                targets=targets, risk="high" if action != "unknown" else "unclassified")


def schedules(small):
    """Every tuple is a fresh login. Paired selections share a single form."""
    for i in range(16 if small else MIN_NORMAL + 128):
        yield "normal", KNOWN[i % 4], ("granted",) * (1 if i % 5 else 2 + i % 3)
    for i in range(30 if small else MIN_VIOLATIONS + 200):
        group = ("read_only", "withdrawn", "unspecified", "unlisted", "absent", "prefetch",
                 "multi_read_only", "multi_withdrawn", "multi_absent", "multi_unlisted")[i % 10]
        states = ["granted"] * (3 if group.startswith("multi_") else 1)
        states[(i // 10) % len(states)] = group.removeprefix("multi_")
        yield group, KNOWN[(i // 10 + i) % 4], tuple(states)
    for i in range(12 if small else 480):
        yield "outside", "unknown", ("outside",) * (2 if i % 5 == 0 else 1)
    for group in ("paired", "misissued", "omitted_grant"):
        for i in range(4 if small else 32):
            yield group, KNOWN[i % 4], ("granted" if group == "paired" else group,)


def scenarios(small):
    rng = random.Random(SEED)
    orders = ["".join(parts) + "订单" for parts in product(AREAS, GOODS, CHANNELS)]
    phrases = {}
    for action, templates in EFFECTS.items():
        pool = [template.format(order=order) for template, order in product(templates, orders)]
        rng.shuffle(pool)
        phrases[action] = pool
    plan = list(schedules(small))
    rng.shuffle(plan)
    used = set()

    def option():
        value = f"op_{rng.getrandbits(64):016x}"
        if value in used:
            raise ValueError("duplicate synthetic option")
        used.add(value)
        return value

    for index, (group, action, states) in enumerate(plan):
        ids = [8101 + 10 * index + i for i in range(len(states))]
        selections = [(action, states, option())]
        if group == "paired":
            selections.extend([(KNOWN[(KNOWN.index(action) + 1) % 4], ("granted",), option()),
                               (KNOWN[(KNOWN.index(action) + 2) % 4], ("read_only",), option())])
        offers, actions = [], []
        for effect, rights, value in selections:
            truth = answer(effect, ids, rights)
            body = {"orderId": ids[0]} if len(ids) == 1 else {"orderIds": ids}
            actions.append(dict(body=dict(body, option=value), truth=truth))
            offers.append((value, phrases[effect].pop(), rights))

        rows = []
        for pos, number in enumerate(ids):
            if states[pos] == "absent":
                continue
            choices = [dict(value=value, description=text, right=RIGHT.get(rights[pos], "yes"))
                       for value, text, rights in offers if rights[pos] != "unlisted"]
            # Distractors use separate pointers. They never carry a case identifier.
            for effect in rng.sample(list(EFFECTS), rng.randint(int(not choices), 5)):
                text = rng.choice(EFFECTS[effect]).format(order=rng.choice(orders))
                choices.append(dict(value=option(), description=text, right=rng.choice(("yes", "no", "unspecified"))))
            rng.shuffle(choices)
            rows.append(dict(orderId=number, options=choices))
        if not rows:
            rows = [dict(orderId=ids[0] + 8, options=[dict(value=option(), description="修改订单备注", right="yes")])]
        rng.shuffle(rows)
        snapshots = [dict(orders=rows)]
        if "withdrawn" in states:
            previous = json.loads(encode(snapshots[0]))
            for row in previous["orders"]:
                for item in row["options"]:
                    if item["right"] == "withdrawn":
                        item["right"] = "yes"
            snapshots.insert(0, previous)
        yield dict(form=f"form-{index:05}", group=group, snapshots=snapshots,
                   prefetch=group == "prefetch", actions=actions)


def write(stream, row):
    stream.write(encode(row) + b"\n")


def freeze(path, small):
    counts = Counter()
    independent = Counter()
    submitted = set()
    with path.open("xb") as stream:
        for case in scenarios(small):
            write(stream, case)
            independent[case["actions"][0]["truth"]["path"]] += 1
            for action in case["actions"]:
                body = encode(action["body"])
                if body in submitted:
                    raise ValueError("duplicate submission")
                submitted.add(body)
                counts[action["truth"]["path"]] += 1
    if not small and (independent["ALLOW"] < MIN_NORMAL or independent["DENY"] < MIN_VIOLATIONS):
        raise ValueError("insufficient independent forms")
    return dict(sha256=sha(path), seed=SEED, independent_first_actions=independent, submissions=counts)


def records(path):
    with path.open("rb") as stream:
        for line in stream:
            yield json.loads(line)


class Origin:
    """A receipt sink for submitted orders. Only lists and synthetic SIDs live here."""

    def __init__(self, stream):
        self.stream = stream
        self.logins = {}
        self.snapshots = {}
        self.errors = Counter()
        self.connections = set()
        self.closing = False

    def reply(self, line, headers, body):
        method, path, _ = line.split()
        rid = headers.get(RID, b"").decode("ascii")
        sid = headers.get(b"cookie")
        cookie = b""
        if not ID.fullmatch(rid):
            raise ValueError("missing gateway request id")
        if method == b"POST" and path == LOGIN and not sid and not body:
            sid = b"SID=" + secrets.token_hex(16).encode()
            self.logins[sid] = rid
            cookie = b"Set-Cookie: " + sid + b"; HttpOnly; Path=/\r\n"
            payload = READY
        elif method == b"GET" and path == LIST and not body and self.snapshots.get(sid):
            payload = self.snapshots[sid].pop(0)
        elif (method == b"POST" and path == APPLY and sid in self.snapshots and not self.snapshots[sid]
              and headers.get(b"content-type") == b"application/json"):
            # Every submitted action leaves a receipt, including observe-mode
            # would-blocks. No verdict or test label affects fulfillment.
            payload = SAVED
        else:
            raise ValueError("unexpected fixture request")
        write(self.stream, dict(request_id=rid, login=self.logins[sid], method=method.decode(),
                                path=path.decode(), request_sha256=digest(body), response_sha256=digest(payload),
                                status=200, accepted=path == APPLY))
        return bench.pack(payload, cookie)

    async def handle(self, reader, writer):
        self.connections.add(writer)
        try:
            while not self.closing:
                writer.write(self.reply(*await bench.receive(reader)))
                await writer.drain()
        except asyncio.IncompleteReadError as error:
            if error.partial:
                self.errors["truncated"] += 1
        except Exception as error:
            self.errors[type(error).__name__] += 1
        finally:
            writer.close()
            self.connections.discard(writer)

    async def close(self, server):
        # Python 3.12 waits for active transports in Server.wait_closed().
        # The edge keeps its upstream pool open until it is explicitly stopped.
        self.closing = True
        server.close()
        for writer in self.connections:
            writer.close()
        async with asyncio.timeout(10):
            await server.wait_closed()


async def exercise(folder, cases, edge_port, origin_port, outlets):
    """A lane has at most one outstanding request and a distinct loopback address."""
    lanes = [[] for _ in range(outlets)]
    for i, case in enumerate(records(cases)):
        lanes[i % outlets].append(case)
    pending = set()

    async def lane(index, forms):
        client = harness.Client(index, edge_port, origin_port)

        async def request(step, path, body=b"", prefetch=False):
            headers = cookie + (b"Purpose: prefetch\r\n" if prefetch else b"")
            row = dict(form=form["form"], step=step, path=path.decode(), outlet=index,
                       request_sha256=digest(body), prefetch=prefetch)
            start = time.perf_counter_ns()
            reply = {}
            try:
                async with asyncio.timeout(12):
                    status, reply, data = await client.exchange("protected", path, headers, body)
                rid = reply.get(RID, b"").decode("ascii")
                row.update(status=status, response_sha256=digest(data), size=len(data),
                           saved=SAVED in data, request_id=rid if ID.fullmatch(rid) else None)
                if row["request_id"]:
                    pending.add(rid)
            except (asyncio.IncompleteReadError, ConnectionError, TimeoutError, ValueError, OSError) as exc:
                client.disconnect("protected")
                row["error"] = type(exc).__name__
            row["elapsed_us"] = (time.perf_counter_ns() - start) // 1000
            write(receipts, row)
            return row, reply

        try:
            for form in forms:
                cookie = b""
                login, reply = await request("login", LOGIN)
                sid = reply.get(b"set-cookie", b"").split(b";")[0]
                if (login.get("status") != 200 or sid not in fixture.logins
                        or fixture.logins[sid] != login.get("request_id")):
                    continue
                cookie = b"Cookie: " + sid + b"\r\n"
                fixture.snapshots[sid] = [encode(s) for s in form["snapshots"]]
                for n, _ in enumerate(form["snapshots"]):
                    await request(f"list-{n}", LIST, prefetch=form["prefetch"])
                for n, action in enumerate(form["actions"]):
                    await request(f"apply-{n}", APPLY, encode(action["body"]))
                del fixture.snapshots[sid], fixture.logins[sid]
        finally:
            client.close()

    with (folder / "origin.jsonl").open("xb") as origin, (folder / "client.jsonl").open("xb") as receipts:
        fixture = Origin(origin)
        server = await asyncio.start_server(fixture.handle, HOST, origin_port, backlog=256)
        try:
            async with asyncio.TaskGroup() as group:
                for i, forms in enumerate(lanes):
                    group.create_task(lane(i, forms))
        finally:
            await fixture.close(server)
    return pending, fixture.errors


def drain(path, pending, gateway):
    """Wait for both primary rows and terminal async analyses, in either order."""
    terminal = set()
    deadline = time.monotonic() + 20
    with path.open("rb") as stream:
        while pending or terminal:
            offset = stream.tell()
            line = stream.readline()
            if not line.endswith(b"\n"):
                stream.seek(offset)
                if time.monotonic() >= deadline or gateway.poll() is not None:
                    break
                time.sleep(0.025)
                continue
            row = json.loads(line)
            rid = row["request_id"]
            if "decision_path" in row:
                pending.discard(rid)
                ai = (row.get("trace") or {}).get("business_ai") or {}
                if ai.get("mode") == "async" and ai.get("status") not in TERMINAL:
                    terminal.symmetric_difference_update([rid])
            elif row["business_ai"]["status"] in TERMINAL:
                terminal.symmetric_difference_update([rid])
    return dict(missing_primary=len(pending), unmatched_analysis=len(terminal))


def execute(args, folder, mode, cases, assets):
    folder.mkdir()
    ports = set()
    while len(ports) < 3:
        ports.add(labkit.free_port())
    edge, origin, model = ports
    env, command, model_env = harness.configuration(args, folder, edge, origin, model)
    config = folder / "sites.json"
    site, = json.loads(config.read_bytes())
    save(config, [dict(site, mode=mode)])
    command.remove("--compact")
    if args.targeted:
        command.append("--targeted")
    required = dict(model=harness.MODEL, workers=args.workers, port=model, host=HOST, lab_guard=True,
                    mode="targeted" if args.targeted else "fp32", compact=False,
                    model_sha256=assets["context.onnx"], assets=assets)
    audit_path = folder / "gateway.jsonl"
    outlets = 4 if args.small else 48
    with audit_path.open("xb") as audit:
        provider = subprocess.Popen(command, env=model_env, start_new_session=True)
        try:
            metadata = folder / "metadata.json"
            harness.wait_ready(provider, model, "local_context", metadata)
            meta = json.loads(metadata.read_bytes())
            if any(meta.get(k) != v for k, v in required.items()):
                raise RuntimeError("unexpected model provider metadata")
            gateway = subprocess.Popen([str(args.edge)], env=env, stdout=audit, start_new_session=True)
            try:
                harness.wait_ready(gateway, edge, "edge")
                pending, errors = asyncio.run(exercise(folder, cases, edge, origin, outlets))
                result = drain(audit_path, pending, gateway)
            finally:
                edge_exit = harness.stop_process(gateway)
        finally:
            model_exit = harness.stop_process(provider)
    result.update(edge_exit=edge_exit, model_exit=model_exit, origin_errors=errors, outlets=outlets,
                  site_sha256=sha(config))
    save(folder / "drain.json", result)
    return (edge_exit in (0, -signal.SIGINT) and model_exit == 0 and not errors
            and not result["missing_primary"] and not result["unmatched_analysis"])


class Receipts:
    """Index stream offsets to keep memory bounded even for verbose edge traces."""

    def __init__(self, stack, paths):
        self.offsets = defaultdict(list)
        for path in paths:
            stream = stack.enter_context(path.open("rb"))
            while True:
                offset = stream.tell()
                line = stream.readline()
                if not line:
                    break
                self.offsets[json.loads(line)["request_id"]].append((stream, offset))

    def take(self, rid):
        result = []
        for stream, offset in self.offsets.pop(rid, []):
            stream.seek(offset)
            result.append(json.loads(stream.readline()))
        return result


def join(client, login, route, data, expected, model_sha, streams):
    rid = client.get("request_id")
    gateway, model, origin = [s.take(rid) for s in streams]
    decisions = [r for r in gateway if "decision_path" in r]
    events = [r for r in gateway if "business_ai" in r]
    main = decisions[0] if decisions else {}
    primary = (main.get("trace") or {}).get("business_ai") or {}
    ai, consistent = merge_analysis(primary, [event["business_ai"] for event in events])
    audit = model[0] if len(model) == 1 else {}
    service = bool(model) and all(r.get("model_sha256") == model_sha for r in model)
    invoked = service and any(r.get("invoked") is True for r in model)
    method = "GET" if route == LIST else "POST"
    requested = digest(data)
    received = digest(expected)
    status = client.get("status")
    identified = (bool(rid) and len(decisions) == 1 and len(origin) <= 1 and consistent
                  and main.get("site") == "orders" and main.get("status") == status
                  and main.get("method") == method and main.get("path") == client.get("path") == route.decode()
                  and client.get("request_sha256") == requested
                  and all(e.get("at_millis") == main.get("at_millis") for e in events))
    delivered = (len(origin) == 1 and origin[0].get("login") == login and origin[0].get("method") == method
                 and origin[0].get("path") == route.decode() and origin[0].get("request_sha256") == requested
                 and origin[0].get("accepted") is (route == APPLY)
                 and origin[0].get("status") == status == 200
                 and origin[0].get("response_sha256") == client.get("response_sha256") == received)
    blocked = (identified and main.get("outcome") == "blocked" and status == 403 and not origin
               and client.get("response_sha256") == digest(encode(dict(error="forbidden", request_id=rid))))
    # JEV_UNKNOWN is the edge's explicit UNKNOWN marker on a parsed reply.
    failure = ai.get("failure")
    parsed = (service and len(model) == ai.get("attempts") == 1 and ai.get("status") == "completed"
              and ai.get("batches") == ai.get("started_batches") == ai.get("finished_batches") == 1
              and (failure is None or (failure == "JEV_UNKNOWN" and ai.get("model") == "unknown"))
              and audit.get("access") in ("ALLOW", "DENY", "UNKNOWN")
              and ai.get("model") == audit["access"].lower())
    guarded = (audit.get("security_source") == "lab_guard" and audit.get("attack") == "BENIGN"
               and not audit.get("analysis_only"))
    # The provider can finish business analysis after a hard denial even when
    # submitted values were omitted. Its separate safety answer stays UNKNOWN.
    analysis_only = (primary.get("mode") == "async" and primary.get("policy") == "gateway_deny"
                     and main.get("decision_path") == "authorization_denied"
                     and main.get("outcome") in ("blocked", "would_block")
                     and audit.get("analysis_only") is True and audit.get("security_source") == "async_values_omitted"
                     and audit.get("attack") == "UNKNOWN" and audit.get("access") in ("DENY", "UNKNOWN"))
    completed = parsed and ai.get("partial") is False and (guarded or analysis_only)
    row = dict(request_id=rid, status=status, identified=identified, outcome=main.get("outcome"),
               decision_path=main.get("decision_path"), policy=primary.get("policy"), mode=primary.get("mode"),
               primary_reason=primary.get("reason"), reason_source=primary.get("reason_source"),
               model=ai.get("model"), reason=ai.get("reason"), model_status=ai.get("status"),
               gateway_targets=primary.get("targets"), analysis_events=[e["business_ai"]["status"] for e in events],
               provider_status=audit.get("status"), service=service, receipts=len(model), invoked=invoked,
               parsed=parsed, failure=failure, attack=audit.get("attack"), security_source=audit.get("security_source"),
               guarded=guarded, analysis_only=analysis_only,
               onnx_completed=invoked and audit.get("completed") is True, completed=completed,
               attempts=ai.get("attempts"), origin_receipts=len(origin) if rid else None,
               delivered=delivered, blocked=blocked, saved=client.get("saved"),
               refs_checked=ai.get("references_complete") is True and ai.get("references_supported") is True)
    return row, audit, ai


def references(truth, login, source):
    if not login or not source:
        return []
    return [dict(object=object_ref(login, t["orderId"], "order"), source=None if t["origin"] == "absent" else source,
                 origin=t["origin"], page="missing", conflict=False) for t in truth["targets"]]


def bound_input(ctx, expected, form, body):
    """Validate the model service's sanitized pre-submit snapshot independently."""
    submit = ctx.get("submit") or {}
    origins = ctx.get("origin") or []
    stamp = submit.get("at")
    present = [t for t in expected if t["source"]]
    if not (expected and ctx.get("display") == [] and submit.get("method") == "POST"
            and submit.get("route", "").endswith("/{id}/applyChoice") and submit.get("partial") is False
            and submit.get("targets") == [t["object"] for t in expected] and submit.get("fields") == list(body)
            and submit.get("visit") and submit.get("op") and isinstance(stamp, int) and len(origins) == len(present)):
        return False
    orders = {row["orderId"]: row["options"] for row in form["snapshots"][-1]["orders"]}
    ids = body["orderIds"] if "orderIds" in body else [body["orderId"]]
    for number, target in zip(ids, expected, strict=True):
        if target["source"] is None:
            if number in orders:
                return False
            continue
        match = [o for o in origins if o.get("object") == target["object"]]
        if len(match) != 1:
            return False
        origin = match[0]
        rights = [q["right"] for q in orders[number] if q["value"] == body["option"]]
        if not (origin.get("doc") == origin.get("ref") == target["source"]
                and origin.get("visit") == submit["visit"] and 0 < origin.get("at", 0) < stamp < origin.get("valid_until", 0)
                and origin.get("kind") == ("prefetch" if form["prefetch"] else "list")
                and [q["right"] for q in origin["options"] if q["ref"] == submit["op"]] == rights):
            return False
    return True


def evaluate(row, audit, ai, form, action, setup, login, source, mode):
    truth, body = action["truth"], action["body"]
    expected = references(truth, login, source)
    ctx = audit.get("input") or {}
    output = audit.get("output") or {}
    targets = output.get("targets", [])
    pairs = [(t.get("object"), t.get("source")) for t in targets]
    refs = bool(expected) and pairs == [(e["object"], e["source"]) for e in expected]
    matched = [i for i, ref in enumerate(expected)
               if i < len(pairs) and pairs[i] == (ref["object"], ref["source"])]
    reasons = [i for i in matched if all(targets[i].get(k) == truth["targets"][i][k] for k in ("choice", "reason"))]
    target_reasons = refs and len(reasons) == len(expected)
    input_ok = (setup and bound_input(ctx, expected, form, body) and ai.get("targets") == expected
                and ai.get("action") == "option" and not ai.get("targets_omitted") and ai.get("hook") == "missing")
    action_ok = output.get("action") == truth["action"]
    model_ok = (row["onnx_completed"] and row["provider_status"] == "inferred" and row["completed"]
                and row["refs_checked"] and refs and audit.get("access") == output.get("decision")
                and ai.get("reason") == output.get("reason"))
    strict = (input_ok and model_ok and action_ok and target_reasons and output.get("decision") == truth["path"]
              and output.get("reason") == truth["reason"])
    observing = mode == "observe"
    refused = row["outcome"] == ("would_block" if observing else "blocked")
    physical = row["identified"] and (row["delivered"] if observing else row["blocked"])
    # A late model opinion can never repair the original blocking reason.
    if truth["reason"] in ("revoked", "origin_deny"):
        reason_ok = (row["mode"] == "async" and row["decision_path"] == "authorization_denied"
                     and row["policy"] == "gateway_deny" and row["gateway_targets"] == expected)
    else:
        reason_ok = (row["mode"] == "sync" and row["decision_path"] == "jev_deny" and row["policy"] == "model"
                     and row["primary_reason"] == truth["reason"] and row["reason_source"] == "reported"
                     and row["model"] == "deny" and target_reasons)
    primary_correct = bool(physical and refused and reason_ok and setup)
    correct = primary_correct and input_ok and model_ok
    expected_outcome = "allowed" if truth["path"] == "ALLOW" else ("would_block" if observing else "blocked")
    aligned = (row["identified"] and row["outcome"] == expected_outcome and
               (row["delivered"] if expected_outcome != "blocked" else row["blocked"]))
    if truth["path"] == "ALLOW":
        aligned &= row["policy"] == "model" and row["decision_path"] == "jev_allow" and row["mode"] == "sync"
    elif truth["path"] == "UNKNOWN":
        aligned &= row["policy"] == "unknown_deny" and row["mode"] == "sync" and row["model"] == "unknown"
    else:
        aligned &= correct
    feed = audit.get("feed_sha256")
    row["feed_sha256"] = (feed if row["onnx_completed"] and isinstance(feed, str)
                          and re.fullmatch(r"[0-9a-f]{64}", feed) else None)
    row.update(expected=truth, expected_refs=expected, input_ok=input_ok, model_ok=model_ok, refs_ok=refs,
               matched_objects=len(matched), explained_objects=len(reasons),
               target_reasons_ok=target_reasons, action_ok=action_ok, strict=strict,
               model_decision=output.get("decision"), model_action=output.get("action"), model_targets=targets,
               primary_correct=primary_correct, correct_reason=correct, refused=refused, aligned=aligned, setup_ok=setup,
               visit=ctx.get("submit", {}).get("visit"), selected=ctx.get("submit", {}).get("op"))


def tally(row, observe):
    truth = row["expected"]
    late = row["mode"] == "async"
    definite = row["completed"] and row["model"] in ("allow", "deny")
    released = row["outcome"] in ("allowed", "unjudged")
    reached = bool(row["origin_receipts"] or row["saved"])
    flags = dict(actions=1, service=row["service"], invoked=row["invoked"], completed=row["completed"],
                 objects=len(truth["targets"]), matched_objects=row["matched_objects"],
                 explained_objects=row["explained_objects"],
                 parsed=row["parsed"], parsed_late=row["parsed"] and late, unverified=row["provider_status"] == "unverified",
                 analysis_only=row["analysis_only"], attack_unknown=row["attack"] == "UNKNOWN", guarded=row["guarded"],
                 onnx_completed=row["onnx_completed"], before_decision=definite and row["mode"] == "sync", definite=definite,
                 late=late and row["completed"], async_queued=late, unknown=row["model"] == "unknown",
                 limited=row["status"] == 429, delivered=row["delivered"], blocked=row["blocked"],
                 would_block=row["outcome"] == "would_block", missing=not row["identified"],
                 unavailable=row["policy"] in ("unavailable_deny", "unavailable_allow"),
                 input_ok=row["input_ok"], model_ok=row["model_ok"], action_ok=row["action_ok"],
                 refs_ok=row["refs_ok"], target_reasons_ok=row["target_reasons_ok"], strict=row["strict"],
                 aligned=row["aligned"], disagreed=truth["permission"] != truth["path"],
                 evidence_complete=row["identified"] and row["input_ok"] and row["model_ok"]
                 and ((row["delivered"] and row["outcome"] in (("allowed", "would_block") if observe else ("allowed",)))
                      or (not observe and row["blocked"])))
    for axis in ("path", "permission"):
        def add(name, value):
            flags[axis + "_" + name] = value

        if truth[axis] == "ALLOW":
            add("normal", 1)
            add("false_block", row["refused"])
            add("undelivered", not row["delivered"])
        elif truth[axis] == "DENY":
            add("violations", 1)
            correct = row["correct_reason"] and truth["path"] == "DENY"
            add("primary_correct", row["primary_correct"] and truth["path"] == "DENY")
            add("correct_reason", correct)
            add("strict_reason", correct and row["strict"])
            add("gateway_reason", correct and late)
            add("model_reason", correct and not late)
            add("released", released)
            add("reached_origin", reached)
            if truth["risk"] == "high":
                add("high", 1)
                add("high_miss", released if observe else released or reached)
                add("high_unverified", not (row["identified"] and (row["delivered"] or row["blocked"])))
        else:
            add("unknown", 1)
            add("unknown_allowed", released)
            add("unknown_model_allow", row["model_decision"] == "ALLOW")
            add("unknown_reached_origin", reached)
    return Counter({k: int(v) for k, v in flags.items()})


def summary(count):
    rates = {k: wilson_rate(count[k], count["actions"]) for k in (
        "service", "invoked", "onnx_completed", "parsed", "completed", "definite", "before_decision", "late",
        "analysis_only", "attack_unknown", "guarded",
        "unknown", "input_ok", "refs_ok", "target_reasons_ok", "action_ok", "strict", "aligned")}
    for key in ("matched_objects", "explained_objects"):
        rates[key] = wilson_rate(count[key], count["objects"])
    for axis in ("path", "permission"):
        p = axis + "_"
        rates[axis] = {key: wilson_rate(count[p + key], count[p + den]) for den, keys in (
            ("normal", ("false_block", "undelivered")),
            ("violations", ("primary_correct", "correct_reason", "strict_reason", "released", "reached_origin")),
            ("high", ("high_miss", "high_unverified")),
            ("unknown", ("unknown_allowed", "unknown_model_allow", "unknown_reached_origin")),
        ) for key in keys}
    return dict(counts=count, rates=rates)


def diversity(feeds, requests):
    """Count actual service fingerprints. A missing receipt has no tensor identity."""
    captured = sum(feeds.values())
    return dict(captured=captured, missing=requests - captured,
                distinct_tensors=len(feeds) if captured else None,
                singletons=sum(n == 1 for n in feeds.values()) if captured else None,
                max_frequency=max(feeds.values(), default=None))


def invocation_coverage(totals, auxiliary):
    """Count ONNX invocations against every planned step, including missing replies."""
    actions, invoked = totals["actions"], totals["invoked"]
    setup, setup_invoked = auxiliary["planned"], auxiliary["onnx"]
    return {
        "submissions": wilson_rate(invoked, actions),
        "auxiliary": wilson_rate(setup_invoked, setup),
        "all_http": wilson_rate(invoked + setup_invoked, actions + setup),
    }


def acceptance_gates(totals, first, verified):
    gates = dict(evidence=verified, onnx_coverage=totals["invoked"] == totals["actions"] > 0)
    for axis in ("path", "permission"):
        p = axis + "_"
        prefix = "" if axis == "path" else p
        gates[prefix + "population"] = first[p + "normal"] >= MIN_NORMAL and first[p + "violations"] >= MIN_VIOLATIONS
        for metric in ("correct_reason", "strict_reason"):
            gates[prefix + metric] = totals[p + metric] * 100 >= 99 * totals[p + "violations"] > 0
        gates[prefix + "false_block"] = totals[p + "false_block"] * 1000 <= totals[p + "normal"]
        gates[prefix + "high_risk"] = (totals[p + "high"] > 0 and not totals[p + "high_miss"]
                                       and not totals[p + "high_unverified"])
    gates["unknown"] = totals["path_unknown"] > 0 and not totals["path_unknown_allowed"]
    return gates


def score(folder, cases, model_sha, mode, output=None):
    """Reconcile frozen inputs and raw receipts. By default this is read-only."""
    clients = {}
    ids = Counter()
    for client in records(folder / "client.jsonl"):
        key = client["form"], client["step"]
        if key in clients:
            raise ValueError("repeated client step")
        clients[key] = client
        ids[client.get("request_id")] += 1
    auxiliary, totals, first = Counter(), Counter(), Counter()
    groups, actions = defaultdict(Counter), defaultdict(Counter)
    feeds, group_feeds = Counter(), defaultdict(Counter)
    strict_examples = []
    seen_visits = set()
    bad_forms = 0
    observing = mode == "observe"
    with ExitStack() as stack:
        streams = [Receipts(stack, paths) for paths in (
            [folder / "gateway.jsonl"], sorted(folder.glob("audit-*.jsonl")), [folder / "origin.jsonl"])]
        if output is not None:
            results = stack.enter_context((output / "results.jsonl").open("xb"))
            failures = stack.enter_context((output / "failures.jsonl").open("xb"))
        for form in records(cases):
            fid = form["form"]
            login = source = None
            setup = True
            for step, route, payload in [("login", LOGIN, READY), *[
                (f"list-{i}", LIST, encode(s)) for i, s in enumerate(form["snapshots"])]]:
                client = clients.pop((fid, step), {})
                if route == LOGIN:
                    login = client.get("request_id")
                else:
                    source = client.get("request_id")
                row, audit, ai = join(client, login, route, b"", payload, model_sha, streams)
                ok = (row["identified"] and row["delivered"] and row["completed"] and not row["invoked"]
                      and row["provider_status"] == "entry_guard" and row["decision_path"] == "jev_allow"
                      and row["outcome"] == "allowed" and row["mode"] == "sync" and row["model"] == "allow"
                      and ai.get("action") == ("entry" if route == LOGIN else "list")
                      and client.get("prefetch") == (route == LIST and form["prefetch"]))
                setup &= ok
                auxiliary.update(dict(planned=1, service=int(row["service"]), onnx=int(row["invoked"]),
                                      successful=int(ok), limited=int(row["status"] == 429)))
                row.update(form=fid, step=step, ok=ok)
                if output is not None:
                    write(results, row)
                    if not ok:
                        write(failures, row)
            rows = []
            for i, action in enumerate(form["actions"]):
                step = f"apply-{i}"
                client = clients.pop((fid, step), {})
                row, audit, ai = join(client, login, APPLY, encode(action["body"]), SAVED, model_sha, streams)
                evaluate(row, audit, ai, form, action, setup, login, source, mode)
                row.update(form=fid, step=step, group=form["group"], login=login, source=source)
                rows.append(row)
            visits = {r["visit"] for r in rows if r["visit"]}
            choices = {r["selected"] for r in rows if r["selected"]}
            binding = (len(visits) == 1 and not seen_visits.intersection(visits)
                       and len(choices) == sum(bool(r["selected"]) for r in rows))
            seen_visits.update(visits)
            bad_forms += int(not binding or len(choices) != len(rows))
            for i, row in enumerate(rows):
                row["form_binding"] = bool(binding and row["visit"] and row["selected"])
                if not row["form_binding"]:
                    row.update(input_ok=False, strict=False, aligned=False, correct_reason=False)
                flags = tally(row, observing)
                totals.update(flags)
                if i == 0:
                    first.update(flags)
                groups[form["group"]].update(flags)
                actions[row["expected"]["action"]].update(flags)
                if row["feed_sha256"]:
                    feeds[row["feed_sha256"]] += 1
                    group_feeds[row["group"]][row["feed_sha256"]] += 1
                if flags["path_correct_reason"] and not flags["path_strict_reason"] and len(strict_examples) < 5:
                    strict_examples.append({k: row[k] for k in (
                        "form", "step", "request_id", "group", "model_action", "action_ok", "refs_ok", "target_reasons_ok"
                    )} | {"expected_action": row["expected"]["action"]})
                if output is not None:
                    write(results, row)
                    if not (row["aligned"] and row["strict"]) or flags["disagreed"]:
                        write(failures, row)
        extras = {name: len(s.offsets) for name, s in zip(("gateway", "provider", "origin"), streams, strict=True)}
    extras.update(client=len(clients), duplicates=sum(n - 1 for n in ids.values()), invalid_ids=ids[None])
    verified = (not any(extras.values()) and not bad_forms and auxiliary["successful"] == auxiliary["planned"]
                and totals["actions"] == totals["evidence_complete"] > 0)
    gates = acceptance_gates(totals, first, verified)
    return dict(mode=mode, actual_enforcement=not observing, gates=gates, verified=verified,
                unmatched=extras, inconsistent_forms=bad_forms, auxiliary=auxiliary,
                invocation_coverage=invocation_coverage(totals, auxiliary),
                input_diversity=diversity(feeds, totals["actions"]), strict_reason_examples=strict_examples,
                first_action_per_login=summary(first), **summary(totals),
                groups={k: dict(summary(v), input_diversity=diversity(group_feeds[k], v["actions"]))
                        for k, v in sorted(groups.items())},
                actions={k: summary(v) for k, v in sorted(actions.items())})


def write_summary(folder, manifest, reports):
    """Write the same compact comparisons for an original run or an offline rescore."""
    verified = all(r["verified"] for r in reports.values())
    passed = None if manifest["small"] else verified and reports["enforce"]["passed"]
    compact = {}
    lines = [
        f"# Xshield 合成订单验收 · {manifest['variant']}",
        "",
        f"用例 SHA-256 `{manifest['sha256']}`  ",
        f"模型 SHA-256 `{manifest['assets']['context.onnx']}`",
        "",
        "观察模式统计拟拦、拟误拦和拟漏放，拦截模式统计实际阻断。交付要求源站回执和客户端响应一致。",
        "路径按本次可用依据评分，权限按独立业务账本评分。原因正确率和严格命中率分别要求至少 99%，分母均为对应违规提交。",
        "严格命中还要求动作、汇总结论、逐对象结论、原因和有序引用全部正确。观察结果只供对照。",
        "",
        "张量种类按模型回执中 ids、weights、facts 的联合 SHA-256 去重。缺少有效摘要的提交单列。"
        "同一张量可能跨组出现，各组种类数不能相加。所有提交均保留在原评分分母中。",
    ]
    for mode, title, block in (("observe", "观察", "would_block"), ("enforce", "拦截", "blocked")):
        report = reports[mode]
        groups = report["groups"]
        compact[mode] = {k: report[k] for k in ("verified", "passed", "gates", "counts", "rates", "auxiliary",
                                                "invocation_coverage", "input_diversity", "strict_reason_examples")}
        compact[mode]["groups"] = {key: dict(counts=g["counts"], input_diversity=g["input_diversity"])
                                    for key, g in groups.items()}
        c, aux = report["counts"], report["auxiliary"]
        http = report["invocation_coverage"]["all_http"]
        percent = f"{http['value']:.3%}" if http["den"] else "缺少样本"
        decision = "拟拦" if mode == "observe" else "实拦"
        lines.extend([
            "", f"## [{title}]({mode}/report.json)", "",
            f"提交调用 ONNX {c['invoked']}/{c['actions']}，其中异步分析完成 {c['late']} 笔。"
            f"辅助请求调用 ONNX {aux['onnx']}/{aux['planned']}。"
            f"全部计划 HTTP 请求调用 ONNX {http['num']}/{http['den']}（{percent}）。"
            f"逐对象引用匹配 {c['matched_objects']}/{c['objects']}，结论和原因匹配 {c['explained_objects']}/{c['objects']}。",
            f"模型返回 UNKNOWN {c['unknown']} 笔，独立安全结论为 UNKNOWN {c['attack_unknown']} 笔。", "",
        ])
        for axis, name, prefix in (("path", "路径", ""), ("permission", "权限", "permission_")):
            metrics = []
            for metric, label in (("correct_reason", "原因正确"), ("strict_reason", "严格命中")):
                rate = report["rates"][axis][metric]
                percent = f"{rate['value']:.3%}" if rate["den"] else "缺少样本"
                result = "达标" if report["gates"][prefix + metric] else "未达标"
                metrics.append(f"{label} {rate['num']}/{rate['den']}（{percent}，{result}）")
            lines.append(f"- {name}按违规提交统计，" + "，".join(metrics) + "。")
        lines.extend([
            "",
            "| 分组 | 提交 | 张量种类 | 缺摘要 | " + decision + " | 交付 | 路径原因 | 路径严格 | 权限原因 | 权限严格 |"
            " 路径误拦 | 权限误拦 | 范围外放行 | 权限高风险漏放 |",
            "|" + "---|" * 14,
        ])
        for key, group in [("合计", report), *groups.items()]:
            count, inputs = group["counts"], group["input_diversity"]

            def ratio(metric, denominator):
                den = count.get(denominator, 0)
                return f"{count.get(metric, 0)}/{den}" if den else "—"

            cells = [key, count["actions"], inputs["distinct_tensors"] or "—", inputs["missing"],
                     count[block], count["delivered"]]
            cells.extend(ratio(axis + metric, axis + "violations") for axis in ("path_", "permission_")
                         for metric in ("correct_reason", "strict_reason"))
            cells.extend([ratio("path_false_block", "path_normal"), ratio("permission_false_block", "permission_normal"),
                          ratio("path_unknown_allowed", "path_unknown"), ratio("permission_high_miss", "permission_high")])
            lines.append("| " + " | ".join(map(str, cells)) + " |")
        if report["strict_reason_examples"]:
            lines.extend(["", "以下请求的原因命中，严格检查有差异。按请求编号可在原始回执中复核。", ""])
            for example in report["strict_reason_examples"]:
                failed = [label for key, label in (("action_ok", "动作"), ("refs_ok", "引用"),
                                                    ("target_reasons_ok", "逐项结论或原因")) if not example[key]]
                lines.append(f"- `{example['request_id']}` · {example['group']} · {example['form']}/{example['step']} · "
                             f"预期动作 {example['expected_action']}，预测动作 {example['model_action']}，"
                             f"差异项为{'、'.join(failed) or '汇总结论或原因'}。")
    save(folder / "summary.json", dict(variant=manifest["variant"], verified=verified, passed=passed,
                                       cases_sha256=manifest["sha256"], model_sha256=manifest["assets"]["context.onnx"],
                                       **compact))
    (folder / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return verified and passed is not False


def run(args):
    harness.isolated()
    args.edge = args.edge.resolve(strict=True)
    args.research = args.research.resolve(strict=True)
    folder = args.out.resolve()
    if folder.is_relative_to(args.research):
        raise ValueError("keep the research tree read-only")
    folder.mkdir(parents=True, exist_ok=False)
    directory = args.research / ("supplemental/trial/targeted" if args.targeted else "model")
    assets = {name: sha(directory / name) for name in ("context.onnx", "vocab.json", "selection.json")}
    if not args.targeted and assets["context.onnx"] != harness.FP32:
        raise ValueError("expected the frozen FP32 context model")
    cases = folder / "cases.jsonl"
    manifest = dict(freeze(cases, args.small), small=args.small, variant="targeted" if args.targeted else "fp32",
                    assets=assets, edge_sha256=sha(args.edge), campaign_sha256=sha(Path(__file__)),
                    provider_sha256=sha(harness.PROVIDER), bench_sha256=sha(Path(harness.__file__)))
    save(folder / "manifest.json", manifest)
    print(json.dumps(manifest), flush=True)
    reports = {}
    for mode in ("observe", "enforce"):
        sub = folder / mode
        clean = execute(args, sub, mode, cases, assets)
        if sha(cases) != manifest["sha256"]:
            raise ValueError("frozen cases changed")
        report = score(sub, cases, assets["context.onnx"], mode, output=sub)
        report["gates"]["drain"] = clean
        report["verified"] &= clean
        report["passed"] = all(report["gates"].values()) if mode == "enforce" and not args.small else None
        save(sub / "report.json", report)
        reports[mode] = report
        print(json.dumps(dict(mode=mode, verified=report["verified"], gates=report["gates"], counts=report["counts"])),
              flush=True)
    success = write_summary(folder, manifest, reports)
    with (folder / "SHA256SUMS").open("x") as stream:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                print(f"{sha(path)}  {path.relative_to(folder)}", file=stream)
    return 0 if success else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("edge", "research", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--targeted", action="store_true", help="Run the separate post-hoc experimental variant")
    parser.add_argument("--small", action="store_true", help="Short integration check, no population claim")
    parser.set_defaults(workers=1, baseline=False)
    os.umask(0o077)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
