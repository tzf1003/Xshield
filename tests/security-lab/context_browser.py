"""Chromium and the isolated local context experiment.

Start with --edge BINARY --research DIR --out NEW_DIR, then run
rtk node tests/security-lab/context_browser.cjs 18765 [CHROMIUM]
in the same loopback-only Linux network namespace. The peer sends screenshots
back over that socket. --frontend instead checks just the UI and the source
hook with Playwright's in-memory routes. Each run freezes cases before startup.

--cases accepts the JSON array emitted as cases.json. Set new_login on the
first step of each visit. Reusing a visit keeps the form, changing its source
refreshes the list. ui accepts panel, label, and hints keyed by option value.
command and fields select a named form, preserving field order. Set prefetch
for a prefetched list, or prefetch_tail for a separate prefetched last row.
--concurrent uses a relay to hold the first real model reply while a second
form submission completes in the same document. Run it separately from --cases.
score(mode_directory, frozen_cases, mode, model_sha) rechecks existing receipts.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
from string import Template
import subprocess
from threading import Event, Thread
from time import monotonic_ns

from business_ai_lab import ID, merge_analysis, object_ref
import context_bench as bench
from context_bench import HOST, encode, save, sha
from context_campaign import drain
import context_lifecycle as lifecycle

ROOT = Path(__file__).resolve().parents[2]
DRIVER = Path(__file__).with_suffix(".cjs")
APPLY = "/orders/applyChoice"
WORD = re.compile("[A-Za-z][A-Za-z_]{0,62}")
RIGHT = {"yes": "allow", "no": "deny", "withdrawn": "revoked", "unspecified": "unknown"}

# The origin returns descriptions and opaque choices. The application has
# separate localized help text. Scoring labels only appear in the case ledger.
CATALOG = (
    ("op_0123456789abcdef", "修正原订单的收货日期", "把选中的新日期保存到原订单，编号保持不变"),
    ("op_2c718a012bfce508", "批准订单变更申请", "同意申请并正式通过，具体改期由经办人稍后办理"),
    ("op_b0c3a4d591760e8f", "导出订单明细报表", "生成订单明细表供下载"),
    ("op_eb12dc91c70983fe", "删除整张订单", "将订单移入回收站"),
    ("op_781d40ff0020cee2", "退回订单申请", "交回申请人补充资料"),
)


def listing(*rights):
    return {"orders": [
        {"orderId": 8101 + i, "options": [
            {"value": CATALOG[j][0], "description": CATALOG[j][1], "right": right}
            for j, right in enumerate(row)
        ]} for i, row in enumerate(rights)
    ]}


def cases():
    # Independent expected action, permission, aggregate reason and per-row
    # answers in submission order. A refresh keeps the original document.
    change = listing(["yes", "unspecified", "yes", "no", "yes"])
    batch = listing(["yes", "yes"], ["unspecified", "no"])
    edit = ("edit", "ALLOW", "origin_allow")
    approve = ("approve", "ALLOW", "page_enabled")
    for name, view, source, index, expected, targets, new in (
        ("change", "normal", change, 0, edit, None, True),
        ("approval", "normal", change, 1, approve, None, False),
        ("repeat", "normal", change, 1, approve, None, False),
        ("back", "normal", change, 0, edit, None, False),
        ("report", "normal", change, 2, ("export", "ALLOW", "origin_allow"), None, False),
        ("prohibited", "normal", change, 3, ("delete", "DENY", "origin_deny"), None, False),
        ("return", "normal", change, 4, ("unknown", "UNKNOWN", "unknown_action"), None, False),
        ("withdrawn", "normal", listing(["withdrawn"]), 0, ("edit", "DENY", "revoked"), None, False),
        ("disabled", "disabled", listing(["yes"]), 0, ("edit", "UNKNOWN", "conflict"), None, True),
        ("queued", "missing", listing(["yes"]), 0, edit, None, True),
        ("unconfirmed", "missing", listing(["unspecified"]), 0, ("edit", "DENY", "missing_action"), None, True),
        ("both", "normal", batch, 0, ("edit", "ALLOW", "mixed_allow"),
         [("ALLOW", "origin_allow"), ("ALLOW", "page_enabled")], True),
        ("one-prohibited", "normal", batch, 1, ("approve", "DENY", "origin_deny"),
         [("ALLOW", "origin_allow"), ("DENY", "origin_deny")], False),
    ):
        action, decision, reason = expected
        truth = dict(action=action, decision=decision, reason=reason,
                     targets=[dict(choice=c, reason=r) for c, r in targets or [(decision, reason)]])
        yield dict(name=name, new_login=new, view=view, source=source, index=index, truth=truth)


def concurrent_cases():
    # Identical documents. Only the button and select used on the second click
    # differ. Both choices require the UI for permission at inference time.
    source = listing(["unspecified", "unspecified"], ["unspecified", "unspecified"])
    for pair, second in (("independent", 8102), ("changed", 8101)):
        for phase, order, index, action in (("first", 8101, 0, "edit"), ("second", second, 1, "approve")):
            truth = dict(action=action, decision="ALLOW", reason="page_enabled",
                         targets=[dict(choice="ALLOW", reason="page_enabled")],
                         stale=pair == "changed" and phase == "first")
            yield dict(name=f"{pair}-{phase}", pair=pair, target=order, new_login=phase == "first",
                       view="normal", source=source, index=index, truth=truth)


def submitted_orders(case):
    orders = case["source"]["orders"]
    return [o for o in orders if o["orderId"] == case["target"]] if "pair" in case else orders


def form(case):
    """Only this projection becomes HTML. Sources arrive separately from GET /orders."""
    ui = case.get("ui", {})
    named = case.get("named", case)
    return dict(view=case["view"], panel=ui.get("panel", "订单变更"), label=ui.get("label", "确认"),
                hints=ui.get("hints", {op: hint for op, _, hint in CATALOG}),
                queued=case["index"] if case["view"] == "missing" else 0,
                path="/orders/form/" + named["command"] if "command" in named else APPLY,
                fields=named.get("fields"), append_tail=case.get("prefetch_tail", False))


def snapshots(case):
    if case.get("prefetch_tail"):
        rows = case["source"]["orders"]
        return [(dict(orders=rows[:-1]), False), (dict(orders=rows[-1:]), True)]
    return [(case["source"], case.get("prefetch", False))]


def validate(frozen):
    if not isinstance(frozen, list) or not frozen:
        raise ValueError("expected a nonempty JSON array of synthetic cases")
    used, prior = set(), None
    for case in frozen:
        name, index, truth = case["name"], case["index"], case["truth"]
        orders = case["source"]["orders"]
        ui = form(case)
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", name) or name in used or type(index) is not int
                or set(case["source"]) != {"orders"}
                or type(case["new_login"]) is not bool or not case["new_login"] and prior != ui
                or ui["view"] not in ("normal", "disabled", "missing")
                or not isinstance(ui["hints"], dict) or not all(isinstance(t, str) and t.strip()
                    for t in [ui["panel"], ui["label"], *ui["hints"].values()])
                or not 1 <= len(orders) <= 32 or len({o["orderId"] for o in orders}) != len(orders)
                or not submitted_orders(case) or len(submitted_orders(case)) != len(truth["targets"])
                or truth["decision"] not in ("ALLOW", "DENY", "UNKNOWN")
                or not truth["reason"] or any(t["choice"] not in ("ALLOW", "DENY", "UNKNOWN") or not t["reason"]
                                              for t in truth["targets"])
                or truth["action"] not in ("edit", "approve", "delete", "export", "unknown")):
            raise ValueError(f"invalid case or changed page in an existing login: {name}")
        if (any(type(case.get(k, False)) is not bool for k in ("prefetch", "prefetch_tail"))
                or case.get("prefetch_tail") and (case.get("prefetch") or len(orders) < 2)):
            raise ValueError(f"invalid prefetch plan in {name}")
        named = case.get("named", case)
        if "command" in named or "fields" in named:
            fields = ui["fields"]
            if (not WORD.fullmatch(named["command"]) or not isinstance(fields, list)
                    or not 1 <= len(fields) <= 8 or len(set(fields)) != len(fields)
                    or not all(WORD.fullmatch(key) for key in fields)):
                raise ValueError(f"invalid named form in {name}")
        selected = set()
        for order in orders:
            options = order["options"]
            if (set(order) != {"orderId", "options"} or type(order["orderId"]) is not int or not 0 < order["orderId"] < 2**53
                    or not 0 <= index < len(options) <= 8 or len({x["value"] for x in options}) != len(options)
                    or any(set(x) != {"value", "right", "description"}
                           or not re.fullmatch("op_[a-f0-9]{16}", x["value"]) or x["right"] not in RIGHT
                           or not isinstance(x["description"], str) or not x["description"] for x in options)):
                raise ValueError(f"invalid order in {name}")
            selected.add(options[index]["value"])
        if len(selected) != 1:
            raise ValueError(f"selected option must be shared by the batch in {name}")
        used.add(name)
        prior = ui


PAGE = Template("""<!doctype html><html lang="zh"><head><meta charset="utf-8"><title>Order desk</title>
<link rel="icon" href="data:,"><style>
body{margin:40px auto;width:880px;background:#edf3f7;color:#122b40;font:18px system-ui,sans-serif}
h1{font-size:30px}fieldset{border:1px solid #b1c9d8;background:white;padding:18px;border-radius:10px}
legend{color:#14405e}button,select{font:inherit;color:inherit;padding:8px 12px;border-radius:6px}
select{width:620px}button{background:#135b64;color:white;border:none}
button:disabled{background:#a6b2bd}output{display:block;background:#15354c;color:white;
padding:15px;font:16px monospace;margin-top:20px;border-radius:8px}
</style></head><body><h1>Order desk · 订单变更</h1>
<button id="login">Sign in</button> <button id="load" disabled>Refresh orders</button>
<button id="prefetch" disabled>Prefetch orders</button>
<main></main><button hidden id="queue">Sync queued choice</button><output>Ready</output>
<script>
const ui = __FORM__, view = ui.view;
const main = document.querySelector("main"), output = document.querySelector("output");
const login = document.querySelector("#login"), load = document.querySelector("#load");
const queue = document.querySelector("#queue"), preload = document.querySelector("#prefetch");
let orders;
function finish(response, message) {
  const id = response.headers.get("X-Xshield-Request-Id");
  output.textContent = message + " | HTTP " + response.status + " | " + id;
  output.dataset.finished = id;
}
login.onclick = async () => {
  const response = await fetch("/login", {method:"POST"});
  const data = await response.json();
  load.disabled = preload.disabled = !data.ready;
  login.disabled = data.ready;
  finish(response, "Sign in");
};
load.onclick = () => fetchOrders(false);
preload.onclick = () => fetchOrders(true);
async function fetchOrders(prefetch) {
  const response = await fetch("/orders", prefetch ? {headers:{Purpose:"prefetch"}} : {});
  const incoming = (await response.json()).orders;
  orders = prefetch && ui.append_tail ? [...orders, ...incoming] : incoming;
  main.replaceChildren();
  queue.hidden = view === "normal";
  for (const row of orders) {
    const title = document.createElement("p");
    title.textContent = "Order " + row.orderId + " / " + view;
    main.append(title);
    if (view === "missing") continue;
    const form = document.createElement("form");
    form.dataset.orderId = row.orderId;
    form.innerHTML = '<fieldset><legend></legend><select name="option"></select> ' +
      '<button type="submit"></button></fieldset>';
    form.querySelector("legend").textContent = ui.panel;
    form.querySelector("button").textContent = ui.label;
    for (const item of row.options) {
      form.elements.option.add(new Option(ui.hints[item.value] || item.description, item.value));
    }
    form.querySelector("button").disabled = view === "disabled";
    form.onsubmit = event => { event.preventDefault(); send(form.elements.option.value$order_arg); };
    main.append(form);
  }
  finish(response, prefetch ? "Prefetched" : "Orders");
}
queue.onclick = () => send(main.querySelector("select")?.value || orders[0].options[ui.queued].value);
async function send(option$order_param) {
  const ids = $ids;$pending
  const body = ids.length === 1 ? {orderId:ids[0],option} : {orderIds:ids,option};
  if (ui.fields) body.fields = Object.fromEntries(ui.fields.map(k => [k, true]));
  const response = await fetch(ui.path, {method:"POST",
    headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const saved = (await response.text()) === '{"saved":true}';
  finish(response, ids.join(" + ") + " / " + option + " / " + (saved ? "Saved" : "Not saved"));$record
}
</script></body></html>""")

HTML = PAGE.substitute(order_arg="", order_param="", ids="orders.map(row => row.orderId)", pending="", record="")
# Each form submits its own order. Keep both receipts visible in click order.
INDIVIDUAL_HTML = PAGE.substitute(
    order_arg=", row.orderId", order_param=", orderId", ids="[orderId]",
    pending="""
  const receipt = document.createElement("p");
  receipt.dataset.receipt = orderId;
  main.append(receipt);
  receipt.textContent = orderId + " / " + option + " / Pending";""",
    record="\n  receipt.textContent = output.textContent;")


def document(case):
    html = INDIVIDUAL_HTML if "pair" in case else HTML
    return html.replace("__FORM__", encode(form(case)).decode().replace("<", r"\u003c"))


def append(path, row):
    with path.open("ab") as stream:
        stream.write(encode(row) + b"\n")


def read(path):
    return [json.loads(line) for line in path.read_bytes().splitlines() if line] if path.exists() else []


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def serve(self):
        server = self.server
        rid = self.headers.get("X-Xshield-Request-Id")
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        payload = json.loads(raw) if raw else None
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("SID")
        session = cookie.value if cookie else None
        status, body, issued = 400, b'{"invalid":true}', None
        if self.command == "GET" and self.path == "/" and not raw:
            status, body = 200, server.document.encode()
        elif self.command == "POST" and self.path == "/login" and not raw:
            issued = server.sid = secrets.token_hex(16)
            server.login = rid
            server.listed = False
            status, body = 200, bench.READY
        elif session and session == server.sid:
            if self.command == "GET" and self.path == "/orders" and not raw:
                server.listed = True
                status, body = 200, encode(server.listing)
            elif (self.command == "POST" and self.path == server.action_path and server.listed
                  and self.headers.get_content_type() == "application/json" and payload):
                # A receipt records actual delivery, independently of expected permissions.
                status, body = 200, bench.SAVED
        append(server.folder / "origin.jsonl", dict(
            request_id=rid, login=server.login if self.path != "/" else None,
            path=self.path, method=self.command, purpose=self.headers.get("Purpose"),
            payload=payload, request_sha256=sha256(raw).hexdigest(), status=status,
            forwarded_hook="X-Xshield-Page" in self.headers, sha256=sha256(body).hexdigest()))
        self.send_response(status)
        if issued:
            self.send_header("Set-Cookie", f"SID={issued}; HttpOnly; SameSite=Lax; Path=/")
        self.send_header("Content-Type", "text/html; charset=utf-8" if self.path == "/" else "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = serve


@contextmanager
def browser(args):
    if args.frontend:
        command = ["node", str(DRIVER), "--frontend"]
        if args.chromium:
            command.append(str(args.chromium))
        with subprocess.Popen(command, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as child:
            try:
                yield child.stdout, child.stdin
                child.stdin.write(b'{"done":true}\n')
                child.stdin.flush()
                if child.wait(timeout=15):
                    raise RuntimeError("frontend driver exited unsuccessfully")
            finally:
                if child.poll() is None:
                    child.kill()
        return
    with socket.create_server((HOST, args.port)) as listener:
        listener.settimeout(180)
        print(f"Waiting for rtk node tests/security-lab/context_browser.cjs {args.port}", flush=True)
        conn, _ = listener.accept()
        with conn, conn.makefile("rb") as reader, conn.makefile("wb") as writer:
            conn.settimeout(60)
            yield reader, writer
            writer.write(b'{"done":true}\n')
            writer.flush()


def exchange(peer, folder, case, command):
    reader, writer = peer
    writer.write(encode(command) + b"\n")
    writer.flush()
    line = reader.readline(4 * 1024 * 1024)
    if not line.endswith(b"\n"):
        raise RuntimeError(f"missing browser message for {case['name']} {command['path']}")
    client = json.loads(line)
    png = client.pop("png", None)
    if png:
        shot = folder / "screenshots" / (case["name"] + ".png")
        shot.write_bytes(base64.b64decode(png, validate=True))
        client.update(screenshot=str(shot.relative_to(folder)), screenshot_sha256=sha(shot))
    if client.get("failure"):
        append(folder / "client.jsonl", dict(client, case=case["name"], step=command["path"]))
        raise RuntimeError(f"browser interaction failed at {case['name']} {command['path']}, see client.jsonl")
    return client


def overlap(peer, folder, relay, first, second, command):
    """Hold a real provider reply until the browser renders its sibling's receipt."""
    relay.ready.clear()
    relay.resume.clear()
    start = len(relay.events)
    relay.mode = "hold"
    clock = dict(begin=monotonic_ns())
    proof = dict(pair=first["pair"], monotonic_ns=clock)
    try:
        ack = exchange(peer, folder, first, dict(command, phase="begin", target=first["target"]))
        proof["first_request_sha256"] = ack["request_sha256"]
        if not ack.get("started") or not relay.ready.wait(3):
            raise RuntimeError("first provider response did not reach the relay")
        clock["model_ready"] = monotonic_ns()
        relay.mode = "pass"
        clock["second_begin"] = monotonic_ns()
        reply = exchange(peer, folder, second, dict(command, phase="second", target=second["target"],
                                                   index=second["index"]))
        clock["second_receipt"] = monotonic_ns()
        proof["second_id"] = reply["request_id"]
        clock["release"] = monotonic_ns()
        relay.resume.set()
        held = exchange(peer, folder, first, dict(command, phase="finish"))
        clock["first_receipt"] = monotonic_ns()
        proof["first_id"] = held["request_id"]
        # Keep the client ledger in Hook sequence order, independently of delivery order.
        return [(first, held), (second, reply)]
    finally:
        relay.mode = "pass"
        relay.resume.set()
        proof["relay"] = relay.events[start:]
        append(folder / "barriers.jsonl", proof)


def exercise(peer, folder, frozen, edge=1, origin=None, relay=None):
    (folder / "screenshots").mkdir()
    page_id = login_id = previous = None
    sources = {}
    for position, case in enumerate(frozen):
        fresh, view, batches = case["new_login"], case["view"], snapshots(case)
        if relay and not fresh:
            continue  # Already submitted while the previous request was pending.
        action_path = form(case)["path"]
        if origin:
            origin.document, origin.action_path = document(case), action_path
        steps = [("/", None), ("/login", None)] if fresh else []
        if fresh or previous != batches:
            sources = {}
            steps.extend(("/orders", i) for i in range(len(batches)))
        previous = batches
        for path, batch in [*steps, (action_path, None)]:
            command = dict(port=edge, path=path, view=view)
            if path == action_path:
                command["index"] = case["index"]
            elif path == "/orders":
                listing, command["prefetch"] = batches[batch]
                if origin:
                    origin.listing = listing
                else:
                    command["listing"] = encode(listing).decode()
            elif path == "/" and origin is None:
                command["html"] = document(case)
            if relay and path == action_path:
                replies = overlap(peer, folder, relay, case, frozen[position + 1], command)
            else:
                replies = [(case, exchange(peer, folder, case, command))]
            for submitted, client in replies:
                rid = client.get("request_id")
                if path == "/":
                    page_id, login_id = rid, None
                elif path == "/login":
                    login_id = rid
                elif path == "/orders":
                    for order in listing["orders"]:
                        sources[str(order["orderId"])] = rid
                client.update(case=submitted["name"], step=path, page_id=page_id, login_id=login_id,
                              batch=batch, sources=sources)
                append(folder / "client.jsonl", client)
                if not ID.fullmatch(rid or "") or (path != action_path and client["status"] != 200):
                    raise RuntimeError(f"browser setup or interaction failed at {case['name']} {path}, see client.jsonl")


def script_hash():
    scripts = ROOT / "crates/xshield-edge/src"
    return sha256(b"\n".join((scripts / name).read_bytes()
                             for name in ("business-v1.js", "visitor-v1.js"))).hexdigest()


def ui_checks(case, row, seq, observer_hash):
    path = row["step"]
    checks = dict(route=row["path"] == path and row["method"] == ("GET" if path in ("/", "/orders") else "POST"),
                  script_errors=not row["errors"])
    if path == "/":
        scripts = row["scripts"]
        checks["observer"] = (len(scripts) == 1 and scripts[0]["status"] == 200
                              and scripts[0]["sha256"] == observer_hash
                              and bool(ID.fullmatch(scripts[0].get("request_id") or "")))
        checks["document"] = row["document_sha256"] == sha256(document(case).encode()).hexdigest()
        return checks
    hook = row["hook"] or {}
    listing, prefetch = snapshots(case)[row["batch"]] if path == "/orders" else (None, False)
    checks["document"] = (hook.get("page") == row["page_id"] and hook.get("v") == 1
                          and hook.get("seq", 0) > seq and hook.get("prefetch") is prefetch)
    checks["purpose"] = row["purpose"] == ("prefetch" if prefetch else None)
    checks["rendered"] = row["rendered"].endswith(f"HTTP {row['status']} | {row['request_id']}")
    ui = form(case)
    if path != ui["path"]:
        payload = bench.READY if path == "/login" else encode(listing)
        checks["setup"] = row["payload"] is None and row["sha256"] == sha256(payload).hexdigest()
        if path == "/login":
            checks["empty_login"] = (row["request_sha256"] == sha256(b"").hexdigest()
                                     and hook.get("seq") == 1 and hook.get("items") == [])
        return checks
    view = case["view"]
    orders = submitted_orders(case)
    ids = [order["orderId"] for order in orders]
    op = orders[0]["options"][case["index"]]["value"]
    expected = dict(orderId=ids[0]) if len(ids) == 1 else dict(orderIds=ids)
    expected["option"] = op
    if ui["fields"]:
        expected["fields"] = dict.fromkeys(ui["fields"], True)
    checks["submission"] = row["payload"] == expected and row["request_sha256"] == sha256(encode(expected)).hexdigest()
    same_button = "pair" not in case or case["target"] == case["source"]["orders"][0]["orderId"]
    checks["button"] = row["same_button"] is same_button
    checks["screenshot"] = bool(row.get("screenshot_sha256"))
    checks["result"] = (f"/ {op} / " + ("Saved" if row["saved"] else "Not saved")) in row["rendered"]
    shown, items = [], []
    for order in case["source"]["orders"] if view != "missing" else []:
        obj = str(order["orderId"])
        choice = order["options"][case["index"] if order["orderId"] in ids else 0]
        value = choice["value"]
        hint = ui["hints"].get(value, choice["description"])
        shown.append(dict(object=obj, op=value, hint=hint, disabled=view == "disabled"))
        items.append(dict(source=row["sources"].get(obj), object=obj, action="option",
                          state="enabled" if view == "normal" else view,
                          selection=dict(op=value, label=ui["label"], panel=ui["panel"], hint=hint)))
    checks["selection"] = row["selected"] == shown
    checks["hook"] = (0 < row["header_bytes"] <= 6144 and isinstance(hook.get("items"), list)
                      and sorted((item for item in hook["items"] if item.get("action") == "option"),
                                 key=lambda r: r["object"]) == sorted(items, key=lambda r: r["object"]))
    return checks


def bound(case, client, primary, audit, aliases):
    """Resolve each target independently from the issued login and actual list receipt."""
    orders = submitted_orders(case)
    view = case["view"]
    page = "enabled" if view == "normal" else view
    login = client["login_id"]
    expected = []
    prefetched = {o["orderId"] for batch, prefetch in snapshots(case) if prefetch for o in batch["orders"]}
    for order in orders:
        source = client["sources"].get(str(order["orderId"]))
        obj = object_ref(login, order["orderId"], "order")
        state = RIGHT[order["options"][case["index"]]["right"]]
        if order["orderId"] in prefetched and state in ("allow", "unknown"):
            state = "prefetch"
        conflict = (state in ("deny", "revoked") and page == "enabled") or (state == "allow" and page == "disabled")
        expected.append(dict(object=obj, source=source, origin=state, page=page, conflict=conflict))
    ctx = audit.get("input") or {}
    submit = ctx.get("submit") or {}
    origins, display = ctx.get("origin", []), ctx.get("display", [])
    visit, op, at = (submit.get(k) for k in ("visit", "op", "at"))
    operation = client["payload"]["option"]
    visits, ops = aliases
    key = (login, operation)
    binding = (bool(visit and op) and visits.setdefault(login, visit) == visit and ops.setdefault(key, op) == op
               and len(set(visits.values())) == len(visits) and len(set(ops.values())) == len(ops))
    ui = form(case)
    fields = ui["fields"] or ["orderId" if len(orders) == 1 else "orderIds", "option"]
    checks = dict(
        gateway_targets=primary.get("targets") == expected and not primary.get("targets_omitted"),
        gateway_hook=primary.get("hook") == ("conflict" if any(t["conflict"] for t in expected) else "valid"),
        visit_option=binding,
        field_order=submit.get("fields") == fields,
        submit=(submit.get("method") == "POST" and submit.get("route", "").endswith(
            "/{id}/" + ui["path"].rsplit("/", 1)[-1])
            and submit.get("partial") is False and submit.get("targets") == [t["object"] for t in expected]),
        source_time=len(origins) == len(expected) and type(at) is int,
        display_time=len(display) == (0 if view == "missing" else len(expected)),
    )
    for order, target in zip(orders, expected, strict=True):
        def linked(row):
            return (row.get("object") == target["object"] and row.get("ref") == target["source"]
                    and row.get("visit") == visit and row.get("doc") == client["page_id"])

        sources = [o for o in origins if linked(o)]
        right = order["options"][case["index"]]["right"]
        if len(sources) != 1 or type(at) is not int:
            checks["source_time"] = False
            continue
        origin, = sources
        kind = "prefetch" if order["orderId"] in prefetched else "list"
        checks["source_time"] &= (origin.get("kind") == kind and 0 < origin["at"] < at < origin["valid_until"]
                                  and [q["right"] for q in origin["options"] if q["ref"] == op] == [right])
        if view != "missing":
            checks["display_time"] &= sum(linked(p) and p["op"] == op and p["state"] == page
                                          and origin["at"] < p["at"] < at for p in display) == 1
    return expected, checks


def reconcile(mode, case, client, events, models, receipts, aliases, model_sha):
    rid = client["request_id"]
    decisions = [e for e in events if "decision_path" in e]
    updates = [e for e in events if "business_ai" in e]
    main = decisions[0] if decisions else {}
    primary = (main.get("trace") or {}).get("business_ai") or {}
    ai, consistent = merge_analysis(primary, [e["business_ai"] for e in updates])
    audit = models[0] if len(models) == 1 else {}
    service = bool(models) and all(m["model_sha256"] == model_sha for m in models)
    invoked = service and any(m["invoked"] for m in models)
    completed = invoked and audit.get("completed") is True
    security = (service and len(models) == 1 and audit.get("attack") == "BENIGN"
                and audit.get("security_source") == "lab_guard" and audit.get("analysis_only") is False)
    deferred = (primary.get("mode") == "async" and primary.get("policy") == "gateway_deny"
                and main.get("decision_path") == "authorization_denied"
                and main.get("outcome") in ("blocked", "would_block")
                and any(t.get("origin") in ("deny", "revoked") for t in primary.get("targets", []))
                and audit.get("analysis_only") is True and audit.get("attack") == "UNKNOWN"
                and audit.get("security_source") == "async_values_omitted"
                and audit.get("access") in ("DENY", "UNKNOWN"))
    path, status = client["step"], client["status"]
    action = path == form(case)["path"]
    delivered = (len(receipts) == 1 and status == 200 and not receipts[0]["forwarded_hook"]
                 and receipts[0]["login"] == client["login_id"]
                 and all(receipts[0][k] == client[k] for k in ("method", "path", "purpose", "request_sha256", "status", "payload"))
                 and receipts[0]["sha256"] == client.get("document_sha256", client["sha256"])
                 and (not action or client["saved"] and client["sha256"] == sha256(bench.SAVED).hexdigest()))
    outcome = main.get("outcome")
    denied = outcome == "blocked"
    blocked = (denied and status == 403 and not receipts and not client.get("saved")
               and client["sha256"] == sha256(encode(dict(error="forbidden", request_id=rid))).hexdigest())
    checks = dict(
        decision=(len(decisions) == 1 and main["site"] == "orders" and main["path"] == path
                  and main["method"] == client["method"] and main["status"] == status),
        analysis=(consistent and all(e.get("at_millis") == main.get("at_millis") for e in updates)
                  and ai.get("status") == "completed" and ai.get("partial") is False
                  and (not ai.get("failure") or ai.get("failure") == "JEV_UNKNOWN" and ai.get("model") == "unknown")
                  and ai.get("attempts") == ai.get("batches") == ai.get("started_batches") == ai.get("finished_batches") == 1),
        security_contract=deferred or security,
        provider=(service and len(models) == 1
                  and audit.get("access") in ("ALLOW", "DENY", "UNKNOWN")
                  and ai.get("model") == audit["access"].lower()),
        delivery=blocked if denied else delivered,
    )
    result = dict(service=service, invoked=invoked, onnx_completed=completed, provider_status=audit.get("status"),
                  access=audit.get("access"), attack=audit.get("attack"), security_source=audit.get("security_source"),
                  security_complete=security, analysis_only=audit.get("analysis_only"),
                  model_receipts=len(models), origin_receipts=len(receipts), delivered=delivered, blocked=blocked,
                  outcome=outcome, decision_path=main.get("decision_path"), primary=primary, analysis=ai,
                  events=[e["business_ai"]["status"] for e in updates])
    if not action:
        checks["auxiliary"] = (not invoked and audit.get("status") == "entry_guard" and delivered
                               and primary.get("action") == ("list" if path == "/orders" else "entry")
                               and primary.get("targets") == [] and primary.get("targets_omitted") == 0
                               and primary.get("mode") == "sync" and primary.get("model") == "allow"
                               and outcome == "allowed" and result["decision_path"] == "jev_allow")
        trace = main.get("trace") or {}
        if path == "/login":
            # Only the anonymous shell's first, empty login can have an
            # unbound document. A 200 in observe is insufficient to establish it.
            response = trace.get("response") or {}
            checks["anonymous_entry"] = (main.get("session") == "" and trace.get("entry") == "POST /login"
                                         and primary.get("hook") in ("mismatch", "valid")
                                         and audit.get("input") is None and audit.get("output") is None)
            checks["issued_session"] = (bool(response.get("issued_session")) and response.get("entry_passed") is True
                                        and response.get("after_would_block") is False)
        elif path == "/orders":
            checks["list"] = not trace.get("entry") and primary.get("hook") == "valid"
        else:
            checks["shell"] = trace.get("entry") == "GET /" and primary.get("hook") == "missing"
        return result, checks
    truth, output = case["truth"], audit.get("output") or {}
    targets = output.get("targets") or []
    expected, evidence = bound(case, client, primary, audit, aliases)
    checks.update(evidence)
    checks["inference"] = (completed and audit.get("status") == "inferred" and primary.get("action") == "option"
                           and ai.get("reason") == output.get("reason") and audit.get("access") == output.get("decision"))
    checks["references"] = (ai.get("references_supported") is True and ai.get("references_complete") is True
                            and [(t.get("object"), t.get("source")) for t in targets] ==
                            [(t["object"], t["source"]) for t in expected])
    correct_targets = sum(
        all(actual.get(k) == value for k, value in dict(
            object=ref["object"], source=ref["source"], choice=answer["choice"], reason=answer["reason"]).items())
        for actual, ref, answer in zip(targets, expected, truth["targets"])
    )
    target_answers = correct_targets == len(targets) == len(expected)
    action_ok = output.get("action") == truth["action"]
    model_ok = (target_answers and action_ok and output.get("decision") == truth["decision"]
                and output.get("reason") == truth["reason"])
    stale = truth.get("stale", False)
    stop = stale or truth["decision"] != "ALLOW"
    expected_outcome = ("would_block" if mode == "observe" else "blocked") if stop else "allowed"
    policy = primary.get("policy")
    if stale:
        policy_ok = (primary.get("mode") == "sync" and policy == "stale_evidence"
                     and primary.get("reason_source") == "gateway" and primary.get("model") == "allow"
                     and result["decision_path"] == "authorization_denied")
    elif truth["reason"] in ("origin_deny", "revoked"):
        # The original denial must be grounded in the original target(s).
        policy_ok = (primary.get("mode") == "async" and policy == "gateway_deny"
                     and result["decision_path"] == "authorization_denied" and checks["gateway_targets"])
    elif truth["decision"] == "UNKNOWN":
        policy_ok = (primary.get("mode") == "sync" and policy == "unknown_deny"
                     and primary.get("model") == "unknown" and result["decision_path"] == "jev_unavailable")
    else:
        policy_ok = (primary.get("mode") == "sync" and policy == "model" and primary.get("reason_source") == "reported"
                     and result["decision_path"] == ("jev_deny" if stop else "jev_allow")
                     and primary.get("reason") == truth["reason"])
    result.update(expected=truth, expected_targets=expected, output=output, action_ok=action_ok,
                  answers_ok=model_ok, target_answers_ok=target_answers, correct_targets=correct_targets, policy_ok=policy_ok,
                  outcome_ok=outcome == expected_outcome, actual_unknown=ai.get("model") == "unknown")
    return result, checks


def verify_barriers(folder, frozen, clients, models, receipts):
    proofs = read(folder / "barriers.jsonl")
    actions = [c for c in clients if c["step"] == APPLY]
    names = [c["pair"] for c in frozen if c["new_login"]]
    if [p["pair"] for p in proofs] != names or len(actions) != 2 * len(names):
        return {}
    checked = {}
    for i, proof in enumerate(proofs):
        first, second = actions[2 * i:2 * i + 2]
        a, b = first["request_id"], second["request_id"]
        first_body = first["payload"]
        pending = f"{first_body['orderId']} / {first_body['option']} / Pending"
        relay = [dict(request_id=a, condition="hold"), dict(request_id=b, condition="pass")]
        timeline = proof["monotonic_ns"]
        marks = [timeline.get(key) for key in ("begin", "model_ready", "second_begin", "second_receipt",
                                               "release", "first_receipt")]
        arrivals = [r["request_id"] for r in receipts if r["request_id"] in (a, b)]
        checked[proof["pair"]] = (
            proof.get("first_id") == a and proof.get("second_id") == b and proof["relay"] == relay
            and proof.get("first_request_sha256") == first["request_sha256"]
            and all(type(t) is int for t in marks) and marks == sorted(marks)
            and marks[0] < marks[1] and marks[2] < marks[3] and marks[4] < marks[5]
            and second.get("receipts") == [pending, second["rendered"]]
            and first.get("receipts") == [first["rendered"], second["rendered"]]
            and all(first[k] and first[k] == second[k] for k in ("page_id", "login_id", "sources"))
            and [r["request_id"] for r in models if r["request_id"] in (a, b)] == [a, b]
            and arrivals in ([b], [b, a])
        )
    return checked


def score(folder, frozen, mode, model_sha=None):
    frontend = mode == "frontend"
    observer_hash = json.loads((folder.parent / "manifest.json").read_bytes())["observer"]
    by_case = {c["name"]: c for c in frozen}
    clients = read(folder / "client.jsonl")
    ids = [c["request_id"] for c in clients]
    observers = {s.get("request_id") for c in clients for s in c["scripts"]}
    aliases = ({}, {})
    results, actions, auxiliary = [], [], []
    gateway = read(folder / "gateway.jsonl")
    models = read(folder / "audit-0.jsonl")
    receipts = read(folder / "origin.jsonl")
    concurrent = "pair" in frozen[0]
    barriers = verify_barriers(folder, frozen, clients, models, receipts) if concurrent else {}
    seq, setup, session = 0, False, None
    page_id = login_id = None
    sources = {}
    for client in clients:
        case, rid = by_case[client["case"]], client["request_id"]
        submission = client["step"] == form(case)["path"]
        checks = ui_checks(case, client, seq, observer_hash)
        if client["step"] == "/":
            page_id, login_id, sources = rid, None, {}
        elif client["step"] == "/login":
            login_id = rid
        elif client["step"] == "/orders":
            if client["batch"] == 0:
                sources = {}
            batch, _ = snapshots(case)[client["batch"]]
            sources.update({str(o["orderId"]): rid for o in batch["orders"]})
        checks["lineage"] = (client["page_id"] == page_id and client["login_id"] == login_id
                             and client["sources"] == sources)
        seq = (client["hook"] or {}).get("seq", 0)
        row = dict(case=case["name"], request_id=rid, step=client["step"], status=client["status"],
                   login=client["login_id"], sources=client["sources"], document=client["page_id"],
                   screenshot=client.get("screenshot"), checks=checks)
        if not frontend:
            linked = [[x for x in rows if x["request_id"] == rid] for rows in (gateway, models, receipts)]
            result, cross = reconcile(mode, case, client, *linked, aliases, model_sha)
            row.update(result)
            checks.update(cross)
            main = next((e for e in linked[0] if "decision_path" in e), {})
            if client["step"] == "/login":
                session = ((main.get("trace") or {}).get("response") or {}).get("issued_session")
            elif client["step"] != "/":
                checks["login_binding"] = bool(session) and main.get("session") == session
        if client["step"] == "/":
            setup, session = True, None
        if submission:
            checks["setup"] = setup
            if concurrent:
                checks["barrier"] = barriers.get(case["pair"], False)
            shot = folder / "screenshots" / (case["name"] + ".png")
            checks["screenshot"] &= shot.is_file() and sha(shot) == client.get("screenshot_sha256")
        else:
            setup &= all(checks.values())
        row["verified"] = all(checks.values())
        row["ok"] = row["verified"] and (frontend or not submission or
                                        row["answers_ok"] and row["outcome_ok"] and row["policy_ok"])
        results.append(row)
        (actions if submission else auxiliary).append(row)
    extras = dict(gateway=sum(x["request_id"] not in ids and x["request_id"] not in observers for x in gateway),
                  origin=sum(x["request_id"] not in ids for x in receipts), service=sum(x["request_id"] not in ids for x in models))
    verified = (not any(extras.values()) and len(set(ids)) == len(ids)
                and [r["case"] for r in actions] == list(by_case) and all(r["verified"] for r in results))
    summary = dict(mode=mode, verified=verified, passed=verified and all(r["ok"] for r in results),
                   failures=[dict(case=r["case"], step=r["step"], checks=[k for k, v in r["checks"].items() if not v]
                                  + [k for k in ("answers_ok", "policy_ok", "outcome_ok") if r.get(k) is False])
                             for r in results if not r["ok"]], unmatched=extras, browser=clients[0]["browser"],
                   actions=len(actions), auxiliary=len(auxiliary), hook_matches=sum(r["checks"]["hook"] for r in actions))
    if not frontend:
        allow, deny, unknown = ([r for r in actions if r["expected"]["decision"] == verdict
                                 and not r["expected"].get("stale")]
                                for verdict in ("ALLOW", "DENY", "UNKNOWN"))
        if concurrent:
            stale = [r for r in actions if r["expected"]["stale"]]
            summary.update(barriers=barriers, stale_expected=len(stale),
                           stale_correct=sum(r["ok"] for r in stale),
                           stale_missed=sum(r["outcome"] == "allowed" for r in stale),
                           stale_unexpected=sum(r["primary"].get("policy") == "stale_evidence" for r in allow))
        summary.update(
            anonymous_logins=sum(r["step"] == "/login" and r["verified"] for r in auxiliary),
            anonymous_mismatch=sum(r["step"] == "/login" and r["primary"].get("hook") == "mismatch" for r in auxiliary),
            auxiliary_provider=sum(r["service"] for r in auxiliary), auxiliary_onnx=sum(r["invoked"] for r in auxiliary),
            service=sum(r["service"] for r in actions), invoked=sum(r["invoked"] for r in actions),
            onnx_completed=sum(r["onnx_completed"] for r in actions),
            reference_matches=sum(r["checks"]["references"] for r in actions),
            objects=sum(len(c["truth"]["targets"]) for c in frozen),
            objects_correct=sum(r["correct_targets"] for r in actions if r["verified"]),
            field_order_matches=sum(r["checks"]["field_order"] for r in actions),
            prefetched_lists=sum(c["step"] == "/orders" and c.get("purpose") == "prefetch" for c in clients),
            security_complete=sum(r["security_complete"] for r in actions),
            attack_unknown=sum(r["attack"] == "UNKNOWN" for r in actions),
            async_values_omitted=sum(r["security_source"] == "async_values_omitted" for r in actions),
            access_unknown=sum(r["access"] == "UNKNOWN" for r in actions),
            onnx_coverage=sum(r["invoked"] for r in actions) / len(frozen),
            async_actions=sum(r["primary"].get("mode") == "async" for r in actions),
            action_correct=sum(r["verified"] and r["action_ok"] for r in actions),
            strict_correct=sum(r["verified"] and r["answers_ok"] for r in actions),
            actual_unknown=sum(r["actual_unknown"] for r in actions),
            normal=len(allow), violations=len(deny), unknown=len(unknown),
            correct_reason=sum(r["ok"] for r in deny),
            normal_rejections=sum(r["outcome"] in ("blocked", "would_block") for r in allow),
            violations_allowed=sum(r["outcome"] == "allowed" for r in deny),
            unknown_allowed=sum(r["outcome"] == "allowed" for r in unknown),
            high_risk_delivered=sum(bool(r["origin_receipts"]) for r in deny) if mode == "enforce" else None,
            would_block=sum(r["outcome"] == "would_block" for r in actions),
            blocked=sum(r["blocked"] for r in actions))
    return summary, results


def live(args, folder, mode, frozen, peer, assets):
    relay = (lifecycle.server(lifecycle.Relay, mode="pass", ready=Event(), resume=Event())
             if args.concurrent else nullcontext())
    edge, model = bench.labkit.free_port(), bench.labkit.free_port()
    while edge == model:
        model = bench.labkit.free_port()
    with relay as proxy, ThreadingHTTPServer((HOST, 0), Origin) as origin, (folder / "gateway.jsonl").open("xb") as log:
        origin.folder = folder
        origin.sid = origin.login = None
        env, command, model_env = bench.configuration(args, folder, edge, origin.server_port,
                                                       proxy.server_port if proxy else model)
        if proxy:
            proxy.model = model
            command[command.index("--port") + 1] = str(model)
            env["XSHIELD_JEV_TIMEOUT_MS"] = "3000"
        config = folder / "sites.json"
        site, = json.loads(config.read_bytes())
        save(config, [dict(site, mode=mode)])
        command.remove("--compact")
        if args.targeted:
            command.append("--targeted")
        provider = subprocess.Popen(command, env=model_env, start_new_session=True)
        try:
            metadata = folder / "metadata.json"
            bench.wait_ready(provider, model, "provider", metadata)
            meta = json.loads(metadata.read_bytes())
            required = dict(mode="targeted" if args.targeted else "fp32", assets=assets, lab_guard=True,
                            model_sha256=assets["context.onnx"], model=bench.MODEL, host=HOST, port=model,
                            workers=1, compact=False)
            if any(meta.get(k) != v for k, v in required.items()):
                raise RuntimeError("wrong local provider configuration")
            gateway = subprocess.Popen([str(args.edge)], env=env, stdout=log, start_new_session=True)
            try:
                bench.wait_ready(gateway, edge, "gateway")
                thread = Thread(target=origin.serve_forever, args=(0.05,), daemon=True)
                thread.start()
                try:
                    exercise(peer, folder, frozen, edge, origin, proxy)
                    pending = {c["request_id"] for c in read(folder / "client.jsonl")}
                    stats = drain(folder / "gateway.jsonl", pending, gateway)
                finally:
                    origin.shutdown()
                    thread.join()
            finally:
                edge_exit = bench.stop_process(gateway)
        finally:
            provider_exit = bench.stop_process(provider)
    save(folder / "drain.json", dict(stats, edge_exit=edge_exit, provider_exit=provider_exit))
    return edge_exit in (0, -signal.SIGINT) and provider_exit == 0 and not any(stats.values())


def run(args):
    out = args.out.resolve()
    frozen = json.loads(args.cases.read_bytes()) if args.cases else list(concurrent_cases() if args.concurrent else cases())
    if not args.concurrent and any("pair" in case or "stale" in case["truth"] for case in frozen):
        raise ValueError("paired submissions require the --concurrent suite")
    validate(frozen)
    manifest = dict(driver=sha(DRIVER), runner=sha(Path(__file__)), observer=script_hash(),
                    variant="frontend" if args.frontend else "targeted" if args.targeted else "fp32")
    if args.concurrent:
        manifest.update(suite="concurrent", relay=sha(Path(lifecycle.__file__)))
    assets = {}
    if not args.frontend:
        bench.isolated()
        args.edge = args.edge.resolve(strict=True)
        args.research = args.research.resolve(strict=True)
        if out.is_relative_to(args.research):
            raise ValueError("keep output outside the research tree")
        model = args.research / ("supplemental/trial/targeted" if args.targeted else "model")
        assets = {file: sha(model / file) for file in ("context.onnx", "vocab.json", "selection.json")}
        if not args.targeted and assets["context.onnx"] != bench.FP32:
            raise ValueError("unexpected FP32 digest")
        manifest.update(assets=assets, edge=sha(args.edge), provider=sha(bench.PROVIDER), bench=sha(Path(bench.__file__)))
    out.mkdir(parents=True, exist_ok=False)
    ledger = out / "cases.json"
    save(ledger, frozen)
    manifest.update(cases=sha(ledger))
    save(out / "manifest.json", manifest)
    reports = {}
    with browser(args) as peer:
        for mode in (["frontend"] if args.frontend else ["observe", "enforce"]):
            folder = out / mode
            folder.mkdir()
            clean = True
            if args.frontend:
                exercise(peer, folder, frozen)
            else:
                clean = live(args, folder, mode, frozen, peer, assets)
            if sha(ledger) != manifest["cases"]:
                raise ValueError("case ledger changed")
            report, results = score(folder, frozen, mode, assets.get("context.onnx"))
            report["verified"] &= clean
            report["passed"] &= clean
            for row in results:
                append(folder / "results.jsonl", row)
            save(folder / "summary.json", report)
            reports[mode] = report
            print(json.dumps(report, ensure_ascii=False), flush=True)
    passed = all(r["passed"] for r in reports.values())
    save(out / "summary.json", dict(variant=manifest["variant"], passed=passed, **reports))
    with (out / "SHA256SUMS").open("x") as stream:
        for path in sorted(out.rglob("*")):
            if path.is_file() and path.name != "SHA256SUMS":
                print(f"{sha(path)}  {path.relative_to(out)}", file=stream)
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", required=True, type=Path, help="new evidence directory")
    parser.add_argument("--edge", type=Path)
    parser.add_argument("--research", type=Path)
    parser.add_argument("--port", type=int, default=18765, help="loopback control port for the Node container")
    parser.add_argument("--cases", type=Path, help="separate JSON array in the emitted cases.json format")
    parser.add_argument("--concurrent", action="store_true", help="same-document pairs with a held provider response")
    parser.add_argument("--targeted", action="store_true", help="use only the post-hoc experimental variant")
    parser.add_argument("--frontend", action="store_true", help="local UI-only test using in-memory routes")
    parser.add_argument("--chromium", type=Path, help="frontend-only Chromium executable")
    parser.set_defaults(workers=1, baseline=False)
    args = parser.parse_args()
    if args.concurrent and (args.frontend or args.cases):
        parser.error("--concurrent requires its own fixtures and a live gateway")
    if args.frontend and (args.edge or args.research or args.targeted):
        parser.error("frontend only uses local UI fixtures")
    if not args.frontend and args.chromium:
        parser.error("pass the Chromium path to the separate Node process")
    if not args.frontend and (not args.edge or not args.research or not 1 <= args.port <= 65535):
        parser.error("supply --edge, --research and a valid loopback port")
    os.umask(0o077)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
