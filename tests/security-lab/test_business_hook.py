"""Browser -> local edge -> FakeJev -> synthetic origin. Run with the built edge."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from business_ai_lab import audit_for
from fake_jev import FakeJev
from labkit import Edge, ROOT, free_port, request

HOST = "127.0.0.1"
HTML = b'''<!doctype html><html><head><meta charset="utf-8"><title>Orders</title></head>
<body><button id="start">Login</button><main></main><script>
const status = {};
const send = async (path, body) => {
  const response = await fetch(path, body ? {method:"POST", headers:{"Content-Type":"application/json"},
    body:JSON.stringify(body)} : {});
  status[path] = [response.status,response.headers.get("X-Xshield-Request-Id")];
  return response.json();
};
function render(rows) {
  const main = document.querySelector("main");
  main.replaceChildren();
  for (const row of rows) {
    const card = document.createElement("article");
    card.dataset.id = row.id;
    const control = document.createElement("button");
    control.textContent = row.id === 1002 ? "View" : "Edit";
    control.onclick = () => send("/save", {id:row.id,action:"edit",title:"Draft"});
    card.append(control);
    const input = document.createElement("input");
    input.type = "hidden";
    input.value = "private-render-only";
    card.append(input);
    main.append(card);
  }
}
document.querySelector("#start").onclick = async () => {
  await send("/login", {});
  history.pushState({}, "", "/orders-screen");
  render(await send("/orders?page=1"));
};
document.addEventListener("keydown", event => {
  if (event.ctrlKey && event.key === "s") {
    event.preventDefault();
    const id = Number(document.querySelector("article").dataset.id);
    send("/save", {id,action:"edit",title:"Draft"});
  }
});
</script></body></html>'''
LARGE = HTML + b"<!--" + b"x" * (1 << 20) + b"-->"


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, body, mime="application/json"):
        self.server.seen.append((self.path, self.headers.get("X-Xshield-Request-Id"),
                                 "X-Xshield-Page" in self.headers, "X-Xshield-Action" in self.headers))
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/login":
            self.send_header("Set-Cookie", "SID=synthetic-363-session; HttpOnly; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def stream(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "max-age=0, private, no-transform")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for part in (body[:200], body[200:]):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
        self.wfile.write(b"0\r\n\r\n")

    def do_GET(self):
        if self.path == "/stream":
            self.stream(HTML)
        elif self.path == "/stream-large":
            self.stream(LARGE)
        elif self.path in ("/", "/dashboard"):
            self.reply(HTML, "text/html; charset=utf-8")
        elif self.path == "/orders?screen=inbox":
            self.reply(b'[{"id":1001,"canArchive":true},{"id":1002,"canArchive":false}]')
        elif self.path == "/orders?page=1":
            self.reply(b'[{"id":1001},{"id":1002}]')
        elif self.path == "/orders?page=2&prefetch=1":
            self.reply(b'[{"id":1018,"canEdit":true}]')
        else:
            self.send_error(404)

    def do_POST(self):
        obj = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/save":
            self.server.edits.append(obj["id"])
        self.reply(b'{"ok":true}')


@contextmanager
def gateway():
    origin = ThreadingHTTPServer((HOST, 0), Origin)
    origin.seen, origin.edits = [], []
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    model = FakeJev()
    model.start()
    spec = {"name": "hook", "hosts": [HOST], "origin": f"http://{HOST}:{origin.server_port}",
            "session": {"cookie": "SID"}, "entries": ["GET /", "POST /login", "GET /orders", "GET /dashboard",
                        "GET /stream", "GET /stream-large"],
            "mode": "enforce", "business_ai": {}}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(json.dumps([spec]))
            keep = {key: os.environ[key] for key in ("PATH", "TMPDIR", "TEMP", "SystemRoot") if key in os.environ}
            with patch.dict(os.environ, keep, clear=True):
                edge = Edge(path, model.url, free_port())
            try:
                yield edge, origin, model
            finally:
                edge.stop()
    finally:
        model.stop()
        origin.shutdown()
        origin.server_close()


class BusinessHook(unittest.TestCase):
    def test_server_supplies_the_observer_only_for_eligible_pages(self):
        with gateway() as (edge, origin, model):
            script = "/_xshield/visitor-v1.js"
            page = request(edge.port, HOST, "GET", "/", headers={
                "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"})
            self.assertEqual(page.status, 200)
            self.assertIn(script.encode(), page.body)
            self.assertIn(page.request_id.encode(), page.body)
            library = request(edge.port, HOST, "GET", script)
            self.assertEqual(library.status, 200)
            self.assertIn(b"X-Xshield-Page", library.body)
            native = request(edge.port, HOST, "GET", "/dashboard", headers={"Sec-Fetch-Dest": "empty"})
            self.assertEqual(native.body, HTML)
            self.assertEqual([row[0] for row in origin.seen], ["/", "/dashboard"])
            self.assertEqual(model.request_ids, [page.request_id, native.request_id])

    def test_declared_operation_and_foreign_selector_have_independent_receipts(self):
        with gateway() as (edge, origin, model):
            login = request(edge.port, HOST, "POST", "/login", json_body={})
            cookie = next(v.split(";")[0] for k, v in login.headers if k.lower() == "set-cookie")
            listing = request(edge.port, HOST, "GET", "/orders?screen=inbox", cookie=cookie)
            self.assertEqual(listing.status, 200)

            def invoke(number, action):
                return request(edge.port, HOST, "POST", "/save", cookie=cookie,
                               json_body={"id": number, "action": action})

            accepted = invoke(1001, "archive")
            denied = invoke(1002, "archive")
            missing = invoke(1001, "privatekeyword")
            self.assertEqual([accepted.status, denied.status, missing.status], [200, 403, 403])
            self.assertEqual(origin.edits, [1001])
            self.assertEqual([rid for path, rid, *_ in origin.seen if path == "/save"],
                             [accepted.request_id])
            state = model.states[model.request_ids.index(accepted.request_id)]
            bound = state["request"]["business_ai"]
            self.assertEqual(bound["declared_operation"], "archive")
            self.assertEqual(bound["targets"][0]["source"], listing.request_id)
            record, events, consistent = audit_for(edge, 0, denied.request_id)
            self.assertTrue(consistent)
            self.assertTrue(any(row["status"] == "completed" for row in events))
            veto = record["trace"]["business_ai"]
            self.assertEqual((veto["mode"], veto["policy"]), ("async", "gateway_deny"))
            self.assertNotIn("privatekeyword", json.dumps(model.bodies))
            self.assertNotIn("privatekeyword", json.dumps(edge.records))

    def test_a_page_of_unknown_length_gets_the_observer_up_to_the_limit(self):
        navigation = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
        with gateway() as (edge, _, _):
            page = request(edge.port, HOST, "GET", "/stream", headers=navigation)
            self.assertEqual(page.status, 200)
            self.assertIn(b"/_xshield/visitor-v1.js", page.body)
            self.assertTrue(page.body.endswith(b"</script></body></html>"))
            large = request(edge.port, HOST, "GET", "/stream-large", headers=navigation)
            self.assertEqual((large.status, large.body), (200, LARGE))

    # The explicit browser lab uses Chrome in addition to the built gateway.
    # The console's Playwright job exercises the same DOM observer in CI.
    def exercise_browser(self):
        with gateway() as (edge, origin, model):
            try:
                output = subprocess.check_output(
                    ["node", str(Path(__file__).with_suffix(".cjs")), str(edge.port)],
                    text=True, cwd=ROOT, timeout=35)
                results = json.loads(output)
                receipts = {row["request_id"]: row for row in model.receipts}
                inputs = {rid: state["request"]["business_ai"]
                          for rid, state in zip(model.request_ids, model.states, strict=True) if rid}
                seen = {(path, rid) for path, rid, *_ in origin.seen}
                for item in results["edits"]:
                    record = edge.record_for(item["id"])
                    trace = record["trace"]["business_ai"]
                    self.assertEqual(trace["hook"], "valid")
                    target, = trace["targets"]
                    self.assertEqual((target["page"], target["source"]), ("enabled", item["source"]))
                    self.assertRegex(target["object"], r"^[0-9a-f]{16}$")
                    self.assertEqual(inputs[item["id"]]["targets"], [target])
                    self.assertEqual(inputs[item["id"]]["action"], "edit")
                    self.assertEqual(receipts[item["id"]]["access"], "ALLOW")
                    self.assertIn(("/save", item["id"]), seen)
                    source = "/orders?page=2&prefetch=1" if item["object"] == 1018 else "/orders?page=1"
                    self.assertIn((source, item["source"]), seen)
                    self.assertEqual(record["status"], 200)
                self.assertEqual(origin.edits, [1001, 1018, 1001])
                self.assertFalse(any(page or action for _, _, page, action in origin.seen))
                self.assertFalse(any(path.startswith("/_xshield/") for path, *_ in origin.seen))
                for marker in ("x-xshield-page", "synthetic-363-session", "private-render-only"):
                    self.assertNotIn(marker, json.dumps(model.bodies).lower())
                    self.assertNotIn(marker, json.dumps(edge.records).lower())
                print(json.dumps(results, ensure_ascii=False))
            except Exception:
                for row in edge.records:
                    trace = row.get("trace", {}).get("business_ai", {})
                    print(row.get("path"), row.get("status"), row.get("decision_path"),
                          trace.get("action"), trace.get("hook"),
                          [(t["origin"], t["page"]) for t in trace.get("targets", [])])
                raise


if __name__ == "__main__":
    unittest.main(defaultTest=["BusinessHook", "BusinessHook.exercise_browser"], verbosity=2)
