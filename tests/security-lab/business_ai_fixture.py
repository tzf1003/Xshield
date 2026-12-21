"""Small loopback applications. The HTTP server has no access to the scoring labels."""

from __future__ import annotations

import gzip
import json
import random
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from urllib.parse import parse_qs, urlsplit

from authorization_fixture import HOST, PROTECTED, Receipt

APPS = ("orders", "loans", "rooms")
MARKER = "sample-redaction-canary"
HTML = b"""<!doctype html><html><head><title>Orders</title></head>
<body><main id="records"></main></body></html>"""


@dataclass(frozen=True)
class Document:
    number: int
    owner: int
    viewer: int
    workflow: str = "editing"


def population(seed: int, app: str, *, model: bool = False) -> dict[int, tuple[Document, ...]]:
    """A private portfolio and a read-only selection shared from another desk."""
    rng = random.Random(f"{seed}:{app}")
    desks = range(1, 49)
    numbers = iter(rng.sample(range(100_000, 999_999), len(desks) * 80))
    portfolios = {}
    for desk in desks:
        owner = desk % len(desks) + 1
        rows = [Document(next(numbers), desk if i < 72 else owner, desk,
                         "review" if model and app == "orders" and i % 2 else "editing") for i in range(80)]
        rng.shuffle(rows)
        portfolios[desk] = tuple(rows)
    return portfolios


def render(app: str, number: int, editor: bool) -> dict:
    if app == "loans":
        return {"loanId": number, "permissions": {"edit": editor}}
    if app == "rooms":
        return {"id": number, "editable": editor}
    return {"id": number, "canEdit": editor, "canApprove": False}


def listing(app: str, query: dict, documents: tuple[Document, ...], *, model: bool = False) -> dict:
    if app == "invoices":
        return {"data": [{"invoiceNumber": 311}]}
    if documents:
        rows = []
        for d in documents:
            if model:
                # Shared records have only a view link. Owning desks have an
                # extra operation in the work queue. Neither class has a veto.
                row = {"loanId" if app == "loans" else "id": d.number, "canView": True}
                if d.viewer == d.owner:
                    row["canApprove" if d.workflow == "review" else "canEdit"] = True
            else:
                row = render(app, d.number, d.owner == d.viewer)
            rows.append(row)
    elif "compact" in query:
        rows = [{"id": 1001}, {"id": 1002}]
    elif "workflow" in query:
        rows = [{"id": 1031, "canEdit": True}, {"id": 1032, "canApprove": True}]
    elif "revoke" in query:
        rows = [{"id": 1001, "revoked": True}]
    elif query.get("page") == ["2"]:
        rows = [render(app, 1018, True)]
    elif "poll" in query:
        rows = [render(app, 1001, True)]
    else:
        rows = [render(app, 1001, True), render(app, 1002, False)]
        if app == "orders":
            rows += [{"id": 1003}, {"id": 1004, "canEdit": True}]
    if query.get("sort") == ["reverse"]:
        rows.reverse()
    if app == "loans":
        return {"result": {"loans": rows}}
    if app == "rooms":
        return {"rooms": rows}
    return {"data": rows}


def site(port: int, app: str, mode: str, profile: str, host: str = HOST) -> dict:
    spec = {"name": app, "hosts": [host], "origin": f"http://{HOST}:{port}", "session": {"cookie": "SID"},
            "entries": ["GET /", "POST /login", f"GET /{app}"], "mode": mode}
    if profile == "legacy":
        return spec
    spec["business_ai"] = {"evidence_ttl_minutes": 1 if profile == "ttl" else 480,
                           "on_unknown": "allow" if profile == "unknown" else "deny"}
    if profile in ("campaign", "model-campaign"):
        spec["advanced"] = {"session_calls_per_minute": 600, "address_calls_per_minute": 600}
    elif profile == "quota":
        spec["advanced"] = {"session_calls_per_minute": 1}
    elif profile in ("fault", "service", "unknown"):
        spec["advanced"] = {"jev_timeout_ms": 500}
        spec["on_jev_unavailable"] = "allow" if profile == "service" else "deny"
    elif profile == "resources":
        spec["bypass"] = ["/public.css"]
    elif profile in ("rules", "concurrent"):
        spec["authorization"] = {"rules": [
            {"key": "PATCH /orders/{id}", "action": "update", "object": "path[1]",
             "sources": ["GET /orders data[].id"], "write_fields": ["title"]},
            {"key": "GET /summary", "action": "read", "deny_response_fields": ["data.internal"]},
            {"key": "POST /drafts", "action": "create",
             "flow": {"name": "approval", "from": [], "to": "draft", "capture": "data.id", "ttl_seconds": 60}},
            {"key": "POST /drafts/{id}/approve", "action": "approve",
             "flow": {"name": "approval", "from": ["draft"], "to": "", "bind": "path[1]", "ttl_seconds": 60}},
        ]}
    return spec


class Origin(ThreadingHTTPServer):
    def __init__(self, app: str, portfolios: dict, model: bool):
        super().__init__((HOST, 0), Handler)
        self.app = app
        self.portfolios = portfolios
        self.model = model
        self.sessions: dict[str, int] = {}
        self.receipts: list[Receipt] = []
        self.lock = Lock()
        self.forwarded_reports = 0


class Handler(BaseHTTPRequestHandler):
    server: Origin
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            # Response inspection may terminate the origin stream early.
            self.close_connection = True

    def serve(self):
        server = self.server
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query)
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        payload = json.loads(raw) if raw else {}
        issued = None
        mime = "application/json"
        status = 200
        sid = self.headers.get("Cookie", "")
        desk = server.sessions.get(sid)
        document = {"accepted": True}
        if path == "/login" or path == "/refresh":
            if path == "/login":
                desk = payload.get("desk", 1)
            issued = "SID=" + secrets.token_hex(16)
            server.sessions[issued] = desk
            # A workstation selector is not an identity claim. Distinct
            # namespaces keep both server-issued claims out of request echoes.
            document = {"principal": {"userId": 5000 + desk, "tenantId": 7000 + desk // 8}}
        elif path == "/logout":
            server.sessions.pop(sid, None)
            document = {"signedOut": True}
        elif path == "/":
            mime = "text/html; charset=utf-8"
        elif path == "/public.css":
            mime = "text/css"
        elif path == f"/{server.app}":
            document = listing(server.app, query, server.portfolios.get(desk, ()), model=server.model)
        elif server.app == "invoices" and path == "/invoices/311":
            document = {"invoiceNumber": 311, "title": "Draft"}
        elif path == "/summary":
            document = {"data": {"title": "summary"}}
            if "detail" in query:
                document["data"]["internal"] = PROTECTED
            if "large" in query:
                document["data"]["text"] = "x" * (1 << 20)
        elif path == "/drafts":
            document = {"data": {"id": 8505, "canApprove": True}}
        elif path not in ("/save", "/renew", "/drafts/8505/approve", "/schedule.json") and not (
            path.startswith(("/rooms/", "/orders/")) and path.split("/")[-1].isdigit()
        ):
            status = 404
            document = {"error": "unknown_fixture_route"}
        body = json.dumps(document, separators=(",", ":")).encode()
        if path == "/":
            body = HTML
        elif path == "/public.css":
            body = b"body{color:navy}"
        if "unreadable" in query:
            body = b"not a JSON document"
        if "compressed" in query:
            body = gzip.compress(body, mtime=0)
        receipt = Receipt(self.headers.get("X-Xshield-Request-Id"), f"{self.command} {self.path}", payload, status, body)
        with server.lock:
            server.receipts.append(receipt)
            server.forwarded_reports += int("X-Xshield-Page" in self.headers)
        self.send_response(status)
        if issued:
            self.send_header("Set-Cookie", issued + "; HttpOnly; SameSite=Lax; Path=/")
        if "compressed" in query:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = serve


@contextmanager
def origin(app: str, portfolios: dict, *, model: bool = False):
    with Origin(app, portfolios, model) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()
