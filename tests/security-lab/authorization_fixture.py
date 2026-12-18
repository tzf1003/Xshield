"""Loopback order service and the site policy exercised by test_authorization_gateway.py."""

from __future__ import annotations

import json
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread

HOST = "127.0.0.1"
ENTRIES = ["GET /", "POST /login", "GET /share/{id}"]
MINE = "GET /mine data[].id"
CATALOG = "GET /catalog data[].id"
SUMMARY = "GET /summary data.id"
RULES = [
    {"key": "POST /export", "action": "export", "role": "admin"},
    {"key": "POST /grant", "action": "grant", "role": "admin"},
    {"key": "GET /tenants/{id}/orders", "action": "read", "tenant": "path[1]"},
    {"key": "GET /orders/{id}", "action": "read", "object": "path[1]", "sources": [MINE, CATALOG]},
    {"key": "PATCH /orders/{id}", "action": "update", "object": "path[1]", "sources": [MINE],
     "write_fields": ["profile.title"]},
    {"key": "DELETE /orders/{id}", "action": "delete", "object": "path[1]", "sources": [MINE]},
    {"key": "GET /summary", "action": "read", "role": "editor", "deny_response_fields": ["data.internal"]},
    {"key": "GET /reports/{id}", "action": "read", "object": "path[1]", "sources": [SUMMARY]},
    {"key": "POST /drafts", "action": "create",
     "flow": {"name": "approval", "from": [], "to": "draft", "capture": "data.id", "ttl_seconds": 60}},
    {"key": "POST /drafts/{id}/approve", "action": "approve",
     "flow": {"name": "approval", "from": ["draft"], "to": "", "bind": "path[1]", "ttl_seconds": 60}},
]


def site_spec(port: int, mode: str) -> dict:
    return {
        "name": "orders", "hosts": [HOST], "origin": f"http://{HOST}:{port}",
        "session": {"cookie": "SID"}, "mode": mode, "entries": ENTRIES,
        "objects": {
            "classes": [{"id": name, "name": name} for name in ("user", "org", "role")],
            "slots": [{"key": f"POST /login user.{field}", "class": kind, "source": "admin", "identity": kind}
                      for field, kind in (("id", "user"), ("org", "org"), ("role", "role"))],
        },
        "authorization": {"rules": RULES},
    }


# Only the protected leaf uses '~'. Each byte is identifiable even in a partial delivery.
PROTECTED = "~" * 32
USERS = {"blue": {"id": 101, "org": 701, "role": "editor"},
         "gold": {"id": 102, "org": 702, "role": "admin"},
         "pending": {"org": 702, "role": "admin"}}


def order_reply(route: str, payload: dict | None, version: int) -> tuple[int, dict]:
    """Fixed replies, independent of the site's permissions, mode and expected decisions."""
    if route == "POST /login":
        return 200, {"user": USERS[payload["desk"]]}
    if route == "GET /mine":
        # Each login sees successive complete snapshots at the same response position.
        snapshots = ([{"id": 8101}], [{"id": 8102}], [])
        return 200, {"data": snapshots[min(version, len(snapshots) - 1)]}
    if route == "GET /catalog":
        return 200, {"data": [{"id": 8202}], "related": {"id": 8303}, "org": 702}
    if route == "GET /summary?view=brief":
        return 200, {"data": {"id": 8403, "title": "totals"}}
    if route == "GET /summary?view=full":
        return 200, {"data": {"id": 8404, "title": "totals", "internal": PROTECTED}}
    if route == "GET /summary?view=plain":
        return 200, {"data": {"internal": PROTECTED}}
    if route == "POST /drafts?state=conflict":
        return 409, {"data": {"id": 8506}}
    if route == "POST /drafts":
        return 201, {"data": {"id": 8505}}
    if route in {
        "GET /", "POST /", "GET /login", "GET /share/9101", "POST /share/9101", "GET /share/9101/details",
        "POST /export", "GET /export", "POST /grant", "GET /tenants/701/orders", "GET /tenants/702/orders",
        "GET /orders/8101", "GET /orders/8102", "GET /orders/8202", "GET /orders/8303",
        "PATCH /orders/8101", "PATCH /orders/8102", "PATCH /orders/8202",
        "DELETE /orders/8101", "DELETE /orders/8202", "GET /reports/8403", "GET /reports/8404",
        "POST /drafts/8505/approve", "POST /drafts/8506/approve",
    }:
        return 200, {"accepted": True}
    return 404, {"error": "unknown_fixture_route"}


@dataclass(frozen=True)
class Receipt:
    request_id: str | None
    route: str
    payload: dict | None
    status: int
    body: bytes


class Origin(ThreadingHTTPServer):
    def __init__(self):
        super().__init__((HOST, 0), Handler)
        self.lock = Lock()
        self.receipts: list[Receipt] = []
        self.versions: dict[str, int] = {}

    def served(self, request_id: str) -> bool:
        with self.lock:
            return any(receipt.request_id == request_id for receipt in self.receipts)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def serve_order(self):
        route = f"{self.command} {self.path}"
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        payload = json.loads(raw) if raw else None
        with self.server.lock:
            sid = self.headers.get("Cookie", "")
            version = self.server.versions.get(sid, 0)
            if route == "GET /mine":
                self.server.versions[sid] = version + 1
            status, document = order_reply(route, payload, version)
            body = json.dumps(document).encode()
            receipt = Receipt(self.headers.get("X-Xshield-Request-Id"), route, payload, status, body)
            self.server.receipts.append(receipt)
        self.send_response(status)
        if route == "POST /login":
            self.send_header("Set-Cookie", f"SID={secrets.token_hex(16)}; HttpOnly; Path=/")
        mime = "text/plain" if route == "GET /summary?view=plain" else "application/json"
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = do_DELETE = serve_order


@contextmanager
def orders():
    with Origin() as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()
