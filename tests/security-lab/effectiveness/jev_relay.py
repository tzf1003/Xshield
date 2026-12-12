"""The record and replay Jev of the protection-effectiveness lab (plan 6, batch 9).

`record` stands between the edge and the real Jev. Each judgement request goes to the real endpoint unchanged, and
the reply is written to a file under the digest of the request. `replay` answers from that file alone: the replies
recorded under one digest come back in the order they were recorded, so a replay of the same run gets the same
answers and sends nothing. A digest that is not in the file gets UNKNOWN for both questions and is counted as a miss.

The digest is SHA-256 of the request body as canonical JSON. The body holds the questions, which carry the
instruction text, so a changed instruction changes the digest (the instruction version); it also holds the state
and the model. Two parts are left out. `state.session.age_seconds` is the wall clock, which differs between any two
runs, and the instructions never read it. The file holds digests, statuses and replies, and nothing else: no request
headers and no key. A record run refuses to write a line that contains its key, and a reply that is not 2xx: only an
answer belongs in a recording. A call that gets no usable reply is not written either. The run keeps it in a failure
log instead: its HTTP status (none when the real Jev gave no answer), its reason, and a short description with the key,
the endpoint and every address taken out (see `Failure`).

The judge gives up on a call when its timeout passes, and a reply that comes after that is of no use to it. So a record
run stops at the first call that gets no usable answer: no answer, a status that is not 2xx, or a reply later than the
judge's timeout (JUDGE_TIMEOUT_SECONDS, the edge's 2000 ms). Such a reply is not written. The relay gives up on the real
call at that same timeout, and nothing more is sent to the real Jev after the first failure. The failure goes into the
failure log with its status and reason, and the recording it leaves is incomplete and not used. Replay still holds a
reply marked "timed_out" for the timeout plus TIMEOUT_HOLD_MARGIN_SECONDS before it answers, so a recording that has
such a reply replays as it was made. The lab does not change the timeout.

`record-missing` rebuilds a recording without a full run. Each request is answered from the recording as replay answers
it, and only a request with no recorded reply goes to the real endpoint. Here a reply that comes after the judge's
timeout is kept and marked "timed_out" (replay holds it, so the judge's timeout is reproduced), and the run goes on,
except in its first PROBE_CALLS real calls, where a late reply halts it as it does in `record`. A non-2xx reply or any
other failure always halts it, unless `early_stop` is off (below). The file holds the replies the run used, in the
order their requests came in (replay takes the replies under one digest in that order), so a recorded reply that no
request used is left out. It is written only when the run ends without
a failure, after the real calls still in flight have settled (`JevRelay.write_recording`).

With `early_stop` off (`--no-early-stop`) there is no probe: record-missing keeps every late reply and every non-2xx
reply at any call, with its status, and replay returns that status. Such a reply still halts the run when its body is
not UTF-8, when a 2xx body is not a JSON object, or when it holds the key. A call with no answer at all halts it too,
since there is nothing to keep. Without early stop, a connection that fails to open (a TCP or TLS handshake that fails
before the request is sent) sent nothing, so the call is tried again on a new connection, and no new attempt starts once
UPSTREAM_CAP_SECONDS have passed since the call began. Each such retry is counted in `connect_retries`; the judge is
still asked once. The late check counts from the start of the call, failed connection attempts included, as the
edge's clock does.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Condition, Lock, Thread
from typing import IO, Any, NamedTuple

RECORD = "record"
REPLAY = "replay"
RECORD_MISSING = "record-missing"
DEFAULT_RECORDING = Path(__file__).resolve().parent / "recordings" / "quick.jsonl"
# The edge's timeout for one judgement call (crates/xshield-edge/src/jev_settings.rs:191, 2000 ms). The relay waits
# no longer than that for the real call either (UpstreamPool.post): the judge has stopped waiting by then.
JUDGE_TIMEOUT_SECONDS = 2.0
# Added to that timeout when replay holds a marked reply, so the reply arrives after the judge has given up.
TIMEOUT_HOLD_MARGIN_SECONDS = 0.5
# The longest the relay waits on the real endpoint when the judge's timeout does not end the wait: record-missing keeps a
# reply that comes after the judge's timeout, and a connection opened ahead of the first call (UpstreamPool.warm) is not
# part of any judgement.
UPSTREAM_CAP_SECONDS = 30.0
# The first real calls of a record-missing run are a probe, as all the calls of a record run are: a late reply halts it.
PROBE_CALLS = 20
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DIGEST = re.compile(r"[0-9a-f]{64}")
# Headers that belong to one connection, not to the request, and the two that urllib sets itself.
HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
                        "transfer-encoding", "upgrade", "host", "content-length"})
# What replay answers for a request it has no recording of: UNKNOWN for both questions. The edge reads an unusable
# answer as a failure (JEV_UNKNOWN), which the site's on_jev_unavailable decides.
UNKNOWN_REPLY = json.dumps({
    "model": "replay",
    "answers": {
        "access": {"type": "choice", "choice": "UNKNOWN", "probabilities": {"ALLOW": 0.0, "DENY": 0.0, "UNKNOWN": 1.0}},
        "attack": {"type": "choice", "choice": "UNKNOWN", "probabilities": {"BENIGN": 0.0, "ATTACK": 0.0, "UNKNOWN": 1.0}},
    },
}, separators=(",", ":"))
REPLY_HEADERS = frozenset({"digest", "status", "body"})
TIMED_OUT = "timed_out"  # present, and true, only on a reply that came after the judge's timeout
# A failure description is cut to this many characters; what it may hold is in `_scrub`.
FAILURE_DETAIL_CHARS = 160
REDACTED = "<已移除>"
REDACTED_ADDRESS = "<网址>"
ADDRESS = re.compile(r"https?://\S+")
# The reasons a call gets no usable reply, in the order a report lists them.
REASONS = ("http_status", "timeout", "judge_timeout", "network_error", "invalid_utf8", "invalid_json",
           "secret_detected")
# How many recorded replies that no request used the summary lists by example, by line (the report prints them).
STALE_EXAMPLES = 5

Sender = Callable[[str, bytes, Mapping[str, str]], tuple[int, bytes]]


class RelayError(RuntimeError):
    """A recording that cannot be read, or a settings problem. The message never carries a key or a reply."""


class RecordingHalt(RuntimeError):
    """A record run that must stop before it goes on: a call got no usable reply (`ok` False), or a probe reached its
    call cap with every call clean (`ok` True). The message names the reason and the status, never a key, a reply or
    an address."""

    def __init__(self, message: str, *, ok: bool) -> None:
        super().__init__(message)
        self.ok = ok


@dataclass(frozen=True)
class Entry:
    """One recorded reply: the HTTP status the real Jev gave, its body as text, and whether it came after the judge's
    timeout. `line` is its line in the recording it was read from (0 for a reply that was not read from one)."""

    status: int
    body: str
    timed_out: bool = False
    line: int = field(default=0, compare=False)


@dataclass(frozen=True)
class Failure:
    """One call that got no usable reply from the real Jev. `status` is the HTTP status the real Jev answered with, None
    when it gave no answer. `detail` is the exception's name and message with the key and the endpoint taken out, or
    empty; it never holds a reply body. `seq` is the call's number, counted from 1."""

    seq: int
    digest: str
    status: int | None
    reason: str
    detail: str
    elapsed_ms: int


def failure_groups(failures: Iterable[Failure]) -> list[dict[str, Any]]:
    """The failures counted by reason and status, in the order of REASONS."""
    counts = Counter((failure.reason, failure.status) for failure in failures)
    keys = sorted(counts, key=lambda key: (REASONS.index(key[0]), key[1] or 0))
    return [{"reason": reason, "status": status, "count": counts[(reason, status)]} for reason, status in keys]


def describe_groups(groups: list[dict[str, Any]]) -> str:
    """The groups on one line, for a message or a report: `http_status 429 × 2、timeout × 1`."""
    parts = [f"{group['reason']} × {group['count']}" if group["status"] is None
             else f"{group['reason']} {group['status']} × {group['count']}" for group in groups]
    return "、".join(parts)


def _describe(error: BaseException) -> str:
    message = str(error)
    return f"{type(error).__name__}: {message}" if message else type(error).__name__


def _phrase(status: int) -> str:
    """The standard reason phrase of an HTTP status ("Too Many Requests"), or empty for a code the standard does not
    name. It holds nothing the real Jev sent."""
    try:
        return http.HTTPStatus(status).phrase
    except ValueError:
        return ""


def request_digest(body: bytes) -> str:
    """The key of a judgement request (see the module docstring). A body that is not JSON is keyed by its bytes."""
    try:
        document = json.loads(body)
    except ValueError:
        return hashlib.sha256(body).hexdigest()
    state = document.get("state") if isinstance(document, dict) else None
    if isinstance(state, dict) and isinstance(state.get("session"), dict):
        session = {name: value for name, value in state["session"].items() if name != "age_seconds"}
        document = {**document, "state": {**state, "session": session}}
    canonical = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_recording(path: Path) -> dict[str, deque[Entry]]:
    """The recorded replies of a file, grouped by digest in the order they were written. A missing file, an empty
    one and a line that is not a reply are errors: replay never runs on a partial reading."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        raise RelayError(f"没有录制文件 {path}") from None
    entries: dict[str, deque[Entry]] = defaultdict(deque)
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        digest, entry = _parse_reply(line, f"{path.name}:{number}")
        entries[digest].append(replace(entry, line=number))
    if not entries:
        raise RelayError(f"录制文件 {path} 里没有任何应答")
    return entries


def _parse_reply(line: str, where: str) -> tuple[str, Entry]:
    try:
        row = json.loads(line)
    except ValueError:
        raise RelayError(f"{where}: 不是 JSON") from None
    if not isinstance(row, dict) or not REPLY_HEADERS <= set(row) <= REPLY_HEADERS | {TIMED_OUT}:
        raise RelayError(f"{where}: 应当只有 digest、status、body 三个字段，超时的应答可以多一个 timed_out")
    digest, status, body = row["digest"], row["status"], row["body"]
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise RelayError(f"{where}: digest 应为 64 位小写十六进制")
    if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
        raise RelayError(f"{where}: status 应为 HTTP 状态码")
    if not isinstance(body, str):
        raise RelayError(f"{where}: body 应为字符串")
    if TIMED_OUT in row and row[TIMED_OUT] is not True:
        raise RelayError(f"{where}: timed_out 只能是 true；没有超时的应答不写这个字段")
    return digest, Entry(status, body, TIMED_OUT in row)


def _line(digest: str, entry: Entry) -> str:
    """One recording line: the digest, the status and the body, and "timed_out": true only on a late reply."""
    row: dict[str, Any] = {"digest": digest, "status": entry.status, "body": entry.body}
    if entry.timed_out:
        row[TIMED_OUT] = True
    return json.dumps(row, ensure_ascii=False)


class _Route(NamedTuple):
    """Where the connections for one judgement call go: the origin, and the proxy the environment names for its scheme."""

    scheme: str
    host: str
    port: int
    proxy: urllib.parse.SplitResult | None


def _route(url: str) -> _Route:
    """The origin of `url`, and its proxy. A loopback address is reached directly. Any other address goes through the
    proxy the environment names for its scheme, unless urllib's proxy_bypass rule skips the host. A proxy setting with
    no scheme is an http proxy, as urllib reads it."""
    address = urllib.parse.urlsplit(url)
    host = address.hostname or ""
    port = address.port or (443 if address.scheme == "https" else 80)
    proxy = None
    if host not in LOOPBACK_HOSTS and not urllib.request.proxy_bypass(host):
        setting = urllib.request.getproxies().get(address.scheme)
        if setting:
            proxy = urllib.parse.urlsplit(setting if "://" in setting else f"http://{setting}")
    return _Route(address.scheme, host, port, proxy)


def _target(url: str, route: _Route) -> str:
    """The request target: the whole URL for a proxy that takes plain HTTP, else the path (a tunnel carries the rest)."""
    if _plain_proxy(route):
        return url
    address = urllib.parse.urlsplit(url)
    path = address.path or "/"
    return f"{path}?{address.query}" if address.query else path


def _proxy_auth(route: _Route) -> dict[str, str]:
    """The Proxy-Authorization header for a proxy whose URL carries credentials, as urllib sends it."""
    proxy = route.proxy
    if proxy is None or proxy.username is None:
        return {}
    credentials = f"{urllib.parse.unquote(proxy.username)}:{urllib.parse.unquote(proxy.password or '')}"
    return {"Proxy-Authorization": "Basic " + base64.b64encode(credentials.encode("utf-8")).decode("ascii")}


def _plain_proxy(route: _Route) -> bool:
    """True for a plain HTTP request through a proxy, whose target is the whole URL (the proxy then speaks for the origin)."""
    return route.proxy is not None and route.scheme == "http"


def _remaining(deadline: float) -> float:
    """What is left of a judgement's budget. A call with none left has timed out before its next operation."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("the judge's timeout passed")
    return remaining


def _arm(sock: socket.socket | None, deadline: float) -> None:
    """Gives the socket what is left of the budget for its next operation."""
    if sock is not None:
        sock.settimeout(_remaining(deadline))


def _read_body(reply: http.client.HTTPResponse, sock: socket.socket | None, deadline: float) -> bytes:
    """The whole body of the reply. Each read gets what is left of the budget before it, and takes at most what one
    socket read returns, so a body that trickles in cannot outlast the deadline. A Content-Length body that ends early
    raises IncompleteRead, as HTTPResponse.read does."""
    parts: list[bytes] = []
    while not reply.isclosed():  # the last read closes the reply, and for a reply that says close, the socket with it
        _arm(sock, deadline)
        part = reply.read1(65536)
        if not part:
            break
        parts.append(part)
    if reply.length:
        raise http.client.IncompleteRead(b"".join(parts), reply.length)
    return b"".join(parts)


def _peer_open(conn: http.client.HTTPConnection) -> bool:
    """Whether an idle connection can carry a request. Nothing is pending on an idle connection, so a read that returns
    data or end of stream means the peer closed it or sent something unasked, and it is not used. The read does not wait."""
    sock = conn.sock
    if sock is None:
        return False
    try:
        sock.settimeout(0.0)
        sock.recv(1)
    except (BlockingIOError, ssl.SSLWantReadError):
        return True  # nothing to read: the connection is open
    except OSError:
        return False
    return False


class ConnectFailed(OSError):
    """A connection that failed to open (a TCP or TLS handshake, or a proxy's tunnel). Nothing was sent on it."""


class UpstreamPool:
    """HTTP/1.1 keep-alive connections to the real endpoint, reused from one call to the next (standard library only).

    A connection goes back to the pool once its reply has been read in full and the peer did not say it closes. Any
    other outcome closes it. A pooled connection that the peer closed while it was idle is dropped before a request is
    sent on it (`_peer_open`), and the call opens a new one. A request is sent once: a failure after it went out is
    raised, never sent again, since the peer may already have judged it. `warm` connects ahead of the first call. `close`
    closes the idle connections, and one returned after that is closed at once. The relay's request threads share one
    pool.

    A new connection that fails to open (a handshake, or a proxy's tunnel) raises ConnectFailed, with nothing sent on
    it. Whether to ask again is the caller's choice; a failure after the request is sent is never ConnectFailed.
    """

    def __init__(self, timeout: float = JUDGE_TIMEOUT_SECONDS) -> None:
        self.timeout = timeout
        self._lock = Lock()
        self._idle: defaultdict[_Route, list[http.client.HTTPConnection]] = defaultdict(list)
        self._closed = False

    def post(self, url: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        """POSTs one judgement request with the headers the edge sent. An HTTP status of any kind is an answer. A
        connection that fails raises OSError; no answer within the timeout raises TimeoutError. Only the body is held to
        the whole budget: the status line and headers are read by http.client, where each socket read gets the time left."""
        route = _route(url)
        auth = _proxy_auth(route) if _plain_proxy(route) else {}
        request_headers = {**headers, **auth, "Connection": "keep-alive"}
        deadline = time.monotonic() + self.timeout
        conn, reply, sock = self._send(route, _target(url, route), body, request_headers, deadline)
        try:
            data = _read_body(reply, sock, deadline)
        except BaseException:
            conn.close()
            raise
        finally:
            reply.close()
        if reply.will_close:
            conn.close()
        else:
            self._release(route, conn)
        return reply.status, data

    def warm(self, url: str) -> None:
        """Opens a connection to the origin of `url` now and parks it idle, so that the first call does not pay for the TCP
        and TLS handshakes inside its own timeout. That wait is not part of a judgement, so it gets UPSTREAM_CAP_SECONDS.
        A failure is left to the first call, which reports it."""
        route = _route(url)
        conn = self._open(route)
        conn.timeout = UPSTREAM_CAP_SECONDS
        try:
            conn.connect()
        except (OSError, http.client.HTTPException):
            conn.close()
            return
        self._release(route, conn)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            parked = [conn for conns in self._idle.values() for conn in conns]
            self._idle.clear()
        for conn in parked:
            conn.close()

    def _send(self, route: _Route, target: str, body: bytes, headers: Mapping[str, str],
              deadline: float) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, socket.socket | None]:
        """Sends the request once: on an idle connection the peer has not closed, else on a new one. A new connection is
        opened and connected first (`_connect`), so a failure to open it has sent nothing. A failure after the request went
        out is raised as it is, and the request is not sent again."""
        conn = self._checkout(route)
        if conn is None:
            conn = self._open(route)
            try:
                self._connect(conn, deadline)
            except BaseException:
                conn.close()
                raise
        try:
            return (conn, *self._request(conn, target, body, headers, deadline))
        except BaseException:
            conn.close()
            raise

    def _connect(self, conn: http.client.HTTPConnection, deadline: float) -> None:
        """Opens a new connection (its TCP and TLS handshakes, or a proxy's tunnel) before anything is sent on it. A failure
        here has sent no request, so it raises ConnectFailed; a timeout is raised as it is."""
        try:
            conn.timeout = _remaining(deadline)
            conn.connect()
        except TimeoutError:  # the budget ran out: that is the call's timeout, not a failed connection
            raise
        except (OSError, http.client.HTTPException) as error:
            raise ConnectFailed(_describe(error)) from error

    def _request(self, conn: http.client.HTTPConnection, target: str, body: bytes, headers: Mapping[str, str],
                 deadline: float) -> tuple[http.client.HTTPResponse, socket.socket | None]:
        """Sends the request and returns the reply with the socket it is read from. Each operation gets what is left of
        the budget."""
        conn.timeout = _remaining(deadline)
        _arm(conn.sock, deadline)
        conn.request("POST", target, body, headers)
        sock = conn.sock  # a reply that closes the connection takes the socket away from it, so it is kept here
        _arm(sock, deadline)
        return conn.getresponse(), sock

    def _checkout(self, route: _Route) -> http.client.HTTPConnection | None:
        """An idle connection to the route that the peer has not closed, or None. A closed one is dropped here, before
        anything is sent on it."""
        with self._lock:
            idle = self._idle.get(route)
            while idle:
                conn = idle.pop()
                if _peer_open(conn):
                    return conn
                conn.close()
        return None

    def _release(self, route: _Route, conn: http.client.HTTPConnection) -> None:
        with self._lock:
            if not self._closed:
                self._idle[route].append(conn)
                return
        conn.close()

    def _open(self, route: _Route) -> http.client.HTTPConnection:
        """A connection to the origin, or to its proxy, not connected yet: its first request connects it."""
        if route.proxy is None:
            if route.scheme == "https":
                return http.client.HTTPSConnection(route.host, route.port, timeout=self.timeout)
            return http.client.HTTPConnection(route.host, route.port, timeout=self.timeout)
        if route.scheme == "http":  # a plain request to the proxy, whose target is the whole URL
            return http.client.HTTPConnection(route.proxy.hostname, route.proxy.port, timeout=self.timeout)
        # https through a proxy: connect to the proxy, ask it for a tunnel to the origin, then start TLS inside the tunnel
        conn = http.client.HTTPSConnection(route.proxy.hostname, route.proxy.port, timeout=self.timeout)
        conn.set_tunnel(route.host, route.port, _proxy_auth(route))
        return conn


class JevRelay:
    """A loopback HTTP endpoint that the edge uses as its Jev. Point the edge at `url` after `start`, and stop the relay
    after the edges have stopped. `record` needs the real endpoint and its key; `replay` needs the recording only and
    never opens a connection to anything.

    Counts: `calls` is every judgement request the relay admitted. In replay, `misses` counts the requests whose digest
    is not in the recording at all. `retries` counts the requests that came after the digest's recorded replies were
    used up: they get the digest's last recorded reply again, as a judge retry after its timeout does. `timed_out`
    the late replies it used (one per call). `stale` is the recorded replies no request used, `stale_timed_out` how
    many of them were late, and `stale_examples` the first few by line; these are reported, not failed. In record,
    `sent` is the real calls, `recorded` the replies written, and `failures` the calls that got no usable reply (see
    `Failure` for the reasons). In record-missing, `reused` counts the requests answered from the recording, `sent`
    the real calls, and `stale` the recorded replies no request used (`write_recording` leaves them out). The first
    failure halts the run, and so does reaching `max_calls` (a probe):
    `raise_if_halted` then raises RecordingHalt, and no call goes to the real endpoint after the halt.
    """

    def __init__(self, mode: str, *, recording: Path, endpoint: str = "", key: str = "",
                 sender: Sender | None = None, judge_timeout: float = JUDGE_TIMEOUT_SECONDS,
                 max_calls: int | None = None, source: Path = DEFAULT_RECORDING, early_stop: bool = True) -> None:
        """`recording` is the file a run writes (replay reads it instead); `source` is the recording that record-missing
        answers from first. `early_stop` False (record-missing only) keeps the late and the non-2xx replies, see the module
        docstring. `sender` replaces the real call (tests); by default the calls go through the UpstreamPool."""
        if mode not in (RECORD, REPLAY, RECORD_MISSING):
            raise ValueError(f"unknown relay mode {mode!r}")
        if mode != REPLAY and not (endpoint and key):
            raise RelayError("录制需要真实 Jev 的地址和密钥")
        if max_calls is not None and (mode != RECORD or max_calls < 1):
            raise RelayError("只有录制可以限定调用次数，且次数至少为 1")
        if not early_stop and mode != RECORD_MISSING:
            raise RelayError("只有增量录制可以不早停")
        self.mode = mode
        self.early_stop = early_stop
        self.max_calls = max_calls
        self.recording = recording
        self.endpoint = endpoint
        self._key = key
        self.judge_timeout = judge_timeout
        # A record-missing real call may run past the judge's timeout, since its late reply is kept.
        self._pool = UpstreamPool(UPSTREAM_CAP_SECONDS if mode == RECORD_MISSING else judge_timeout)
        self._pooled = sender is None
        self._sender: Sender = self._pool.post if sender is None else sender
        self._lock = Lock()
        self._settled = Condition(self._lock)
        self._pending = 0  # the real calls in flight
        self._replies: dict[str, deque[Entry]] = {}
        if mode == REPLAY:
            self._replies = load_recording(recording)
        elif mode == RECORD_MISSING:
            self._replies = load_recording(source)
        self._kept: list[tuple[int, str, Entry]] = []  # record-missing: (admission order, digest, reply) per reply used
        self._last: dict[str, Entry] = {}  # replay: the reply last taken for each digest, given again once they run out
        self._file: IO[str] | None = None
        self._started = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.relay = self  # type: ignore[attr-defined]
        self.port: int = self._server.server_address[1]
        self.calls = 0
        self.sent = 0
        self.reused = 0
        self.misses = 0
        self.retries = 0
        self.recorded = 0
        self.failures = 0
        self.timed_out = 0
        self.connect_retries = 0  # connections that failed to open and were tried again (without early stop only)
        self._failure_log: list[Failure] = []
        self._halt: tuple[bool, str] | None = None  # (ok, the reason in words), once the run must stop

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/judge"

    def start(self) -> None:
        if self.mode == RECORD:
            self.recording.parent.mkdir(parents=True, exist_ok=True)
            self._file = self.recording.open("w", encoding="utf-8")
        if self._pooled and self.mode != REPLAY:
            self._pool.warm(self.endpoint)
        self._started = True
        Thread(target=self._server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self._started:
            self._server.shutdown()
            self._started = False
        self._server.server_close()
        self._pool.close()
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    def answer(self, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        """The reply to one request from the edge: the recorded one in replay; in record-missing the recorded one when
        there is one, else the real one; in record the real one."""
        digest = request_digest(body)
        if self.mode == REPLAY:
            return self._replay(digest)
        if self.mode == RECORD_MISSING:
            reused = self._reuse(digest)
            if reused is not None:
                return reused
        return self._forward(digest, body, headers)

    def _replay(self, digest: str) -> tuple[int, bytes]:
        with self._lock:
            self.calls += 1
            queue = self._replies.get(digest)
            if queue:
                entry = queue.popleft()
                self._last[digest] = entry
            elif digest in self._last:  # the recorded replies are used up: the judge's retry gets the last one again
                entry = self._last[digest]
                self.retries += 1
            else:
                self.misses += 1
                return 200, UNKNOWN_REPLY.encode("utf-8")
            if entry.timed_out:
                self.timed_out += 1
        if entry.timed_out:  # the judge gave up on this call at its timeout, so the reply comes only after it
            time.sleep(self.judge_timeout + TIMEOUT_HOLD_MARGIN_SECONDS)
        return entry.status, entry.body.encode("utf-8")

    def _reuse(self, digest: str) -> tuple[int, bytes] | None:
        """In record-missing: the next recorded reply under the digest, taken as replay takes it, or None when there is
        none (the call then goes to the real endpoint)."""
        with self._lock:
            queue = self._replies.get(digest)
            if self._halt is not None or not queue:
                return None
            entry = queue.popleft()
            self.calls += 1
            self.reused += 1
            self._kept.append((self.calls, digest, entry))
            if entry.timed_out:
                self.timed_out += 1
        if entry.timed_out:  # the judge gave up on this call at its timeout, so the reply comes only after it
            time.sleep(self.judge_timeout + TIMEOUT_HOLD_MARGIN_SECONDS)
        return entry.status, entry.body.encode("utf-8")

    def _forward(self, digest: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        with self._lock:  # a halted run, or a probe at its cap, sends nothing more to the real endpoint
            if self._halt is not None or (self.max_calls is not None and self.sent >= self.max_calls):
                return 502, b'{"error":"upstream"}'
            self.calls += 1
            self.sent += 1
            self._pending += 1
            seq = self.sent
            order = self.calls  # admission order: the order replay takes a digest's replies in
        try:
            return self._judge(seq, order, digest, body, headers)
        finally:
            with self._lock:
                self._pending -= 1
                self._settled.notify_all()

    def _ask(self, body: bytes, forwarded: Mapping[str, str]) -> tuple[int, bytes]:
        """The judge's reply. Without early stop, a ConnectFailed sent nothing, so the request goes out again on a new
        connection, and each such retry is counted in `connect_retries`. No new attempt starts once UPSTREAM_CAP_SECONDS
        have passed since the call began."""
        first = time.monotonic()
        while True:
            try:
                return self._sender(self.endpoint, body, forwarded)
            except ConnectFailed:
                if self.early_stop or time.monotonic() - first >= UPSTREAM_CAP_SECONDS:
                    raise
            with self._lock:
                self.connect_retries += 1

    def _judge(self, seq: int, order: int, digest: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        """Sends real call `seq` and keeps its reply, under its admission `order`, when the reply is usable. Otherwise
        fails the call."""
        forwarded = {name: value for name, value in headers.items() if name.lower() not in HOP_BY_HOP}
        started = time.monotonic()  # the edge's clock started with the call: failed connection attempts count too
        try:
            status, reply = self._ask(body, forwarded)
        except (OSError, http.client.HTTPException, ValueError) as error:  # no answer, so no status
            reason = "timeout" if isinstance(error, TimeoutError) else "network_error"
            detail = str(error) if isinstance(error, ConnectFailed) else _describe(error)  # already described
            return self._failed(seq, digest, None, reason, detail, started)
        # Without the probe, record-missing keeps a reply that is not 2xx too: its status is what the edge gets.
        keeps_non_2xx = self.mode == RECORD_MISSING and not self.early_stop
        if not 200 <= status < 300 and not keeps_non_2xx:  # a limit, an authentication failure or a server error
            return self._failed(seq, digest, status, "http_status", _phrase(status), started)
        try:
            text = reply.decode("utf-8")
        except UnicodeDecodeError as error:
            return self._failed(seq, digest, status, "invalid_utf8", _describe(error), started)
        # The judge starts its clock before this relay does and stops it after reading the reply, so a reply that
        # takes longer than the timeout here came after the judge gave up. A shorter one may still be late, since the
        # judge's clock also covers sending the request and reading the reply.
        elapsed = time.monotonic() - started
        late = elapsed > self.judge_timeout
        # Record halts on a late reply. Record-missing does too within its first PROBE_CALLS calls, unless early_stop is
        # off; after those, it keeps the reply as timed out, as the edge saw it.
        if late and (self.mode == RECORD or (self.early_stop and seq <= PROBE_CALLS)):
            detail = f"应答用了 {round(elapsed * 1000)} ms，超过判定超时 {round(self.judge_timeout * 1000)} ms"
            return self._failed(seq, digest, status, "judge_timeout", detail, started)
        entry = Entry(status, text, timed_out=late)
        line = _line(digest, entry)
        if self._key in line:  # the key must never reach the file
            return self._failed(seq, digest, status, "secret_detected", "", started)
        if 200 <= status < 300:  # a kept non-2xx reply is not read as a judgement, so it is not checked as one
            try:
                document = json.loads(text)
            except (ValueError, RecursionError) as error:
                return self._failed(seq, digest, status, "invalid_json", _describe(error), started)
            if not isinstance(document, dict):
                return self._failed(seq, digest, status, "invalid_json", "应答的正文不是 JSON 对象", started)
        with self._lock:
            if self.mode == RECORD_MISSING:  # written by write_recording, once the run has ended cleanly
                self._kept.append((order, digest, entry))
                if late:
                    self.timed_out += 1
            else:
                if self._file is not None:
                    self._file.write(line + "\n")
                    self._file.flush()
                self.recorded += 1
            if self.max_calls == seq and self._halt is None:  # the probe has its calls, and none has failed
                self._halt = (True, f"探活干净：{seq} 次真实调用，没有超时，也没有非 2xx")
        return status, reply

    def write_recording(self) -> None:
        """Writes the replies a record-missing run used, in the order their requests came in, once its real calls have
        settled. A run that failed writes nothing: its recording would be incomplete."""
        with self._lock:
            while self._pending:
                self._settled.wait()
            if self.mode != RECORD_MISSING or self._halt is not None:
                raise RelayError("只有没有失败的增量录制才写录制文件")
            lines = [_line(digest, entry) for _, digest, entry in sorted(self._kept, key=lambda item: item[0])]
            self.recorded = len(lines)
        self.recording.parent.mkdir(parents=True, exist_ok=True)
        self.recording.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    def _failed(self, seq: int, digest: str, status: int | None, reason: str, detail: str,
                started: float) -> tuple[int, bytes]:
        """Keeps the failure of call `seq`, and halts the run at the first one. Its caller sees an HTTP error."""
        elapsed_ms = round((time.monotonic() - started) * 1000)
        with self._lock:
            self.failures += 1
            self._failure_log.append(Failure(seq, digest, status, reason, self._scrub(detail), elapsed_ms))
            if self._halt is None or self._halt[0]:  # a failure also replaces a clean probe's halt, if one came first
                where = f"第 {seq} 次调用没有得到可用的应答：{reason}"
                self._halt = (False, where if status is None else f"{where}（HTTP {status}）")
        return 502, b'{"error":"upstream"}'

    def _secrets(self) -> list[str]:
        """What a failure description must not show: the key, and the endpoint with the parts of its address, longest
        first."""
        address = urllib.parse.urlsplit(self.endpoint)
        parts = {self._key, self.endpoint, address.netloc, address.hostname or "", address.query}
        if len(address.path) > 1:  # a lone "/" would match every slash
            parts.add(address.path)
        return sorted((part for part in parts if part), key=len, reverse=True)

    def _scrub(self, text: str) -> str:
        """A failure description with every address and the key taken out, in one line of at most
        FAILURE_DETAIL_CHARS. An exception can repeat the URL it was given. A description that still holds the key or
        the endpoint after that is dropped whole."""
        text = ADDRESS.sub(REDACTED_ADDRESS, text)
        for secret in self._secrets():
            text = text.replace(secret, REDACTED)
        text = " ".join(text.split())
        if any(secret in text for secret in self._secrets()):  # a key split by spacing is still the key
            return "说明里有密钥或地址，已省略"
        return text[:FAILURE_DETAIL_CHARS]  # the cut comes last, after the check on the whole text

    def write_failures(self, path: Path) -> None:
        """Writes the failure log to `path`: one JSON line per failed call, and an empty file when there is none."""
        with self._lock:
            lines = [json.dumps(asdict(failure), ensure_ascii=False) for failure in self._failure_log]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")

    def raise_if_halted(self) -> None:
        """Raises RecordingHalt once the run has to stop, so that its driver sends nothing more to the edge."""
        with self._lock:
            halt = self._halt
        if halt is not None:
            raise RecordingHalt(halt[1], ok=halt[0])

    def _unused(self) -> list[tuple[str, Entry]]:
        """The recorded replies no request used, by their line in the recording (the caller holds the lock)."""
        return sorted(((digest, entry) for digest, queue in self._replies.items() for entry in queue),
                      key=lambda item: item[1].line)

    @property
    def stale(self) -> int:
        """The recorded replies no request used, counted when asked (replay and record-missing; 0 when recording)."""
        with self._lock:
            return len(self._unused())

    def summary(self) -> dict[str, Any]:
        """The counts the report prints, the halt if there was one, and the failures by reason and status with each
        one's detail (no path, no key, no reply body)."""
        with self._lock:
            kept_non_2xx = Counter(entry.status for _, _, entry in self._kept if not 200 <= entry.status < 300)
            unused = self._unused()
            return {"mode": self.mode, "calls": self.calls, "misses": self.misses, "recorded": self.recorded,
                    "retries": self.retries, "failures": self.failures, "timed_out": self.timed_out,
                    "sent": self.sent, "reused": self.reused, "stale": len(unused),
                    "stale_timed_out": sum(entry.timed_out for _, entry in unused),
                    "stale_examples": [{"line": entry.line, "digest": digest, "status": entry.status,
                                        "timed_out": entry.timed_out} for digest, entry in unused[:STALE_EXAMPLES]],
                    "connect_retries": self.connect_retries,
                    "non_2xx": [{"status": status, "count": kept_non_2xx[status]} for status in sorted(kept_non_2xx)],
                    "halt": self._halt[1] if self._halt is not None else None,
                    "failure_groups": failure_groups(self._failure_log),
                    "failure_details": [asdict(failure) for failure in self._failure_log]}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        relay: JevRelay = self.server.relay  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        status, reply = relay.answer(body, dict(self.headers.items()))
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the edge's timeout passed first and it has closed the connection
