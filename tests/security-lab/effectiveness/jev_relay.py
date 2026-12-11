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
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from typing import IO, Any

RECORD = "record"
REPLAY = "replay"
DEFAULT_RECORDING = Path(__file__).resolve().parent / "recordings" / "quick.jsonl"
# The edge's timeout for one judgement call (crates/xshield-edge/src/jev_settings.rs:191, 2000 ms). The relay waits
# no longer than that for the real call either (post_upstream): the judge has stopped waiting by then.
JUDGE_TIMEOUT_SECONDS = 2.0
# Added to that timeout when replay holds a marked reply, so the reply arrives after the judge has given up.
TIMEOUT_HOLD_MARGIN_SECONDS = 0.5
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
    timeout."""

    status: int
    body: str
    timed_out: bool = False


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
        entries[digest].append(entry)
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


def post_upstream(url: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
    """POSTs one judgement request to the real endpoint, with the headers the edge sent. An HTTP status of any kind is
    an answer; a connection that fails, or no answer within the judge's timeout, raises OSError."""
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    try:
        with _opener(url).open(request, timeout=JUDGE_TIMEOUT_SECONDS) as reply:
            return reply.status, reply.read()
    except urllib.error.HTTPError as error:
        with error:  # the error is also the response: closed here, or Python cleans it up implicitly (ResourceWarning)
            return error.code, error.read()


def _opener(url: str) -> urllib.request.OpenerDirector:
    """A loopback address is reached directly; any other address goes through the environment's proxy settings."""
    if urllib.parse.urlsplit(url).hostname in LOOPBACK_HOSTS:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()


class JevRelay:
    """A loopback HTTP endpoint that the edge uses as its Jev. Point the edge at `url` after `start`, and stop the relay
    after the edges have stopped. `record` needs the real endpoint and its key; `replay` needs the recording only and
    never opens a connection to anything.

    Counts: `calls` is every judgement request the relay saw in replay, and every call admitted to the real endpoint in
    record (a call refused after the run halted is not counted). In replay, `misses` counts the requests that had no
    recorded reply, and `timed_out` the held replies. In record, `recorded` counts the replies written, and `failures`
    counts the calls that got no usable reply (see `Failure` for the reasons). The first failure halts the run, and so
    does reaching `max_calls` (a probe): `raise_if_halted` then raises RecordingHalt, and no call goes to the real
    endpoint after the halt.
    """

    def __init__(self, mode: str, *, recording: Path, endpoint: str = "", key: str = "",
                 sender: Sender = post_upstream, judge_timeout: float = JUDGE_TIMEOUT_SECONDS,
                 max_calls: int | None = None) -> None:
        if mode not in (RECORD, REPLAY):
            raise ValueError(f"unknown relay mode {mode!r}")
        if mode == RECORD and not (endpoint and key):
            raise RelayError("录制需要真实 Jev 的地址和密钥")
        if max_calls is not None and (mode != RECORD or max_calls < 1):
            raise RelayError("只有录制可以限定调用次数，且次数至少为 1")
        self.mode = mode
        self.max_calls = max_calls
        self.recording = recording
        self.endpoint = endpoint
        self._key = key
        self._sender = sender
        self.judge_timeout = judge_timeout
        self._lock = Lock()
        self._replies: dict[str, deque[Entry]] = load_recording(recording) if mode == REPLAY else {}
        self._file: IO[str] | None = None
        self._started = False
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.relay = self  # type: ignore[attr-defined]
        self.port: int = self._server.server_address[1]
        self.calls = 0
        self.misses = 0
        self.recorded = 0
        self.failures = 0
        self.timed_out = 0
        self._failure_log: list[Failure] = []
        self._halt: tuple[bool, str] | None = None  # (ok, the reason in words), once the run must stop

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/judge"

    def start(self) -> None:
        if self.mode == RECORD:
            self.recording.parent.mkdir(parents=True, exist_ok=True)
            self._file = self.recording.open("w", encoding="utf-8")
        self._started = True
        Thread(target=self._server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self._started:
            self._server.shutdown()
            self._started = False
        self._server.server_close()
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    def answer(self, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        """The reply to one request from the edge: the recorded one in replay, the real one in record."""
        digest = request_digest(body)
        if self.mode == REPLAY:
            return self._replay(digest)
        return self._forward(digest, body, headers)

    def _replay(self, digest: str) -> tuple[int, bytes]:
        with self._lock:
            self.calls += 1
            queue = self._replies.get(digest)
            if not queue:
                self.misses += 1
                return 200, UNKNOWN_REPLY.encode("utf-8")
            entry = queue.popleft()
            if entry.timed_out:
                self.timed_out += 1
        if entry.timed_out:  # the judge gave up on this call at its timeout, so the reply comes only after it
            time.sleep(self.judge_timeout + TIMEOUT_HOLD_MARGIN_SECONDS)
        return entry.status, entry.body.encode("utf-8")

    def _forward(self, digest: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, bytes]:
        with self._lock:  # a halted run, or a probe at its cap, sends nothing more to the real endpoint
            if self._halt is not None or (self.max_calls is not None and self.calls >= self.max_calls):
                return 502, b'{"error":"upstream"}'
            self.calls += 1
            seq = self.calls
        forwarded = {name: value for name, value in headers.items() if name.lower() not in HOP_BY_HOP}
        started = time.monotonic()
        try:
            status, reply = self._sender(self.endpoint, body, forwarded)
        except (OSError, http.client.HTTPException, ValueError) as error:
            # No answer, so no status. urllib wraps a failed connection in URLError: its reason is the cause.
            cause: BaseException = error
            if isinstance(error, urllib.error.URLError) and isinstance(error.reason, BaseException):
                cause = error.reason
            reason = "timeout" if isinstance(cause, TimeoutError) else "network_error"
            return self._failed(seq, digest, None, reason, _describe(cause), started)
        if not 200 <= status < 300:  # a limit, an authentication failure or a server error is not an answer
            return self._failed(seq, digest, status, "http_status", _phrase(status), started)
        try:
            text = reply.decode("utf-8")
        except UnicodeDecodeError as error:
            return self._failed(seq, digest, status, "invalid_utf8", _describe(error), started)
        # The judge starts its clock before this relay does and stops it after reading the reply, so a reply that
        # takes longer than the timeout here came after the judge gave up: it is a failure, and the run halts. A
        # shorter one may still be late, since the judge's clock also covers sending the request and reading the reply.
        elapsed = time.monotonic() - started
        if elapsed > self.judge_timeout:
            detail = f"应答用了 {round(elapsed * 1000)} ms，超过判定超时 {round(self.judge_timeout * 1000)} ms"
            return self._failed(seq, digest, status, "judge_timeout", detail, started)
        row: dict[str, Any] = {"digest": digest, "status": status, "body": text}
        line = json.dumps(row, ensure_ascii=False)
        if self._key in line:  # the key must never reach the file
            return self._failed(seq, digest, status, "secret_detected", "", started)
        try:
            document = json.loads(text)
        except (ValueError, RecursionError) as error:
            return self._failed(seq, digest, status, "invalid_json", _describe(error), started)
        if not isinstance(document, dict):
            return self._failed(seq, digest, status, "invalid_json", "应答的正文不是 JSON 对象", started)
        with self._lock:
            if self._file is not None:
                self._file.write(line + "\n")
                self._file.flush()
            self.recorded += 1
            if self.max_calls == seq and self._halt is None:  # the probe has its calls, and none has failed
                self._halt = (True, f"探活干净：{seq} 次真实调用，没有超时，也没有非 2xx")
        return status, reply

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

    def summary(self) -> dict[str, Any]:
        """The counts the report prints, the halt if there was one, and the failures by reason and status with each
        one's detail (no path, no key, no reply body)."""
        with self._lock:
            return {"mode": self.mode, "calls": self.calls, "misses": self.misses, "recorded": self.recorded,
                    "failures": self.failures, "timed_out": self.timed_out,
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
