"""Tests of the record and replay Jev (plan 6 and batch 9). None of them calls a real model or needs a key.

The record tests use a stub sender or a scripted endpoint on loopback, which stands in for the real Jev. The end-to-end
class runs the lab twice, once recording against that stand-in and once replaying with a refusing address and a
tripwire on every outbound call; it is skipped when xshield-edge is not built (cargo build -p xshield-edge).
"""

from __future__ import annotations

import base64
import contextlib
import gc
import http.client
import io
import json
import os
import re
import socket
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import Any
from unittest import mock

import labkit
from clinic_origin import DEFAULT_SEED
from effectiveness import jev_relay, lab
from fake_jev import FakeJev

RECORD_KEY = "lab-record-key-9c2e"  # a synthetic key: it must never reach a recording
REFUSED = AssertionError("replay must not send anything")
SKIPPED_LEARNING = {"status": "skip", "why": "测试里不跑学习段", "learned_path": None, "final_spec": None}


def scripted(*outcomes: Any) -> Any:
    """A sender that gives each outcome in turn: a (status, body) pair, or an exception to raise instead."""
    queue = list(outcomes)

    def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
        outcome = queue.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    return sender


def judgement(*, age: int = 3, passed: int = 0, path: str = "/x", model: str = "m",
              questions: dict[str, Any] | None = None) -> bytes:
    """A judgement body in the shape the edge sends (judge::state::request_body)."""
    state = {"entry": {"matched": False}, "session": {"age_seconds": age, "entries_passed": passed},
             "recent": [], "request": {"method": "GET", "path": path, "values": []}}
    body = {"model": model, "state": state, "questions": questions if questions is not None else {"access": {}}}
    return json.dumps(body).encode("utf-8")


def reply(choice: str = "ALLOW") -> bytes:
    answers = {"access": {"type": "choice", "choice": choice, "probabilities": {choice: 0.9, "DENY": 0.05, "UNKNOWN": 0.05}}}
    return json.dumps({"answers": answers}).encode("utf-8")


def post(url: str, body: bytes, headers: dict[str, str] | None = None, timeout: float = 10) -> tuple[int, bytes]:
    """A request to a relay on loopback, without any proxy from the environment."""
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        with error:  # closed here, or Python cleans it up implicitly (ResourceWarning)
            return error.code, error.read()


def recording_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def reply_text(choice: str = "ALLOW") -> str:
    return reply(choice).decode("utf-8")


def recorded_row(body: bytes, text: str, *, status: int = 200, timed_out: bool = False) -> dict[str, Any]:
    row: dict[str, Any] = {"digest": jev_relay.request_digest(body), "status": status, "body": text}
    if timed_out:
        row["timed_out"] = True
    return row


def recording_file(rows: list[dict[str, Any]]) -> Path:
    path = Path(tempfile.mkdtemp()) / "quick.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


def loopback_endpoint(case: unittest.TestCase, handler: type[BaseHTTPRequestHandler]) -> str:
    """Start a scripted endpoint on loopback for the length of the test, and return the judge address it serves."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    Thread(target=server.serve_forever, daemon=True).start()
    case.addCleanup(server.server_close)
    case.addCleanup(server.shutdown)
    return f"http://127.0.0.1:{server.server_address[1]}/judge"


@dataclass
class KeepAlive:
    """A loopback HTTP/1.1 endpoint: the client port of each of its connections and of each of its requests, and how many
    of its connections have ended."""

    url: str = ""
    connections: list[int] = field(default_factory=list)
    requests: list[int] = field(default_factory=list)
    finished: int = 0


def keep_alive(case: unittest.TestCase, *, status: int = 200, close_header: bool = False,
               close_after: bool = False, slow_first: float = 0.0, drop_second: bool = False) -> KeepAlive:
    """`close_header` answers with "Connection: close". `close_after` drops the connection after each reply without
    saying so, as a peer does when it closes an idle connection. `slow_first` holds the first reply that long.
    `drop_second` takes the second request and drops the connection without a reply, as a peer does when it fails
    after it has taken a request."""
    endpoint = KeepAlive()

    class Upstream(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            endpoint.connections.append(self.client_address[1])

        def finish(self) -> None:
            super().finish()
            endpoint.finished += 1

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            endpoint.requests.append(self.client_address[1])
            if drop_second and len(endpoint.requests) == 2:
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)  # the request was taken, and no reply is sent
                return
            time.sleep(slow_first if len(endpoint.requests) == 1 else 0.0)
            data = reply("ALLOW")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                if close_header:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                return  # the client gave up at its timeout and closed the connection
            if close_after:
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    endpoint.url = loopback_endpoint(case, Upstream)
    return endpoint


@contextlib.contextmanager
def proxy_environment(**variables: str) -> Any:
    """The process environment with every proxy setting removed, and `variables` set in their place."""
    kept = {name: value for name, value in os.environ.items() if "proxy" not in name.lower()}
    with mock.patch.dict(os.environ, kept, clear=True):
        os.environ.update(variables)
        yield


JSON_HEADERS = {"Content-Type": "application/json"}


def eventually(check: Callable[[], bool], timeout: float = 5.0) -> bool:
    """Whether `check` holds within `timeout` seconds: an endpoint's threads end a moment after the client closes."""
    deadline = time.monotonic() + timeout
    while not check():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.01)
    return True


class RequestDigestTests(unittest.TestCase):
    def test_the_wall_clock_age_is_not_part_of_the_digest(self):
        self.assertEqual(jev_relay.request_digest(judgement(age=3)), jev_relay.request_digest(judgement(age=97)))

    def test_a_changed_state_question_or_model_gives_another_digest(self):
        base = jev_relay.request_digest(judgement())
        self.assertNotEqual(base, jev_relay.request_digest(judgement(passed=1)))
        self.assertNotEqual(base, jev_relay.request_digest(judgement(path="/y")))
        self.assertNotEqual(base, jev_relay.request_digest(judgement(model="other")))
        self.assertNotEqual(base, jev_relay.request_digest(judgement(questions={"access": {"instructions": "v2"}})))

    def test_the_order_of_the_keys_does_not_matter(self):
        first = json.dumps({"model": "m", "state": {"a": 1, "b": 2}, "questions": {}}).encode()
        second = json.dumps({"questions": {}, "state": {"b": 2, "a": 1}, "model": "m"}).encode()
        self.assertEqual(jev_relay.request_digest(first), jev_relay.request_digest(second))

    def test_a_body_that_is_not_json_is_keyed_by_its_bytes(self):
        self.assertEqual(jev_relay.request_digest(b"not json"), jev_relay.request_digest(b"not json"))
        self.assertNotEqual(jev_relay.request_digest(b"not json"), jev_relay.request_digest(b"other"))


class RecordingFileTests(unittest.TestCase):
    def write(self, text: str) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "recording.jsonl"
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_missing_file_is_an_error_that_names_it(self):
        path = Path(tempfile.mkdtemp()) / "absent.jsonl"
        with self.assertRaisesRegex(jev_relay.RelayError, "没有录制文件"):
            jev_relay.load_recording(path)

    def test_an_empty_file_is_an_error(self):
        with self.assertRaisesRegex(jev_relay.RelayError, "没有任何应答"):
            jev_relay.load_recording(self.write("\n"))

    def test_a_line_that_is_not_a_reply_is_an_error_with_its_place(self):
        digest = "a" * 64
        bad = {
            "not json": "{",
            "extra field": json.dumps({"digest": digest, "status": 200, "body": "", "key": "x"}),
            "short digest": json.dumps({"digest": "abc", "status": 200, "body": ""}),
            "status out of range": json.dumps({"digest": digest, "status": 700, "body": ""}),
            "body not text": json.dumps({"digest": digest, "status": 200, "body": {}}),
            "timed_out not true": json.dumps({"digest": digest, "status": 200, "body": "", "timed_out": False}),
            "timed_out not a bool": json.dumps({"digest": digest, "status": 200, "body": "", "timed_out": "true"}),
        }
        for name, line in bad.items():
            with self.subTest(name), self.assertRaisesRegex(jev_relay.RelayError, r"quick\.jsonl:1|recording\.jsonl:1"):
                jev_relay.load_recording(self.write(line + "\n"))

    def test_replies_under_one_digest_keep_their_order(self):
        digest = "b" * 64
        text = "".join(json.dumps({"digest": digest, "status": 200, "body": f"r{n}"}) + "\n" for n in (1, 2))
        queue = jev_relay.load_recording(self.write(text))[digest]
        self.assertEqual([entry.body for entry in queue], ["r1", "r2"])

    def test_a_timed_out_mark_is_read_and_a_reply_without_one_is_in_time(self):
        digest = "f" * 64
        text = (json.dumps({"digest": digest, "status": 200, "body": "late", "timed_out": True}) + "\n"
                + json.dumps({"digest": digest, "status": 200, "body": "in time"}) + "\n")
        late, in_time = jev_relay.load_recording(self.write(text))[digest]
        self.assertEqual((late.timed_out, in_time.timed_out), (True, False))


class RecordTests(unittest.TestCase):
    def relay(self, sender, *, recording: Path | None = None, judge_timeout: float = jev_relay.JUDGE_TIMEOUT_SECONDS,
              max_calls: int | None = None) -> jev_relay.JevRelay:
        folder = tempfile.mkdtemp()
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=recording or Path(folder) / "rec.jsonl",
                                   endpoint="https://real.example/judge", key=RECORD_KEY, sender=sender,
                                   judge_timeout=judge_timeout, max_calls=max_calls)
        self.addCleanup(relay.stop)
        return relay

    def test_a_reply_is_returned_and_written_under_its_digest_with_no_headers_and_no_key(self):
        seen: list[tuple[str, bytes, dict[str, str]]] = []

        def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            seen.append((url, body, dict(headers)))
            return 200, reply("ALLOW")

        relay = self.relay(sender)
        relay.start()
        status, answer = relay.answer(judgement(), {"Authorization": f"Bearer {RECORD_KEY}", "Accept": "application/json",
                                                    "Connection": "keep-alive"})
        relay.stop()
        self.assertEqual((status, answer), (200, reply("ALLOW")))
        self.assertEqual(seen[0][0], "https://real.example/judge")
        self.assertEqual(seen[0][2].get("Authorization"), f"Bearer {RECORD_KEY}")  # forwarded verbatim
        self.assertNotIn("Connection", seen[0][2])  # hop-by-hop headers are not
        text = Path(relay.recording).read_text(encoding="utf-8")
        self.assertNotIn(RECORD_KEY, text)
        self.assertNotIn("Authorization", text)
        [line] = recording_lines(Path(relay.recording))
        self.assertEqual(set(line), {"digest", "status", "body"})
        self.assertEqual(line["digest"], jev_relay.request_digest(judgement()))
        self.assertEqual((relay.calls, relay.recorded, relay.failures), (1, 1, 0))

    def test_a_reply_that_comes_after_the_judge_timeout_is_a_failure_and_halts_the_run(self):
        seen: list[bytes] = []

        def slow(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            seen.append(body)
            time.sleep(0.4)  # the real Jev answers after the judge has given up (the timeout here is 0.1 s)
            return 200, reply("ALLOW")

        relay = self.relay(slow, judge_timeout=0.1)
        relay.start()
        statuses = [relay.answer(judgement(), {})[0] for _ in range(2)]
        relay.stop()
        self.assertEqual(statuses, [502, 502])  # the late reply never reaches the edge, and the second call is not sent
        self.assertEqual(len(seen), 1)
        self.assertEqual(recording_lines(Path(relay.recording)), [])
        self.assertEqual((relay.calls, relay.recorded, relay.failures), (1, 0, 1))
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "judge_timeout", "status": 200, "count": 1}])
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertFalse(halt.exception.ok)
        self.assertEqual(str(halt.exception), "第 1 次调用没有得到可用的应答：judge_timeout（HTTP 200）")

    def test_a_connection_that_fails_is_an_http_error_and_writes_nothing(self):
        def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            raise TimeoutError("no reply")

        relay = self.relay(sender)
        relay.start()
        status, _ = relay.answer(judgement(), {})
        relay.stop()
        self.assertEqual(status, 502)
        self.assertEqual(Path(relay.recording).read_text(encoding="utf-8"), "")  # nothing written for it
        self.assertEqual((relay.calls, relay.recorded, relay.failures), (1, 0, 1))

    def test_a_reply_that_carries_the_key_is_not_written_and_is_a_failure(self):
        def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            return 200, json.dumps({"error": f"bad key {RECORD_KEY}"}).encode()  # a 2xx, so only the key stops it

        relay = self.relay(sender)
        relay.start()
        status, _ = relay.answer(judgement(), {})
        relay.stop()
        self.assertEqual(status, 502)
        self.assertNotIn(RECORD_KEY, Path(relay.recording).read_text(encoding="utf-8"))
        self.assertEqual(relay.failures, 1)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "secret_detected", "status": 200, "count": 1}])

    def test_a_reply_that_is_not_2xx_is_a_failure_and_is_not_written(self):
        # A limit, an authentication failure or a server error is not an answer, and its body carries no key here, so
        # only the status makes it a failure. A recording that held it would hand replay a non-answer.
        for code in (429, 401, 500, 503):
            with self.subTest(status=code):
                def sender(url: str, body: bytes, headers: Any, code: int = code) -> tuple[int, bytes]:
                    return code, b'{"error":"refused"}'

                relay = self.relay(sender)
                relay.start()
                status, _ = relay.answer(judgement(), {})
                relay.stop()
                self.assertEqual(status, 502)
                self.assertEqual(Path(relay.recording).read_text(encoding="utf-8"), "")  # nothing written for it
                self.assertEqual((relay.calls, relay.recorded, relay.failures), (1, 0, 1))
                self.assertEqual(relay.summary()["failure_groups"],
                                 [{"reason": "http_status", "status": code, "count": 1}])

    def test_the_first_failure_halts_the_run_and_keeps_its_status_and_reason(self):
        relay = self.relay(scripted((200, reply("ALLOW")), (429, b'{"error":"limit"}'), (200, reply("DENY"))))
        relay.start()
        statuses = [relay.answer(judgement(), {})[0] for _ in range(3)]
        relay.stop()
        self.assertEqual(statuses, [200, 502, 502])  # the third call is never sent: the run stopped at the failure
        self.assertEqual((relay.calls, relay.recorded, relay.failures), (2, 1, 1))
        [failure] = relay.summary()["failure_details"]
        self.assertEqual((failure["seq"], failure["status"], failure["reason"]), (2, 429, "http_status"))
        self.assertEqual(failure["digest"], jev_relay.request_digest(judgement()))
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "http_status", "status": 429, "count": 1}])
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertFalse(halt.exception.ok)
        self.assertEqual(str(halt.exception), "第 2 次调用没有得到可用的应答：http_status（HTTP 429）")

    def test_a_probe_that_reaches_its_cap_with_every_call_clean_halts_as_ok(self):
        relay = self.relay(scripted((200, reply("ALLOW")), (200, reply("DENY"))), max_calls=2)
        relay.start()
        statuses = [relay.answer(judgement(), {})[0] for _ in range(3)]
        relay.stop()
        self.assertEqual(statuses, [200, 200, 502])  # the third call is never sent
        self.assertEqual((relay.calls, relay.recorded, relay.failures), (2, 2, 0))
        self.assertEqual(len(recording_lines(Path(relay.recording))), 2)
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertTrue(halt.exception.ok)
        self.assertEqual(str(halt.exception), "探活干净：2 次真实调用，没有超时，也没有非 2xx")

    def test_a_call_cap_is_for_a_record_only_and_at_least_one(self):
        folder = Path(tempfile.mkdtemp())
        with self.assertRaisesRegex(jev_relay.RelayError, "只有录制可以限定调用次数"):
            jev_relay.JevRelay(jev_relay.REPLAY, recording=folder / "rec.jsonl", max_calls=2)
        with self.assertRaisesRegex(jev_relay.RelayError, "只有录制可以限定调用次数"):
            jev_relay.JevRelay(jev_relay.RECORD, recording=folder / "rec.jsonl", endpoint="https://real.example/judge",
                               key=RECORD_KEY, max_calls=0)

    def test_a_status_of_each_kind_is_recorded_with_its_standard_phrase(self):
        phrases = {429: "Too Many Requests", 500: "Internal Server Error", 502: "Bad Gateway",
                   503: "Service Unavailable", 504: "Gateway Timeout"}
        for code, phrase in phrases.items():
            with self.subTest(status=code):
                relay = self.relay(scripted((code, b"{}")))
                relay.start()
                relay.answer(judgement(), {})
                relay.stop()
                [row] = relay.summary()["failure_details"]
                self.assertEqual((row["status"], row["reason"], row["detail"]), (code, "http_status", phrase))

    def test_a_timeout_or_a_refused_connection_is_a_failure_with_no_status(self):
        cases = {
            "timeout": (TimeoutError("read timed out"), "timeout", "TimeoutError: read timed out"),
            "refused": (ConnectionRefusedError(111, "Connection refused"), "network_error",
                        "ConnectionRefusedError: [Errno 111] Connection refused"),
            "closed": (http.client.RemoteDisconnected("Remote end closed connection without response"),
                       "network_error", "RemoteDisconnected: Remote end closed connection without response"),
        }
        for name, (error, reason, detail) in cases.items():
            with self.subTest(failure=name):
                relay = self.relay(scripted(error))
                relay.start()
                status, _ = relay.answer(judgement(), {})
                relay.stop()
                self.assertEqual(status, 502)
                [row] = relay.summary()["failure_details"]
                self.assertEqual((row["status"], row["reason"], row["detail"]), (None, reason, detail))

    def test_a_reply_that_is_not_utf8_or_not_a_json_object_keeps_its_status_and_its_body_out_of_the_log(self):
        cases = [(200, b"\xff\xfe", "invalid_utf8"), (503, b"\xff", "http_status"), (200, b"not json", "invalid_json"),
                 (200, b"[1, 2]", "invalid_json")]
        for code, body, reason in cases:
            with self.subTest(status=code, body=body):
                relay = self.relay(scripted((code, body)))
                relay.start()
                relay.answer(judgement(), {})
                relay.stop()
                [row] = relay.summary()["failure_details"]
                self.assertEqual((row["status"], row["reason"]), (code, reason))
                self.assertNotIn("not json", row["detail"])
                self.assertEqual(Path(relay.recording).read_text(encoding="utf-8"), "")

    def test_a_failure_description_has_no_key_and_no_address(self):
        # The run halts at its first failure, so each error goes through a relay of its own.
        errors = [ValueError("unknown url type: https://real.example/judge"),
                  OSError(f"{RECORD_KEY} at https://real.example/judge?token={RECORD_KEY}"),
                  OSError("cannot reach real.example")]
        details = []
        for error in errors:
            relay = self.relay(scripted(error))
            relay.start()
            relay.answer(judgement(), {})
            relay.stop()
            summary = relay.summary()
            self.assertNotIn(RECORD_KEY, json.dumps(summary))
            self.assertNotIn("real.example", json.dumps(summary))
            details.append(summary["failure_details"][0]["detail"])
        self.assertEqual(details, ["ValueError: unknown url type: <网址>", "OSError: <已移除> at <网址>",
                                   "OSError: cannot reach <已移除>"])

    def test_a_description_that_still_holds_the_key_once_spaces_are_collapsed_is_dropped(self):
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=Path(tempfile.mkdtemp()) / "rec.jsonl",
                                   endpoint="https://real.example/judge", key="lab key 9c2e",
                                   sender=scripted(ValueError("bad  lab  key  9c2e")))  # spaced out: the key itself does not match
        relay.start()
        relay.answer(judgement(), {})
        relay.stop()
        [row] = relay.summary()["failure_details"]
        self.assertEqual(row["detail"], "说明里有密钥或地址，已省略")

    def test_a_long_description_is_cut_to_its_limit_and_keeps_no_key(self):
        relay = self.relay(scripted(ValueError("x" * 200 + " " + RECORD_KEY)))
        relay.start()
        relay.answer(judgement(), {})
        relay.stop()
        [row] = relay.summary()["failure_details"]
        self.assertEqual(len(row["detail"]), jev_relay.FAILURE_DETAIL_CHARS)
        self.assertNotIn(RECORD_KEY, row["detail"])

    def test_write_failures_writes_one_line_per_failure_and_an_empty_file_when_there_is_none(self):
        relay = self.relay(scripted(TimeoutError("no reply")))
        relay.start()
        relay.answer(judgement(), {})
        relay.stop()
        target = Path(tempfile.mkdtemp()) / "nested" / "jev-failures.jsonl"
        relay.write_failures(target)
        [line] = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual(set(json.loads(line)), {"seq", "digest", "status", "reason", "detail", "elapsed_ms"})
        self.assertNotIn(RECORD_KEY, target.read_text(encoding="utf-8"))

        clean = self.relay(scripted((200, reply("ALLOW"))))
        clean.start()
        clean.answer(judgement(), {})
        clean.stop()
        clean.write_failures(target)
        self.assertEqual(target.read_text(encoding="utf-8"), "")

    def test_a_record_needs_the_endpoint_and_the_key(self):
        with self.assertRaisesRegex(jev_relay.RelayError, "地址和密钥"):
            jev_relay.JevRelay(jev_relay.RECORD, recording=Path(tempfile.mkdtemp()) / "x.jsonl", endpoint="", key="")


class FailureGroupTests(unittest.TestCase):
    def test_failures_are_counted_by_reason_and_status_in_the_order_of_the_reasons(self):
        digest = "d" * 64
        failures = [jev_relay.Failure(2, digest, 429, "http_status", "", 1),
                    jev_relay.Failure(3, digest, None, "timeout", "", 1),
                    jev_relay.Failure(4, digest, 429, "http_status", "", 1)]
        groups = jev_relay.failure_groups(failures)
        self.assertEqual(groups, [{"reason": "http_status", "status": 429, "count": 2},
                                  {"reason": "timeout", "status": None, "count": 1}])
        self.assertEqual(jev_relay.describe_groups(groups), "http_status 429 × 2、timeout × 1")


class ReplayTests(unittest.TestCase):
    def write_recording(self, rows: list[dict[str, Any]]) -> Path:
        folder = tempfile.mkdtemp()
        path = Path(folder) / "rec.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return path

    def replay(self, recording: Path) -> jev_relay.JevRelay:
        relay = jev_relay.JevRelay(jev_relay.REPLAY, recording=recording, sender=lambda *args: _refuse())
        self.addCleanup(relay.stop)
        return relay

    def test_recorded_replies_come_in_order_then_the_last_one_again_and_an_unseen_digest_gets_unknown(self):
        digest = jev_relay.request_digest(judgement())
        recording = self.write_recording([
            {"digest": digest, "status": 200, "body": reply("ALLOW").decode()},
            {"digest": digest, "status": 200, "body": reply("DENY").decode()},
        ])
        relay = self.replay(recording)
        first = relay.answer(judgement(age=40), {})
        second = relay.answer(judgement(age=41), {})
        third = relay.answer(judgement(), {})  # the recorded replies are used up: the last one is given again, as a retry
        unseen = relay.answer(judgement(path="/other"), {})
        self.assertEqual(first, (200, reply("ALLOW")))
        self.assertEqual(second, (200, reply("DENY")))
        self.assertEqual(third, (200, reply("DENY")))
        self.assertEqual(json.loads(unseen[1])["answers"]["attack"]["choice"], "UNKNOWN")
        self.assertEqual((relay.calls, relay.misses, relay.retries), (4, 1, 1))

    def test_a_replayed_status_other_than_200_is_replayed_as_it_was(self):
        digest = jev_relay.request_digest(judgement())
        relay = self.replay(self.write_recording([{"digest": digest, "status": 503, "body": "{}"}]))
        self.assertEqual(relay.answer(judgement(), {}), (503, b"{}"))
        self.assertEqual(relay.misses, 0)

    def test_replay_never_calls_its_sender(self):
        relay = self.replay(self.write_recording([{"digest": "c" * 64, "status": 200, "body": "{}"}]))
        relay.answer(judgement(), {})  # a miss: UNKNOWN, and no call to the sender (which would raise)
        self.assertEqual(relay.misses, 1)

    def test_the_check_of_misses_fails_only_when_a_call_had_no_recorded_reply(self):
        digest = jev_relay.request_digest(judgement())
        hit = self.replay(self.write_recording([{"digest": digest, "status": 200, "body": reply("ALLOW").decode()}]))
        hit.answer(judgement(), {})
        miss = self.replay(self.write_recording([{"digest": "e" * 64, "status": 200, "body": "{}"}]))
        miss.answer(judgement(), {})
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertFalse(lab._replay_misses(hit))
            self.assertFalse(lab._replay_misses(None))
            self.assertTrue(lab._replay_misses(miss))
        self.assertIn("回放未命中 1 次（共 1 次调用）", stderr.getvalue())

    def test_the_http_round_trip_gives_the_recorded_reply_to_the_edge(self):
        digest = jev_relay.request_digest(judgement())
        relay = self.replay(self.write_recording([{"digest": digest, "status": 200, "body": reply("DENY").decode()}]))
        relay.start()
        status, answer = post(relay.url, judgement(), {"Authorization": "Bearer anything"})
        self.assertEqual((status, answer), (200, reply("DENY")))

    def test_a_timed_out_reply_is_held_for_the_judge_timeout_and_an_in_time_one_is_not(self):
        digest = jev_relay.request_digest(judgement())
        recording = self.write_recording([
            {"digest": digest, "status": 200, "body": reply("ALLOW").decode(), "timed_out": True},
            {"digest": digest, "status": 200, "body": reply("DENY").decode()},
        ])
        relay = jev_relay.JevRelay(jev_relay.REPLAY, recording=recording, judge_timeout=2.0,
                                   sender=lambda *args: _refuse())
        self.addCleanup(relay.stop)
        with mock.patch.object(jev_relay.time, "sleep") as sleep:
            late = relay.answer(judgement(), {})
            in_time = relay.answer(judgement(), {})
        self.assertEqual((late, in_time), ((200, reply("ALLOW")), (200, reply("DENY"))))
        sleep.assert_called_once_with(2.0 + jev_relay.TIMEOUT_HOLD_MARGIN_SECONDS)
        self.assertEqual((relay.timed_out, relay.misses), (1, 0))

    def test_the_judge_gives_up_on_a_timed_out_reply_before_it_arrives(self):
        digest = jev_relay.request_digest(judgement())
        recording = self.write_recording([{"digest": digest, "status": 200, "body": reply("ALLOW").decode(),
                                           "timed_out": True}])
        relay = jev_relay.JevRelay(jev_relay.REPLAY, recording=recording, judge_timeout=0.2,
                                   sender=lambda *args: _refuse())
        self.addCleanup(relay.stop)
        relay.start()
        with self.assertRaises(OSError):  # the reply is held for 0.2 s plus the margin, so the read times out first
            post(relay.url, judgement(), timeout=0.2)

    def test_a_digest_used_up_is_given_its_last_reply_again_as_a_retry_and_held_again_when_late(self):
        digest = jev_relay.request_digest(judgement())
        recording = self.write_recording([{"digest": digest, "status": 200, "body": reply("ALLOW").decode(),
                                           "timed_out": True}])
        relay = jev_relay.JevRelay(jev_relay.REPLAY, recording=recording, judge_timeout=2.0,
                                   sender=lambda *args: _refuse())
        self.addCleanup(relay.stop)
        with mock.patch.object(jev_relay.time, "sleep") as sleep:
            first = relay.answer(judgement(), {})
            retry = relay.answer(judgement(), {})  # the judge's retry after its timeout: same request, same digest
        self.assertEqual((first, retry), ((200, reply("ALLOW")), (200, reply("ALLOW"))))
        self.assertEqual(sleep.call_args_list, [mock.call(2.0 + jev_relay.TIMEOUT_HOLD_MARGIN_SECONDS)] * 2)
        self.assertEqual((relay.calls, relay.misses, relay.retries, relay.timed_out), (2, 0, 1, 2))

    def test_a_digest_never_recorded_is_a_miss_even_when_another_digest_is_used_up(self):
        digest = jev_relay.request_digest(judgement())
        relay = self.replay(self.write_recording([{"digest": digest, "status": 200, "body": reply("ALLOW").decode()}]))
        relay.answer(judgement(), {})
        relay.answer(judgement(path="/other"), {})
        self.assertEqual((relay.calls, relay.misses, relay.retries), (2, 1, 0))

    def test_the_summary_has_counts_and_no_path_or_key(self):
        relay = self.replay(self.write_recording([{"digest": "d" * 64, "status": 200, "body": "{}"}]))
        summary = relay.summary()
        self.assertEqual(summary, {"mode": "replay", "calls": 0, "misses": 0, "retries": 0, "recorded": 0, "failures": 0,
                                   "timed_out": 0, "sent": 0, "reused": 0, "connect_retries": 0, "non_2xx": [],
                                   "halt": None, "failure_groups": [], "failure_details": [],
                                   "stale": 1, "stale_timed_out": 0,
                                   "stale_examples": [{"line": 1, "digest": "d" * 64, "status": 200,
                                                       "timed_out": False}]})

    def test_a_recorded_reply_no_request_used_is_counted_with_its_late_ones_and_listed_by_line(self):
        digest = jev_relay.request_digest(judgement())
        other = "e" * 64
        relay = self.replay(self.write_recording([
            {"digest": digest, "status": 200, "body": reply("ALLOW").decode()},
            {"digest": other, "status": 200, "body": "{}", "timed_out": True},
            {"digest": digest, "status": 200, "body": reply("DENY").decode()},
        ]))
        relay.answer(judgement(), {})  # uses line 1 only: the late reply on line 2 and line 3 are not used
        summary = relay.summary()
        self.assertEqual((summary["timed_out"], summary["stale"], summary["stale_timed_out"]), (0, 2, 1))
        self.assertEqual(summary["stale_examples"], [
            {"line": 2, "digest": other, "status": 200, "timed_out": True},
            {"line": 3, "digest": digest, "status": 200, "timed_out": False},
        ])
        self.assertEqual(relay.stale, 2)

    def test_the_stale_examples_are_capped_and_empty_once_every_reply_is_used(self):
        digest = jev_relay.request_digest(judgement())
        rows = [{"digest": digest, "status": 200, "body": reply("ALLOW").decode()}
                for _ in range(jev_relay.STALE_EXAMPLES + 2)]
        relay = self.replay(self.write_recording(rows))
        relay.answer(judgement(), {})
        summary = relay.summary()
        self.assertEqual(summary["stale"], jev_relay.STALE_EXAMPLES + 1)
        self.assertEqual([example["line"] for example in summary["stale_examples"]],
                         list(range(2, 2 + jev_relay.STALE_EXAMPLES)))
        for _ in rows[1:]:
            relay.answer(judgement(), {})
        self.assertEqual((relay.stale, relay.summary()["stale_examples"]), (0, []))


def _refuse() -> Any:
    raise REFUSED


class LoopbackRecordTests(unittest.TestCase):
    """A record through real HTTP: the relay sends to a scripted endpoint on loopback, through the default sender."""

    def test_the_default_sender_forwards_the_key_to_the_endpoint_and_keeps_it_out_of_the_file(self):
        seen: list[str] = []

        class Upstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                seen.append(self.headers.get("Authorization", ""))
                data = reply("ALLOW")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        endpoint = loopback_endpoint(self, Upstream)
        folder = tempfile.mkdtemp()
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=Path(folder) / "rec.jsonl", endpoint=endpoint,
                                   key=RECORD_KEY)
        self.addCleanup(relay.stop)
        relay.start()
        status, answer = post(relay.url, judgement(), {"Authorization": f"Bearer {RECORD_KEY}"})
        relay.stop()
        self.assertEqual((status, answer), (200, reply("ALLOW")))
        self.assertEqual(seen, [f"Bearer {RECORD_KEY}"])
        self.assertNotIn(RECORD_KEY, Path(relay.recording).read_text(encoding="utf-8"))

    def test_a_real_reply_later_than_the_judge_timeout_is_a_failure_that_halts_the_run(self):
        class Slow(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                time.sleep(jev_relay.JUDGE_TIMEOUT_SECONDS + 0.5)  # the real Jev answers after the judge has given up
                try:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(reply("ALLOW"))))
                    self.end_headers()
                    self.wfile.write(reply("ALLOW"))
                except OSError:
                    return  # the relay has closed the connection already

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        recording = Path(tempfile.mkdtemp()) / "rec.jsonl"
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=recording, endpoint=loopback_endpoint(self, Slow),
                                   key=RECORD_KEY)
        self.addCleanup(relay.stop)
        relay.start()
        status, _ = post(relay.url, judgement())
        relay.stop()
        self.assertEqual(status, 502)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "timeout", "status": None, "count": 1}])
        self.assertEqual(recording_lines(recording), [])
        with self.assertRaises(jev_relay.RecordingHalt):
            relay.raise_if_halted()

    def test_a_record_reuses_one_connection_for_all_its_calls(self):
        endpoint = keep_alive(self)
        recording = Path(tempfile.mkdtemp()) / "rec.jsonl"
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=recording, endpoint=endpoint.url, key=RECORD_KEY)
        self.addCleanup(relay.stop)
        relay.start()
        answers = [post(relay.url, judgement(age=age)) for age in (1, 2)]
        relay.stop()
        self.assertEqual(answers, [(200, reply("ALLOW"))] * 2)
        self.assertEqual(len(endpoint.connections), 1)
        self.assertEqual(relay.recorded, 2)

    def test_stop_closes_the_connection_opened_ahead_of_the_first_call(self):
        endpoint = keep_alive(self)
        recording = Path(tempfile.mkdtemp()) / "rec.jsonl"
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=recording, endpoint=endpoint.url, key=RECORD_KEY)
        self.addCleanup(relay.stop)
        relay.start()
        self.assertTrue(eventually(lambda: len(endpoint.connections) == 1))
        relay.stop()
        self.assertTrue(eventually(lambda: endpoint.finished == 1))


class UpstreamPoolTests(unittest.TestCase):
    """The pool of real calls, against loopback endpoints that keep their connections, drop them, or are slow."""

    def pool(self) -> jev_relay.UpstreamPool:
        pool = jev_relay.UpstreamPool()
        self.addCleanup(pool.close)  # added after the endpoint's cleanups, so it runs first: the endpoint can then stop
        return pool

    def test_the_timeout_is_the_edge_timeout(self):
        self.assertEqual(jev_relay.JUDGE_TIMEOUT_SECONDS, 2.0)
        self.assertEqual(jev_relay.UpstreamPool().timeout, 2.0)

    def test_three_posts_reuse_one_connection(self):
        endpoint = keep_alive(self)
        pool = self.pool()
        for _ in range(3):
            self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 1)
        self.assertEqual(endpoint.requests, endpoint.connections * 3)

    def test_a_warmed_connection_serves_the_first_post(self):
        endpoint = keep_alive(self)
        pool = self.pool()
        pool.warm(endpoint.url)
        self.assertTrue(eventually(lambda: len(endpoint.connections) == 1))
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 1)

    def test_close_ends_an_idle_connection_at_the_peer(self):
        endpoint = keep_alive(self)
        pool = self.pool()
        pool.warm(endpoint.url)
        self.assertTrue(eventually(lambda: len(endpoint.connections) == 1))
        pool.close()
        self.assertTrue(eventually(lambda: endpoint.finished == 1))

    def test_a_call_in_flight_at_close_is_closed_when_it_returns(self):
        endpoint = keep_alive(self, slow_first=0.5)
        pool = self.pool()
        outcome: list[tuple[int, bytes]] = []
        caller = Thread(target=lambda: outcome.append(pool.post(endpoint.url, judgement(), JSON_HEADERS)), daemon=True)
        caller.start()
        self.assertTrue(eventually(lambda: len(endpoint.requests) == 1))
        pool.close()
        caller.join(5)
        self.assertEqual(outcome, [(200, reply("ALLOW"))])
        self.assertTrue(eventually(lambda: endpoint.finished == 1))

    def test_a_pooled_connection_the_peer_closed_while_idle_is_not_used(self):
        endpoint = keep_alive(self, close_after=True)
        pool = self.pool()
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertTrue(eventually(lambda: endpoint.finished == 1))  # the peer has closed its end of the idle connection
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 2)

    def test_a_request_the_peer_took_is_not_sent_again_when_its_reply_is_lost(self):
        endpoint = keep_alive(self, drop_second=True)
        pool = self.pool()
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        with self.assertRaises(OSError):
            pool.post(endpoint.url, judgement(), JSON_HEADERS)
        self.assertEqual(len(endpoint.requests), 2)

    def test_a_body_that_trickles_in_is_cut_at_the_timeout(self):
        class Trickle(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "100")
                self.end_headers()
                try:
                    for _ in range(100):  # 100 bytes, one every 30 ms: about 3 s in all
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.03)
                except OSError:
                    pass  # the client gave up at its timeout and closed the connection
                self.close_connection = True

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        url = loopback_endpoint(self, Trickle)
        pool = jev_relay.UpstreamPool(timeout=0.2)
        self.addCleanup(pool.close)  # runs before the endpoint's cleanups, so the endpoint can stop
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            pool.post(url, judgement(), JSON_HEADERS)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_a_reply_that_says_close_is_not_reused(self):
        endpoint = keep_alive(self, close_header=True)
        pool = self.pool()
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 2)

    def test_an_error_status_keeps_its_connection(self):
        endpoint = keep_alive(self, status=503)
        pool = self.pool()
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (503, reply("ALLOW")))
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (503, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 1)

    def test_a_reply_later_than_the_timeout_raises_timeouterror_and_the_next_call_is_new(self):
        endpoint = keep_alive(self, slow_first=jev_relay.JUDGE_TIMEOUT_SECONDS + 0.5)
        pool = self.pool()
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            pool.post(endpoint.url, judgement(), JSON_HEADERS)
        elapsed = time.monotonic() - started
        self.assertTrue(1.9 <= elapsed < 2.4, elapsed)
        self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
        self.assertEqual(len(endpoint.connections), 2)

    def test_no_socket_is_left_open_after_a_success_a_timeout_a_refusal_or_a_close(self):
        endpoint = keep_alive(self, slow_first=jev_relay.JUDGE_TIMEOUT_SECONDS + 0.5)
        refused = f"http://127.0.0.1:{labkit.free_port()}/judge"
        pool = self.pool()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaises(TimeoutError):
                pool.post(endpoint.url, judgement(), JSON_HEADERS)
            self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
            self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))
            with self.assertRaises(OSError):
                pool.post(refused, judgement(), JSON_HEADERS)
            pool.close()
            gc.collect()
        self.assertEqual([w for w in caught if issubclass(w.category, ResourceWarning)], [])

    def test_warm_on_a_refused_port_is_quiet_and_the_first_post_raises_oserror(self):
        url = f"http://127.0.0.1:{labkit.free_port()}/judge"
        pool = self.pool()
        pool.warm(url)
        with self.assertRaises(OSError):
            pool.post(url, judgement(), JSON_HEADERS)

    def test_a_refused_connection_is_a_connect_failure_because_nothing_was_sent(self):
        url = f"http://127.0.0.1:{labkit.free_port()}/judge"
        with self.assertRaises(jev_relay.ConnectFailed) as failed:
            self.pool().post(url, judgement(), JSON_HEADERS)
        self.assertIsInstance(failed.exception.__cause__, ConnectionRefusedError)

    def test_a_loopback_address_is_reached_directly_even_with_a_proxy_set(self):
        endpoint = keep_alive(self)
        with proxy_environment(http_proxy="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9"):
            for url in ("http://127.0.0.1:1/judge", "http://localhost:1/judge", "http://[::1]:1/judge"):
                self.assertIsNone(jev_relay._route(url).proxy, url)
            pool = self.pool()
            self.assertEqual(pool.post(endpoint.url, judgement(), JSON_HEADERS), (200, reply("ALLOW")))

    def test_plain_http_goes_through_the_proxy_with_its_credentials(self):
        seen: dict[str, str] = {}

        class Proxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                seen.update(target=self.path, host=self.headers.get("Host", ""),
                            auth=self.headers.get("Proxy-Authorization", ""))
                data = reply("ALLOW")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        proxy = urllib.parse.urlsplit(loopback_endpoint(self, Proxy))
        with proxy_environment(http_proxy=f"http://user:pa%20ss@127.0.0.1:{proxy.port}"):
            pool = self.pool()
            answer = pool.post("http://origin.example/judge", judgement(), JSON_HEADERS)
        self.assertEqual(answer, (200, reply("ALLOW")))
        self.assertEqual(seen, {"target": "http://origin.example/judge", "host": "origin.example",
                                "auth": "Basic dXNlcjpwYSBzcw=="})  # base64 of "user:pa ss"

    def test_https_goes_through_a_connect_tunnel_and_a_refused_tunnel_is_an_oserror(self):
        requested: list[str] = []

        class Proxy(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_CONNECT(self) -> None:
                requested.append(self.path)
                self.send_error(403)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        proxy = urllib.parse.urlsplit(loopback_endpoint(self, Proxy))
        with proxy_environment(https_proxy=f"http://127.0.0.1:{proxy.port}"):
            pool = self.pool()
            with self.assertRaisesRegex(OSError, "Tunnel connection failed: 403"):
                pool.post("https://origin.example/judge", judgement(), JSON_HEADERS)
        self.assertEqual(requested, ["origin.example:443"])


class RecordMissingTests(unittest.TestCase):
    """The incremental record: a request the recording answers is not sent again, and each real call is kept in call
    order."""

    def relay(self, sender: Any, source_rows: list[dict[str, Any]] | None = None, *,
              judge_timeout: float = jev_relay.JUDGE_TIMEOUT_SECONDS, early_stop: bool = True) -> jev_relay.JevRelay:
        rows = source_rows if source_rows is not None else [recorded_row(judgement(path="/unrelated"), reply_text())]
        folder = Path(tempfile.mkdtemp())
        relay = jev_relay.JevRelay(jev_relay.RECORD_MISSING, recording=folder / "incremental" / "jev-recording.jsonl",
                                   endpoint="https://real.example/judge", key=RECORD_KEY, sender=sender,
                                   judge_timeout=judge_timeout, source=recording_file(rows), early_stop=early_stop)
        self.addCleanup(relay.stop)
        return relay

    def test_a_recorded_request_is_answered_without_a_real_call_and_a_miss_is_sent(self):
        sender = mock.Mock(return_value=(200, reply("DENY")))
        rows = [recorded_row(judgement(), reply_text("ALLOW"))]
        relay = self.relay(sender, rows)
        self.assertEqual(relay.answer(judgement(age=40), {}), (200, reply("ALLOW")))
        self.assertEqual(relay.answer(judgement(path="/other"), {}), (200, reply("DENY")))
        relay.write_recording()
        self.assertEqual(sender.call_count, 1)
        self.assertEqual(recording_lines(relay.recording),
                         [rows[0], recorded_row(judgement(path="/other"), reply_text("DENY"))])
        self.assertEqual((relay.calls, relay.reused, relay.sent, relay.stale, relay.failures), (2, 1, 1, 0, 0))

    def test_replies_under_one_digest_come_back_in_recorded_order_without_a_real_call(self):
        rows = [recorded_row(judgement(), reply_text("ALLOW")), recorded_row(judgement(), reply_text("DENY"))]
        relay = self.relay(lambda *args: _refuse(), rows)
        self.assertEqual(relay.answer(judgement(age=40), {}), (200, reply("ALLOW")))
        self.assertEqual(relay.answer(judgement(age=41), {}), (200, reply("DENY")))
        relay.write_recording()
        self.assertEqual(relay.sent, 0)
        self.assertEqual(recording_lines(relay.recording), rows)

    def test_a_slow_real_call_keeps_its_place_before_a_later_call_under_the_same_digest(self):
        first_sent, release = Event(), Event()

        def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            if not first_sent.is_set():  # the first call waits until the later one has been answered
                first_sent.set()
                release.wait(5)
                return 200, reply("ALLOW")
            return 200, reply("DENY")

        relay = self.relay(sender)
        first: list[tuple[int, bytes]] = []
        worker = Thread(target=lambda: first.append(relay.answer(judgement(age=40), {})))
        worker.start()
        self.assertTrue(first_sent.wait(5))
        self.assertEqual(relay.answer(judgement(age=41), {}), (200, reply("DENY")))
        release.set()
        worker.join(5)
        self.assertEqual(first, [(200, reply("ALLOW"))])
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording), [
            recorded_row(judgement(), reply_text("ALLOW")),
            recorded_row(judgement(), reply_text("DENY")),
        ])

    def test_a_recorded_reply_that_no_request_uses_is_left_out_and_counted_as_stale(self):
        rows = [recorded_row(judgement(), reply_text("ALLOW")), recorded_row(judgement(path="/gone"), reply_text("DENY"))]
        relay = self.relay(lambda *args: _refuse(), rows)
        relay.answer(judgement(), {})
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording), rows[:1])
        self.assertEqual((relay.stale, relay.recorded), (1, 1))

    def test_a_recorded_late_reply_is_held_for_the_judge_timeout_and_kept_marked(self):
        rows = [recorded_row(judgement(), reply_text("ALLOW"), timed_out=True)]
        relay = self.relay(lambda *args: _refuse(), rows)
        with mock.patch.object(jev_relay.time, "sleep") as sleep:
            answer = relay.answer(judgement(), {})
        self.assertEqual(answer, (200, reply("ALLOW")))
        sleep.assert_called_once_with(jev_relay.JUDGE_TIMEOUT_SECONDS + jev_relay.TIMEOUT_HOLD_MARGIN_SECONDS)
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording), rows)
        self.assertEqual(relay.timed_out, 1)

    def test_a_late_real_reply_after_the_probe_is_kept_as_timed_out_and_replays_as_it_was(self):
        delays = iter([0.0, 0.3])

        def sender(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            time.sleep(next(delays))
            return 200, reply("DENY")

        with mock.patch.object(jev_relay, "PROBE_CALLS", 1):
            relay = self.relay(sender, judge_timeout=0.1)
            self.assertEqual(relay.answer(judgement(), {}), (200, reply("DENY")))  # call 1: in time
            self.assertEqual(relay.answer(judgement(path="/late"), {}), (200, reply("DENY")))  # call 2: late, kept
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording),
                         [recorded_row(judgement(), reply_text("DENY")),
                          recorded_row(judgement(path="/late"), reply_text("DENY"), timed_out=True)])
        replay = jev_relay.JevRelay(jev_relay.REPLAY, recording=relay.recording, judge_timeout=0.1,
                                    sender=lambda *args: _refuse())
        self.addCleanup(replay.stop)
        with mock.patch.object(jev_relay.time, "sleep") as sleep:
            self.assertEqual(replay.answer(judgement(path="/late"), {}), (200, reply("DENY")))
        sleep.assert_called_once_with(0.1 + jev_relay.TIMEOUT_HOLD_MARGIN_SECONDS)

    def test_a_late_real_reply_within_the_probe_halts_the_run_and_writes_nothing(self):
        def slow(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            time.sleep(0.3)
            return 200, reply("DENY")

        relay = self.relay(slow, judge_timeout=0.1)
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "judge_timeout", "status": 200, "count": 1}])
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertFalse(halt.exception.ok)
        with self.assertRaises(jev_relay.RelayError):
            relay.write_recording()
        self.assertFalse(relay.recording.exists())

    def test_a_non_2xx_reply_halts_the_run_at_once_and_writes_no_file(self):
        sender = mock.Mock(return_value=(429, b'{"error":"limit"}'))
        relay = self.relay(sender)
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        self.assertEqual(relay.answer(judgement(path="/other"), {})[0], 502)
        self.assertEqual(sender.call_count, 1)
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertEqual(str(halt.exception), "第 1 次调用没有得到可用的应答：http_status（HTTP 429）")
        with self.assertRaises(jev_relay.RelayError):
            relay.write_recording()
        self.assertFalse(relay.recording.exists())

    def test_the_constructor_needs_its_source_and_refuses_a_call_limit_outside_record(self):
        folder = Path(tempfile.mkdtemp())
        with self.assertRaisesRegex(jev_relay.RelayError, "没有录制文件"):
            jev_relay.JevRelay(jev_relay.RECORD_MISSING, recording=folder / "out.jsonl", endpoint="https://real.example/judge",
                               key=RECORD_KEY, source=folder / "missing.jsonl")
        with self.assertRaisesRegex(jev_relay.RelayError, "只有录制可以限定调用次数"):
            jev_relay.JevRelay(jev_relay.RECORD_MISSING, recording=folder / "out.jsonl", endpoint="https://real.example/judge",
                               key=RECORD_KEY, source=recording_file([recorded_row(judgement(), reply_text())]),
                               max_calls=2)

    def test_a_late_real_reply_inside_the_probe_is_kept_as_timed_out_without_early_stop(self):
        def slow(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            time.sleep(0.3)
            return 200, reply("DENY")

        relay = self.relay(slow, judge_timeout=0.1, early_stop=False)
        self.assertEqual(relay.answer(judgement(), {}), (200, reply("DENY")))  # call 1: late, kept, no probe halt
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording),
                         [recorded_row(judgement(), reply_text("DENY"), timed_out=True)])
        self.assertEqual((relay.timed_out, relay.failures, relay.summary()["non_2xx"]), (1, 0, []))

    def test_a_non_2xx_reply_without_early_stop_is_kept_with_its_status_and_replayed_as_it_was(self):
        sender = mock.Mock(side_effect=[(429, b"Too Many Requests"), (200, reply("DENY"))])
        relay = self.relay(sender, early_stop=False)
        self.assertEqual(relay.answer(judgement(), {}), (429, b"Too Many Requests"))
        self.assertEqual(relay.answer(judgement(path="/other"), {}), (200, reply("DENY")))
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording),
                         [recorded_row(judgement(), "Too Many Requests", status=429),
                          recorded_row(judgement(path="/other"), reply_text("DENY"))])
        self.assertEqual(relay.summary()["non_2xx"], [{"status": 429, "count": 1}])
        replay = jev_relay.JevRelay(jev_relay.REPLAY, recording=relay.recording, sender=lambda *args: _refuse())
        self.addCleanup(replay.stop)
        self.assertEqual(replay.answer(judgement(), {}), (429, b"Too Many Requests"))

    def test_without_early_stop_a_call_with_no_answer_still_halts_and_writes_nothing(self):
        relay = self.relay(mock.Mock(side_effect=TimeoutError("timed out")), early_stop=False)
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertEqual(str(halt.exception), "第 1 次调用没有得到可用的应答：timeout")
        self.assertFalse(relay.recording.exists())

    def test_without_early_stop_a_reply_that_holds_the_key_still_halts(self):
        relay = self.relay(mock.Mock(return_value=(429, RECORD_KEY.encode("utf-8"))), early_stop=False)
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "secret_detected", "status": 429, "count": 1}])

    def test_without_early_stop_a_2xx_body_that_is_not_a_json_object_still_halts(self):
        relay = self.relay(mock.Mock(return_value=(200, b"not json")), early_stop=False)
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "invalid_json", "status": 200, "count": 1}])

    def test_only_record_missing_can_run_without_the_early_stop(self):
        with self.assertRaisesRegex(jev_relay.RelayError, "只有增量录制可以不早停"):
            jev_relay.JevRelay(jev_relay.RECORD, recording=Path(tempfile.mkdtemp()) / "out.jsonl",
                               endpoint="https://real.example/judge", key=RECORD_KEY, early_stop=False)

    def test_with_early_stop_a_connection_that_fails_to_open_still_halts_at_once(self):
        relay = self.relay(scripted(jev_relay.ConnectFailed("SSLEOFError: handshake")))
        self.assertEqual(relay.answer(judgement(), {})[0], 502)
        with self.assertRaises(jev_relay.RecordingHalt) as halt:
            relay.raise_if_halted()
        self.assertEqual(str(halt.exception), "第 1 次调用没有得到可用的应答：network_error")
        self.assertEqual(relay.connect_retries, 0)

    def test_without_early_stop_a_connection_that_fails_to_open_is_tried_again_and_the_judge_is_asked_once(self):
        sender = scripted(jev_relay.ConnectFailed("SSLEOFError: handshake"), jev_relay.ConnectFailed("again"),
                          (200, reply("DENY")))
        relay = self.relay(sender, early_stop=False)
        self.assertEqual(relay.answer(judgement(), {}), (200, reply("DENY")))
        self.assertEqual((relay.connect_retries, relay.sent, relay.failures), (2, 1, 0))

    def test_a_failed_attempt_before_the_reply_counts_toward_the_judge_timeout(self):
        attempts: list[str] = []

        def flaky(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            attempts.append(url)
            if len(attempts) == 1:
                time.sleep(0.5)  # longer than the judge's timeout, but nothing was sent on this connection
                raise jev_relay.ConnectFailed("SSLEOFError: handshake")
            return 200, reply("DENY")

        relay = self.relay(flaky, judge_timeout=0.2, early_stop=False)
        self.assertEqual(relay.answer(judgement(), {}), (200, reply("DENY")))
        relay.write_recording()
        self.assertEqual(recording_lines(relay.recording),
                         [recorded_row(judgement(), reply_text("DENY"), timed_out=True)])
        self.assertEqual((relay.timed_out, relay.connect_retries), (1, 1))

    def test_without_early_stop_connection_retries_stop_once_the_upstream_cap_has_passed(self):
        def never_opens(url: str, body: bytes, headers: Any) -> tuple[int, bytes]:
            time.sleep(0.2)
            raise jev_relay.ConnectFailed("SSLEOFError: handshake")

        with mock.patch.object(jev_relay, "UPSTREAM_CAP_SECONDS", 0.3):
            relay = self.relay(never_opens, early_stop=False)
            self.assertEqual(relay.answer(judgement(), {})[0], 502)
        self.assertEqual((relay.connect_retries, relay.failures, relay.sent), (1, 1, 1))
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "network_error", "status": None, "count": 1}])


@unittest.skipUnless(labkit.EDGE.exists(), "xshield-edge is not built (cargo build -p xshield-edge)")
class RecordThenReplayTests(unittest.TestCase):
    """The acceptance of batch 9: a replay gives the metrics of its record, and it sends nothing."""

    def test_a_replay_gives_the_metrics_of_its_record_and_sends_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            real = FakeJev()  # stands in for the real Jev: a scripted endpoint on loopback, no key, no network
            real.start()
            self.addCleanup(real.stop)
            only = frozenset({"injection_sqli", "no_session"})
            record_out = root / "record"
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING):
                record_code = lab.execute(
                    lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=only, out=record_out, jev="record"),
                    live=(real.url, RECORD_KEY))
            recording = record_out / lab.RECORDING_NAME
            record = json.loads((record_out / "report.json").read_text(encoding="utf-8"))
            self.assertIn(record_code, (0, 1))  # the gates of this small run decide 0 or 1; a failed record is 2
            self.assertEqual(record["meta"]["jev_relay"]["failures"], 0)
            for written in record_out.rglob("*"):  # the key reaches no output file: reports, logs, sites, recording
                if written.is_file():
                    text = written.read_text(encoding="utf-8", errors="replace")
                    self.assertNotIn(RECORD_KEY, text, written.name)

            # The refusing address: a port that was just free, so nothing listens on it. The replay must not reach it, and
            # the tripwire on the relay's connections fails the run if anything tries to open one.
            refusing = f"http://127.0.0.1:{labkit.free_port()}/judge"
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING), \
                    mock.patch.object(jev_relay, "DEFAULT_RECORDING", recording), \
                    mock.patch.object(jev_relay.UpstreamPool, "_open", side_effect=REFUSED):
                replay_code = lab.execute(
                    lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=only, out=root / "replay", jev="replay"),
                    live=(refusing, RECORD_KEY))
            replay = json.loads((root / "replay" / "report.json").read_text(encoding="utf-8"))
            replay_text = (root / "replay" / "report.md").read_text(encoding="utf-8")
            record_text = (record_out / "report.md").read_text(encoding="utf-8")

        self.assertEqual(replay_code, 0)  # no miss: a replay exits 0 whatever its recorded gate verdict (docs/04 4.6)
        self.assertEqual(replay["metrics"], record["metrics"])
        self.assertEqual(replay["gates"], record["gates"])
        self.assertEqual(replay["counts"], record["counts"])
        self.assertEqual(replay["needs"], record["needs"])
        self.assertEqual(replay["costs"]["jev_calls"], record["costs"]["jev_calls"])
        self.assertEqual(replay["meta"]["jev_relay"]["calls"], record["meta"]["jev_relay"]["calls"])
        self.assertEqual(replay["meta"]["jev_relay"]["misses"], 0)
        self.assertEqual(_without_ids(replay["failures"]), _without_ids(record["failures"]))
        self.assertEqual(_without_ids(replay["known_gaps"]), _without_ids(record["known_gaps"]))
        self.assertIsNotNone(record["confidence_scan"])  # a real model's run always gets the scan (plan 3.4)
        self.assertEqual(replay["confidence_scan"], record["confidence_scan"])
        self.assertIn("### 置信度门槛扫描（3.4）", replay_text)
        self.assertIn("- 回放未命中率：0 / ", replay_text)
        self.assertIn("- 录制：", record_text)


@unittest.skipUnless(labkit.EDGE.exists(), "xshield-edge is not built (cargo build -p xshield-edge)")
class RecordMissingEndToEndTests(unittest.TestCase):
    """The incremental record over a complete recording: every request has its reply, so it sends nothing, writes the
    recording it was given byte for byte, and its report says so."""

    def test_a_complete_recording_is_reused_whole_and_the_incremental_file_equals_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            real = FakeJev()  # stands in for the real Jev: a scripted endpoint on loopback, no key, no network
            real.start()
            self.addCleanup(real.stop)
            only = frozenset({"injection_sqli", "no_session"})
            record_out = root / "record"
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING):
                record_code = lab.execute(
                    lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=only, out=record_out, jev="record"),
                    live=(real.url, RECORD_KEY))
            recording = record_out / lab.RECORDING_NAME
            record = json.loads((record_out / "report.json").read_text(encoding="utf-8"))

            # The refusing address: nothing listens on it, so a real call would fail the run with exit 2.
            refusing = f"http://127.0.0.1:{labkit.free_port()}/judge"
            incremental_out = root / "incremental"
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING), \
                    mock.patch.object(jev_relay, "DEFAULT_RECORDING", recording):
                incremental_code = lab.execute(
                    lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=only, out=incremental_out,
                                jev="record-missing"),
                    live=(refusing, RECORD_KEY))
            incremental = json.loads((incremental_out / "report.json").read_text(encoding="utf-8"))
            incremental_text = (incremental_out / "report.md").read_text(encoding="utf-8")
            incremental_file = (incremental_out / lab.RECORDING_NAME).read_bytes()
            failures_file = (incremental_out / lab.FAILURES_NAME).read_text(encoding="utf-8")
            recording_bytes = recording.read_bytes()
            for written in incremental_out.rglob("*"):  # the key reaches no output file, as in the record
                if written.is_file():
                    text = written.read_text(encoding="utf-8", errors="replace")
                    self.assertNotIn(RECORD_KEY, text, written.name)

        self.assertEqual(incremental_code, record_code)
        self.assertEqual(incremental["metrics"], record["metrics"])
        self.assertEqual(incremental["gates"], record["gates"])
        self.assertEqual(incremental["counts"], record["counts"])
        self.assertEqual(incremental["needs"], record["needs"])
        self.assertEqual(_without_ids(incremental["failures"]), _without_ids(record["failures"]))
        relay = incremental["meta"]["jev_relay"]
        self.assertEqual(relay["mode"], jev_relay.RECORD_MISSING)
        self.assertEqual(relay["calls"], record["meta"]["jev_relay"]["calls"])
        self.assertEqual((relay["sent"], relay["reused"], relay["stale"], relay["failures"]),
                         (0, relay["calls"], 0, 0))
        self.assertEqual(incremental_file, recording_bytes)  # the replies used, in the order of their requests
        self.assertEqual(failures_file, "")
        self.assertIn("- 增量录制：", incremental_text)


@unittest.skipUnless(labkit.EDGE.exists(), "xshield-edge is not built (cargo build -p xshield-edge)")
class ProbeAndHaltTests(unittest.TestCase):
    """A probe stops at its cap when every call was clean; a record stops at its first unusable call (docs/04 4.6)."""

    ONLY = frozenset({"injection_sqli", "no_session"})

    def test_a_probe_that_reaches_its_cap_cleanly_exits_0_and_leaves_a_partial_recording(self):
        with tempfile.TemporaryDirectory() as folder:
            real = FakeJev()  # stands in for the real Jev, as in RecordThenReplayTests
            real.start()
            self.addCleanup(real.stop)
            out = Path(folder) / "probe"
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lab.execute(lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=self.ONLY, out=out,
                                               jev="record", probe=2),
                                   live=(real.url, RECORD_KEY))
            recorded = recording_lines(out / lab.RECORDING_NAME)
            failures = (out / lab.FAILURES_NAME).read_text(encoding="utf-8")
            for written in out.rglob("*"):  # the key reaches no output file
                if written.is_file():
                    self.assertNotIn(RECORD_KEY, written.read_text(encoding="utf-8", errors="replace"), written.name)
        self.assertEqual(code, 0)
        self.assertIn("探活干净：2 次真实调用，没有超时，也没有非 2xx", stdout.getvalue())
        self.assertEqual(len(recorded), 2)
        self.assertEqual(failures, "")
        self.assertNotIn(RECORD_KEY, stdout.getvalue() + stderr.getvalue())

    def test_a_record_stops_at_its_first_unusable_call_and_exits_2_with_the_reason(self):
        with tempfile.TemporaryDirectory() as folder:
            real = FakeJev()
            real.start()
            self.addCleanup(real.stop)
            out = Path(folder) / "record"
            relay = jev_relay.JevRelay(jev_relay.RECORD, recording=out / lab.RECORDING_NAME, endpoint=real.url,
                                       key=RECORD_KEY, sender=lambda url, body, headers: (429, b'{"error":"limit"}'))
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING), \
                    mock.patch.object(lab, "_open_relay", return_value=relay), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lab.execute(lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=self.ONLY, out=out,
                                               jev="record"),
                                   live=(real.url, RECORD_KEY))
            failures = (out / lab.FAILURES_NAME).read_text(encoding="utf-8")
        self.assertEqual(code, 2)
        self.assertEqual(relay.calls, 1)  # the run stopped at the failure: no second judgement was sent
        self.assertIn("error: 录制停止：第 1 次调用没有得到可用的应答：http_status（HTTP 429）", stderr.getvalue())
        self.assertIn("录制不完整：1 次调用没有得到可用的应答（http_status 429 × 1）", stderr.getvalue())
        self.assertEqual(json.loads(failures)["status"], 429)
        self.assertNotIn(RECORD_KEY, stdout.getvalue() + stderr.getvalue() + failures)


class RecordAbortTests(unittest.TestCase):
    """A record that an error cuts short still says that its recording is incomplete (acceptance, batch 9)."""

    def test_an_error_that_cuts_a_record_short_still_says_the_recording_is_incomplete(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            relay = jev_relay.JevRelay(jev_relay.RECORD, recording=root / lab.RECORDING_NAME,
                                       endpoint="https://real.example/judge", key=RECORD_KEY,
                                       sender=lambda url, body, headers: (429, b'{"error":"limit"}'))
            relay.answer(judgement(), {})  # the real Jev limits this judgement: a failure, and nothing is written
            options = lab.Options(seed=DEFAULT_SEED, users=3, logins=1, only=frozenset({"no_session"}),
                                  out=root / "record", jev="record")
            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(lab, "_open_relay", return_value=relay), \
                    mock.patch.object(labkit, "build_edge"), \
                    mock.patch.object(lab, "_training", side_effect=RuntimeError("the public search for 外科 failed")), \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = lab.execute(options, live=("https://real.example/judge", RECORD_KEY))
            failures = (root / "record" / lab.FAILURES_NAME).read_text(encoding="utf-8")
        self.assertEqual(code, 2)
        self.assertIn("error: the public search for 外科 failed", stderr.getvalue())
        self.assertIn("录制不完整：1 次调用没有得到可用的应答", stderr.getvalue())
        self.assertIn("http_status 429 × 1", stderr.getvalue())  # the reason, in the message
        self.assertNotIn(RECORD_KEY, stderr.getvalue())
        self.assertEqual(json.loads(failures)["status"], 429)  # and one line in the file for the one failure
        self.assertNotIn(RECORD_KEY, failures)


def _without_ids(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The failure and known-gap rows without request ids, which the edge makes new in every run."""
    return [{key: value for key, value in item.items() if key != "request_id"} for item in items]


@unittest.skipUnless(jev_relay.DEFAULT_RECORDING.exists(), "no recording is committed yet (plan 6, batch 9)")
class CommittedRecordingTests(unittest.TestCase):
    def test_the_committed_recording_loads_and_holds_no_credential(self):
        text = jev_relay.DEFAULT_RECORDING.read_text(encoding="utf-8")
        self.assertTrue(jev_relay.load_recording(jev_relay.DEFAULT_RECORDING))
        for word in ("Authorization", "Bearer", "api_key", "API_KEY"):
            self.assertNotIn(word, text)


class JudgeTimeoutTests(unittest.TestCase):
    def test_the_lab_uses_the_edge_default_judge_timeout(self):
        # The record marks replies by the edge's timeout: a change there must change JUDGE_TIMEOUT_SECONDS too.
        source = (labkit.ROOT / "crates" / "xshield-edge" / "src" / "jev_settings.rs").read_text(encoding="utf-8")
        match = re.search(r"JevRoute::Gateway, None, None, (\d+)\)", source)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1)) / 1000, jev_relay.JUDGE_TIMEOUT_SECONDS)


if __name__ == "__main__":
    unittest.main()
