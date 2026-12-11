"""Tests of the record and replay Jev (plan 6 and batch 9). None of them calls a real model or needs a key.

The record tests use a stub sender or a scripted endpoint on loopback, which stands in for the real Jev. The end-to-end
class runs the lab twice, once recording against that stand-in and once replaying with a refusing address and a
tripwire on every outbound call; it is skipped when xshield-edge is not built (cargo build -p xshield-edge).
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import re
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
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
            "wrapped timeout": (urllib.error.URLError(TimeoutError("timed out")), "timeout",
                                "TimeoutError: timed out"),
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

    def test_a_recorded_request_gets_its_reply_in_recorded_order_and_a_new_one_gets_unknown(self):
        digest = jev_relay.request_digest(judgement())
        recording = self.write_recording([
            {"digest": digest, "status": 200, "body": reply("ALLOW").decode()},
            {"digest": digest, "status": 200, "body": reply("DENY").decode()},
        ])
        relay = self.replay(recording)
        first = relay.answer(judgement(age=40), {})
        second = relay.answer(judgement(age=41), {})
        third = relay.answer(judgement(), {})  # a third call with the same digest has no recorded reply left
        unseen = relay.answer(judgement(path="/other"), {})
        self.assertEqual(first, (200, reply("ALLOW")))
        self.assertEqual(second, (200, reply("DENY")))
        self.assertEqual(json.loads(third[1])["answers"]["access"]["choice"], "UNKNOWN")
        self.assertEqual(json.loads(unseen[1])["answers"]["attack"]["choice"], "UNKNOWN")
        self.assertEqual((relay.calls, relay.misses), (4, 2))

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

    def test_the_summary_has_counts_and_no_path_or_key(self):
        relay = self.replay(self.write_recording([{"digest": "d" * 64, "status": 200, "body": "{}"}]))
        summary = relay.summary()
        self.assertEqual(summary, {"mode": "replay", "calls": 0, "misses": 0, "recorded": 0, "failures": 0,
                                   "timed_out": 0, "halt": None, "failure_groups": [], "failure_details": []})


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

        endpoint = self.serve(Upstream)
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
        relay = jev_relay.JevRelay(jev_relay.RECORD, recording=recording, endpoint=self.serve(Slow), key=RECORD_KEY)
        self.addCleanup(relay.stop)
        relay.start()
        status, _ = post(relay.url, judgement())
        relay.stop()
        self.assertEqual(status, 502)
        self.assertEqual(relay.summary()["failure_groups"], [{"reason": "timeout", "status": None, "count": 1}])
        self.assertEqual(recording_lines(recording), [])
        with self.assertRaises(jev_relay.RecordingHalt):
            relay.raise_if_halted()

    def serve(self, handler: type[BaseHTTPRequestHandler]) -> str:
        """Start a scripted endpoint on loopback for the length of the test, and return the judge address it serves."""
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_address[1]}/judge"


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

            # The refusing address: a port that was just free, so nothing listens on it. The replay must not reach it,
            # and the tripwire on the lab's own opener fails the run if anything tries to.
            refusing = f"http://127.0.0.1:{labkit.free_port()}/judge"
            with mock.patch.object(lab, "_learning", return_value=SKIPPED_LEARNING), \
                    mock.patch.object(jev_relay, "DEFAULT_RECORDING", recording), \
                    mock.patch.object(jev_relay, "_opener", side_effect=REFUSED):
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
