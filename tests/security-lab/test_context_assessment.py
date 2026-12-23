"""In-process business orchestration with synthetic Jev and inspection results."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
from time import monotonic_ns
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import context_assessment as api
from local_context import choice


REQUEST_ID = f"req_{1:032x}"
ENDPOINT = "http://127.0.0.1:9000/v1/systemone"
ACCESS = ("ALLOW", "DENY", "UNKNOWN")
ATTACK = ("BENIGN", "ATTACK", "UNKNOWN")


def model_input():
    questions = {k: dict(type="choice", instructions=k, criteria=dict.fromkeys(options, k))
                 for k, options in (("access", ACCESS), ("attack", ATTACK))}
    entry = dict(version=1, action="entry", fields=[], targets=[], incomplete=False)
    request = dict(method="GET", path="/", truncated=False, business_ai=entry)
    return dict(model=api.MODEL, questions=questions, state=dict(request=request))


def jev(access="ALLOW", attack="BENIGN"):
    return {"model": api.MODEL,
            "answers": {"access": choice(access, ACCESS), "attack": choice(attack, ATTACK)}}


def inspect_request(batch):
    return api.Inspection(batch, api.Scope.REQUEST, api.Verdict.BENIGN)


class AssessmentTest(unittest.TestCase):
    def setUp(self):
        self.body = json.dumps(model_input(), indent=2).encode()
        self.deadline = monotonic_ns() + 1_000_000_000

    def assess(self, check, response=None, *, read=None):
        def read_jev(batch, body):
            return api.JevReply(batch, jev() if response is None else response)

        provider = api.Provider("custom", ENDPOINT, check)
        return provider.assess(REQUEST_ID, self.body, deadline_ns=self.deadline,
                               read_jev=read or read_jev)

    def test_current_batch_and_original_choices(self):
        received = []
        original = jev()
        original["answers"]["access"]["probabilities"] = dict(ALLOW=.8, DENY=.1, UNKNOWN=.1)
        original["answers"]["business_ai"] = model_input()["state"]["request"]["business_ai"]
        before = deepcopy(original)

        def read(batch, body):
            received.append((batch, body))
            return api.JevReply(batch, original)

        def check(batch):
            received.append((batch, None))
            return inspect_request(batch)

        result = self.assess(check, read=read)
        self.assertIs(received[0][0], received[1][0])
        self.assertEqual(received[0][0].deadline_ns, self.deadline)
        self.assertEqual(received[0][1], self.body)
        self.assertEqual(result["model"], "xshield-evidence-v1")
        self.assertEqual(result["security"], dict(version=1, request_id=REQUEST_ID,
                         input_sha256=sha256(self.body).hexdigest(), scope="request", choice="BENIGN"))
        self.assertEqual(result["answers"], before["answers"])
        result["answers"]["business_ai"]["fields"].append("title")
        self.assertEqual(original, before)

    def test_partial_missing_and_untyped_results_stay_unknown(self):
        payload = model_input()
        payload["state"]["request"]["security"] = {"scope": "request", "choice": "BENIGN"}
        self.body = json.dumps(payload).encode()
        original = jev()
        original["security"] = payload["state"]["request"]["security"]
        for check in (None, lambda b: None, lambda b: original["security"],
                      lambda b: api.Inspection(b, "request", api.Verdict.BENIGN),
                      lambda b: api.Inspection(b, api.Scope.REQUEST, "BENIGN"),
                      lambda b: api.Inspection(b, api.Scope.PARTIAL, api.Verdict.BENIGN)):
            with self.subTest(check=check):
                result = self.assess(check, original)
                self.assertEqual(result["security"]["scope"], "partial")
                self.assertEqual(result["security"]["choice"], "UNKNOWN")
                self.assertEqual(result["answers"]["attack"], choice("UNKNOWN", ATTACK))
        self.assertEqual(original["answers"], jev()["answers"])

    def test_unknown_and_missing_choices_cannot_be_completed_by_the_other_reader(self):
        unknown = self.assess(lambda b: api.Inspection(b, api.Scope.REQUEST, api.Verdict.UNKNOWN))
        self.assertEqual(unknown["answers"]["attack"]["choice"], "UNKNOWN")
        for key in ("attack", "access"):
            for issue in ("missing", "unknown", "inconsistent", "tie", "boolean"):
                with self.subTest(key=key, issue=issue):
                    response = jev()
                    answer = response["answers"][key]
                    selected = answer["choice"]
                    if issue == "missing":
                        del response["answers"][key]
                    elif issue == "unknown":
                        response["answers"][key] = choice("UNKNOWN", answer["probabilities"])
                    elif issue == "inconsistent":
                        answer["choice"] = "UNKNOWN"
                    elif issue == "tie":
                        answer["probabilities"][selected] = answer["probabilities"]["UNKNOWN"] = .5
                    else:
                        answer["probabilities"][selected] = True
                    result = self.assess(inspect_request, response)
                    self.assertEqual(result["answers"][key]["choice"], "UNKNOWN")

    def test_definite_denial_from_either_reader_survives(self):
        def unavailable(*args):
            raise TimeoutError

        def partial_finding(batch):
            return api.Inspection(batch, api.Scope.PARTIAL, api.Verdict.ATTACK)

        for check in (inspect_request, None, unavailable):
            self.assertEqual(self.assess(check, jev("DENY"))["answers"]["access"]["choice"], "DENY")
            result = self.assess(check, jev(attack="ATTACK"))
            self.assertEqual(result["answers"]["attack"]["choice"], "ATTACK")
            self.assertNotEqual(result["security"]["choice"], "ATTACK")
        for read in (None, unavailable):
            result = self.assess(partial_finding, read=read)
            self.assertEqual(result["answers"]["attack"]["choice"], "ATTACK")
            self.assertEqual(result["security"]["choice"], "ATTACK")
            self.assertEqual(result["security"]["scope"], "partial")
        self.assertEqual(self.assess(unavailable)["answers"]["attack"]["choice"], "UNKNOWN")
        self.assertIsNone(self.assess(inspect_request, read=unavailable))
        self.assertIsNone(self.assess(inspect_request, dict(jev(), error="unavailable")))

    def test_each_attempt_requires_fresh_results_even_for_identical_bytes(self):
        prior = []

        def check(batch):
            prior.append(batch)
            return inspect_request(batch)

        self.assess(check)
        for suffix in (b"", b"\n"):
            self.body += suffix
            result = self.assess(lambda _: inspect_request(prior[0]))
            self.assertEqual(result["security"]["choice"], "UNKNOWN")
            self.assertEqual(result["security"]["input_sha256"], sha256(self.body).hexdigest())
            self.assertIsNone(self.assess(inspect_request, read=lambda *_: api.JevReply(prior[0], jev())))

    def test_deadline_includes_reader_runtime(self):
        with patch.object(api, "monotonic_ns", return_value=self.deadline - 1) as clock:
            def delayed(batch):
                clock.return_value = self.deadline
                return inspect_request(batch)

            result = self.assess(delayed)
            self.assertEqual(result["security"]["choice"], "UNKNOWN")
            self.assertEqual(result["answers"]["attack"]["choice"], "UNKNOWN")
            self.assertIsNone(self.assess(inspect_request))

    def test_ambiguous_input_never_reaches_either_reader(self):
        called = []

        def reader(*args):
            called.append(True)

        for extra in (b'"version": 1, ', b'"value": NaN, '):
            self.body = json.dumps(model_input()).encode().replace(
                b'"version": 1', extra + b'"version": 1', 1)
            with self.assertRaises(ValueError):
                self.assess(reader, read=reader)
        self.assertEqual(called, [])

    def test_unidentified_result_cannot_authorize_a_request(self):
        for reply in ({"answers": jev()["answers"]}, dict(jev(), model="different")):
            self.assertIsNone(self.assess(inspect_request, reply))
            result = self.assess(lambda b: api.Inspection(b, api.Scope.REQUEST, api.Verdict.ATTACK),
                                 reply)
            self.assertEqual(result["answers"]["access"]["choice"], "UNKNOWN")
            self.assertEqual(result["answers"]["attack"]["choice"], "ATTACK")

    def test_only_configured_business_calls(self):
        for route, url in (("direct", ENDPOINT), ("custom", ENDPOINT + "/"),
                           ("custom", ENDPOINT.replace("9000", "0"))):
            with self.assertRaises(ValueError):
                api.Provider(route, url, inspect_request)
        provider = api.Provider("custom", ENDPOINT, inspect_request)
        other = dict(model_input(), model="xshield-context-v1")
        for rid, body, deadline in ((1, self.body, self.deadline), ("req_1", self.body, self.deadline),
                                    (REQUEST_ID, bytearray(self.body), self.deadline),
                                    (REQUEST_ID, json.dumps(other).encode(), self.deadline),
                                    (REQUEST_ID, self.body, True)):
            with self.assertRaises((TypeError, ValueError)):
                provider.assess(rid, body, deadline_ns=deadline, read_jev=None)


if __name__ == "__main__":
    unittest.main()
