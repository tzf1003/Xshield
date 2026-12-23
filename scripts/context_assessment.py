"""Combine two trusted, in-process results for a synchronous business batch.

Configure Provider once from the local service configuration. The service must
authenticate the gateway and supply the original model POST bytes and its
X-Xshield-Request-Id. Example with two service-owned readers::

    def check(batch):
        # The inspector resolves and checks this live request independently.
        # It returns Inspection(batch, scope, verdict) or None.
        return inspector.inspect_current(batch)

    def read_jev(batch, body):
        return JevReply(batch, engine.judge(body, deadline_ns=batch.deadline_ns))

    provider = Provider("custom", "http://127.0.0.1:9000/v1/systemone", check)
    deadline = monotonic_ns() + budget_ns
    reply = provider.assess(request_id, body, deadline_ns=deadline, read_jev=read_jev)
    if reply is None:
        raise RuntimeError("Jev unavailable")

Readers must bind results at their source to the supplied Batch object and
honor the same absolute monotonic_ns deadline. Never relabel an old result.
The combiner discards late returns but cannot interrupt a reader.
Only an independent inspection covering the entire business request can
claim Scope.REQUEST. The model projection alone supports at most PARTIAL.
The service owns this trust boundary and checks the deadline again at send.
"""

from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
import json
import re
from time import monotonic_ns

if __package__:
    from .local_context import REQUEST_ID, choice, questions_valid
else:
    from local_context import REQUEST_ID, choice, questions_valid


MODEL = "xshield-evidence-v1"
_ACCESS = ("ALLOW", "DENY", "UNKNOWN")
_ATTACK = ("BENIGN", "ATTACK", "UNKNOWN")


class Scope(Enum):
    PARTIAL = "partial"
    REQUEST = "request"


class Verdict(Enum):
    BENIGN = "BENIGN"
    ATTACK = "ATTACK"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, eq=False)
class Batch:
    """One invocation, including retries with identical bytes. Compare by identity."""

    request_id: str
    input_sha256: str
    deadline_ns: int


@dataclass(frozen=True)
class Inspection:
    batch: Batch
    scope: Scope
    choice: Verdict


@dataclass(frozen=True)
class JevReply:
    batch: Batch
    response: dict = field(repr=False)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("repeated model request field")
    return fields


def _invalid_number(_):
    raise ValueError("non-finite model request number")


def _validate_input(body: bytes) -> None:
    if type(body) is not bytes:
        raise TypeError("expected model request bytes")
    payload = json.loads(body, object_pairs_hook=_unique_fields, parse_constant=_invalid_number)
    if (type(payload) is not dict or payload.keys() != {"model", "state", "questions"}
            or payload["model"] != MODEL or not questions_valid(payload["questions"])):
        raise ValueError("expected evidence model and Jev questions")
    state = payload["state"]
    request = state.get("request") if type(state) is dict else None
    business = request.get("business_ai") if type(request) is dict else None
    if (type(business) is not dict or type(business.get("version")) is not int
            or business["version"] != 1):
        raise ValueError("expected business version 1")


def _checked(answer, options):
    """Mirror Jev choice validation, treating tied maxima as unknown."""
    unknown = choice("UNKNOWN", options)
    if type(answer) is not dict or answer.get("type") != "choice":
        return unknown
    selected, scores = answer.get("choice"), answer.get("probabilities")
    if (selected not in options or type(scores) is not dict or scores.keys() != set(options)
            or any(type(p) not in (int, float) or not 0 <= p <= 1 for p in scores.values())
            or abs(sum(scores.values()) - 1) > 1e-3
            or any(scores[selected] - scores[k] < 1e-12 for k in options if k != selected)):
        return unknown
    return {"type": "choice", "choice": selected, "probabilities": scores.copy()}


def _read(batch, reader, *args):
    if reader is None or monotonic_ns() >= batch.deadline_ns:
        return None
    try:
        result = reader(batch, *args)
    except Exception:
        # Still consult the other source for a definite denial.
        return None
    return result if monotonic_ns() < batch.deadline_ns else None


@dataclass(frozen=True)
class Provider:
    route: str
    endpoint: str
    check: Callable[[Batch], Inspection | None] | None = field(repr=False)

    def __post_init__(self):
        port = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})/v1/systemone", self.endpoint)
        if self.route != "custom" or not port or not 0 < int(port[1]) <= 65535:
            raise ValueError("expected custom loopback endpoint")

    def assess(self, request_id: str, body: bytes, *, deadline_ns: int,
               read_jev: Callable[[Batch, bytes], JevReply | None]) -> dict | None:
        """Return a Jev reply, or None for a failed model call (service error).

        A missing inspection leaves safety UNKNOWN. Count only explicit
        choices as conclusive. Either source can still establish a denial.
        """
        if type(request_id) is not str or not REQUEST_ID.fullmatch(request_id):
            raise ValueError("invalid request id")
        if type(deadline_ns) is not int or deadline_ns <= 0:
            raise ValueError("expected a positive monotonic deadline in nanoseconds")
        _validate_input(body)
        batch = Batch(request_id, sha256(body).hexdigest(), deadline_ns)
        reply = _read(batch, read_jev, body)
        data = reply.response if type(reply) is JevReply and reply.batch is batch else None
        original = {}
        if (type(data) is dict and data.get("model") == MODEL
                and type(data.get("answers")) is dict):
            original = data["answers"]
        access = _checked(original.get("access"), _ACCESS)
        attack = _checked(original.get("attack"), _ATTACK)
        answers = {"access": access}
        if "business_ai" in original:
            # Rust checks each original target, including explicit row denials.
            answers["business_ai"] = deepcopy(original["business_ai"])

        inspection = _read(batch, self.check)
        scope, verdict = Scope.PARTIAL, Verdict.UNKNOWN
        if (type(inspection) is Inspection and inspection.batch is batch
                and type(inspection.scope) is Scope and type(inspection.choice) is Verdict):
            scope, verdict = inspection.scope, inspection.choice
        if verdict is Verdict.BENIGN and (
                scope is not Scope.REQUEST or monotonic_ns() >= deadline_ns):
            verdict = Verdict.UNKNOWN

        # Keep independent evidence separate even if Jev explicitly disagrees.
        if verdict is Verdict.ATTACK:
            attack = choice("ATTACK", _ATTACK)
        elif verdict is Verdict.UNKNOWN and attack["choice"] != "ATTACK":
            attack = choice("UNKNOWN", _ATTACK)
        if not original or "error" in data:
            if access["choice"] != "DENY" and attack["choice"] != "ATTACK":
                return None
        answers["attack"] = attack
        security = {"version": 1, "request_id": request_id, "input_sha256": batch.input_sha256,
                    "scope": scope.value, "choice": verdict.value}
        return {"model": MODEL, "answers": answers, "security": security}
