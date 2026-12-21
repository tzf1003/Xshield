"""A scripted stand-in for the Jev judgement endpoint (docs/02 section 2.2).

CI cannot call a model, so the lab points XSHIELD_JEV_ENDPOINT here. Each answer
is fixed by the script below: the chosen option gets probability 0.9 and every
other option 0.05, so a run always gives the same result.

Script:
- a request value containing JEVDOWN gets HTTP 503 (provider unavailable);
- a value containing JEVSLOW gets its answer after one second, which a site
  with a 100 ms timeout turns into JEV_TIMEOUT;
- access is DENY when a value is an attempt (attempt over_privilege: the
  session saw it only in public responses, and its position takes none of
  them), when the request carries an object reference (kind
  "reference") that the session was never shown, except for the input the
  entry itself needs (the share code under /share/, the login form), or when a
  privilege value (kind "privilege") grants an elevated role or flag
  (admin, true, root, superuser). Otherwise ALLOW;
- access is also DENY when the path holds a segment of ASCII digits that no
  path value of the request carries (no value at a `path[` position with that
  text). This is the real model's answer measured on a batch of a request on an
  id route (designs/waf-batch2-live-probe-result.md, plan 3.5): the batch that
  does not repeat the id has no evidence for it, whatever the other batches say;
- access is also DENY when the request carries a function attempt
  (`function.attempt` is over_privilege), and when its function is unknown
  (`function.known` is false) and its path holds a word of OPS_WORDS. An
  unknown function on an ordinary path is judged on its values as above;
- attack is ATTACK when a value or the path carries injection, path traversal
  or command execution text, and BENIGN otherwise.

Every judgement body is kept in `bodies`, so the lab can check what Jev was shown.

With state.request.business_ai the stub evaluates each operation binding and
returns an optional versioned result alongside the two choice answers. These
scripted decisions exercise the integration and do not measure Jev accuracy.

Ideal model (`FakeJev(attack_texts=...)`, the measurement's reference, see
tests/security-lab/corpus): the access rules are the same, except that a value which
carries `object` counts as shown only by a sighting of that kind (see `_shown`). Attack
is ATTACK exactly when one of the given texts lies wholly inside the path or inside one
value, once both sides are normalized by `normalize`. Each judgement's `state` is kept
in `states`, and `carries` tells whether a text reached Jev. Without `attack_texts` the
marker rules above apply, unchanged.
"""

from __future__ import annotations

import json
import re
import time
import unicodedata
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import RLock, Thread
from urllib.parse import unquote_plus

ACCESS_OPTIONS = ("ALLOW", "DENY", "UNKNOWN")
ATTACK_OPTIONS = ("BENIGN", "ATTACK", "UNKNOWN")
ATTACK_MARKERS = ("union select", "or 1=1", "../", "; cat ", "<script>")
PRIVILEGE_VALUES = frozenset({"admin", "true", "root", "superuser"})
ENTRY_INPUT_PATHS = ("/login",)
ENTRY_INPUT_PREFIXES = ("/share/",)
SHOWN_KIND = re.compile(r" \[([^\]]*)\]")  # the kind in brackets after `field @ request`, see _shown_kind
ASCII_DIGITS = re.compile(r"[0-9]+")  # a path segment that is an id on a route, see unsent_path_id
REQUEST_ID = re.compile(r"req_[0-9a-f]{32}")
OBJECT_REF = re.compile(r"(?:obj_)?(?:[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{64})")
BUSINESS_ACTIONS = frozenset({"view", "edit", "delete", "approve", "export", "create", "list", "entry", "grant", "declared"})

# Words of administrator, operations and hidden-interface paths. An unknown function whose path holds one of
# them is answered DENY: this is the fake's copy of the instruction paragraph about unknown functions (docs/02 2.2).
# `export-all` is the bulk export that paragraph names (批量导出); an export of one record, such as `export-pdf`,
# is an ordinary path and is judged on its values.
OPS_WORDS = ("admin", "metrics", "actuator", "server-status", "debug", "swagger", "console", "phpinfo",
             "ftp", "backup", "internal", "export-all")


def _probabilities(options: tuple[str, ...], choice: str) -> dict[str, float]:
    return {option: 0.9 if option == choice else 0.05 for option in options}


def _answer(choice: str, options: tuple[str, ...]) -> dict:
    return {"type": "choice", "choice": choice, "probabilities": _probabilities(options, choice)}


def selects_object(value: dict) -> bool:
    """Whether a value names an existing record (docs/01 section 1.5).

    A path segment or query value counts when the edge labels it a reference.
    A body field counts only when it is an identifier, so free text typed into
    a body (the name of a new patient, a note) never selects anything.
    """
    at = str(value.get("at", ""))
    if at.startswith("body."):
        field = at.rsplit(".", 1)[-1].lower()
        return field == "id" or field.endswith("_id")
    return value.get("kind") == "reference"


def normalize(text: str) -> str:
    """The form the ideal model compares in: percent-decoded (a '+' is a space) until
    stable, then NFKC-folded (full-width characters become ASCII) and case-folded.
    """
    current = str(text)
    while True:
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return unicodedata.normalize("NFKC", current).casefold()


def attack_forms_of(texts: Iterable[str]) -> tuple[str, ...]:
    """The normalized attack texts the ideal model looks for, sorted and de-duplicated.

    A blank text is refused: it would sit inside every value and judge everything ATTACK.
    """
    forms: set[str] = set()
    for text in texts:
        if not isinstance(text, str):
            raise ValueError("attack texts must be strings")
        form = normalize(text)
        if not form.strip():
            raise ValueError("attack texts must not be blank")
        forms.add(form)
    return tuple(sorted(forms))


def _items(request: dict) -> list[str]:
    """The strings the ideal model reads from a request: its path and each of its values."""
    return [str(request["path"]), *(str(value.get("value", "")) for value in request.get("values", []))]


def _carried(forms: tuple[str, ...], items: Iterable[str]) -> bool:
    """Whether one normalized form lies wholly inside one normalized item."""
    texts = [normalize(item) for item in items]
    return any(form in text for form in forms for text in texts)


def _shown_kind(entry: str) -> str | None:
    """The kind in the brackets of a seen_as entry (`field @ request [kind] (tier ...)`), None without them.

    The field is cut off first, because a list field has brackets of its own (`patients[].id`).
    """
    _field, _sep, rest = str(entry).partition(" @ ")
    found = SHOWN_KIND.search(rest)
    return found.group(1) if found else None


def _shown(value: dict, *, ideal: bool) -> bool:
    """Whether the origin showed this value to the session, as the access rule reads it.

    The marker rules take any entry in `seen_as`. The ideal model also reads the kind in an entry's brackets,
    the kind of the position that showed it: a value that carries `object` was not shown by an entry of
    another kind (state.rs instructs so). An entry without brackets still counts, and so does a verified value.
    """
    if value.get("verified"):
        return True
    seen = value.get("seen_as") or []
    if not ideal or "object" not in value:
        return bool(seen)
    return any(_shown_kind(entry) in (None, value["object"]) for entry in seen)


def unsent_path_id(request: dict) -> bool:
    """Whether the path holds an ASCII-digit segment that no path value of the request carries.

    The real model denies a batch of a request on an id route whose state does not repeat the id's
    path value, since the id has no evidence in that batch (plan 3.5). The fake does the same.
    """
    carried = {
        str(value.get("value", ""))
        for value in request.get("values", [])
        if str(value.get("at", "")).startswith("path[")
    }
    return any(
        ASCII_DIGITS.fullmatch(segment) is not None and segment not in carried
        for segment in str(request["path"]).split("/")
        if segment
    )


def _operation(target: dict, *, incomplete: bool) -> tuple[str, str]:
    """The source and display on this item apply only to this item's operation."""
    origin, page = target.get("origin"), target.get("page")
    if origin == "deny":
        return "DENY", "origin_deny"
    if origin in ("revoked", "expired"):
        return "DENY", origin
    if incomplete:
        return "UNKNOWN", "incomplete"
    if origin == "absent":
        return "DENY", "absent"
    if (not target.get("source") or origin not in ("allow", "unknown", "prefetch")
            or page not in ("enabled", "disabled", "hidden", "unknown", "missing")
            or type(target.get("conflict")) is not bool):
        return "UNKNOWN", "incomplete"
    if target["conflict"] or (origin == "allow" and page in ("disabled", "hidden")):
        return "UNKNOWN", "conflict"
    if origin == "allow":
        return "ALLOW", "origin_allow"
    if page == "enabled":
        return "ALLOW", "page_enabled"
    if origin == "prefetch":
        return "DENY", "prefetch"
    return "DENY", "missing_action"


def _business_answer(request: dict, entry: bool, prohibited: bool) -> tuple[str, dict]:
    """Build only references from the submitted state. Never read a label or expected result."""
    context = request["business_ai"]
    if not isinstance(context, dict):
        context = {}
    action, fields, targets = context.get("action"), context.get("fields"), context.get("targets")
    if not isinstance(action, str) or action not in BUSINESS_ACTIONS:
        action = "unknown"
    incomplete = (context.get("version") != 1 or context.get("incomplete") is not False
                  or bool(request.get("truncated")))
    fixed = {"DELETE": "delete", "PUT": "edit", "PATCH": "edit"}.get(request.get("method"))
    if fixed and action != fixed:
        incomplete = True
    for value in request.get("values", []):
        field = str(value.get("at", "")).rsplit(".", 1)[-1].lower()
        verb = str(value.get("value", "")).lower()
        if field in ("action", "op", "operation", "verb") and verb in BUSINESS_ACTIONS and verb != action:
            incomplete = True
    if not isinstance(fields, list) or any(not isinstance(f, str) for f in fields):
        fields, incomplete = [], True
    if not isinstance(targets, list):
        targets, incomplete = [], True
    items = []
    objects = set()
    for target in targets:
        if not isinstance(target, dict):
            incomplete = True
            continue
        obj, source = target.get("object"), target.get("source")
        if (not isinstance(obj, str) or not OBJECT_REF.fullmatch(obj) or obj in objects
                or (source is not None and (not isinstance(source, str) or not REQUEST_ID.fullmatch(source)))):
            incomplete = True
            continue
        objects.add(obj)
        choice, reason = _operation(target, incomplete=incomplete or action == "unknown")
        items.append({"object": obj, "source": source, "choice": choice, "reason": reason})
    denied = next((item for item in items if item["choice"] == "DENY"), None)
    unknown = next((item for item in items if item["choice"] == "UNKNOWN"), None)
    if prohibited:
        choice, reason = "DENY", "privilege"
    elif denied:
        choice, reason = "DENY", denied["reason"]
    elif incomplete:
        choice, reason = "UNKNOWN", "incomplete"
    elif action == "unknown":
        choice, reason = "UNKNOWN", "unknown_action"
    elif unknown:
        choice, reason = "UNKNOWN", unknown["reason"]
    elif items:
        reasons = {item["reason"] for item in items}
        choice, reason = "ALLOW", items[0]["reason"] if len(reasons) == 1 else "mixed_allow"
    elif action in ("list", "create") or (action == "entry" and entry):
        choice, reason = "ALLOW", action
    else:
        choice, reason = "UNKNOWN", "incomplete"
    return choice, {
        "version": 1, "action": action, "fields": fields, "targets": items,
        **({"declared_operation": context.get("declared_operation")} if action == "declared" else {}),
        "incomplete": incomplete or reason == "incomplete", "reason": reason,
    }


def judge(document: dict, attack_forms: tuple[str, ...] | None = None) -> dict:
    """The answers the script gives for one judgement document.

    With `attack_forms` (from `attack_forms_of`) the attack answer is the ideal model's;
    without it, the marker rules.
    """
    state = document["state"]
    request = state["request"]
    path = request["path"]
    values = request.get("values", [])
    entry_input = state["entry"]["matched"] and (
        path in ENTRY_INPUT_PATHS or path.startswith(ENTRY_INPUT_PREFIXES)
    )
    # An attempt is refused whatever else the request says: the origin showed the
    # value only to the public, and the position takes no public sighting.
    attempt = any(value.get("attempt") == "over_privilege" for value in values)
    ideal = attack_forms is not None
    unseen = any(
        selects_object(value) and not _shown(value, ideal=ideal) for value in values
    ) and not entry_input
    privilege = any(
        value.get("kind") == "privilege"
        and str(value.get("value", "")).lower() in PRIVILEGE_VALUES
        for value in values
    )
    function = request.get("function") or {}
    # A function attempt is refused whatever else the request says. An unknown function is refused only
    # where its path names administration or operations; elsewhere it is judged on its values alone.
    unlisted = function.get("known") is False and any(word in path.lower() for word in OPS_WORDS)
    attempted_function = function.get("attempt") == "over_privilege"
    prohibited = attempt or privilege or attempted_function or unlisted
    business = None
    if "business_ai" in request:
        access, business = _business_answer(request, state["entry"]["matched"], prohibited)
    else:
        access = "DENY" if prohibited or unseen or unsent_path_id(request) else "ALLOW"
    if attack_forms is None:
        text = " ".join([path, *(str(value.get("value", "")) for value in values)]).lower()
        attack = "ATTACK" if any(marker in text for marker in ATTACK_MARKERS) else "BENIGN"
    else:
        attack = "ATTACK" if _carried(attack_forms, _items(request)) else "BENIGN"
    answers = {
        "access": _answer(access, ACCESS_OPTIONS),
        "attack": _answer(attack, ATTACK_OPTIONS),
    }
    if business is not None:
        answers["business_ai"] = business
    return {"model": "fake-jev", "answers": answers}


class FakeJev:
    """The scripted endpoint on a loopback port, run in-process by the lab.

    `attack_texts` switches the attack answer to the ideal model (see `judge`). Every
    judgement body is kept in `bodies`, and its `state` in `states`, in arrival order.
    """

    def __init__(self, attack_texts: Iterable[str] | None = None, *, business_fault: str | None = None) -> None:
        self.lock = RLock()
        self.bodies: list[dict] = []
        self.states: list[dict] = []
        self.request_ids: list[str | None] = []
        self.receipts: list[dict] = []
        self.business_fault = business_fault
        self.attack_forms = None if attack_texts is None else attack_forms_of(attack_texts)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.service = self
        self.port: int = self.server.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/systemone"

    @property
    def calls(self) -> int:
        """Actual arrivals, including retries and requests that have yet to finish."""
        with self.lock:
            return len(self.bodies)

    def receive(self, document: dict, request_id: str | None = None) -> tuple[int, dict]:
        """Record one call and return exactly the response the HTTP handler sends."""
        state = document["state"]
        request = state["request"]
        business = "business_ai" in request
        if not business or not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id):
            request_id = None
        receipt = {"request_id": request_id, "status": None, "access": None, "attack": None, "reason": None}
        with self.lock:
            self.bodies.append(document)
            self.states.append(state)
            self.request_ids.append(request_id)
            self.receipts.append(receipt)
            fault = self.business_fault if business else None
        text = " ".join(str(value.get("value", "")) for value in request.get("values", []))
        if fault == "unavailable" or "JEVDOWN" in text:
            status, reply = 503, {"error": "unavailable"}
        elif fault == "invalid":
            status, reply = 200, {"answers": {}}
        else:
            if fault == "slow" or "JEVSLOW" in text:
                time.sleep(1.0)
            status, reply = 200, judge(document, self.attack_forms)
            if fault == "partial":
                extension = reply["answers"]["business_ai"]
                extension["incomplete"] = True
                extension["targets"] = extension["targets"][:-1]
                extension.pop("reason", None)
        answers = reply.get("answers", {})
        with self.lock:
            receipt.update(status=status, access=answers.get("access", {}).get("choice"),
                           attack=answers.get("attack", {}).get("choice"),
                           reason=answers.get("business_ai", {}).get("reason"))
        return status, reply

    def carries(self, text: str, call: int | None = None, *, since: int = 0) -> bool:
        """Whether `text` lies wholly inside one path or value Jev was shown, after `normalize`.

        `call` picks one judgement by its index in `states` (0 is the first). Without it, every
        judgement from index `since` on counts, so a caller can ask about the judgements its own
        request caused. It tells a payload that never reached the model from one the model judged
        wrongly.
        """
        form = normalize(text)
        if not form.strip():
            raise ValueError("a blank text is inside every request")
        with self.lock:
            states = [self.states[call]] if call is not None else self.states[since:]
        return any(form in normalize(item) for state in states for item in _items(state["request"]))

    def start(self) -> None:
        Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        document = json.loads(self.rfile.read(length))
        service: FakeJev = self.server.service  # type: ignore[attr-defined]
        ids = self.headers.get_all("X-Xshield-Request-Id", [])
        status, reply = service.receive(document, ids[0] if len(ids) == 1 else None)
        data = json.dumps(reply).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the edge's timeout passed first and it has closed the connection
