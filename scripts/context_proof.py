"""Describe option evidence in submission order for offline diagnostics."""

from typing import NamedTuple

_RIGHTS = {"yes": "allow", "no": "deny", "withdrawn": "revoked", "unspecified": "unknown"}


class _Source(NamedTuple):
    record: dict
    right: str | None
    unique: bool


def _require(condition, code="invalid_context"):
    if not condition:
        raise ValueError(code)


def _key(value):
    _require(isinstance(value, str) and value != "")
    return value


def _time(value):
    _require(type(value) is int and 0 < value < 10**12)
    return value


def _sources(records, submit, targets):
    """Keep one revision per target. A tie has no reliable ordering."""
    latest = {}
    seen_refs = set()
    seen_times = set()
    for record in records:
        obj = _key(record["object"])
        at = _time(record["at"])
        if obj not in targets or record["visit"] != submit["visit"] or at >= submit["at"]:
            continue

        ref = _key(record["ref"])
        _require((obj, ref) not in seen_refs, "duplicate_source")
        _require((obj, at) not in seen_times, "ambiguous_source")
        seen_refs.add((obj, ref))
        seen_times.add((obj, at))
        _require(_time(record["valid_until"]) > at)
        _require(record["kind"] in ("list", "prefetch"))
        _key(record["doc"])

        options = record["options"]
        _require(isinstance(options, list) and len(options) <= 8)
        choices = set()
        right = None
        for item in options:
            choice = _key(item["ref"])
            if choice == submit["op"]:
                _require(right is None, "ambiguous_option")
                right = item["right"]
                _require(right in _RIGHTS, "invalid_right")
            choices.add(choice)

        if obj not in latest or latest[obj].record["at"] < at:
            latest[obj] = _Source(record, right, len(choices) == len(options))
    return latest


def _page_states(displays, submit, sources):
    """Only a display of the selected option on its source document counts."""
    latest = {}
    seen_times = set()
    for display in displays:
        obj = _key(display["object"])
        at = _time(display["at"])
        if (
            obj not in sources
            or display["visit"] != submit["visit"]
            or display["op"] != submit["op"]
        ):
            continue
        record, right, _ = sources[obj]
        if (
            right is None
            or not record["at"] < at < submit["at"]
            or display["ref"] != record["ref"]
            or display["doc"] != record["doc"]
        ):
            continue
        _require((obj, at) not in seen_times, "ambiguous_page")
        seen_times.add((obj, at))
        _require(display["state"] in ("enabled", "disabled", "hidden", "unknown"))
        if obj not in latest or latest[obj]["at"] < at:
            latest[obj] = display
    return {obj: row["state"] for obj, row in latest.items()}


def _describe(source, page, submit):
    right = None
    origin = "absent"
    current = unique = False
    if source is not None:
        record, right, unique = source
        current = submit["at"] < record["valid_until"]
        origin = _RIGHTS.get(right, "unknown")
        # The binding retains explicit restrictions even after expiry.
        if right in ("yes", "unspecified"):
            if not current:
                origin, page = "expired", "missing"
            elif record["kind"] == "prefetch":
                origin = "prefetch"

    conflict = (
        (origin == "allow" and page in ("hidden", "disabled"))
        or (origin in ("deny", "revoked") and page == "enabled")
    )
    complete = current and unique and not conflict and not submit["partial"]
    # Presence is a historical observation. Absence needs stronger evidence.
    option = "present" if right is not None else "unobserved"
    if not complete:
        detail = "insufficient_evidence"
    elif right is None:
        option, detail = "not_listed", "no_matching_option"
    elif right == "unspecified" and page != "enabled":
        detail = "no_explicit_grant_or_enabled_page"
    else:
        detail = "other"

    return {
        "option": option, "right": right, "origin": origin, "page": page,
        "within_validity": current, "conflict": conflict, "partial": submit["partial"],
        "detail": detail,
    }


def _check_binding(bound, targets, sources, rows):
    """Check both positional lists, including targets with no reference."""
    _require(isinstance(bound, (tuple, list)) and len(bound) == 4, "invalid_binding")
    _, _, refs, evidence = bound
    for items in (refs, evidence):
        _require(isinstance(items, (tuple, list)), "invalid_binding")
        _require(len(items) == len(targets), "binding_length")
    for obj, ref, fact, row in zip(targets, refs, evidence, rows, strict=True):
        expected = sources[obj].record["ref"] if obj in sources else None
        _require(isinstance(ref, (tuple, list)), "invalid_binding")
        _require(tuple(ref) == (obj, expected), "binding_mismatch")
        _require(isinstance(fact, (tuple, list)) and len(fact) == 3, "invalid_binding")
        expected_fact = row["origin"], row["page"], row["conflict"]
        _require(type(fact[2]) is bool and tuple(fact) == expected_fact, "evidence_mismatch")


def details(context, bind=None):
    """Return anonymous observations, one per target, never an access decision.

    An optional read-only bind(context) supplies the legacy four-part result.
    Raise ValueError for ambiguous records or a mismatched binding.
    """
    try:
        submit = context["submit"]
        targets = submit["targets"]
        _require(isinstance(targets, list) and 1 <= len(targets) <= 32)
        objects = {_key(obj) for obj in targets}
        _require(len(objects) == len(targets), "duplicate_target")
        _key(submit["visit"])
        _key(submit["op"])
        _time(submit["at"])
        _require(type(submit["partial"]) is bool)
        _require(isinstance(context["origin"], list) and len(context["origin"]) <= 128)
        _require(isinstance(context["display"], list) and len(context["display"]) <= 256)

        sources = _sources(context["origin"], submit, objects)
        pages = _page_states(context["display"], submit, sources)
        rows = [_describe(sources.get(obj), pages.get(obj, "missing"), submit) for obj in targets]
    except (KeyError, TypeError, IndexError):
        raise ValueError("invalid_context") from None

    if bind is not None:
        _check_binding(bind(context), targets, sources, rows)
    return rows
