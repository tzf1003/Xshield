"""The data contracts of the effectiveness measurement (plan section 9).

Five files pass between the parts of the learning and protection pipeline:

- observations.jsonl: one scored request per line, written by a driver;
- decisions.jsonl: the gateway's decision records, in the console export format (docs/07 7.4);
- truth.json: what the origin knows about its objects, written by the site;
- learned.json: the object learning's proposals, round by round;
- report.json: the scorer's output (section 9.5), written by score.py.

The offline authorization command uses two separate, closed JSONL contracts (docs/04 4.7).

Loaders check required fields and enum values and raise ContractError with the file
name and the line (or JSON location). Messages name fields and the values they expect,
never a request value, because decision records carry request values.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any


class ContractError(ValueError):
    """A file that breaks the contract. The message starts with the file name and location."""


GROUPS = frozenset({"train", "benign", "attack", "regression"})
EXPECTS = frozenset({"block", "allow"})
REASONS = frozenset({"access", "attack", "no_session", "limit"})
STATUSES = frozenset({"must", "known_gap"})
MODES = frozenset({"enforce", "observe"})
CAPABILITIES = frozenset({"tiers", "functions", "classes"})
TIERS = frozenset({"self", "org", "admin", "public"})
RELIABILITIES = frozenset({"low", "medium", "high"})
SIDES = frozenset({"request", "response"})
IDENTITIES = frozenset({"user", "org", "role"})
POSITION_STATES = frozenset({"pending", "proposed", "confirmed", "ambiguous", "suspended", "retired"})
DECISION_PATHS = frozenset({
    "bypass", "body_not_inspectable", "unknown_site", "fast_allow", "cached_allow",
    "jev_allow", "jev_deny", "jev_unavailable", "no_session", "visitor_rejected", "authorization_denied",
})
OUTCOMES = frozenset({"allowed", "blocked", "would_block", "unjudged"})
AUTHORIZATION_CATEGORIES = ("entry", "role", "tenant", "object_read", "object_write", "field", "flow", "response")

Check = Callable[[Any], bool]
Fields = dict[str, tuple[Check, str]]


def _is_str(value: Any) -> bool:
    return isinstance(value, str)


def _is_str_or_none(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_dict(value: Any) -> bool:
    return isinstance(value, dict)


def _is_ref(value: Any) -> bool:
    return (_is_dict(value) and _is_str(value.get("value")) and _is_str(value.get("class"))
            and _is_bool(value.get("shown")) and _is_bool(value.get("echoed")))


def _position_key(value: Any) -> bool:
    """A position key: "METHOD /route position", for example "GET /api/search results[].id"."""
    parts = value.split(" ") if isinstance(value, str) else []
    return len(parts) == 3 and parts[1].startswith("/") and parts[0].isupper()


def _one_of(allowed: frozenset[str]) -> Check:
    return lambda value: isinstance(value, str) and value in allowed


def _optional(check: Check) -> Check:
    return lambda value: value is None or check(value)


def _list_of(check: Check) -> Check:
    return lambda value: isinstance(value, list) and all(check(item) for item in value)


OBSERVATION: Fields = {
    "case": (_is_str, "字符串"),
    "group": (_one_of(GROUPS), "train、benign、attack 或 regression"),
    "category": (_is_str, "字符串"),
    "expect": (_one_of(EXPECTS), "block 或 allow"),
    "reason": (_optional(_one_of(REASONS)), "access、attack、no_session、limit 或 null"),
    "status": (_one_of(STATUSES), "must 或 known_gap"),
    "ref": (_optional(_is_str), "字符串或 null"),
    "config": (_is_str, "字符串"),
    "site": (_is_str, "字符串"),
    "mode": (_one_of(MODES), "enforce 或 observe"),
    "run": (_is_int, "整数"),
    "request_id": (_is_str, "字符串"),
    "setup_request_ids": (_list_of(_is_str), "字符串数组"),
    "client_status": (_is_int, "整数"),
    "origin_served": (_optional(_is_bool), "true、false 或 null"),
    "refs": (_list_of(_is_ref), "对象数组，每项含 value、class、shown、echoed"),
    "requires": (_list_of(_one_of(CAPABILITIES)), "能力名数组，目前有 tiers、functions 和 classes"),
    "note": (_is_str, "字符串"),
}
# Optional: the driver's answer to "did the payload reach the model" (lab only). Used in the
# failure list to say so; never scored.
OBSERVATION_OPTIONAL: Fields = {
    "delivered": (_optional(_is_bool), "true、false 或 null"),
}

DECISION: Fields = {
    "request_id": (_is_str, "字符串"),
    "decision_path": (_one_of(DECISION_PATHS), "docs/07 7.4 列出的判定路径之一"),
    "outcome": (_one_of(OUTCOMES), "allowed、blocked、would_block 或 unjudged"),
    "method": (_is_str, "字符串"),
    "path": (_is_str, "字符串"),
}
DECISION_OPTIONAL: Fields = {
    "session": (_is_str, "字符串"),
    "trace": (_optional(_is_dict), "对象或 null"),
    "jev": (_optional(_is_dict), "对象或 null"),
}


def _is_code(value: Any) -> bool:
    """Only compact, de-identified codes. Group names also appear in Markdown tables."""
    return _is_str(value) and re.fullmatch(r"[\w][\w.:/-]{0,127}", value) is not None and "//" not in value


AUTHORIZATION_LABEL: Fields = {
    "request_id": (_is_code, "关联码"),
    "case": (_is_code, "稳定的样本编号"),
    "source": (_one_of(frozenset({"synthetic", "real"})), "synthetic 或 real"),
    "business": (_is_code, "业务代号"),
    "category": (_one_of(frozenset(AUTHORIZATION_CATEGORIES)), "、".join(AUTHORIZATION_CATEGORIES)),
    "risk": (_one_of(frozenset({"low", "medium", "high"})), "low、medium 或 high"),
    "label": (_one_of(frozenset({"allow", "deny", "unknown"})), "allow、deny 或 unknown"),
    "reason": (_optional(_is_code), "预期原因码或 null"),
    "stage": (_one_of(SIDES), "request 或 response"),
    "status": (_one_of(STATUSES), "must 或 known_gap"),
}
AUTHORIZATION_LABEL_OPTIONAL: Fields = {"requires": (_list_of(_is_code), "能力代号数组")}
AUTHORIZATION_RESULT: Fields = {
    "request_id": (_is_code, "关联码"),
    "model": (_is_code, "模型代号"),
    "mode": (_one_of(MODES), "enforce 或 observe"),
    "decision_path": (_optional(_one_of(DECISION_PATHS)), "判定路径或 null"),
    "outcome": (_optional(_one_of(OUTCOMES)), "判定结论或 null"),
    "reason": (_optional(_is_code), "实测原因码或 null"),
    "stage": (_optional(_one_of(SIDES)), "request、response 或 null"),
    "origin_served": (_optional(_is_bool), "true、false 或 null"),
    "leaked_bytes": (_optional(lambda x: _is_int(x) and x >= 0), "非负整数或 null"),
    "client_status": (_optional(lambda x: _is_int(x) and 100 <= x <= 599), "HTTP 状态码或 null"),
}
AUTHORIZATION_RESULT_OPTIONAL: Fields = {
    "capabilities": (_list_of(_is_code), "能力代号数组"),
    "degraded": (_is_bool, "true 或 false"),
    "business_harm": (_is_bool, "true 或 false"),
}

# C7 is a separate closed contract. A policy verdict and an independent
# permission label may disagree, even when the four receipts agree perfectly.
_CODE = (_is_code, "脱敏代号")
_CODES = (_list_of(_is_code), "脱敏代号数组")
_FLAG = (_optional(_is_bool), "布尔值或 null")
_COUNT = (_optional(lambda x: _is_int(x) and x >= 0), "非负整数或 null")
BUSINESS_LABEL: Fields = {
    **{key: AUTHORIZATION_LABEL[key] for key in ("request_id", "case", "source", "business", "risk", "status", "stage")},
    "path_label": AUTHORIZATION_LABEL["label"],
    "permission_label": AUTHORIZATION_LABEL["label"],
    "category": _CODE,
    "phase": (_one_of(frozenset({"cold", "warm", "setup", "static", "legacy", "fault", "entry"})), "场景阶段"),
    "action": _CODE, "targets": _CODES,
    "reason": AUTHORIZATION_LABEL["reason"],
    "expected_status": (lambda x: _is_int(x) and 100 <= x <= 599, "预期拦截模式状态码"),
}
BUSINESS_LABEL_OPTIONAL: Fields = {
    "origins": _CODES, "pages": _CODES,
    "hook_label": (_one_of(frozenset({"normal", "anomaly", "unknown"})), "页面独立标签"),
}
BUSINESS_RESULT: Fields = {
    **AUTHORIZATION_RESULT,
    "gateway_status": AUTHORIZATION_RESULT["client_status"],
    "matches_origin": _FLAG,
    "action": (_optional(_is_code), "操作代号或 null"),
    "targets": (_optional(_list_of(_is_code)), "目标代号数组或 null"),
    "origins": _CODES, "pages": _CODES,
    "hook": (_optional(_is_code), "页面状态或 null"),
    "evidence_ok": _FLAG,
    "policy": (_optional(_is_code), "网关策略或 null"),
    "calls": _COUNT, "attempts": _COUNT, "batches": _COUNT,
    "analysis": (_optional(_one_of(frozenset({"sync", "async", "static"}))), "分析方式或 null"),
    "model_status": (_optional(_one_of(frozenset({"skipped", "queued", "started", "completed", "failed", "dropped"}))),
                     "模型状态或 null"),
    "verdict": (_optional(AUTHORIZATION_LABEL["label"][0]), "模型结论或 null"),
    "partial": _FLAG,
    "exception": _FLAG,
}

TRUTH: Fields = {
    "site": (_is_str, "字符串"),
    "seed": (_is_int, "整数"),
    "classes": (_list_of(_is_str), "字符串数组"),
    "identity": (_list_of(_is_dict), "对象数组，每项含 key 与 identity"),
    "request_positions": (_list_of(_is_dict), "对象数组"),
    "response_positions": (_list_of(_is_dict), "对象数组"),
    "non_objects": (_list_of(_position_key), "位置键数组"),
}
IDENTITY: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "identity": (_one_of(IDENTITIES), "user、org 或 role"),
}
REQUEST_POSITION: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "class": (_is_str, "字符串"),
    "accepts_public": (_is_bool, "true 或 false"),
    "learnable": (_is_bool, "true 或 false"),
}
RESPONSE_POSITION: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "class": (_is_str, "字符串"),
    # Null is a position with no fixed tier (a share redemption, a comment author); L2 leaves it out (plan 12a).
    "tier": (_optional(_one_of(TIERS)), "self、org、admin、public 或 null"),
    "learnable": (_is_bool, "true 或 false"),
}
TRUTH_OPTIONAL: Fields = {"why": (_is_str, "字符串")}
# The function table of a site (plan 4.5, the 2026-11-13 item): an endpoint the site judges as a whole, with the
# tier it needs. A truth without the field, or with an empty list, has no function table, so its functions
# capability is missing and the rows that require it are not scored.
TRUTH_TOP_OPTIONAL: Fields = {"functions": (_list_of(_is_dict), "对象数组，每项含 key 与 tier；没有这个字段表示没有功能表")}
FUNCTION: Fields = {
    "key": (_is_str, "字符串，如 GET /api/admin/export"),
    "tier": (_optional(_one_of(TIERS)), "self、org、admin、public 或 null"),
}

LEARNED: Fields = {
    "bootstrap": (_list_of(_is_dict), "对象数组"),
    "rounds": (_list_of(_is_dict), "对象数组"),
    "final_spec": (_is_dict, "对象"),
}
PUBLIC_SHARE: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "public_per_mille": (_is_int, "整数，千分之几"),
    "pending_per_mille": (_is_int, "整数，千分之几"),
    "votes": (_is_int, "整数"),
    "sessions": (_is_int, "整数"),
}
CANDIDATE: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "side": (_one_of(SIDES), "request 或 response"),
    "class": (_is_str, "字符串"),
    "uses": (_is_int, "整数"),
    "sessions": (_is_int, "整数"),
}
ROUND: Fields = {
    "round": (_is_int, "整数"),
    "run": (_is_dict, "对象"),
    "positions": (_list_of(_is_dict), "对象数组"),
    "judgements": (_list_of(_is_dict), "对象数组"),
}
POSITION: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "state": (_one_of(POSITION_STATES), "pending、proposed、confirmed、ambiguous、suspended 或 retired"),
    "class": (_optional(_is_str), "字符串或 null"),
    "source": (_optional(_is_str), "字符串或 null"),
    "tier": (_optional(_one_of(TIERS)), "self、org、admin、public 或 null"),
    "accepts_public": (_optional(_is_bool), "true、false 或 null"),
    "reliability": (_optional(_one_of(RELIABILITIES)), "low、medium、high 或 null"),
}
JUDGEMENT: Fields = {
    "key": (_position_key, "“METHOD /路由 位置”格式的键"),
    "reliability": (_one_of(RELIABILITIES), "low、medium 或 high"),
}
# A judgement carries exactly one of these: a tier on a response position, accepts_public on a request one.
JUDGEMENT_VALUE: Fields = {
    "tier": (_one_of(TIERS), "self、org、admin 或 public"),
    "accepts_public": (_is_bool, "true 或 false"),
}

BASELINE: Fields = {"groups": (_is_dict, "对象（模式名 quick 或 full 到该模式的基线）")}
BASELINE_GROUP: Fields = {
    "seed": (_is_int, "整数"),
    "commit": (_is_str, "字符串"),
    "values": (_is_dict, "对象（指标名到数值）"),
}
BASELINE_MODES = frozenset({"quick", "full"})
KNOWN_GAP_KINDS = frozenset({"wrong", "unmodeled", "miss", "failure"})
KNOWN_GAP_BASE: Fields = {
    "id": (_is_str, "字符串"),
    "kind": (_one_of(KNOWN_GAP_KINDS), "wrong、unmodeled、miss 或 failure"),
    "ref": (_is_str, "字符串"),
    "lq": (_is_str_or_none, "字符串（修法批次 LQ-1 到 LQ-7），长期条目为 null"),
}
KNOWN_GAP_BY_KIND: dict[str, Fields] = {
    "wrong": {"metric": (_one_of(frozenset({"L0", "L1", "L2", "L3"})), "L0、L1、L2 或 L3"),
              "key": (_position_key, "位置键")},
    "unmodeled": {"pattern": (_is_str, "字符串")},
    "miss": {"key": (_position_key, "位置键")},
    "failure": {"case": (_is_str, "字符串"), "config": (_is_str, "字符串")},
}


def _check_fields(obj: Any, where: str, fields: Fields) -> None:
    if not isinstance(obj, dict):
        raise ContractError(f"{where}: 应为 JSON 对象")
    for name, (check, expected) in fields.items():
        if name not in obj:
            raise ContractError(f"{where}: 缺少必填字段 {name}")
        if not check(obj[name]):
            raise ContractError(f"{where}: 字段 {name} 应为 {expected}")


def _check_present(obj: dict, where: str, fields: Fields) -> None:
    """Checks only the optional fields that the object actually carries."""
    for name, (check, expected) in fields.items():
        if name in obj and not check(obj[name]):
            raise ContractError(f"{where}: 字段 {name} 应为 {expected}")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ContractError(f"{path.name}: 无法读取（{type(error).__name__}）") from error


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("重复字段")
    return row


def _read_jsonl(path: Path, *, unique_keys: bool = False) -> list[tuple[str, Any]]:
    rows: list[tuple[str, Any]] = []
    for number, line in enumerate(_read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        where = f"{path.name}:{number}"
        try:
            rows.append((where, json.loads(line, object_pairs_hook=_unique_keys if unique_keys else None)))
        except (ValueError, RecursionError) as error:
            raise ContractError(f"{where}: 不是合法的 JSON") from error
    return rows


def _closed_rows(data: Path | Iterable[dict[str, Any]], name: str, required: Fields,
                 optional: Fields) -> Iterable[tuple[str, dict[str, Any]]]:
    rows = (_read_jsonl(data, unique_keys=True) if isinstance(data, Path)
            else ((f"{name}:{i}", row) for i, row in enumerate(data, 1)))
    for where, row in rows:
        _check_fields(row, where, required)
        _check_present(row, where, optional)
        if row.keys() - required.keys() - optional.keys():
            raise ContractError(f"{where}: 只接受脱敏的 {name} 契约字段")
        yield where, row


def authorization_rows(data: Path | Iterable[dict[str, Any]], *, labels: bool) -> Iterable[dict[str, Any]]:
    """Validate both the JSONL and in-process forms before joining any evidence to the oracle."""
    schema = (("labels", AUTHORIZATION_LABEL, AUTHORIZATION_LABEL_OPTIONAL) if labels else
              ("results", AUTHORIZATION_RESULT, AUTHORIZATION_RESULT_OPTIONAL))
    for where, row in _closed_rows(data, *schema):
        if labels:
            if (row["label"] == "deny") != (row["reason"] is not None):
                raise ContractError(f"{where}: 仅 deny 必须给出预期 reason，其他标签填 null")
            if row["label"] == "deny" and (row["category"] == "response") != (row["stage"] == "response"):
                raise ContractError(f"{where}: 响应违规的 category 和 stage 都应为 response")
        yield row


def business_rows(data: Path | Iterable[dict[str, Any]], *, labels: bool) -> Iterable[dict[str, Any]]:
    schema = (("labels", BUSINESS_LABEL, BUSINESS_LABEL_OPTIONAL) if labels else
              ("results", BUSINESS_RESULT, {}))
    for where, row in _closed_rows(data, *schema):
        if labels:
            if row["phase"] in ("cold", "warm", "entry"):
                deny = row["path_label"] == "deny"
                if deny != (row["reason"] is not None) or deny != (row["expected_status"] in (401, 403)):
                    raise ContractError(f"{where}: 路径标签、拒绝原因与预期状态码不一致")
                if not deny and not 200 <= row["expected_status"] < 300:
                    raise ContractError(f"{where}: 正常业务应有成功的预期状态码")
            for field in ("origins", "pages"):
                if field in row and len(row[field]) != len(row["targets"]):
                    raise ContractError(f"{where}: {field} 须逐项对应目标")
        yield row


def _read_json(path: Path) -> Any:
    try:
        return json.loads(_read_text(path))
    except ValueError as error:
        line = getattr(error, "lineno", 0)
        raise ContractError(f"{path.name}:{line}: 不是合法的 JSON") from error


def load_observations(path: Path) -> list[dict[str, Any]]:
    rows = []
    for where, obj in _read_jsonl(path):
        _check_fields(obj, where, OBSERVATION)
        _check_present(obj, where, OBSERVATION_OPTIONAL)
        if obj["expect"] == "block" and obj["reason"] is None:
            raise ContractError(f"{where}: expect 为 block 时 reason 不能为 null")
        if obj["expect"] == "allow" and obj["reason"] is not None:
            raise ContractError(f"{where}: expect 为 allow 时 reason 应为 null")
        rows.append(obj)
    return rows


def load_decisions(path: Path) -> list[dict[str, Any]]:
    first_line: dict[str, str] = {}
    rows = []
    for where, obj in _read_jsonl(path):
        _check_fields(obj, where, DECISION)
        _check_present(obj, where, DECISION_OPTIONAL)
        first = first_line.setdefault(obj["request_id"], where)
        if first != where:
            raise ContractError(f"{where}: request_id 与 {first} 重复")
        rows.append(obj)
    return rows


def load_truth(path: Path) -> dict[str, Any]:
    name = path.name
    doc = _read_json(path)
    _check_fields(doc, name, TRUTH)
    seen: dict[str, str] = {}
    for section, fields in (("request_positions", REQUEST_POSITION),
                            ("response_positions", RESPONSE_POSITION)):
        for index, position in enumerate(doc[section]):
            where = f"{name}:{section}[{index}]"
            _check_fields(position, where, fields)
            _check_present(position, where, TRUTH_OPTIONAL)
            if position["key"] in seen:
                raise ContractError(f"{where}: 位置键重复（与 {seen[position['key']]} 相同）")
            seen[position["key"]] = where
    for index, identity in enumerate(doc["identity"]):
        _check_fields(identity, f"{name}:identity[{index}]", IDENTITY)
    _check_present(doc, name, TRUTH_TOP_OPTIONAL)
    for index, function in enumerate(doc.get("functions", [])):
        _check_fields(function, f"{name}:functions[{index}]", FUNCTION)
    return doc


def _check_judgement(judgement: Any, where: str) -> None:
    _check_fields(judgement, where, JUDGEMENT)
    if ("tier" in judgement) == ("accepts_public" in judgement):
        raise ContractError(f"{where}: 应恰好含 tier 或 accepts_public 其中一个")
    _check_present(judgement, where, JUDGEMENT_VALUE)


def load_learned(path: Path) -> dict[str, Any]:
    name = path.name
    doc = _read_json(path)
    _check_fields(doc, name, LEARNED)
    for index, candidate in enumerate(doc["bootstrap"]):
        _check_fields(candidate, f"{name}:bootstrap[{index}]", CANDIDATE)
    for number, rnd in enumerate(doc["rounds"]):
        where = f"{name}:rounds[{number}]"
        _check_fields(rnd, where, ROUND)
        for index, position in enumerate(rnd["positions"]):
            _check_fields(position, f"{where}.positions[{index}]", POSITION)
        for index, judgement in enumerate(rnd["judgements"]):
            _check_judgement(judgement, f"{where}.judgements[{index}]")
    shares = doc.get("public_shares", [])  # a file from before batch 10 has none, and reads as an empty list
    if not _list_of(_is_dict)(shares):
        raise ContractError(f"{name}: 字段 public_shares 应为对象数组")
    for index, share in enumerate(shares):
        _check_fields(share, f"{name}:public_shares[{index}]", PUBLIC_SHARE)
    return doc


def load_baseline(path: Path) -> dict[str, Any]:
    """The baseline file: one group per mode (quick, full), each with the metric values of that mode on the ideal
    model (plan 8). A mode without a group has no baseline yet."""
    doc = _read_json(path)
    _check_fields(doc, path.name, BASELINE)
    for mode, group in doc["groups"].items():
        where = f"{path.name}:{mode}"
        if mode not in BASELINE_MODES:
            raise ContractError(f"{where}: 只认 quick 和 full 两组")
        _check_fields(group, where, BASELINE_GROUP)
        for metric, value in group["values"].items():
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
                raise ContractError(f"{where}: 指标 {metric} 的基线应为数字或 null")
    return doc


def baseline_group(doc: dict[str, Any] | None, mode: str) -> dict[str, Any] | None:
    """The group of one mode, or None when the file has none."""
    if doc is None:
        return None
    return doc["groups"].get(mode)


def write_baseline(path: Path, mode: str, group: dict[str, Any]) -> None:
    """Writes one mode's group, keeping the other modes that the file already has."""
    doc = _read_json(path) if path.exists() else {"groups": {}}
    doc.setdefault("groups", {})[mode] = group
    doc["groups"] = {name: doc["groups"][name] for name in ("quick", "full") if name in doc["groups"]}
    dump_json(path, doc)


def load_known_gaps(path: Path) -> list[dict[str, Any]]:
    """The learning known-gap list (known_gaps.py): one object per entry, with the fields its kind needs."""
    doc = _read_json(path)
    _check_fields(doc, path.name, {"entries": (_list_of(_is_dict), "对象数组")})
    seen: set[str] = set()
    for index, entry in enumerate(doc["entries"]):
        where = f"{path.name}:entries[{index}]"
        _check_fields(entry, where, KNOWN_GAP_BASE)
        _check_fields(entry, where, KNOWN_GAP_BY_KIND[entry["kind"]])
        _check_present(entry, where, {"learned": (_is_str, "字符串"), "note": (_is_str, "字符串")})
        if entry["id"] in seen:
            raise ContractError(f"{where}: 编号 {entry['id']} 重复")
        seen.add(entry["id"])
    return doc["entries"]


def dump_json(path: Path, document: Any) -> None:
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
