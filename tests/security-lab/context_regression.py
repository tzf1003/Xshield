"""Rebuild frozen model errors as local, closed browser fixtures.

Only the current effective list, visible option text, choice and field names
are projected. The application never receives the ledger or past decisions.
Compare the tensor digest at the ORT boundary, independently of delivery.
"""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HERE / "scripts"))
from local_context import frozen_engine  # noqa: E402


def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def selected(engine, subset):
    splits = ("test", "reserve")
    if subset:
        rows = [json.loads(line) for line in subset.read_bytes().splitlines()]
        if (not rows or any(set(r) != {"id", "split"} or r["split"] not in splits for r in rows)
                or len({r["id"] for r in rows}) != len(rows)):
            raise ValueError("expected a nonempty list of unique episode IDs and splits")
    for split in splits:
        if subset:
            ids = {r["id"] for r in rows if r["split"] == split}
        else:
            errors = engine.OUT / "blind" / f"{split}_errors.jsonl"
            ids = {r["id"] for r in engine.rows(errors) if r["blocked_normal"] or r["allowed_uncertain"]}
        for line, row in enumerate(engine.rows(engine.DATA / f"{split}_episodes.jsonl.gz"), 1):
            if row["id"] in ids:
                ids.remove(row["id"])
                yield row, split, line
        if ids:
            raise ValueError("frozen error rows are missing")


def latest(context, target):
    s = context["submit"]
    source = max((o for o in context["origin"] if o["object"] == target
                  and o["visit"] == s["visit"] and o["at"] < s["at"]), key=lambda o: o["at"])
    ui = max((p for p in context["display"] if p["visit"] == s["visit"] and p["object"] == target
              and p["op"] == s["op"] and p["doc"] == source["doc"] and p["ref"] == source["ref"]
              and source["at"] < p["at"] < s["at"]), key=lambda p: p["at"])
    if source["valid_until"] <= s["at"] or ui["state"] != "enabled":
        raise ValueError("cannot project an expired or inactive control as enabled")
    return source, ui


def projection(context, number):
    s = context["submit"]
    if s["partial"] or s["method"] != "POST":
        raise ValueError("unsupported original form")
    rows, positions, kinds = [], [], []
    hints = {}
    labels = set()
    for i, oid in enumerate(s["targets"]):
        source, ui = latest(context, oid)
        labels.add((ui["panel"], ui["label"], ui["hint"]))
        options = [dict(value=o["ref"], description=o["description"], right=o["right"])
                   for o in source["options"]]
        index = next(j for j, o in enumerate(options) if o["value"] == s["op"])
        positions.append(index)
        # The multi-select UI uses one index. Keep position where possible,
        # otherwise put the *same* operation at this index in every row.
        options.insert(positions[0], options.pop(index))
        for item in options:
            hints[item["value"]] = item["description"]
        rows.append(dict(orderId=10000 + 100 * number + i, options=options))
        kinds.append(source["kind"])
    if len(labels) != 1:
        raise ValueError("the UI cannot represent different labels in one batch")
    panel, label, hints[s["op"]] = labels.pop()
    all_prefetch = set(kinds) == {"prefetch"}
    tail = not all_prefetch and kinds == ["list"] * (len(rows) - 1) + ["prefetch"]
    if not all_prefetch and not tail and set(kinds) != {"list"}:
        raise ValueError("unsupported source order")
    case = dict(name=f"case-{number:02}", new_login=True, view="normal",
                ui=dict(panel=panel, label=label, hints=hints), index=positions[0],
                command=s["route"].split("/")[-1], fields=s["fields"],
                prefetch=all_prefetch, prefetch_tail=tail, source=dict(orders=rows))
    return case, positions


def generate(root, out, targeted, subset=None):
    engine, folder = frozen_engine(root, targeted)
    runtime = engine.Runtime(folder)
    cases, index = [], []
    for n, (row, split, line) in enumerate(selected(engine, subset), 1):
        original = row["context"]
        case, positions = projection(original, n)
        feed, refs, _ = runtime.vectorize(original)
        digest = sha256(b"".join(feed[k].tobytes(order="C") for k in ("ids", "weights", "facts"))).hexdigest()
        truth = row["truth"]
        if [list(ref) for ref in refs] != truth["refs"]:
            raise ValueError("original target order or references changed")
        case["truth"] = dict(action=truth["action"], decision=truth["decision"], reason=truth["reason"],
                             targets=[dict(choice=d, reason=r) for d, r in truth["targets"]])
        cases.append(case)
        offline = runtime.decide(original)
        index.append(dict(name=case["name"], split=split, line=line, id=row["id"], domain=row["domain"],
                          command=case["command"], expected=truth["decision"], positions=positions,
                          original_documents=len({latest(original, t)[0]["doc"]
                                                  for t in original["submit"]["targets"]}),
                          offline_action=offline["action"], offline_decision=offline["decision"],
                          offline_reason=offline["reason"], feed_sha256=digest))
    out.mkdir(parents=True, exist_ok=False)
    save(out / "cases.json", cases)
    save(out / "index.json", dict(model=engine.digest(folder / "context.onnx"),
                                  cases=engine.digest(out / "cases.json"), items=index))
    print("Frozen by expected decision", Counter(r["expected"] for r in index))


def compare(folder, run, out):
    ledger = json.loads((folder / "index.json").read_bytes())
    frozen = (folder / "cases.json").read_bytes()
    if not ledger["items"] or ledger["cases"] != sha256(frozen).hexdigest():
        raise ValueError("case file does not match the frozen ledger")
    cases = json.loads(frozen)
    if (json.loads((run / "cases.json").read_bytes()) != cases
            or [item["name"] for item in ledger["items"]] != [item["name"] for item in cases]):
        raise ValueError("case projection changed")
    report = {}
    for mode in ("observe", "enforce"):
        p = run / mode
        delivery = json.loads((p / "summary.json").read_bytes())
        # A verified exchange can still be a misclassification. Require the
        # browser's independent input, receipt and object checks either way.
        if (not delivery["verified"] or delivery["actions"] != len(cases)
                or delivery["reference_matches"] != len(cases)):
            raise ValueError(f"{mode} receipts do not support an exact comparison")

        def read(filename):
            return [json.loads(line) for line in (p / filename).read_bytes().splitlines()]

        def unique(rows, key):
            index = {r[key]: r for r in rows}
            if len(index) != len(rows):
                raise ValueError("duplicate receipts")
            return index

        clients = unique([r for r in read("client.jsonl") if r["step"].startswith("/orders/form/")], "case")
        if set(clients) != {item["name"] for item in ledger["items"]}:
            raise ValueError(f"{mode} submission set changed")
        origins = Counter(r["request_id"] for r in read("origin.jsonl"))
        gateway = unique([r for r in read("gateway.jsonl") if "decision_path" in r], "request_id")
        receipts = unique(read("audit-0.jsonl"), "request_id")
        results = []
        for item in ledger["items"]:
            client = clients.get(item["name"], {})
            rid = client.get("request_id")
            audit, gw = receipts.get(rid, {}), gateway.get(rid, {})
            model = audit.get("output") or {}
            trace = (gw.get("trace") or {}).get("business_ai") or {}
            release = bool(gw.get("outcome") == "allowed")
            delivered = origins[rid] == 1 and client.get("status") == 200 and client.get("saved") is True
            blocked = origins[rid] == 0 and client.get("status") == 403 and gw.get("outcome") == "blocked"
            tensor = (audit.get("completed") and audit.get("model_sha256") == ledger["model"]
                      and audit.get("feed_sha256") == item["feed_sha256"])
            predicted = (model.get("action"), model.get("decision"), model.get("reason"))
            prior = (item["offline_action"], item["offline_decision"], item["offline_reason"])
            results.append(dict(**item, request_id=rid, tensor_match=bool(tensor), prediction_match=predicted == prior,
                                model=model.get("decision"), model_action=model.get("action"),
                                reason=model.get("reason"), policy=trace.get("policy"), outcome=gw.get("outcome"),
                                origin_receipts=origins[rid], client=client.get("status"),
                                delivered=delivered, blocked=blocked, released=release,
                                false_block=item["expected"] == "ALLOW" and (blocked or gw.get("outcome") == "would_block"),
                                unknown_released=item["expected"] == "UNKNOWN" and release and delivered,
                                references=trace.get("references_complete", False), screenshot=client.get("screenshot")))
        counts = {k: sum(bool(row[k]) for row in results) for k in (
            "tensor_match", "prediction_match", "delivered", "blocked", "released",
            "false_block", "unknown_released", "references")}
        report[mode] = dict(counts=counts, results=results)
        print(mode, counts)
    save(out, report)
    return all(r["tensor_match"] and r["references"] and r["prediction_match"]
               for part in report.values() for r in part["results"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research", type=Path)
    parser.add_argument("--targeted", action="store_true")
    parser.add_argument("--subset", type=Path, help="project an additional JSONL list containing only split and id")
    parser.add_argument("--compare", nargs=2, type=Path, metavar=("FIXTURES", "BROWSER_RUN"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.compare:
        return 0 if compare(*args.compare, args.out) else 1
    if not args.research or args.out.resolve().is_relative_to(args.research.resolve()):
        parser.error("select the read-only research package and a separate output directory")
    generate(args.research.resolve(), args.out, args.targeted, args.subset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
