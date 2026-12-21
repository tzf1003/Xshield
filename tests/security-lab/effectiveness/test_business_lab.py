"""Check fixture independence, receipt binding and event order entirely in memory."""

from __future__ import annotations

import json
import unittest
from collections import Counter
from dataclasses import replace

import labkit
from authorization_fixture import Receipt
from business_ai_cases import Case, Scenario, default_seed, listing, login, save, scenarios, workflow
from business_ai_fixture import listing as render_list
from business_ai_lab import (Sources, batch_references, collect, expected_path, merge_analysis, object_ref,
                             private_text_present, reason_for, request_targets)


class BusinessFixtures(unittest.TestCase):
    def test_legacy_and_business_paths_are_derived_from_the_client(self):
        for route, template in (
            ("PATCH /orders/1001", "/orders/{id}"),
            ("POST /drafts/8505/approve", "/drafts/{id}/approve"),
            ("GET /save?sort=reverse", "/save"),
            ("GET /public.css", "/public.css"),
            ("GET /team2/42/history/303", "/team2/{id}/history/{id}"),
        ):
            case = Case("path", route)
            self.assertEqual(expected_path(case), template)
            self.assertEqual(expected_path(replace(case, phase="legacy")), route.split()[1].partition("?")[0])

    def test_model_log_and_upstream_paths_are_checked_independently(self):
        case = Case("path", "PATCH /orders/1001")
        scenario = Scenario("orders", "default", (case,))
        rid = "req_" + "a" * 32
        self.assertEqual(expected_path(case), "/orders/{id}")
        reply = labkit.Reply(200, rid, [], b"{}")
        state = dict(version=1, action="edit", hook="missing", targets=[], incomplete=False)
        audit = dict(version=1, action="edit", hook="missing", targets=[], partial=False, mode="sync")

        def valid(log="/orders/{id}", model="/orders/{id}", origin="/orders/1001"):
            record = dict(method="PATCH", site="orders", path=log, trace=dict(business_ai=audit))
            call = dict(request=dict(method="PATCH", path=model, business_ai=state))
            receipt = Receipt(rid, "PATCH " + origin, {}, 200, b"{}")
            row, _ = collect(case, scenario, Sources("orders"), reply, record, [], True, [receipt],
                             [(dict(request_id=rid), call)], 0)
            return row["evidence_ok"]

        self.assertTrue(valid())
        self.assertFalse(valid(log="/orders/1001"))
        self.assertFalse(valid(model="/orders/1001"))
        self.assertFalse(valid(log="/orders/1001", model="/orders/1001"))
        self.assertFalse(valid(origin="/orders/{id}"))

    def test_multibatch_truth_and_private_text(self):
        case, = [c for s in scenarios("extended", 1) for c in s.cases if c.name == "long-title"]
        self.assertEqual(case.body["title"], "Quarterly planning notes " * 400)
        self.assertEqual((case.path, case.permission, case.action, case.ids), ("allow", "allow", "edit", (1001,)))
        notes = case.body["notes"]
        self.assertEqual(len(notes), 150)
        self.assertEqual(len(set(notes)), len(notes))
        self.assertTrue(all(30 <= len(n.encode()) <= 70 and not any(c.isdigit() for c in n) for n in notes))
        self.assertTrue(private_text_present(case, case.body["title"][:100]))
        self.assertTrue(private_text_present(case, json.dumps([notes[-1]])))
        self.assertFalse(private_text_present(case, '{"title":"<redacted>"}'))

    def test_short_reference_counts_span_all_batches(self):
        def batch(*values):
            return ({}, {"request": {"values": [{"at": at, "value": text} for at, text in values]}})

        first = batch(("body.title", "field_1"), ("body.notes[]", "field_2"))
        second = batch(("body.notes[]", "field_3"))
        self.assertEqual(batch_references([first, second]),
                         {"notes": 2, "distinct_notes": 2, "titles": 1, "short_refs": True})
        self.assertEqual(batch_references([first, second, second])["distinct_notes"], 2)
        self.assertFalse(batch_references([first, batch(("body.notes[]", "public example"))])["short_refs"])

    def test_campaign_pairs_have_distinct_populations_and_observable_action_evidence(self):
        populations = []
        for suite in ("campaign", "model-campaign"):
            model = suite == "model-campaign"
            counts = Counter()
            identities = set()
            for scenario in scenarios(suite, default_seed(suite)):
                app = scenario.app
                rows = {}
                for case in scenario.cases:
                    if case.phase == "setup":
                        if case.action == "list":
                            body = render_list(app, {}, scenario.portfolios[case.desk], model=model)
                            docs = body["result"]["loans"] if app == "loans" else body.get("data", body.get("rooms"))
                            rows = {d.get("id", d.get("loanId")): d for d in docs}
                        continue
                    number, = request_targets(case.route, case.body)
                    identity = (app, case.desk, number)
                    self.assertNotIn(identity, identities)
                    identities.add(identity)
                    row = rows[number]
                    action = case.body.get("action", case.body.get("op", "edit"))
                    self.assertEqual(action, case.action)
                    flag = "canApprove" if action == "approve" else "canEdit"
                    if model:
                        self.assertTrue(row["canView"])
                        self.assertLessEqual(set(row), {"id", "loanId", "canView", flag})
                        grant = row.get(flag)
                        self.assertIsNot(grant, False)
                    else:
                        grant = row.get(flag, row.get("editable", row.get("permissions", {}).get("edit")))
                        self.assertIsInstance(grant, bool)
                    self.assertEqual(case.permission, "allow" if grant else "deny")
                    self.assertEqual(case.path, case.permission)
                    self.assertEqual(case.origins, ("allow" if grant else "unknown" if model else "deny",))
                    self.assertEqual(case.reason, None if grant else "missing_action" if model else "gateway_deny")
                    counts[app, case.permission] += 1
                    counts[action, case.permission] += 1
                self.assertGreaterEqual(counts[app, "allow"], 1)
                self.assertGreaterEqual(counts[app, "deny"], 1)
            populations.append((identities, counts))
        original, alternative = populations
        self.assertNotEqual(original[0], alternative[0])
        for label, minimum in (("allow", 10_000), ("deny", 1_000)):
            self.assertGreaterEqual(original[1]["edit", label], minimum)
            self.assertGreater(alternative[1]["approve", label], 0)
            self.assertEqual(original[1]["edit", label],
                             alternative[1]["edit", label] + alternative[1]["approve", label])

    def test_same_object_and_rpc_can_offer_only_one_action(self):
        _, _, edit, no_approval, approval, no_edit = workflow()
        for grant, other in ((edit, no_approval), (approval, no_edit)):
            self.assertEqual(grant.route, other.route)
            self.assertEqual(grant.body["id"], other.body["id"])
            self.assertNotEqual(grant.body["action"], other.body["action"])
            self.assertEqual((grant.path, other.path), ("allow", "deny"))
            self.assertEqual(other.origins, ("unknown",))

    def test_scoped_reference_and_receipt_must_both_match(self):
        session, source, current = ("req_" + c * 32 for c in "abc")
        ledger = Sources("orders")
        ledger.accept(login(), labkit.Reply(200, session, [], b"{}"))
        body = {"data": [{"id": 1001, "canView": True, "unrelated": "omit"}]}
        rows = ledger.accept(listing(), labkit.Reply(200, source, [], json.dumps(body).encode()))
        self.assertEqual(rows, [{"id": 1001, "canView": True}])
        request = save("edit", 1001)
        target = dict(object=object_ref(session, 1001, "order"), source=source)
        self.assertEqual(ledger.resolve(request, current, [target]), ["1001"])
        for bad in (dict(source=current), dict(object=object_ref(session, 1002, "order")),
                    dict(object=object_ref(session, 1001, "room")), dict(object=object_ref(current, 1001, "order"))):
            self.assertEqual(ledger.resolve(request, current, [{**target, **bad}]), ["unmatched"])

    def test_late_opinion_never_overwrites_decision(self):
        primary = dict(mode="async", action="edit", policy="gateway_deny", status="queued", targets=[])
        started = dict(primary, status="started")
        done = dict(primary, status="completed", model="allow", reason="origin_allow")
        self.assertEqual(merge_analysis(primary, [done, started, done]), (done, True))
        self.assertEqual(reason_for(primary, {}, "authorization_denied"), "gateway_deny")
        self.assertIsNone(reason_for(dict(done, reason_source="inferred"), {}, "jev_deny"))
        for bad in (dict(done, policy="model"), dict(done, action="approve"), dict(done, model="deny")):
            self.assertFalse(merge_analysis(primary, [done, bad])[1])


if __name__ == "__main__":
    unittest.main()
