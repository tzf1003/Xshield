"""Synthetic checks for the ordered option evidence projection."""

import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
try:
    from context_proof import details
finally:
    sys.path.pop(0)


def snapshot(*records, targets=("a",), displays=(), partial=False):
    return {
        "submit": {"visit": "v", "at": 8, "op": "x", "partial": partial, "targets": list(targets)},
        "origin": list(records),
        "display": list(displays),
    }


def source(right="yes", **changes):
    options = [] if right is None else [{"ref": "x", "right": right}]
    return {
        "object": "a", "ref": "s", "doc": "d", "visit": "v", "kind": "list",
        "at": 2, "valid_until": 9, "options": options, **changes,
    }


def display(state="enabled", **changes):
    return {
        "object": "a", "ref": "s", "doc": "d", "visit": "v", "op": "x",
        "at": 4, "state": state, **changes,
    }


class OptionEvidenceTests(unittest.TestCase):
    def test_legacy_binding_keeps_target_order_and_anonymous_output(self):
        ctx = snapshot(source(None), source("unspecified", object="b"), targets=("b", "c", "a"))
        before = deepcopy(ctx)

        def bind(value):
            self.assertIs(value, ctx)
            refs = [("b", "s"), ("c", None), ("a", "s")]
            evidence = [("unknown", "missing", False), ("absent", "missing", False),
                        ("unknown", "missing", False)]
            return object(), object(), refs, evidence

        rows = details(ctx, bind)
        self.assertEqual(ctx, before)
        self.assertEqual(rows, details(ctx))
        self.assertEqual(rows[0], {
            "option": "present", "right": "unspecified", "origin": "unknown",
            "page": "missing", "within_validity": True, "conflict": False,
            "partial": False, "detail": "no_explicit_grant_or_enabled_page",
        })
        self.assertEqual((rows[1]["option"], rows[1]["origin"], rows[1]["detail"]),
                         ("unobserved", "absent", "insufficient_evidence"))
        self.assertEqual((rows[2]["option"], rows[2]["right"], rows[2]["detail"]),
                         ("not_listed", None, "no_matching_option"))

    def test_invalid_binding_never_returns_a_partial_result(self):
        ctx = snapshot(source(), source("no", object="b"), targets=("a", "b"))
        refs = [("a", "s"), ("b", "s")]
        facts = [("allow", "missing", False), ("deny", "missing", False)]
        for bad in (
            (None, None, refs[::-1], facts),
            (None, None, refs, facts[::-1]),
            (None, None, refs[:1], facts[:1]),
            (None, None, refs, facts[:1]),
            (None, None, [refs[0], ("b", "old")], facts),
            (None, None, refs, [facts[0], ("deny", "missing", 0)]),
            (None, None, refs),
        ):
            with self.subTest(binding=bad), self.assertRaises(ValueError):
                details(ctx, lambda _: bad)

    def test_missing_source_requires_a_null_reference(self):
        with self.assertRaisesRegex(ValueError, "binding_mismatch"):
            details(snapshot(), lambda _: (
                None, None, [("a", "s")], [("absent", "missing", False)]
            ))

    def test_latest_revision_replaces_old_options_and_display(self):
        latest = source(None, at=5, ref="new", options=[{"ref": "y", "right": "yes"}])
        row, = details(snapshot(latest, source(), displays=[display()]))
        self.assertEqual((row["option"], row["page"]), ("not_listed", "missing"))

    def test_foreign_or_late_records_cannot_supply_evidence(self):
        ctx = snapshot(source(visit="w"), source(at=8), source(at=9, valid_until=10),
                       source(object="b"), displays=[display()])
        row, = details(ctx)
        self.assertEqual((row["origin"], row["option"], row["page"]),
                         ("absent", "unobserved", "missing"))
        self.assertFalse(row["within_validity"])

    def test_expiry_boundary_does_not_restore_an_older_revision(self):
        for right, expected, origin in (
            ("yes", "present", "expired"), ("withdrawn", "present", "revoked"),
            (None, "unobserved", "unknown"),
        ):
            with self.subTest(right=right):
                latest = source(right, at=3, valid_until=8, ref="new")
                row, = details(snapshot(source(), latest, displays=[display(ref="new")]))
                self.assertEqual((row["option"], row["origin"]), (expected, origin))
                self.assertFalse(row["within_validity"])
                self.assertEqual(row["detail"], "insufficient_evidence")
                if origin == "expired":
                    self.assertEqual(row["page"], "missing")

    def test_partial_snapshot_only_preserves_observed_presence(self):
        ctx = snapshot(source(), source(None, object="b"), targets=("a", "b"), partial=True)
        rows = details(ctx)
        self.assertEqual([r["option"] for r in rows], ["present", "unobserved"])
        for row in rows:
            self.assertTrue(row["partial"])
            self.assertEqual(row["detail"], "insufficient_evidence")

    def test_duplicate_unselected_options_weaken_evidence(self):
        for right in (None, "yes"):
            record = source(right)
            record["options"].extend([{"ref": "y"}, {"ref": "y"}])
            row, = details(snapshot(record))
            self.assertEqual(row["option"], "unobserved" if right is None else "present")
            self.assertEqual(row["detail"], "insufficient_evidence")

    def test_ambiguities_are_reported_before_projection(self):
        repeated = [{"ref": "x", "right": "no"}, {"ref": "x", "right": "yes"}]
        for code, ctx in (
            ("duplicate_target", snapshot(targets=("a", "a"))),
            ("duplicate_source", snapshot(source(), source(at=3))),
            ("ambiguous_source", snapshot(source(), source("no", ref="t"))),
            ("ambiguous_page", snapshot(source(), displays=[display(), display("hidden")])),
            ("ambiguous_option", snapshot(source(options=repeated))),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, code):
                details(ctx)

    def test_only_the_matching_display_counts(self):
        for change in ({"visit": "w"}, {"doc": "e"}, {"ref": "old"}, {"op": "y"},
                       {"object": "b"}, {"at": 2}, {"at": 8}):
            with self.subTest(change=change):
                row, = details(snapshot(source("unspecified"), displays=[display(**change)]))
                self.assertEqual(row["page"], "missing")
                self.assertEqual(row["detail"], "no_explicit_grant_or_enabled_page")

    def test_latest_matching_display_and_prefetch(self):
        record = source("unspecified", kind="prefetch")
        for state in ("enabled", "disabled", "hidden", "unknown"):
            with self.subTest(state=state):
                pages = [display(state, at=6), display()]
                row, = details(snapshot(record, displays=pages))
                self.assertEqual((row["origin"], row["page"]), ("prefetch", state))
                expected = "other" if state == "enabled" else "no_explicit_grant_or_enabled_page"
                self.assertEqual(row["detail"], expected)

    def test_withdrawal_remains_visible(self):
        row, = details(snapshot(source("withdrawn")))
        self.assertEqual((row["option"], row["right"], row["origin"], row["detail"]),
                         ("present", "withdrawn", "revoked", "other"))

    def test_conflicting_display_preserves_the_declaration(self):
        for right, state in (("yes", "hidden"), ("yes", "disabled"),
                             ("no", "enabled"), ("withdrawn", "enabled")):
            with self.subTest(right=right, state=state):
                row, = details(snapshot(source(right), displays=[display(state)]))
                self.assertTrue(row["conflict"])
                self.assertEqual(row["right"], right)
                self.assertEqual(row["detail"], "insufficient_evidence")

    def test_malformed_evidence_has_no_default_declaration(self):
        for ctx in (snapshot(source("maybe")), snapshot(source(valid_until=2)),
                    snapshot(partial=0), snapshot(source(options=[{"ref": "x"}]))):
            with self.subTest(context=ctx), self.assertRaises(ValueError):
                details(ctx)


if __name__ == "__main__":
    unittest.main()
