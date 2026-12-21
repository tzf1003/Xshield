"""Verify independent delivery receipts, including faults hidden by counts."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from business_ai_bench import identity_check, percentiles, record_id


class BusinessBench(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.ids = [i.to_bytes(16, "big") for i in (42, 106, 43)]

    def receipt(self, role, *values):
        with (self.folder / f"{role}.ids").open("wb") as stream:
            for value in values:
                record_id(stream, b"req_" + value.hex().encode())

    def test_out_of_order_workers_reconcile_and_duplicate_is_not_an_extra_success(self):
        first, second, third = self.ids
        for role in ("client-0", "edge-0", "origin-0"):
            self.receipt(role, first, second, third)
        self.receipt("model-0", third, second)
        self.receipt("model-1", first)
        valid = identity_check(self.folder)
        self.assertTrue(valid["equal"])
        self.assertEqual(valid["client"], 3)
        self.receipt("model-1", second, first)
        repeated = identity_check(self.folder)
        self.assertFalse(repeated["equal"])
        self.assertEqual(repeated["model_duplicates"], 1)
        self.assertEqual(repeated["model_mismatches"], 0)

    def test_equal_volume_cannot_hide_unmatched_or_missing_receipts(self):
        self.assertFalse(identity_check(self.folder)["equal"])
        first, second, third = self.ids
        for role in ("client-0", "model-0", "edge-0"):
            self.receipt(role, first, second)
        self.receipt("origin-0", first, third)
        check = identity_check(self.folder)
        self.assertEqual(check["client"], check["origin"])
        self.assertFalse(check["equal"])
        self.assertEqual(check["origin_mismatches"], 2)
        (self.folder / "origin-0.ids").write_bytes(first[:-1])
        with self.assertRaisesRegex(ValueError, "truncated"):
            identity_check(self.folder)

    def test_tail_samples_count_at_the_correct_percentile(self):
        self.assertEqual(percentiles({100: 94, 200: 4, 300: 2}),
                         {"p50": 100, "p95": 200, "p99": 300})
