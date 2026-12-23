"""Optional PyTorch checks. Run explicitly in an offline training environment."""

import sys
import unittest
from pathlib import Path

import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
try:
    import context_readout as reader
finally:
    sys.path.pop(0)


def shown(rows, targets):
    facts = torch.zeros(rows, targets, 15)
    facts[:, :, [0, 7, 12]] = 1
    return facts


def scores(labels):
    return torch.eye(len(reader.ACTIONS))[labels] * 12


def fixture():
    labels = torch.arange(5).repeat(16)
    subtypes = torch.full_like(labels, reader.IGNORE)
    subtypes[4::5] = 1
    features = torch.eye(5)[labels]
    return features, labels, subtypes, torch.ones(len(labels))


class Readout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        torch.set_num_threads(1)

    def test_only_supported_targets_allow_reclassification(self):
        facts = shown(9, 2)
        facts[1, 1, 12] = 0
        facts[2, 0, 7] = 0
        facts[3, 1, 13] = 1
        facts[4, 1, 14] = 1
        facts[5, 0, 1] = 1
        facts[6, 1, 10] = 1
        facts[7, 1, 0] = float("nan")
        facts[8, 1, 2] = 0.25
        candidate = scores([0] * len(facts))
        prior = scores([4] * len(facts))
        t = reader.Thresholds(0.9, 0.99, 0.99)
        result = reader.combine(candidate, prior, facts, t)
        self.assertEqual(reader.predict(result).tolist(), [0] + [4] * 8)
        for i in range(len(facts)):
            online = reader.combine(candidate[i:i+1], prior[i:i+1], facts[i], t)
            self.assertTrue(torch.equal(online[0], result[i]))
        self.assertFalse(reader.supported(facts[:1, :0]).item())

    def test_defer_is_independent_of_recovery(self):
        # A retained UNKNOWN cannot turn into a concrete label with recovery disabled.
        prior = scores([1, 4, 0])
        candidate = scores([4, 0, 3])
        t = reader.Thresholds(0.9, 1.1, 1.1)
        self.assertEqual(reader.predict(reader.combine(candidate, prior, shown(3, 1), t)).tolist(),
                         [4, 4, 0])
        self.assertEqual(reader.predict(torch.zeros_like(prior)).tolist(), [4, 4, 4])
        with self.assertRaises(ValueError):
            reader.Thresholds(0.9, 0.5, 0.99)

    def test_float32_threshold_matches_the_runtime_comparison(self):
        import math
        scores = torch.zeros(33, len(reader.ACTIONS))
        scores[:, 0] = math.log(4 * 0.94 / 0.06) + torch.arange(-16, 17) * 2**-21
        actual = reader.predict(scores).tolist()
        expected = [0 if float(row.softmax(-1).max()) >= 0.94 else reader.UNKNOWN
                    for row in scores]
        self.assertIn(0, expected)
        self.assertIn(reader.UNKNOWN, expected)
        self.assertEqual(actual, expected)

    def test_auxiliary_labels_and_weight_alignment(self):
        x, y, k, w = fixture()
        for row in [(x, y[1:], k, w), (x, y, k, w * 0), (x, y, k * 0, w),
                    (x, y.float(), k, w), (x + float("inf"), y, k, w),
                    (x, y, k, w * float("nan"))]:
            with self.assertRaises(ValueError):
                reader.validate(*row)
        head = reader.ActionHead(5)
        k.fill_(reader.IGNORE)
        self.assertTrue(torch.isfinite(head.loss(x, y, k, w, 0.3)))

    def test_deterministic_training_and_inference_only_output(self):
        def train():
            for _, model in reader.checkpoints(*fixture(), seed=21, auxiliary=0.3,
                                               batch_size=16, epochs=15):
                pass
            with torch.inference_mode():
                result = model(torch.eye(5))
                model.subtype.weight.zero_()
                self.assertTrue(torch.equal(result, model(torch.eye(5))))
                return result
        output = train()
        self.assertEqual(output.argmax(-1).tolist(), list(range(5)))
        self.assertTrue(torch.equal(output, train()))


if __name__ == "__main__":
    unittest.main()
