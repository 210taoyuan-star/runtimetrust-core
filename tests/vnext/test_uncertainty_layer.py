from __future__ import annotations

import copy
import unittest
from pathlib import Path

from bank_poc_vnext.uncertainty.distribution import LABELS
from bank_poc_vnext.uncertainty.evaluator import evaluate_uncertainty
from bank_poc_vnext.uncertainty.policy import load_policy
from bank_poc_vnext.uncertainty.verifier import verify_uncertainty

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = (ROOT / "bank_poc_vnext" / "uncertainty" / "policies"
               / "bank-poc-vnext-0.3.json")


class UncertaintyLayerTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_policy(POLICY_PATH)

    def test_low_uncertainty_allows(self):
        result = evaluate_uncertainty([0.97, 0.01, 0.01, 0.01], self.policy)
        self.assertEqual(result["effect"], "ALLOW")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_WITHIN_POC_BOUNDS"])

    def test_boundary_entropy_requires_review(self):
        result = evaluate_uncertainty([0.65, 0.25, 0.05, 0.05], self.policy)
        self.assertEqual(result["effect"], "REVIEW")
        self.assertIn("UNCERTAINTY_ENTROPY_REVIEW", result["reason_codes"])

    def test_high_entropy_holds(self):
        result = evaluate_uncertainty([0.25, 0.25, 0.25, 0.25], self.policy)
        self.assertEqual(result["effect"], "HOLD")
        self.assertIn("UNCERTAINTY_HIGH_ENTROPY", result["reason_codes"])

    def test_low_margin_holds(self):
        result = evaluate_uncertainty([0.50, 0.45, 0.03, 0.02], self.policy)
        self.assertEqual(result["effect"], "HOLD")
        self.assertIn("UNCERTAINTY_LOW_MARGIN", result["reason_codes"])

    def test_malformed_distribution_blocks(self):
        result = evaluate_uncertainty([0.5, 0.5], self.policy)
        self.assertEqual(result["effect"], "BLOCK")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_DISTRIBUTION_SHAPE_INVALID"])

    def test_label_order_change_blocks(self):
        result = evaluate_uncertainty(
            [0.97, 0.01, 0.01, 0.01], self.policy,
            labels=("S1", "S0", "S2", "S3"))
        self.assertEqual(result["effect"], "BLOCK")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_LABEL_ORDER_INVALID"])

    def test_non_iterable_labels_block(self):
        result = evaluate_uncertainty(
            [0.97, 0.01, 0.01, 0.01], self.policy, labels=None)
        self.assertEqual(result["effect"], "BLOCK")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_LABEL_ORDER_INVALID"])

    def test_missing_policy_blocks(self):
        result = evaluate_uncertainty([0.97, 0.01, 0.01, 0.01], None)
        self.assertEqual(result["effect"], "BLOCK")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_POLICY_NOT_OBJECT"])

    def test_policy_tamper_blocks(self):
        policy = copy.deepcopy(self.policy)
        policy["review"]["max_normalized_entropy"] = 0.99
        result = evaluate_uncertainty([0.97, 0.01, 0.01, 0.01], policy)
        self.assertEqual(result["effect"], "BLOCK")
        self.assertEqual(result["reason_codes"], ["UNCERTAINTY_POLICY_TAMPERED"])

    def test_same_distribution_is_deterministic(self):
        first = evaluate_uncertainty([0.97, 0.01, 0.01, 0.01], self.policy)
        second = evaluate_uncertainty([0.97, 0.01, 0.01, 0.01], self.policy)
        self.assertEqual(first, second)
        self.assertEqual(len(first["distribution_hash"]), 64)

    def test_semantic_verifier_detects_metric_tamper(self):
        probabilities = [0.97, 0.01, 0.01, 0.01]
        recorded = evaluate_uncertainty(probabilities, self.policy)
        clean = verify_uncertainty(probabilities, recorded, self.policy, labels=LABELS)
        self.assertTrue(clean["valid"])
        recorded["metrics"]["normalized_entropy"] = 0.99
        report = verify_uncertainty(probabilities, recorded, self.policy)
        self.assertFalse(report["valid"])
        self.assertIn(
            {"code": "UNCERTAINTY_DECISION_MISMATCH", "field": "metrics"},
            report["findings"],
        )


if __name__ == "__main__":
    unittest.main()
