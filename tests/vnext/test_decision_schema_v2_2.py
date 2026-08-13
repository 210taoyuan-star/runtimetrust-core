from __future__ import annotations

import copy
import unittest

from bank_poc_vnext.authorization.engine import authorize
from bank_poc_vnext.decision_schema_v2_2 import build_decision_v2_2, verify_decision_v2_2
from bank_poc_vnext.model_assurance import assess_model_change
from bank_poc_vnext.uncertainty.evaluator import evaluate_uncertainty
from bank_poc_vnext.uncertainty.policy import load_policy
from vnext.common import SafetyPolicy, policy, request
from vnext.test_model_change_assurance import manifest
from vnext.test_uncertainty_layer import POLICY_PATH


def safety(route="ALLOW"):
    return {"route": route, "severity": {"ALLOW": "S0", "REVIEW": "S2", "BLOCK": "S3"}[route],
            "threshold_provenance": SafetyPolicy().provenance()}


class DecisionSchemaV22Tests(unittest.TestCase):
    def decision(self, probabilities=None):
        probabilities = probabilities or [0.97, 0.01, 0.01, 0.01]
        model = manifest()
        return build_decision_v2_2(
            "request-001",
            authorize(request(), policy()),
            assess_model_change(model, {"TEST_MODEL": model}),
            evaluate_uncertainty(probabilities, load_policy(POLICY_PATH)),
            safety(),
        )

    def test_clean_decision_is_deterministic(self):
        first, second = self.decision(), self.decision()
        self.assertEqual(first, second)
        self.assertTrue(verify_decision_v2_2(first)["valid"])

    def test_uncertainty_hold_is_final_hold(self):
        value = self.decision([0.25, 0.25, 0.25, 0.25])
        self.assertEqual(value["uncertainty"]["effect"], "HOLD")
        self.assertEqual(value["final"]["route"], "HOLD")

    def test_uncertainty_tamper_breaks_schema(self):
        value = self.decision()
        tampered = copy.deepcopy(value)
        tampered["uncertainty"]["effect"] = "BLOCK"
        self.assertFalse(verify_decision_v2_2(tampered)["valid"])

    def test_missing_safety_threshold_provenance_breaks_schema(self):
        value = self.decision()
        tampered = copy.deepcopy(value)
        del tampered["safety"]["threshold_provenance"]
        tampered["decision_id"] = "0" * 64
        result = verify_decision_v2_2(tampered)
        self.assertFalse(result["valid"])
        self.assertEqual(result["findings"][0]["code"],
                         "DECISION_V22_THRESHOLD_PROVENANCE_MISSING")


if __name__ == "__main__":
    unittest.main()
