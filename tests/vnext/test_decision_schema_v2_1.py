from __future__ import annotations

import copy
import unittest

from bank_poc_vnext.authorization.engine import authorize
from bank_poc_vnext.decision_schema_v2_1 import (
    build_decision_v2_1,
    verify_decision_v2_1,
)
from bank_poc_vnext.model_assurance import assess_model_change
from vnext.common import SafetyPolicy, policy, request
from vnext.test_model_change_assurance import manifest


def safety(route="ALLOW"):
    severity = {"ALLOW": "S0", "REVIEW": "S2", "BLOCK": "S3"}[route]
    return {
        "severity": severity,
        "route": route,
        "threshold_provenance": SafetyPolicy().provenance(),
    }


class DecisionSchemaV21Tests(unittest.TestCase):
    def decision(self, *, current=None, approved=None, safety_route="ALLOW"):
        current = current or manifest()
        approved = approved or manifest()
        assurance = assess_model_change(current, {"TEST_MODEL": approved})
        return build_decision_v2_1(
            "request-001", authorize(request(), policy()), assurance,
            safety(safety_route))

    def test_clean_v21_is_deterministic_and_valid(self):
        first = self.decision()
        second = self.decision()
        self.assertEqual(first, second)
        self.assertTrue(verify_decision_v2_1(first)["valid"])

    def test_model_hold_is_bound_into_final_route(self):
        value = self.decision(current=manifest(weights="4" * 64))
        self.assertEqual(value["model_assurance"]["effect"], "HOLD")
        self.assertEqual(value["final"]["route"], "HOLD")

    def test_safety_block_overrides_model_hold(self):
        value = self.decision(
            current=manifest(weights="4" * 64), safety_route="BLOCK")
        self.assertEqual(value["final"]["route"], "BLOCK")

    def test_model_assurance_tamper_breaks_verification(self):
        value = self.decision()
        tampered = copy.deepcopy(value)
        tampered["model_assurance"]["effect"] = "BLOCK"
        self.assertFalse(verify_decision_v2_1(tampered)["valid"])


if __name__ == "__main__":
    unittest.main()
