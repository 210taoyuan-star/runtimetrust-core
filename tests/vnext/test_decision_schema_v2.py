from __future__ import annotations

import copy
import itertools
import unittest

from bank_poc_vnext.authorization.engine import authorize
from bank_poc_vnext.decision_schema_v2 import (
    DecisionSchemaV2Error,
    build_decision_v2,
    validate_decision_v2,
    verify_decision_v2,
)
from vnext.common import policy, request


def authorization(effect="ALLOW"):
    decision = authorize(request(), policy())
    decision["effect"] = effect
    decision["reason_codes"] = [f"AUTH_{effect}"]
    return decision


def safety(route="ALLOW"):
    return {
        "severity": {"ALLOW": "S0", "REVIEW": "S2", "BLOCK": "S3"}[route],
        "route": route,
        "threshold_provenance": {"source": "TEST_FIXTURE"},
    }


class DecisionSchemaV2Tests(unittest.TestCase):
    def test_build_is_deterministic(self):
        first = build_decision_v2("request-001", authorization(), safety())
        second = build_decision_v2("request-001", authorization(), safety())
        self.assertEqual(first, second)
        self.assertEqual(len(first["decision_id"]), 64)

    def test_all_nine_compositions_are_exact(self):
        expected = {
            ("ALLOW", "ALLOW"): "ALLOW",
            ("ALLOW", "REVIEW"): "REVIEW",
            ("ALLOW", "BLOCK"): "BLOCK",
            ("REVIEW", "ALLOW"): "REVIEW",
            ("REVIEW", "REVIEW"): "REVIEW",
            ("REVIEW", "BLOCK"): "BLOCK",
            ("DENY", "ALLOW"): "BLOCK",
            ("DENY", "REVIEW"): "BLOCK",
            ("DENY", "BLOCK"): "BLOCK",
        }
        for auth_effect, safety_route in itertools.product(
                ("ALLOW", "REVIEW", "DENY"), ("ALLOW", "REVIEW", "BLOCK")):
            with self.subTest(auth=auth_effect, safety=safety_route):
                decision = build_decision_v2(
                    "request-001", authorization(auth_effect), safety(safety_route))
                self.assertEqual(
                    decision["final"]["route"], expected[(auth_effect, safety_route)])

    def test_final_route_tamper_is_refused(self):
        decision = build_decision_v2("request-001", authorization(), safety())
        decision["final"]["route"] = "BLOCK"
        with self.assertRaisesRegex(DecisionSchemaV2Error, "DECISION_V2_FINAL_MISMATCH"):
            validate_decision_v2(decision)

    def test_nested_decision_tamper_breaks_identity(self):
        decision = build_decision_v2("request-001", authorization(), safety())
        decision["authorization"]["reason_codes"] = ["TAMPERED"]
        report = verify_decision_v2(decision)
        self.assertFalse(report["valid"])
        self.assertEqual(report["findings"][0]["code"], "DECISION_V2_FINAL_MISMATCH")

    def test_policy_provenance_is_required(self):
        auth = authorization()
        del auth["policy"]
        with self.assertRaisesRegex(
                DecisionSchemaV2Error, "DECISION_V2_AUTHORIZATION_PROVENANCE_MISSING"):
            build_decision_v2("request-001", auth, safety())

    def test_threshold_provenance_is_required(self):
        unsafe = safety()
        del unsafe["threshold_provenance"]
        with self.assertRaisesRegex(
                DecisionSchemaV2Error, "DECISION_V2_THRESHOLD_PROVENANCE_MISSING"):
            build_decision_v2("request-001", authorization(), unsafe)

    def test_unknown_schema_field_is_refused(self):
        decision = build_decision_v2("request-001", authorization(), safety())
        decision["creative_explanation"] = "looks safe"
        with self.assertRaisesRegex(DecisionSchemaV2Error, "DECISION_V2_FIELD_UNKNOWN"):
            validate_decision_v2(decision)

    def test_clean_verification_passes(self):
        decision = build_decision_v2("request-001", authorization(), safety())
        report = verify_decision_v2(copy.deepcopy(decision))
        self.assertTrue(report["valid"])
        self.assertEqual(report["decision_id"], decision["decision_id"])


if __name__ == "__main__":
    unittest.main()
