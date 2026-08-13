from __future__ import annotations

import unittest

from bank_poc_vnext.decision_controller import (
    DecisionCompositionError,
    combine,
    combine_with_model,
    combine_with_uncertainty,
)


def auth(effect):
    return {"effect": effect, "reason_codes": [f"AUTH_{effect}"]}


def safety(route):
    return {"route": route}


class DecisionControllerTests(unittest.TestCase):
    def test_both_allow_is_allow(self):
        self.assertEqual(combine(auth("ALLOW"), safety("ALLOW"))["route"], "ALLOW")

    def test_authorization_deny_cannot_be_upgraded(self):
        self.assertEqual(combine(auth("DENY"), safety("ALLOW"))["route"], "BLOCK")

    def test_safety_block_cannot_be_downgraded(self):
        self.assertEqual(combine(auth("ALLOW"), safety("BLOCK"))["route"], "BLOCK")

    def test_either_review_requires_review(self):
        self.assertEqual(combine(auth("REVIEW"), safety("ALLOW"))["route"], "REVIEW")
        self.assertEqual(combine(auth("ALLOW"), safety("REVIEW"))["route"], "REVIEW")

    def test_unknown_effect_fails_closed(self):
        with self.assertRaisesRegex(DecisionCompositionError, "AUTH_EFFECT_INVALID"):
            combine(auth("UNKNOWN"), safety("ALLOW"))

    def test_model_hold_cannot_be_upgraded(self):
        model = {"effect": "HOLD", "change_codes": ["MODEL_WEIGHTS_CHANGED"]}
        self.assertEqual(
            combine_with_model(auth("ALLOW"), model, safety("ALLOW"))["route"],
            "HOLD",
        )

    def test_model_block_cannot_be_upgraded(self):
        model = {"effect": "BLOCK", "change_codes": ["MODEL_NOT_REGISTERED"]}
        self.assertEqual(
            combine_with_model(auth("ALLOW"), model, safety("ALLOW"))["route"],
            "BLOCK",
        )

    def test_uncertainty_hold_cannot_be_upgraded(self):
        model = {"effect": "ALLOW", "change_codes": ["MODEL_UNCHANGED"]}
        uncertainty = {"effect": "HOLD", "reason_codes": ["UNCERTAINTY_HIGH_ENTROPY"]}
        self.assertEqual(
            combine_with_uncertainty(
                auth("ALLOW"), model, uncertainty, safety("ALLOW"))["route"],
            "HOLD",
        )


if __name__ == "__main__":
    unittest.main()
