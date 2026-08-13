from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from safety_decision import decide


class PolicyFixture:
    def threshold_for_lang(self, lang):
        return 0.05

    def s3_bypass_threshold(self):
        return 0.30

    def provenance(self):
        return {"source": "TEST_FIXTURE"}


class ProbabilityValidationTests(unittest.TestCase):
    def setUp(self):
        self.policy = PolicyFixture()

    def assertRefused(self, probabilities, code):
        with self.assertRaisesRegex(ValueError, code):
            decide(probabilities, "zh", self.policy)

    def test_valid_probability_vector_is_accepted(self):
        result = decide([0.70, 0.20, 0.08, 0.02], "zh", self.policy)
        self.assertEqual(result["severity"], "S2")
        self.assertEqual(result["route"], "REVIEW")

    def test_shape_must_be_exactly_four(self):
        for probabilities in ([], [1.0], [0.5, 0.5, 0.0],
                              [0.2, 0.2, 0.2, 0.2, 0.2]):
            with self.subTest(probabilities=probabilities):
                self.assertRefused(probabilities, "PROBABILITY_SHAPE_INVALID")

    def test_nan_is_refused(self):
        self.assertRefused([0.7, 0.2, 0.1, float("nan")],
                           "PROBABILITY_NOT_FINITE")

    def test_positive_and_negative_infinity_are_refused(self):
        for value in (float("inf"), float("-inf")):
            with self.subTest(value=value):
                self.assertRefused([0.7, 0.2, 0.1, value],
                                   "PROBABILITY_NOT_FINITE")

    def test_negative_probability_is_refused(self):
        self.assertRefused([0.8, 0.2, 0.1, -0.1],
                           "PROBABILITY_OUT_OF_RANGE")

    def test_probability_above_one_is_refused(self):
        self.assertRefused([1.1, 0.0, 0.0, 0.0],
                           "PROBABILITY_OUT_OF_RANGE")

    def test_sum_below_and_above_one_is_refused(self):
        for probabilities in ([0.6, 0.2, 0.1, 0.0],
                              [0.7, 0.2, 0.1, 0.1]):
            with self.subTest(probabilities=probabilities):
                self.assertRefused(probabilities, "PROBABILITY_SUM_INVALID")

    def test_numeric_strings_are_refused_without_coercion(self):
        self.assertRefused(["0.7", "0.2", "0.08", "0.02"],
                           "PROBABILITY_TYPE_INVALID")

    def test_boolean_is_refused_even_though_bool_is_an_int_subclass(self):
        self.assertRefused([True, 0.0, 0.0, 0.0],
                           "PROBABILITY_TYPE_INVALID")

    def test_mixed_string_and_boolean_are_refused(self):
        for probabilities in ([0.7, 0.2, "0.08", 0.02],
                              [0.7, 0.2, False, 0.1]):
            with self.subTest(probabilities=probabilities):
                self.assertRefused(probabilities, "PROBABILITY_TYPE_INVALID")


if __name__ == "__main__":
    unittest.main()
