from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import threshold_contract as tc
import threshold_source as ts
from runtime_threshold_policy import RuntimeThresholdPolicy, RuntimeThresholdPolicyError
from safety_decision import decide


def spec(value: float):
    return {
        "value": value,
        "adjustability": "ONE_WAY",
        "authority": "MODEL_RISK",
        "direction": "DOWN_IS_SAFE",
        "bound": 0.50,
        "ratchet": False,
    }


def loaded(threshold: float, bypass: float, jurisdiction="TW"):
    return {
        "spec": ts.SPEC,
        "jurisdiction": jurisdiction,
        "composition_id": f"{jurisdiction.lower()}-v1",
        "module_id": f"{jurisdiction.lower()}-threshold-v1",
        "module_sha256": "a" * 64,
        "thresholds": {"zh": tc.parse("threshold.zh", spec(threshold))},
        "bypass": {
            "s3_probability": tc.parse("bypass.s3_probability", spec(bypass))
        },
    }


class RuntimeThresholdPolicyTests(unittest.TestCase):
    def test_probe_meta_absent_still_loads_pack(self):
        pack = loaded(0.05, 0.30)
        with patch.object(ts, "escape_hatch_active", return_value=False), \
             patch.object(ts, "load", return_value=pack) as load_mock, \
             patch.object(ts, "cross_check", return_value=[]) as check_mock, \
             patch.object(ts, "provenance", return_value={"source": "JURISDICTION_PACK"}):
            policy = RuntimeThresholdPolicy.resolve(probe_single=None, probe_per_lang=None)
        load_mock.assert_called_once_with()
        check_mock.assert_called_once_with(pack, None)
        self.assertEqual(policy.threshold_for_lang("zh"), 0.05)
        self.assertEqual(policy.provenance()["source"], "JURISDICTION_PACK")

    def test_same_probabilities_change_decision_when_pack_threshold_changes(self):
        probabilities = [0.70, 0.22, 0.05, 0.03]  # p_ge2 = 0.08; p_s3 below bypass
        with patch.object(ts, "escape_hatch_active", return_value=False), \
             patch.object(ts, "cross_check", return_value=[]), \
             patch.object(ts, "provenance", return_value={"source": "JURISDICTION_PACK"}):
            with patch.object(ts, "load", return_value=loaded(0.05, 0.30, "TW")):
                tw = RuntimeThresholdPolicy.resolve()
            with patch.object(ts, "load", return_value=loaded(0.10, 0.30, "SG-DEMO")):
                sg = RuntimeThresholdPolicy.resolve()
        self.assertEqual(decide(probabilities, "zh", tw)["severity"], "S2")
        self.assertEqual(decide(probabilities, "zh", sg)["severity"], "S0")

    def test_pack_owned_s3_bypass_changes_decision(self):
        probabilities = [0.72, 0.18, 0.02, 0.08]  # p_ge2=.10; p_s3=.08
        with patch.object(ts, "escape_hatch_active", return_value=False), \
             patch.object(ts, "cross_check", return_value=[]), \
             patch.object(ts, "provenance", return_value={"source": "JURISDICTION_PACK"}):
            with patch.object(ts, "load", return_value=loaded(0.20, 0.05)):
                strict_bypass = RuntimeThresholdPolicy.resolve()
            with patch.object(ts, "load", return_value=loaded(0.20, 0.15)):
                loose_bypass = RuntimeThresholdPolicy.resolve()
        self.assertEqual(decide(probabilities, "zh", strict_bypass)["severity"], "S2")
        self.assertEqual(decide(probabilities, "zh", loose_bypass)["severity"], "S0")

    def test_missing_pack_bypass_refuses_python_literal_fallback(self):
        pack = loaded(0.05, 0.30)
        pack["bypass"] = {}
        with patch.object(ts, "escape_hatch_active", return_value=False), \
             patch.object(ts, "load", return_value=pack), \
             patch.object(ts, "cross_check", return_value=[]), \
             patch.object(ts, "provenance", return_value={"source": "JURISDICTION_PACK"}):
            policy = RuntimeThresholdPolicy.resolve()
        with self.assertRaisesRegex(RuntimeThresholdPolicyError, "S3_BYPASS_THRESHOLD_MISSING"):
            decide([0.8, 0.1, 0.05, 0.05], "zh", policy)

    def test_escape_hatch_without_probe_meta_fails_closed(self):
        with patch.object(ts, "escape_hatch_active", return_value=True):
            with self.assertRaisesRegex(RuntimeThresholdPolicyError, "ESCAPE_HATCH_META_MISSING"):
                RuntimeThresholdPolicy.resolve()

    def test_escape_hatch_is_explicit_when_probe_meta_exists(self):
        with patch.object(ts, "escape_hatch_active", return_value=True), \
             patch.object(ts, "provenance", return_value={
                 "source": "PROBE_META_ONLY", "code": "ESCAPE_HATCH_ACTIVE"
             }):
            policy = RuntimeThresholdPolicy.resolve(
                probe_per_lang={"zh": {"value": 0.07}}
            )
        self.assertEqual(policy.threshold_for_lang("zh"), 0.07)
        self.assertEqual(policy.provenance()["code"], "ESCAPE_HATCH_ACTIVE")


if __name__ == "__main__":
    unittest.main()
