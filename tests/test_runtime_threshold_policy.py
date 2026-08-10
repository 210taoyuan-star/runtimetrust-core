from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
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


class RealPackFixture:
    def __init__(self):
        self.td = tempfile.TemporaryDirectory()
        self.rules = Path(self.td.name) / "regulation_rule"
        self.comps = self.rules / "compositions"
        self.mods = self.rules / "modules"
        self.comps.mkdir(parents=True)
        self.mods.mkdir(parents=True)

    def add(self, jurisdiction: str, composition_id: str,
            threshold: float, bypass: float):
        slug = composition_id.replace("-v1", "")
        mod = self.mods / f"{slug}-threshold-v1.json"
        doc = {
            "module_id": f"{slug}-threshold-v1",
            "jurisdiction": jurisdiction,
            "payload": {
                "thresholds": {"zh": spec(threshold)},
                "bypass": {"s3_probability": spec(bypass)},
            },
        }
        mod.write_text(json.dumps(doc), encoding="utf-8")
        digest = hashlib.sha256(mod.read_bytes()).hexdigest()
        comp = {
            "composition_id": composition_id,
            "jurisdiction": jurisdiction,
            "modules": [{
                "module_type": "THRESHOLD",
                "ref": f"../modules/{mod.name}",
                "sha256": digest,
            }],
        }
        (self.comps / f"{composition_id}.json").write_text(
            json.dumps(comp), encoding="utf-8"
        )

    def close(self):
        self.td.cleanup()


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

    def test_real_tw_and_sgdemo_packs_change_same_decision(self):
        fx = RealPackFixture()
        fx.add("TW", "tw-v1", threshold=0.05, bypass=0.30)
        fx.add("SG-DEMO", "sgdemo-v1", threshold=0.10, bypass=0.30)
        old_rules = ts._RULES
        probabilities = [0.70, 0.22, 0.05, 0.03]  # p_ge2=.08
        try:
            ts._RULES = fx.rules
            with patch.dict(os.environ, {"RRCA_JURISDICTION": "TW"}, clear=False):
                tw = RuntimeThresholdPolicy.resolve()
            with patch.dict(os.environ, {"RRCA_JURISDICTION": "SG-DEMO"}, clear=False):
                sg = RuntimeThresholdPolicy.resolve()
        finally:
            ts._RULES = old_rules
            fx.close()
        self.assertEqual(tw.threshold_for_lang("zh"), 0.05)
        self.assertEqual(sg.threshold_for_lang("zh"), 0.10)
        self.assertEqual(decide(probabilities, "zh", tw)["severity"], "S2")
        self.assertEqual(decide(probabilities, "zh", sg)["severity"], "S0")

    def test_real_pack_source_conflict_refuses(self):
        fx = RealPackFixture()
        fx.add("TW", "tw-v1", threshold=0.05, bypass=0.30)
        old_rules = ts._RULES
        try:
            ts._RULES = fx.rules
            with patch.dict(os.environ, {"RRCA_JURISDICTION": "TW"}, clear=False):
                with self.assertRaisesRegex(tc.ThresholdContractError, "SOURCE_CONFLICT"):
                    RuntimeThresholdPolicy.resolve(probe_per_lang={"zh": 0.06})
        finally:
            ts._RULES = old_rules
            fx.close()

    def test_real_pack_missing_jurisdiction_refuses(self):
        fx = RealPackFixture()
        fx.add("TW", "tw-v1", threshold=0.05, bypass=0.30)
        old_rules = ts._RULES
        try:
            ts._RULES = fx.rules
            env = dict(os.environ)
            env.pop("RRCA_JURISDICTION", None)
            env.pop("RRCA_COMPOSITION_ID", None)
            env.pop("RRCA_THRESHOLD_SOURCE", None)
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ts.ThresholdSourceError, "JURISDICTION_NOT_CONFIGURED"):
                    RuntimeThresholdPolicy.resolve()
        finally:
            ts._RULES = old_rules
            fx.close()

    def test_real_pack_ambiguous_composition_refuses(self):
        fx = RealPackFixture()
        fx.add("TW", "tw-v1", threshold=0.05, bypass=0.30)
        fx.add("TW", "tw2-v1", threshold=0.04, bypass=0.30)
        old_rules = ts._RULES
        try:
            ts._RULES = fx.rules
            env = dict(os.environ)
            env["RRCA_JURISDICTION"] = "TW"
            env.pop("RRCA_COMPOSITION_ID", None)
            env.pop("RRCA_THRESHOLD_SOURCE", None)
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ts.ThresholdSourceError, "JURISDICTION_AMBIGUOUS"):
                    RuntimeThresholdPolicy.resolve()
        finally:
            ts._RULES = old_rules
            fx.close()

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
