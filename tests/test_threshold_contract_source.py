from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import threshold_contract as tc
import threshold_source as ts


def typed(value=0.05, *, authority="MODEL_RISK", ratchet=False):
    return {
        "value": value,
        "adjustability": "BOUNDED",
        "authority": authority,
        "direction": "DOWN_IS_SAFE",
        "bound": 0.20,
        "ratchet": ratchet,
    }


class ThresholdContractTests(unittest.TestCase):
    def test_old_one_way_name_is_not_silently_aliased(self):
        old = typed()
        old["adjustability"] = "ONE_WAY"
        with self.assertRaisesRegex(tc.ThresholdContractError, "ADJUSTABILITY_UNKNOWN"):
            tc.parse("threshold.zh", old)

    def test_authority_is_enforced_not_just_recorded(self):
        t = tc.parse("threshold.zh", typed())
        r = tc.propose_change(t, 0.04, by="INTERN")
        self.assertFalse(r["accepted"])
        self.assertEqual(r["code"], "CHANGE_AUTHORITY_MISMATCH")

    def test_bounded_can_move_both_directions_inside_envelope(self):
        t = tc.parse("threshold.zh", typed())
        self.assertTrue(tc.propose_change(t, 0.04, by="MODEL_RISK")["accepted"])
        self.assertTrue(tc.propose_change(t, 0.10, by="MODEL_RISK")["accepted"])

    def test_bound_is_independently_reachable(self):
        t = tc.parse("threshold.zh", typed())
        r = tc.propose_change(t, 0.21, by="MODEL_RISK")
        self.assertFalse(r["accepted"])
        self.assertEqual(r["code"], "CHANGE_EXCEEDS_BOUND")

    def test_ratchet_allows_tightening(self):
        t = tc.parse("threshold.zh", typed(ratchet=True))
        self.assertTrue(tc.propose_change(t, 0.04, by="MODEL_RISK")["accepted"])

    def test_ratchet_refuses_loosening_inside_bound(self):
        t = tc.parse("threshold.zh", typed(ratchet=True))
        r = tc.propose_change(t, 0.10, by="MODEL_RISK")
        self.assertFalse(r["accepted"])
        self.assertEqual(r["code"], "RATCHET_LOOSENING_REFUSED")

    def test_ratchet_still_obeys_hard_bound(self):
        t = tc.parse("threshold.zh", typed(ratchet=True))
        r = tc.propose_change(t, 0.21, by="MODEL_RISK")
        self.assertFalse(r["accepted"])
        self.assertEqual(r["code"], "CHANGE_EXCEEDS_BOUND")


class ThresholdSourceTests(unittest.TestCase):
    def _fixture(self, *, include_sha=True, wrong_sha=False):
        td = tempfile.TemporaryDirectory()
        rules = Path(td.name) / "regulation_rule"
        comps = rules / "compositions"
        mods = rules / "modules"
        comps.mkdir(parents=True)
        mods.mkdir(parents=True)

        mod = mods / "tw-threshold-v1.json"
        mod_doc = {
            "module_id": "tw-threshold-v1",
            "jurisdiction": "TW",
            "payload": {"thresholds": {"zh": typed()}, "bypass": {}},
        }
        mod.write_text(json.dumps(mod_doc), encoding="utf-8")
        digest = hashlib.sha256(mod.read_bytes()).hexdigest()

        ref = {"module_type": "THRESHOLD", "ref": "../modules/tw-threshold-v1.json"}
        if include_sha:
            ref["sha256"] = ("0" * 64) if wrong_sha else digest
        comp = {"composition_id": "tw-v1", "jurisdiction": "TW", "modules": [ref]}
        (comps / "tw-v1.json").write_text(json.dumps(comp), encoding="utf-8")
        return td, rules

    def test_missing_hash_fails_closed(self):
        td, rules = self._fixture(include_sha=False)
        old = ts._RULES
        try:
            ts._RULES = rules
            with self.assertRaisesRegex(ts.ThresholdSourceError, "MODULE_HASH_MISSING"):
                ts.load("TW")
        finally:
            ts._RULES = old
            td.cleanup()

    def test_hash_mismatch_is_reachable(self):
        td, rules = self._fixture(wrong_sha=True)
        old = ts._RULES
        try:
            ts._RULES = rules
            with self.assertRaisesRegex(ts.ThresholdSourceError, "MODULE_HASH_MISMATCH"):
                ts.load("TW")
        finally:
            ts._RULES = old
            td.cleanup()

    def test_meta_absence_does_not_block_pack_resolution(self):
        td, rules = self._fixture()
        old = ts._RULES
        try:
            ts._RULES = rules
            loaded = ts.load("TW")
            self.assertEqual(ts.cross_check(loaded, None), [])
            self.assertEqual(loaded["thresholds"]["zh"].value, 0.05)
        finally:
            ts._RULES = old
            td.cleanup()


if __name__ == "__main__":
    unittest.main()
