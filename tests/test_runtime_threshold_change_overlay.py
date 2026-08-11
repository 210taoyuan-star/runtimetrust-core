from __future__ import annotations

import copy
import os
import unittest
from unittest.mock import patch

import threshold_contract as tc
import threshold_change_evidence as ce
from runtime_threshold_policy import RuntimeThresholdPolicy, RuntimeThresholdPolicyError


class RuntimeThresholdChangeOverlayTests(unittest.TestCase):
    def setUp(self):
        self.old_mode = os.environ.get("RRCA_THRESHOLD_CHANGE_MODE")
        self.threshold = tc.parse("threshold.zh", {
            "value": 0.05,
            "adjustability": "BOUNDED",
            "authority": "MODEL_RISK",
            "direction": "DOWN_IS_SAFE",
            "bound": 0.20,
            "ratchet": False,
        })
        self.bypass = tc.parse("bypass.s3_probability", {
            "value": 0.30,
            "adjustability": "BOUNDED",
            "authority": "MODEL_RISK",
            "direction": "DOWN_IS_SAFE",
            "bound": 0.50,
            "ratchet": False,
        })
        self.provenance = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-threshold-v3",
            "module_sha256": "0123456789abcdef",
        }

    def tearDown(self):
        if self.old_mode is None:
            os.environ.pop("RRCA_THRESHOLD_CHANGE_MODE", None)
        else:
            os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = self.old_mode

    def loaded(self):
        return {
            "thresholds": {"zh": self.threshold},
            "bypass": {"s3_probability": self.bypass},
        }

    def envelope(self, *, record, seq, prev_hash, record_hash):
        return {
            "seq": seq,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
            "record": record,
        }

    def test_disabled_mode_uses_pack_baseline_and_needs_no_replay(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "disabled"
        with patch("runtime_threshold_policy.ts.escape_hatch_active", return_value=False), \
             patch("runtime_threshold_policy.ts.load", return_value=self.loaded()), \
             patch("runtime_threshold_policy.ts.cross_check", return_value=[]), \
             patch("runtime_threshold_policy.ts.provenance", return_value=copy.deepcopy(self.provenance)):
            p = RuntimeThresholdPolicy.resolve()
        self.assertEqual(p.threshold_for_lang("zh"), 0.05)
        self.assertEqual(p.s3_bypass_threshold(), 0.30)
        self.assertNotIn("change_overlay", p.provenance())

    def test_enabled_mode_without_persisted_chain_refuses(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "receipt_overlay"
        with patch("runtime_threshold_policy.ts.escape_hatch_active", return_value=False), \
             patch("runtime_threshold_policy.ts.load", return_value=self.loaded()), \
             patch("runtime_threshold_policy.ts.cross_check", return_value=[]), \
             patch("runtime_threshold_policy.ts.provenance", return_value=copy.deepcopy(self.provenance)):
            with self.assertRaisesRegex(RuntimeThresholdPolicyError, "CHANGE_REPLAY_REQUIRED"):
                RuntimeThresholdPolicy.resolve()

    def test_enabled_mode_requires_verifier(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "receipt_overlay"
        with patch("runtime_threshold_policy.ts.escape_hatch_active", return_value=False), \
             patch("runtime_threshold_policy.ts.load", return_value=self.loaded()), \
             patch("runtime_threshold_policy.ts.cross_check", return_value=[]), \
             patch("runtime_threshold_policy.ts.provenance", return_value=copy.deepcopy(self.provenance)):
            with self.assertRaisesRegex(RuntimeThresholdPolicyError, "CHANGE_REPLAY_REFUSED.*VERIFIER_REQUIRED"):
                RuntimeThresholdPolicy.resolve(change_envelopes=[], verify_change_chain=None)

    def test_verified_receipts_change_runtime_and_provenance_commits_overlay_head(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "receipt_overlay"
        e1, _ = ce.build_review_event(
            change_id="t-1", threshold=self.threshold, proposed=0.10,
            by="MODEL_RISK", threshold_provenance=self.provenance)
        t10 = tc.parse("threshold.zh", {
            "value": 0.10, "adjustability": "BOUNDED", "authority": "MODEL_RISK",
            "direction": "DOWN_IS_SAFE", "bound": 0.20, "ratchet": False})
        e2, _ = ce.build_review_event(
            change_id="b-1", threshold=self.bypass, proposed=0.25,
            by="MODEL_RISK", threshold_provenance=self.provenance)
        envelopes = [
            self.envelope(record=e1, seq=0, prev_hash="", record_hash="head-1"),
            self.envelope(record=e2, seq=1, prev_hash="head-1", record_hash="head-2"),
        ]
        with patch("runtime_threshold_policy.ts.escape_hatch_active", return_value=False), \
             patch("runtime_threshold_policy.ts.load", return_value=self.loaded()), \
             patch("runtime_threshold_policy.ts.cross_check", return_value=[]), \
             patch("runtime_threshold_policy.ts.provenance", return_value=copy.deepcopy(self.provenance)):
            p = RuntimeThresholdPolicy.resolve(
                change_envelopes=envelopes,
                verify_change_chain=lambda _chain: {"ok": True})
        self.assertEqual(p.threshold_for_lang("zh"), 0.10)
        self.assertEqual(p.s3_bypass_threshold(), 0.25)
        overlay = p.provenance()["change_overlay"]
        self.assertEqual(overlay["receipt_chain_head"], "head-2")
        self.assertEqual(overlay["verified_envelope_count"], 2)
        self.assertEqual(overlay["effective_values"]["threshold.zh"], 0.10)
        self.assertEqual(overlay["effective_values"]["bypass.s3_probability"], 0.25)

    def test_overlay_is_refused_on_probe_meta_escape_hatch(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "receipt_overlay"
        with patch("runtime_threshold_policy.ts.escape_hatch_active", return_value=True):
            with self.assertRaisesRegex(RuntimeThresholdPolicyError, "CHANGE_OVERLAY_REQUIRES_PACK"):
                RuntimeThresholdPolicy.resolve(probe_single=0.05,
                                               change_envelopes=[],
                                               verify_change_chain=lambda _: {"ok": True})

    def test_unknown_change_mode_refuses(self):
        os.environ["RRCA_THRESHOLD_CHANGE_MODE"] = "magic"
        with self.assertRaisesRegex(RuntimeThresholdPolicyError, "THRESHOLD_CHANGE_MODE_UNKNOWN"):
            RuntimeThresholdPolicy.resolve()


if __name__ == "__main__":
    unittest.main()
