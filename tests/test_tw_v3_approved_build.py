from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import fiduciary_rule_source as frs
import threshold_contract as tc
import threshold_source as ts
import tw_v3_pack_builder as builder


SOURCE = ROOT / "evidence" / "recovered_tw" / "tw-threshold-v1.schema1.json"
BASE = ROOT / "evidence" / "recovered_tw" / "tw-v2.json"
APPROVAL = ROOT / "evidence" / "TW_V3_POLICY_APPROVAL.json"


class TwV3ApprovedBuildTests(unittest.TestCase):
    def setUp(self):
        self.old_t = ts._RULES
        self.old_f = frs._RULES
        self.old_j = os.environ.get("RRCA_JURISDICTION")
        self.old_c = os.environ.get("RRCA_COMPOSITION_ID")

    def tearDown(self):
        ts._RULES = self.old_t
        frs._RULES = self.old_f
        if self.old_j is None:
            os.environ.pop("RRCA_JURISDICTION", None)
        else:
            os.environ["RRCA_JURISDICTION"] = self.old_j
        if self.old_c is None:
            os.environ.pop("RRCA_COMPOSITION_ID", None)
        else:
            os.environ["RRCA_COMPOSITION_ID"] = self.old_c

    def _build(self, out: Path) -> dict:
        return builder.build(
            source_path=SOURCE,
            approval_path=APPROVAL,
            base_composition_path=BASE,
            out_dir=out,
        )

    def test_real_recovered_bytes_plus_approval_build_tw_v3(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "regulation_rule"
            manifest = self._build(out)
            self.assertEqual(manifest["formal_status"], "CANDIDATE_NOT_RELEASED")
            self.assertTrue((out / "modules" / "tw-threshold-v3.json").exists())
            self.assertTrue((out / "modules" / "tw-fiduciary-l1-v1.json").exists())
            self.assertTrue((out / "compositions" / "tw-v3.json").exists())

    def test_threshold_values_and_approved_bounds_are_exact(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "regulation_rule"
            self._build(out)
            ts._RULES = out
            os.environ["RRCA_JURISDICTION"] = "TW"
            os.environ["RRCA_COMPOSITION_ID"] = "tw-v3"
            loaded = ts.load("TW")
            self.assertEqual(
                {k: t.value for k, t in loaded["thresholds"].items()},
                {"zh": 0.05, "en": 0.05, "mixed": 0.05},
            )
            for t in loaded["thresholds"].values():
                self.assertEqual(t.adjustability, "BOUNDED")
                self.assertEqual(t.authority, "MODEL_RISK")
                self.assertEqual(t.direction, "DOWN_IS_SAFE")
                self.assertEqual(t.bound, 0.05)
                self.assertFalse(t.ratchet)
            b = loaded["bypass"]["s3_probability"]
            self.assertEqual(b.value, 0.30)
            self.assertEqual(b.bound, 0.30)
            self.assertFalse(b.ratchet)

    def test_baseline_is_loosening_ceiling_but_tightening_is_reversible(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "regulation_rule"
            self._build(out)
            ts._RULES = out
            os.environ["RRCA_JURISDICTION"] = "TW"
            os.environ["RRCA_COMPOSITION_ID"] = "tw-v3"
            t = ts.load("TW")["thresholds"]["zh"]
            self.assertTrue(tc.propose_change(t, 0.04, by="MODEL_RISK")["accepted"])
            self.assertTrue(tc.propose_change(t, 0.05, by="MODEL_RISK")["accepted"])
            r = tc.propose_change(t, 0.051, by="MODEL_RISK")
            self.assertFalse(r["accepted"])
            self.assertEqual(r["code"], "CHANGE_EXCEEDS_BOUND")

    def test_fiduciary_module_matches_frozen_v25_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "regulation_rule"
            self._build(out)
            frs._RULES = out
            os.environ["RRCA_JURISDICTION"] = "TW"
            os.environ["RRCA_COMPOSITION_ID"] = "tw-v3"
            rules = frs.load("TW")["rules"]
            self.assertEqual(
                rules["over_indebtedness_DBR"]["bands"],
                [{"gte": 22, "severity": "F2"},
                 {"gte": 15, "severity": "F1"}],
            )
            self.assertEqual(
                rules["over_concentration"]["bands"],
                [{"gte": 1.0, "severity": "F3"},
                 {"gte": 0.7, "severity": "F2"},
                 {"gte": 0.5, "severity": "F1"}],
            )
            self.assertEqual(rules["vulnerable_customer_bump"]["age_gte"], 70)

    def test_tw_v3_inherits_non_threshold_tw_v2_refs_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "regulation_rule"
            self._build(out)
            base = json.loads(BASE.read_text(encoding="utf-8"))
            built = json.loads((out / "compositions" / "tw-v3.json").read_text(encoding="utf-8"))
            old = {
                m["module_type"]: (m["ref"], m["sha256"])
                for m in base["modules"] if m["module_type"] != "THRESHOLD"
            }
            new = {
                m["module_type"]: (m["ref"], m["sha256"])
                for m in built["modules"]
                if m["module_type"] not in ("THRESHOLD", "FIDUCIARY_L1")
            }
            self.assertEqual(new, old)
            types = [m["module_type"] for m in built["modules"]]
            self.assertEqual(types.count("THRESHOLD"), 1)
            self.assertEqual(types.count("FIDUCIARY_L1"), 1)

    def test_approval_is_candidate_only_not_bank_or_regulatory_approval(self):
        approval = json.loads(APPROVAL.read_text(encoding="utf-8"))
        self.assertEqual(approval["status"], "APPROVED")
        self.assertTrue(approval["boundary"]["candidate_build_only"])
        self.assertTrue(approval["boundary"]["not_bank_approval"])
        self.assertTrue(approval["boundary"]["not_regulatory_approval"])
        self.assertTrue(approval["boundary"]["fresh_split_acceptance_required_before_delivery"])


if __name__ == "__main__":
    unittest.main()
