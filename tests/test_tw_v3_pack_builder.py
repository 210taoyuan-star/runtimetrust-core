from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT))
import tw_v3_pack_builder as b

SOURCE = ROOT / "evidence/recovered_tw/tw-threshold-v1.schema1.json"
BASE = ROOT / "evidence/recovered_tw/tw-v2.json"

class TwV3BuilderTests(unittest.TestCase):
    def approval(self, td: Path, **overrides):
        doc = {
            "spec": b.APPROVAL_SPEC,
            "source_artifact_sha256": b.EXPECTED_SOURCE_SHA256,
            "status": "APPROVED",
            "approved_by": "TEST_ONLY",
            "approved_at": "2099-01-01T00:00:00Z",
            "safety_threshold": {"bound": 0.20, "ratchet": False},
            "s3_bypass": {"bound": 0.50, "ratchet": True},
        }
        for k,v in overrides.items():
            doc[k] = v
        p = td/"approval.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        return p

    def test_recovered_source_identity_is_exact(self):
        self.assertEqual(b.sha256(SOURCE), b.EXPECTED_SOURCE_SHA256)
        self.assertEqual(b.sha256(BASE), b.EXPECTED_BASE_TW_V2_SHA256)

    def test_proposed_status_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            p=self.approval(td, status="PROPOSED")
            with self.assertRaisesRegex(b.TwV3BuildError, "APPROVAL_NOT_APPROVED"):
                b.load_approval(p, b.EXPECTED_SOURCE_SHA256)

    def test_missing_signoff_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            p=self.approval(td, approved_by="")
            with self.assertRaisesRegex(b.TwV3BuildError, "APPROVAL_SIGNOFF_MISSING"):
                b.load_approval(p, b.EXPECTED_SOURCE_SHA256)

    def test_missing_policy_field_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            p=self.approval(td, safety_threshold={"bound":0.2})
            with self.assertRaisesRegex(b.TwV3BuildError, "APPROVAL_FIELD_MISSING"):
                b.load_approval(p, b.EXPECTED_SOURCE_SHA256)

    def test_bound_on_safe_side_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            p=self.approval(td, safety_threshold={"bound":0.04,"ratchet":False})
            src=b.load_historical_source(SOURCE)
            a=b.load_approval(p,src["sha256"])
            with self.assertRaisesRegex(b.TwV3BuildError, "BOUND_INVALID"):
                b.build_threshold_module(src,a)

    def test_wrong_base_composition_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            bad=td/"tw-v2.json"
            bad.write_text(BASE.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            with self.assertRaisesRegex(b.TwV3BuildError, "BASE_COMPOSITION_HASH_MISMATCH"):
                b.load_base_composition(bad)

    def test_full_build_is_traceable_and_unified(self):
        with tempfile.TemporaryDirectory() as d:
            td=Path(d)
            approval=self.approval(td)
            out=td/"pack"
            m=b.build(source_path=SOURCE,approval_path=approval,
                      base_composition_path=BASE,out_dir=out)
            t=json.loads((out/"modules/tw-threshold-v3.json").read_text())
            f=json.loads((out/"modules/tw-fiduciary-l1-v1.json").read_text())
            c=json.loads((out/"compositions/tw-v3.json").read_text())
            self.assertEqual(t["payload"]["thresholds"]["zh"]["value"],0.05)
            self.assertEqual(t["payload"]["thresholds"]["zh"]["bound"],0.20)
            self.assertEqual(t["payload"]["bypass"]["s3_probability"]["value"],0.30)
            self.assertEqual(t["payload"]["bypass"]["s3_probability"]["ratchet"],True)
            self.assertEqual(f["payload"]["rules"]["over_indebtedness_DBR"]["bands"][0]["gte"],22)
            kinds=[x["module_type"] for x in c["modules"]]
            self.assertEqual(kinds.count("THRESHOLD"),1)
            self.assertEqual(kinds.count("FIDUCIARY_L1"),1)
            self.assertEqual(c["migration_provenance"]["historical_threshold_sha256"],
                             b.EXPECTED_SOURCE_SHA256)
            self.assertEqual(c["migration_provenance"]["base_composition_sha256"],
                             b.EXPECTED_BASE_TW_V2_SHA256)
            self.assertEqual(m["formal_status"],"CANDIDATE_NOT_RELEASED")

if __name__ == "__main__":
    unittest.main()
