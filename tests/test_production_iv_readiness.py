from __future__ import annotations
import unittest

from independent_verification.production_iv_readiness import evaluate

D = "a" * 64

def good():
    return {
        "kms": {
            "phase": "REAL_BANK_ENDPOINT",
            "hsm_backed": True,
            "exact_runtime_hash_signed": True,
            "signature_verified": True,
            "private_key_exported": False,
            "evidence_sha256": D,
        },
        "witness": {
            "phase": "REAL_EXTERNAL_ENDPOINT",
            "external": True,
            "proof_verified": True,
            "max_unanchored_records_allowed": 0,
            "max_unanchored_records_observed": 0,
            "evidence_sha256": D,
        },
        "delivery": {
            "rebuilt": True,
            "delivery_sha256": D,
            "lc04_rerun_pass": True,
            "lc04_evidence_sha256": D,
        },
    }

def codes(r):
    return {x["code"] for x in r["blockers"]}

class ProductionIVReadinessTests(unittest.TestCase):
    def test_01_empty_not_ready(self):
        r=evaluate({})
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("BANK_KMS_NOT_EXERCISED",codes(r))
        self.assertIn("REAL_WITNESS_NOT_EXERCISED",codes(r))
        self.assertIn("DELIVERY_NOT_REBUILT",codes(r))

    def test_02_phase_a_mocks_not_ready(self):
        m=good();m["kms"]["phase"]="MOCK_PHASE_A";m["kms"]["hsm_backed"]=False
        m["witness"]["phase"]="MOCK_PHASE_A";m["witness"]["external"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("BANK_KMS_NOT_EXERCISED",codes(r))
        self.assertIn("KMS_NOT_HSM_BACKED",codes(r))
        self.assertIn("REAL_WITNESS_NOT_EXERCISED",codes(r))
        self.assertIn("WITNESS_NOT_EXTERNAL",codes(r))

    def test_03_real_kms_only_still_blocks_witness(self):
        m=good();m["witness"]["phase"]="MOCK_PHASE_A";m["witness"]["external"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertNotIn("BANK_KMS_NOT_EXERCISED",codes(r))
        self.assertIn("REAL_WITNESS_NOT_EXERCISED",codes(r))

    def test_04_real_witness_only_still_blocks_kms(self):
        m=good();m["kms"]["phase"]="MOCK_PHASE_A";m["kms"]["hsm_backed"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("BANK_KMS_NOT_EXERCISED",codes(r))
        self.assertNotIn("REAL_WITNESS_NOT_EXERCISED",codes(r))

    def test_05_external_deps_complete_but_delivery_missing(self):
        m=good();m["delivery"]["rebuilt"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("DELIVERY_NOT_REBUILT",codes(r))

    def test_06_complete_manifest_ready(self):
        r=evaluate(good())
        self.assertTrue(r["production_iv_ready"])
        self.assertEqual(r["status"],"PRODUCTION_IV_READY")
        self.assertEqual(r["blockers"],[])

    def test_07_private_key_export_is_absolute_blocker(self):
        m=good();m["kms"]["private_key_exported"]=True
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("KMS_PRIVATE_KEY_EXPORT_DETECTED",codes(r))

    def test_08_witness_window_exceeded_blocks(self):
        m=good();m["witness"]["max_unanchored_records_allowed"]=0
        m["witness"]["max_unanchored_records_observed"]=1
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("WITNESS_WINDOW_EXCEEDED",codes(r))

    def test_09_invalid_evidence_digest_blocks(self):
        m=good();m["kms"]["evidence_sha256"]="sha256:bad"
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("KMS_EVIDENCE_DIGEST_INVALID",codes(r))

    def test_10_lc04_must_be_rerun_on_final_delivery(self):
        m=good();m["delivery"]["lc04_rerun_pass"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("LC04_NOT_RERUN",codes(r))

    def test_11_witness_policy_fields_must_be_typed(self):
        m=good();m["witness"]["max_unanchored_records_allowed"]=None
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("WITNESS_WINDOW_POLICY_MISSING",codes(r))

    def test_12_signature_verification_is_required(self):
        m=good();m["kms"]["signature_verified"]=False
        r=evaluate(m)
        self.assertFalse(r["production_iv_ready"])
        self.assertIn("KMS_SIGNATURE_NOT_VERIFIED",codes(r))

if __name__=="__main__":
    unittest.main()
