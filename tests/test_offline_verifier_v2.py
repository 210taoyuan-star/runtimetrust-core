from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ed25519
from independent_verification import verify_receipts_offline_v2 as verifier


class OfflineVerifierV2Tests(unittest.TestCase):
    def setUp(self):
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.public_key = verifier.public_key_info_from_key(self.private_key.public_key())
        record = {"decision": "ALLOW", "customer": "測試"}
        seq = 0
        prev_hash = ""
        receipt_hash = verifier.record_hash(record, seq, prev_hash)
        signature = self.private_key.sign(receipt_hash.encode("ascii"))
        self.entry = {
            "spec": verifier.SPEC_VERSION,
            "seq": seq,
            "prev_hash": prev_hash,
            "record": record,
            "record_hash": receipt_hash,
            "signature": {
                "algorithm": "Ed25519",
                "key_id": self.public_key.key_id,
                "signed_over": "record_hash",
                "value": base64.b64encode(signature).decode("ascii"),
            },
        }
        self.anchor = {"record_hash": receipt_hash, "seq": seq}

    def test_v2_accepts_valid_real_signature_and_anchor(self):
        result = verifier.verify([self.entry], self.public_key, anchors=[self.anchor])
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["records"], 1)

    def test_v2_reports_record_tampering(self):
        tampered = dict(self.entry)
        tampered["record"] = dict(self.entry["record"], customer="已竄改")
        result = verifier.verify([tampered], self.public_key, anchors=[self.anchor])
        codes = {finding["code"] for finding in result["findings"]}
        self.assertIn("RECORD_HASH_MISMATCH", codes)

    def test_v2_refuses_signature_for_different_key(self):
        other_key = ed25519.Ed25519PrivateKey.generate()
        other_public = verifier.public_key_info_from_key(other_key.public_key())
        result = verifier.verify([self.entry], other_public, anchors=[self.anchor])
        codes = {finding["code"] for finding in result["findings"]}
        self.assertIn("KEY_ID_MISMATCH", codes)

    def test_v2_reports_missing_external_anchor(self):
        result = verifier.verify([self.entry], self.public_key, anchors=[])
        codes = {finding["code"] for finding in result["findings"]}
        self.assertIn("ANCHOR_MISSING", codes)

    def test_v2_contains_no_assert_based_security_checks(self):
        source = (ROOT / "independent_verification" / "verify_receipts_offline_v2.py").read_text()
        self.assertNotIn("assert ", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
