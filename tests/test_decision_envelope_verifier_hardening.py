from __future__ import annotations

import base64
import copy
import hashlib
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from independent_verification import verify_receipts_offline as V

ROOT = Path(__file__).resolve().parents[1]
# Candidate verifier hash after replacing optimization-sensitive asserts.
EXPECTED_VERIFIER_SHA256 = "f0da3514f535360851b2050086ff2bf5646da7c5ec3b14688d993b49d8e0ae3d"


def make_chain(priv, n=3):
    pub = V.public_key_info_from_key(priv.public_key())
    out = []
    prev = ""
    for seq in range(n):
        record = {
            "record_id": f"P256-{seq}",
            "decision": ("ALLOW", "REVIEW", "BLOCK")[seq % 3],
            "severity": ("S0", "S2", "S3")[seq % 3],
        }
        rh = V.record_hash(record, seq, prev)
        sig = priv.sign(rh.encode("ascii"), ec.ECDSA(hashes.SHA256()))
        out.append({
            "spec": V.SPEC_VERSION,
            "seq": seq,
            "prev_hash": prev,
            "record": record,
            "record_hash": rh,
            "signature": {
                "algorithm": "ECDSA-P256-SHA256",
                "key_id": pub.key_id,
                "signed_over": "record_hash",
                "value": base64.b64encode(sig).decode("ascii"),
            },
        })
        prev = rh
    return out, pub


class DecisionEnvelopeVerifierHardening(unittest.TestCase):
    def setUp(self):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        self.chain, self.pub = make_chain(self.priv)
        self.anchor = [{
            "seq": self.chain[-1]["seq"],
            "record_hash": self.chain[-1]["record_hash"],
        }]

    def codes(self, chain, anchors=None, pub=None):
        return [f["code"] for f in V.verify(
            chain, pub or self.pub, self.anchor if anchors is None else anchors
        )["findings"]]

    def test_source_identity_pinned(self):
        p = ROOT / "independent_verification" / "verify_receipts_offline.py"
        self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),
                         EXPECTED_VERIFIER_SHA256)

    def test_p256_clean_chain_with_complete_anchor_has_no_findings(self):
        self.assertEqual(self.codes(self.chain), [])

    def test_spec_unknown_is_exercised(self):
        c = copy.deepcopy(self.chain)
        c[0]["spec"] = "runtimetrust-receipt-v999"
        self.assertIn("SPEC_UNKNOWN", self.codes(c))

    def test_signed_over_unsupported_is_direct(self):
        c = copy.deepcopy(self.chain)
        c[1]["signature"]["signed_over"] = "record"
        codes = self.codes(c)
        self.assertIn("SIGNED_OVER_UNSUPPORTED", codes)
        self.assertNotIn("SIGNATURE_INVALID", codes)

    def test_unknown_algorithm_never_falls_back(self):
        c = copy.deepcopy(self.chain)
        c[0]["signature"]["algorithm"] = "HMAC-SHA256"
        self.assertIn("ALGORITHM_UNKNOWN", self.codes(c))

    def test_ecdsa_signature_tamper_is_invalid(self):
        c = copy.deepcopy(self.chain)
        c[1]["signature"]["value"] = c[1]["signature"]["value"][:-2] + "AA"
        self.assertIn("SIGNATURE_INVALID", self.codes(c))

    def test_wrong_public_key_is_key_id_mismatch(self):
        other = ec.generate_private_key(ec.SECP256R1())
        other_pub = V.public_key_info_from_key(other.public_key())
        self.assertIn("KEY_ID_MISMATCH", self.codes(self.chain, pub=other_pub))

    def test_no_anchor_is_named_finding(self):
        result = V.verify(self.chain, self.pub, None)
        self.assertEqual([f["code"] for f in result["findings"]], ["ANCHOR_MISSING"])


if __name__ == "__main__":
    unittest.main()
