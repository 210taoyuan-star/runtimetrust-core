from __future__ import annotations

import base64
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from independent_verification import verify_receipts_offline as verifier


class NoOpVerifier:
    def verify(self, *args, **kwargs):
        return None


class OfflineVerifierKeyTypeTests(unittest.TestCase):
    def _entry(self, private_key, algorithm, public_info):
        record = {"decision": "ALLOW"}
        seq = 0
        prev_hash = ""
        digest = verifier.record_hash(record, seq, prev_hash)
        message = digest.encode("ascii")
        if algorithm == "Ed25519":
            signature = private_key.sign(message)
        else:
            signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
        entry = {
            "spec": verifier.SPEC_VERSION,
            "seq": seq,
            "prev_hash": prev_hash,
            "record": record,
            "record_hash": digest,
            "signature": {
                "algorithm": algorithm,
                "key_id": public_info.key_id,
                "signed_over": "record_hash",
                "value": base64.b64encode(signature).decode("ascii"),
            },
        }
        return entry, {"record_hash": digest, "seq": seq}

    def test_rejects_non_ed25519_key_object(self):
        private_key = ed25519.Ed25519PrivateKey.generate()
        valid_info = verifier.public_key_info_from_key(private_key.public_key())
        supplied = verifier.PublicKeyInfo(
            "Ed25519", valid_info.key_id, NoOpVerifier())
        entry, anchor = self._entry(private_key, "Ed25519", valid_info)

        result = verifier.verify([entry], supplied, anchors=[anchor])

        self.assertIn(
            "SIGNATURE_INVALID", {finding["code"] for finding in result["findings"]})

    def test_rejects_non_p256_ec_key_object(self):
        private_key = ec.generate_private_key(ec.SECP256R1())
        valid_info = verifier.public_key_info_from_key(private_key.public_key())
        supplied = verifier.PublicKeyInfo(
            "ECDSA-P256-SHA256", valid_info.key_id, NoOpVerifier())
        entry, anchor = self._entry(
            private_key, "ECDSA-P256-SHA256", valid_info)

        result = verifier.verify([entry], supplied, anchors=[anchor])

        self.assertIn(
            "SIGNATURE_INVALID", {finding["code"] for finding in result["findings"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
