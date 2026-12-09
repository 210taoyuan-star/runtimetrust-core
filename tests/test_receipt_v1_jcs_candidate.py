import base64
import json
import tempfile
from pathlib import Path
import math
import struct
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from independent_verification.verify_receipts_offline_v2 import (
    SPEC_VERSION, canonical, load_public_key, public_key_info_from_key, record_hash, verify,
)


class ReceiptV1JCSCandidateTests(unittest.TestCase):
    # RFC 8785 Appendix B IEEE-754 binary64 samples (NaN and Infinity excluded).
    NUMBER_CASES = (
        ("0000000000000000", "0"),
        ("8000000000000000", "0"),
        ("0000000000000001", "5e-324"),
        ("8000000000000001", "-5e-324"),
        ("7fefffffffffffff", "1.7976931348623157e+308"),
        ("ffefffffffffffff", "-1.7976931348623157e+308"),
        ("4340000000000000", "9007199254740992"),
        ("c340000000000000", "-9007199254740992"),
        ("4430000000000000", "295147905179352830000"),
        ("44b52d02c7e14af5", "9.999999999999997e+22"),
        ("44b52d02c7e14af6", "1e+23"),
        ("44b52d02c7e14af7", "1.0000000000000001e+23"),
        ("444b1ae4d6e2ef4e", "999999999999999700000"),
        ("444b1ae4d6e2ef4f", "999999999999999900000"),
        ("444b1ae4d6e2ef50", "1e+21"),
        ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
        ("3eb0c6f7a0b5ed8d", "0.000001"),
        ("41b3de4355555553", "333333333.3333332"),
        ("41b3de4355555554", "333333333.33333325"),
        ("41b3de4355555555", "333333333.3333333"),
        ("41b3de4355555556", "333333333.3333334"),
        ("41b3de4355555557", "333333333.33333343"),
        ("becbf647612f3696", "-0.0000033333333333333333"),
        ("43143ff3c1cb0959", "1424953923781206.2"),
    )

    def test_rfc8785_appendix_b_binary64_vectors(self):
        for bits, expected in self.NUMBER_CASES:
            with self.subTest(bits=bits):
                value = struct.unpack(">d", bytes.fromhex(bits))[0]
                self.assertEqual(canonical(value).decode("utf-8"), expected)

    def test_unicode_key_order_and_utf8(self):
        value = {"😀": 1, "\ue000": 2, "z": "é"}
        self.assertEqual(canonical(value), '{"z":"é","😀":1,"":2}'.encode("utf-8"))

    def test_invalid_canonical_values_rejected(self):
        for value in (math.nan, math.inf, 10 ** 1000,
                      {1: "bad-key"}, "\\ud800"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    canonical(value)

    def test_integer_tokens_follow_binary64_rounding(self):
        self.assertEqual(canonical(9007199254740992), b"9007199254740992")
        self.assertEqual(canonical(9007199254740993), b"9007199254740992")

    def test_shared_cross_language_vector(self):
        vector_path = Path(__file__).parent / "vectors" / "receipt-v1" / "cross-language.json"
        vector = json.loads(vector_path.read_text(encoding="utf-8"))
        body = {
            "record": vector["record"],
            "seq": vector["entry"]["seq"],
            "prev_hash": vector["entry"]["prev_hash"],
        }
        self.assertEqual(canonical(body).decode("utf-8"), vector["canonical_body_utf8"])
        self.assertEqual(
            record_hash(vector["record"], vector["entry"]["seq"], vector["entry"]["prev_hash"]),
            vector["record_hash"],
        )
        with tempfile.TemporaryDirectory() as directory:
            public_key_path = Path(directory) / "public.pem"
            public_key_path.write_text(vector["public_key_pem"], encoding="ascii")
            result = verify(
                [vector["entry"]], load_public_key(public_key_path), vector["anchors"])
        self.assertEqual(result["findings"], [])

    def _signed_entry(self):
        key = Ed25519PrivateKey.generate()
        public = public_key_info_from_key(key.public_key())
        record = {"decision": "ALLOW", "message": "受理", "amount": 12.5}
        digest = record_hash(record, 0, "")
        signature = key.sign(digest.encode("ascii"))
        entry = {
            "spec": SPEC_VERSION, "seq": 0, "prev_hash": "",
            "record": record, "record_hash": digest,
            "signature": {
                "algorithm": "Ed25519", "key_id": public.key_id,
                "signed_over": "record_hash",
                "value": base64.b64encode(signature).decode("ascii"),
            },
        }
        anchor = {"seq": 0, "record_hash": digest}
        return public, entry, anchor

    def test_exact_v1_entry_and_anchor_accept_positive_control(self):
        public, entry, anchor = self._signed_entry()
        result = verify([entry], public, [anchor])
        self.assertEqual(result["findings"], [])

    def test_noncanonical_signature_base64_rejected(self):
        public, entry, anchor = self._signed_entry()
        encoded = entry["signature"]["value"]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last = alphabet.index(encoded[-3])
        alternative = alphabet[(last & 0b110000) | ((last + 1) & 0b001111)]
        malformed = dict(entry)
        malformed["signature"] = dict(
            entry["signature"], value=encoded[:-3] + alternative + encoded[-2:])
        result = verify([malformed], public, [anchor])
        self.assertIn("SIGNATURE_INVALID", {x["code"] for x in result["findings"]})

    def test_unknown_entry_or_anchor_fields_rejected(self):
        public, entry, anchor = self._signed_entry()
        extra_entry = dict(entry, note="unbound")
        result = verify([extra_entry], public, [anchor])
        self.assertIn("RECEIPT_SHAPE_INVALID", {x["code"] for x in result["findings"]})

        result = verify([entry], public, [dict(anchor, chain_head=anchor["record_hash"])])
        self.assertIn("ANCHOR_MISMATCH", {x["code"] for x in result["findings"]})


if __name__ == "__main__":
    unittest.main()
