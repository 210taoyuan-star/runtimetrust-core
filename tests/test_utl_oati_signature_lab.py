import json
import unittest
from pathlib import Path
from rrca_utl.oati_signature_lab import verify_math, restricted_canonical

ROOT=Path(__file__).parent/"fixtures"/"oati_crypto"
class SignatureLabTests(unittest.TestCase):
    def check(self,document,bundle):
        key=json.loads((ROOT/bundle).read_text())["keys"][0]
        return verify_math((ROOT/document).read_bytes(),public_jwk=key["public_key_jwk"],key_id=key["id"])
    def test_upstream_ed25519(self):
        self.assertTrue(self.check("signed-envelope.json","trust-bundle.json")["signature_math_valid"])
    def test_upstream_es256(self):
        self.assertTrue(self.check("es256-signed-envelope.json","es256-trust-bundle.json")["signature_math_valid"])
    def test_upstream_tampered(self):
        self.assertFalse(self.check("tampered-envelope.json","trust-bundle.json")["signature_math_valid"])
    def test_claim_boundary(self):
        result=self.check("signed-envelope.json","trust-bundle.json")
        self.assertTrue(all(v is False for k,v in result.items() if k!="signature_math_valid"))
    def test_wrong_key(self):
        self.assertFalse(self.check("signed-envelope.json","es256-trust-bundle.json")["signature_math_valid"])
    def test_unsupported_jcs(self):
        for obj in ({"x":1},{"x":"中文"},{"x":float("nan")}):
            with self.assertRaises(ValueError):
                restricted_canonical(obj)
    def test_duplicate_key(self):
        raw=(ROOT/"signed-envelope.json").read_bytes().replace(b'{',b'{"action":"other",',1)
        key=json.loads((ROOT/"trust-bundle.json").read_text())["keys"][0]
        self.assertFalse(verify_math(raw,public_jwk=key["public_key_jwk"],key_id=key["id"])["signature_math_valid"])
