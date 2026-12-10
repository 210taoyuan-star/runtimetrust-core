"""Explicit verifier key guards must survive Python optimization."""
import base64
import os
from pathlib import Path
import subprocess  # nosec B404 -- fixed Python interpreter checks normal and optimized modes
import sys
import unittest

CODE = r"""
from independent_verification.verify_receipts_offline_v2 import PublicKeyInfo, _verify_signature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
class Fake:
    def verify(self, *args):
        return None
for alg, key in (
    ("Ed25519", Fake()),
    ("ECDSA-P256-SHA256", Fake()),
    ("ECDSA-P256-SHA256", ec.generate_private_key(ec.SECP384R1()).public_key()),
):
    entry = {"seq":0,"record_hash":"a"*64,"signature":{
        "algorithm":alg,"key_id":"test-key","signed_over":"record_hash","value":"AA=="}}
    findings = []
    _verify_signature(entry, PublicKeyInfo(alg,"test-key",key), findings)
    if [f["code"] for f in findings] != ["SIGNATURE_INVALID"]:
        raise RuntimeError("INVALID_KEY_ACCEPTED")
print("KEY_GUARDS_PASS")
"""

class TestVerifierKeyGuard(unittest.TestCase):
    def test_guards_normal_and_optimized(self):
        for flags in ([], ["-O"]):
            with self.subTest(flags=flags):
                p = subprocess.run([sys.executable, *flags, "-c", CODE],  # nosec B603 -- fixed test source and flags, no shell

                    cwd=Path(__file__).resolve().parents[1],
                    capture_output=True, text=True, timeout=30, check=False, shell=False)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn("KEY_GUARDS_PASS", p.stdout)
