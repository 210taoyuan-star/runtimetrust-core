from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "artifacts" / "kms-binding-phase-a" / "receipt_signing_hardened.py"
spec = importlib.util.spec_from_file_location("receipt_signing_hardened", MODULE_PATH)
receipt = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = receipt
spec.loader.exec_module(receipt)


@contextlib.contextmanager
def clean_env(**values):
    keys = set(values) | {"RRCA_RECEIPT_KEY_PROVIDER", "RRCA_RECEIPT_REQUIRE_HSM"}
    prior = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        for key, value in values.items():
            if value is not None:
                os.environ[key] = str(value)
        yield
    finally:
        for key, value in prior.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def public_ref(private_key):
    public = private_key.public_key()
    der = public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    key_id = hashlib.sha256(der).hexdigest()[:16]
    return receipt.PublicKeyRef("Ed25519", key_id, pem)


class FakeKMS:
    hsm_backed = False

    def __init__(self, key=None, *, sign_failure=False, bad_signature=False,
                 missing_preflight_ref=False, missing_sign_ref=False):
        self.key = key or ed25519.Ed25519PrivateKey.generate()
        self.sign_failure = sign_failure
        self.bad_signature = bad_signature
        self.missing_preflight_ref = missing_preflight_ref
        self.missing_sign_ref = missing_sign_ref
        self.keys = {}

    def preflight(self):
        ref = public_ref(self.key)
        self.keys[ref.key_id] = (self.key, ref)
        return None if self.missing_preflight_ref else ref

    def sign(self, message):
        if self.sign_failure:
            raise receipt.KMSBindingError("KMS_UNAVAILABLE", "offline")
        ref = public_ref(self.key)
        self.keys[ref.key_id] = (self.key, ref)
        signature = self.key.sign(message)
        if self.bad_signature:
            signature = b"\x00" * len(signature)
        return "Ed25519", ref.key_id, signature

    def public_key(self, key_id):
        if self.missing_sign_ref:
            return None
        return self.keys[key_id][1]


class HardenedSignerTests(unittest.TestCase):
    def setUp(self):
        self.record = {"decision": "ALLOW", "amount": 17}
        self.prev_hash = "0" * 64

    def test_valid_signature_verifies_with_real_ed25519(self):
        with clean_env():
            binding = FakeKMS()
            signer = receipt.Signer("kms", kms_binding=binding)
            envelope = signer.sign(self.record, 1, self.prev_hash)
            signature = base64.b64decode(envelope["signature"]["value"])
            public = serialization.load_pem_public_key(signer.public_key.public_pem.encode())
            public.verify(signature, envelope["record_hash"].encode("ascii"))
            self.assertEqual(envelope["signature"]["key_id"], signer.public_key.key_id)

    def test_tampered_payload_does_not_match_signed_hash(self):
        with clean_env():
            signer = receipt.Signer("kms", kms_binding=FakeKMS())
            envelope = signer.sign(self.record, 1, self.prev_hash)
            mutated = dict(envelope["record"])
            mutated["amount"] = 18
            self.assertNotEqual(
                envelope["record_hash"],
                receipt.record_hash(mutated, envelope["seq"], envelope["prev_hash"]),
            )

    def test_invalid_real_signature_is_rejected(self):
        with clean_env():
            signer = receipt.Signer("kms", kms_binding=FakeKMS(bad_signature=True))
            with self.assertRaisesRegex(receipt.SigningError, "KMS_SIGNATURE_INVALID"):
                signer.sign(self.record, 1, self.prev_hash)

    def test_missing_binding_fails_closed(self):
        with clean_env():
            with self.assertRaisesRegex(receipt.SigningError, "KMS_BINDING_NOT_CONFIGURED"):
                receipt.Signer("kms")

    def test_missing_preflight_public_key_reference_fails_closed(self):
        with clean_env():
            with self.assertRaisesRegex(receipt.SigningError, "KMS_PUBLIC_KEY_REF_MISSING_OR_INVALID"):
                receipt.Signer("kms", kms_binding=FakeKMS(missing_preflight_ref=True))

    def test_missing_sign_public_key_reference_fails_closed(self):
        with clean_env():
            with self.assertRaisesRegex(receipt.SigningError, "KMS_PUBLIC_KEY_REF_MISSING_OR_INVALID"):
                signer = receipt.Signer("kms", kms_binding=FakeKMS(missing_sign_ref=True))
                signer.sign(self.record, 1, self.prev_hash)

    def test_kms_failure_never_falls_back_to_configured_local_key(self):
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        with clean_env(RRCA_RECEIPT_PRIVATE_KEY_PEM=pem):
            signer = receipt.Signer("kms", kms_binding=FakeKMS(sign_failure=True))
            with self.assertRaisesRegex(receipt.SigningError, "KMS_UNAVAILABLE"):
                signer.sign(self.record, 1, self.prev_hash)
            self.assertIsNone(signer._priv)

    def test_rotation_uses_the_key_that_signed_each_envelope(self):
        with clean_env():
            binding = FakeKMS()
            signer = receipt.Signer("kms", kms_binding=binding)
            first_key = binding.key
            first = signer.sign(self.record, 1, self.prev_hash)
            second_key = ed25519.Ed25519PrivateKey.generate()
            binding.key = second_key
            second = signer.sign(self.record, 2, first["record_hash"])
            self.assertNotEqual(first["signature"]["key_id"], second["signature"]["key_id"])
            first_key.public_key().verify(
                base64.b64decode(first["signature"]["value"]),
                first["record_hash"].encode("ascii"),
            )
            second_key.public_key().verify(
                base64.b64decode(second["signature"]["value"]),
                second["record_hash"].encode("ascii"),
            )

    def test_optimized_python_keeps_missing_state_refusals(self):
        code = """
import importlib.util, sys
path = sys.argv[1]
spec = importlib.util.spec_from_file_location("hardened", path)
module = importlib.util.module_from_spec(spec)
sys.modules["hardened"] = module
spec.loader.exec_module(module)
try:
    module.Signer("kms")
except module.SigningError as exc:
    if "KMS_BINDING_NOT_CONFIGURED" not in str(exc):
        raise SystemExit("wrong missing-binding refusal: " + str(exc))
else:
    raise SystemExit("missing binding accepted")
instance = object.__new__(module.Signer)
instance._pub_ref = None
try:
    instance.public_key
except module.SigningError as exc:
    if "PUBLIC_KEY_REF_MISSING" not in str(exc):
        raise SystemExit("wrong missing-ref refusal: " + str(exc))
else:
    raise SystemExit("missing public key ref accepted")
print("OPTIMIZED_FAIL_CLOSED_PASS")
"""
        cp = subprocess.run(
            [sys.executable, "-O", "-c", code, str(MODULE_PATH)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        self.assertIn("OPTIMIZED_FAIL_CLOSED_PASS", cp.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
