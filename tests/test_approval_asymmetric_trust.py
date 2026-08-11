from __future__ import annotations

import base64, copy, hashlib, json, sys, tempfile, types, unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

ROOT = Path(__file__).resolve().parents[1]
rr = types.ModuleType("rrca_errors")
class ApprovalVerificationError(Exception): pass
rr.ApprovalVerificationError = ApprovalVerificationError
sys.modules["rrca_errors"] = rr
import approval_verifier as AV

NOW = datetime(2026, 8, 11, 7, 20, tzinfo=timezone.utc)
LEGACY = b"legacy-approval-key"
GOLDEN_HMAC = "base64:wJPCJ+pbWhutaqXCeqIkjNQ/MG8JCQVxcS48aKr/lG0="
EXPECTED_SOURCE_SHA256 = "f2d4cd1cb6ff671bb3e09491fd7ca469cf3e35174f2c21012f405305f95c9ef7"

class Artifact:
    source_type = "SIGNED_BUNDLE"
    def __init__(self, payload):
        self.raw_payload = json.dumps(payload, ensure_ascii=False).encode()
    def describe(self):
        return {"source_type": self.source_type, "fixture": "approval-trust-test"}

def payload():
    return {
        "schema_version": AV.SCHEMA_VERSION, "approval_id": "APP-001",
        "approval_status": "APPROVED", "approval_type": "MODEL_DEPLOYMENT",
        "environment": "PROD", "valid_from": "2026-08-10T00:00:00+00:00",
        "valid_until": "2026-08-20T00:00:00+00:00",
        "approved_scope": {"use_case_id": "UC-1", "deployment_mode": "ACTIVE",
                           "prohibited_actions": []},
        "approved_artifacts": {}, "control_requirements": {},
        "approvers": [{"name": "test"}], "source_system": "GRC",
        "nonce": "nonce-1", "payload_hash": None, "signature": {},
    }

def pem(priv):
    return priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def finish(p):
    p["payload_hash"] = AV.compute_payload_hash(p); return p

def sign_ed(p, kid, priv):
    p["signature"] = {"key_id": kid, "algorithm": "Ed25519", "value": ""}
    finish(p)
    p["signature"]["value"] = "base64:" + base64.b64encode(
        priv.sign(AV.signable(p))).decode()
    return p

def sign_p256(p, kid, priv):
    p["signature"] = {"key_id": kid, "algorithm": "ECDSA-P256-SHA256", "value": ""}
    finish(p)
    sig = priv.sign(AV.signable(p), ec.ECDSA(hashes.SHA256()))
    p["signature"]["value"] = "base64:" + base64.b64encode(sig).decode()
    return p

def verifier(**kw):
    d = dict(environment="PROD", use_case_id="UC-1", deployment_mode="ACTIVE",
             enabled_controls={}, configured_actions=[], now=NOW)
    d.update(kw)
    return AV.ApprovalVerifier(**d)

class ApprovalAsymmetricTrustClosure(unittest.TestCase):
    def setUp(self):
        self.ed = ed25519.Ed25519PrivateKey.generate()
        self.ed2 = ed25519.Ed25519PrivateKey.generate()
        self.p256 = ec.generate_private_key(ec.SECP256R1())

    def refusal(self, fn, code):
        with self.assertRaises(AV.VerificationFailed) as cm: fn()
        self.assertEqual(cm.exception.failures[0]["code"], code)

    def test_16_control_closure(self):
        self.assertEqual(hashlib.sha256((ROOT / "approval_verifier.py").read_bytes()).hexdigest(),
                         EXPECTED_SOURCE_SHA256)

        # 1 legacy HMAC bytes
        p = payload()
        p["signature"] = {"key_id": "h1", "algorithm": "HMAC-SHA256", "value": ""}
        finish(p)
        self.assertEqual(AV.sign_hmac(p, LEGACY), GOLDEN_HMAC)

        # 2 legacy constructor/output shape
        p["signature"]["value"] = GOLDEN_HMAC
        out = verifier(trusted_keys={"h1": LEGACY}).verify(Artifact(p))
        self.assertEqual(out.provenance, {
            "source_type": "SIGNED_BUNDLE", "fixture": "approval-trust-test",
            "source_system": "GRC", "key_id": "h1",
            "verified_at": "2026-08-11T07:20:00+00:00"})
        self.assertEqual(out.steps_passed[-2:], ["16_controls", "17_prohibited"])

        # 3 Ed25519
        edtrust = {"ed": AV.PublicKeyTrust("Ed25519", pem(self.ed))}
        out = verifier(trusted_public_keys=edtrust).verify(
            Artifact(sign_ed(payload(), "ed", self.ed)))
        self.assertEqual(out.provenance["signature_algorithm"], "Ed25519")

        # 4 ECDSA P-256
        etrust = {"p256": AV.PublicKeyTrust("ECDSA-P256-SHA256", pem(self.p256))}
        out = verifier(trusted_public_keys=etrust).verify(
            Artifact(sign_p256(payload(), "p256", self.p256)))
        self.assertEqual(out.provenance["signature_algorithm"], "ECDSA-P256-SHA256")

        # 5 unknown algorithm never falls back to HMAC
        x = payload()
        x["signature"] = {"key_id": "h1", "algorithm": "RSA-PSS-SHA256", "value": "base64:AA=="}
        finish(x)
        self.refusal(lambda: verifier(trusted_keys={"h1": LEGACY}).verify(Artifact(x)),
                     AV.APPROVAL_SIGNATURE_ALGORITHM_UNSUPPORTED)

        # 6 revoked key
        x = sign_ed(payload(), "old", self.ed)
        self.refusal(lambda: verifier(trusted_public_keys={
            "old": AV.PublicKeyTrust("Ed25519", pem(self.ed), status="REVOKED")
        }).verify(Artifact(x)), AV.APPROVAL_KEY_REVOKED)

        # 7 rotation by distinct key_id
        x = sign_ed(payload(), "new", self.ed2)
        out = verifier(trusted_public_keys={
            "old": AV.PublicKeyTrust("Ed25519", pem(self.ed), status="REVOKED"),
            "new": AV.PublicKeyTrust("Ed25519", pem(self.ed2)),
        }).verify(Artifact(x))
        self.assertEqual(out.provenance["key_id"], "new")

        # 8 tamper + recomputed payload hash still fails signature
        x = sign_ed(payload(), "ed", self.ed)
        x["environment"] = "PROD-X"; x["payload_hash"] = AV.compute_payload_hash(x)
        self.refusal(lambda: verifier(trusted_public_keys=edtrust).verify(Artifact(x)),
                     AV.APPROVAL_SIGNATURE_FAILURE)

        # 9 algorithm/key confusion
        x = sign_ed(payload(), "k", self.ed)
        self.refusal(lambda: verifier(trusted_public_keys={
            "k": AV.PublicKeyTrust("ECDSA-P256-SHA256", pem(self.ed))
        }).verify(Artifact(x)), AV.APPROVAL_KEY_ALGORITHM_MISMATCH)

        # 10 not-yet-valid key
        x = sign_ed(payload(), "ed", self.ed)
        self.refusal(lambda: verifier(trusted_public_keys={
            "ed": AV.PublicKeyTrust("Ed25519", pem(self.ed),
                                    valid_from="2026-08-12T00:00:00Z")
        }).verify(Artifact(x)), AV.APPROVAL_KEY_NOT_YET_VALID)

        # 11 expired key
        self.refusal(lambda: verifier(trusted_public_keys={
            "ed": AV.PublicKeyTrust("Ed25519", pem(self.ed),
                                    valid_until="2026-08-10T00:00:00Z")
        }).verify(Artifact(x)), AV.APPROVAL_KEY_EXPIRED)

        # 12 X.509 chain is explicit unsupported mode, not silently trusted
        self.refusal(lambda: verifier(trusted_public_keys={
            "ed": AV.PublicKeyTrust("Ed25519", pem(self.ed),
                                    certificate_chain_pem=(b"dummy",))
        }).verify(Artifact(x)), AV.APPROVAL_CERTIFICATE_CHAIN_UNSUPPORTED)

        # 13 wrong ECDSA curve
        p384 = ec.generate_private_key(ec.SECP384R1())
        y = payload()
        y["signature"] = {"key_id": "ec384", "algorithm": "ECDSA-P256-SHA256", "value": ""}
        finish(y)
        y["signature"]["value"] = "base64:" + base64.b64encode(
            p384.sign(AV.signable(y), ec.ECDSA(hashes.SHA256()))).decode()
        self.refusal(lambda: verifier(trusted_public_keys={
            "ec384": AV.PublicKeyTrust("ECDSA-P256-SHA256", pem(p384))
        }).verify(Artifact(y)), AV.APPROVAL_PUBLIC_KEY_INVALID)

        # 14 malformed signature encoding
        y = sign_ed(payload(), "ed", self.ed); y["signature"]["value"] = "base64:@@@"
        self.refusal(lambda: verifier(trusted_public_keys=edtrust).verify(Artifact(y)),
                     AV.APPROVAL_SIGNATURE_FAILURE)

        # 15 asymmetric-signed revocation list
        x = sign_ed(payload(), "ed", self.ed)
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "revocations.json"
            rl = {"schema_version": AV.REVOCATION_SCHEMA,
                  "generated_at": "2026-08-11T07:00:00+00:00",
                  "revoked_approval_ids": ["APP-001"],
                  "signature": {"key_id": "ed", "algorithm": "Ed25519", "value": ""}}
            rl["signature"]["value"] = "base64:" + base64.b64encode(
                self.ed.sign(AV.signable(rl))).decode()
            rp.write_text(json.dumps(rl))
            with self.assertRaises(AV.VerificationFailed) as cm:
                verifier(trusted_public_keys=edtrust, revocation_list=rp).verify(Artifact(x))
            self.assertIn(AV.APPROVAL_REVOKED, [f["code"] for f in cm.exception.failures])

        # 16 legacy HMAC revocation-list path still passes
        h = payload()
        h["signature"] = {"key_id": "h1", "algorithm": "HMAC-SHA256", "value": ""}
        finish(h); h["signature"]["value"] = AV.sign_hmac(h, LEGACY)
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "revocations.json"
            rl = {"schema_version": AV.REVOCATION_SCHEMA,
                  "generated_at": "2026-08-11T07:00:00+00:00",
                  "revoked_approval_ids": [],
                  "signature": {"key_id": "h1", "algorithm": "HMAC-SHA256", "value": ""}}
            rl["signature"]["value"] = AV.sign_hmac(rl, LEGACY)
            rp.write_text(json.dumps(rl))
            self.assertEqual(verifier(trusted_keys={"h1": LEGACY}, revocation_list=rp)
                             .verify(Artifact(h)).approval_id, "APP-001")

if __name__ == "__main__": unittest.main()
