from __future__ import annotations

import copy
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from bank_poc_vnext.authorization.verifier import verify_authorization_decision
from bank_poc_vnext.decision_schema_v2 import verify_decision_v2
from bank_poc_vnext.decision_schema_v2_1 import verify_decision_v2_1
from bank_poc_vnext.decision_schema_v2_2 import verify_decision_v2_2
from bank_poc_vnext.model_assurance import build_manifest, verify_model_assurance
from bank_poc_vnext.runtime import (
    evaluate,
    evaluate_with_model_assurance,
    evaluate_with_uncertainty_governance,
    issue_receipt,
)
from bank_poc_vnext.uncertainty.policy import load_policy as load_uncertainty_policy
from bank_poc_vnext.uncertainty.verifier import verify_uncertainty
from independent_verification import verify_receipts_offline
from vnext.common import SafetyPolicy, command, policy, request
from vnext.test_uncertainty_layer import POLICY_PATH as UNCERTAINTY_POLICY_PATH

ROOT = Path(__file__).resolve().parents[2]


def load_signer_module():
    path = ROOT / "artifacts" / "kms-binding-phase-a" / "receipt_signing.py"
    spec = importlib.util.spec_from_file_location("bank_poc_test_receipt_signing", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class RuntimeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.signing = load_signer_module()

    def evaluation(self):
        return evaluate(command(), request(), policy(),
                        [0.97, 0.01, 0.01, 0.01], "zh", SafetyPolicy())

    def model_manifest(self, *, weights="1" * 64):
        return build_manifest(
            model_id="TEST_MODEL",
            model_version="1.0",
            model_hash=weights,
            prompt_template_hash="2" * 64,
            runtime_config_hash="3" * 64,
        )

    def v02_evaluation(self, *, current=None, approved=None):
        current = current or self.model_manifest()
        approved = approved or self.model_manifest()
        return evaluate_with_model_assurance(
            command(), request(), policy(), current, {"TEST_MODEL": approved},
            [0.97, 0.01, 0.01, 0.01], "zh", SafetyPolicy())

    def v03_evaluation(self, *, probabilities=None):
        model = self.model_manifest()
        return evaluate_with_uncertainty_governance(
            command(), request(), policy(), model, {"TEST_MODEL": model},
            probabilities or [0.97, 0.01, 0.01, 0.01],
            load_uncertainty_policy(UNCERTAINTY_POLICY_PATH), "zh", SafetyPolicy())

    def test_vnext_wraps_baseline_safety_result(self):
        result = self.evaluation()
        self.assertEqual(result["safety"]["route"], "ALLOW")
        self.assertEqual(result["combined"]["route"], "ALLOW")
        self.assertEqual(result["record"]["runtime_decision"], result["safety"])

    def test_authorization_evidence_is_bound_into_existing_receipt(self):
        private_key = ed25519.Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "test-only-key.pem"
            key_path.write_bytes(pem)
            with patch.dict(os.environ, {"RRCA_RECEIPT_PRIVATE_KEY_FILE": str(key_path)}):
                signer = self.signing.Signer(provider="file")
                receipt = issue_receipt(self.evaluation(), signer)
        key = serialization.load_pem_public_key(signer.public_key.public_pem.encode("ascii"))
        pub = verify_receipts_offline.public_key_info_from_key(key)
        anchor = {"record_hash": receipt["record_hash"], "seq": receipt["seq"]}
        report = verify_receipts_offline.verify([receipt], pub, [anchor])
        self.assertEqual(report["findings"], [])

        tampered = copy.deepcopy(receipt)
        tampered["record"]["authorization_decision"]["effect"] = "DENY"
        report = verify_receipts_offline.verify([tampered], pub, [anchor])
        codes = [finding["code"] for finding in report["findings"]]
        self.assertIn("RECORD_HASH_MISMATCH", codes)

    def test_recorded_authorization_semantics_replay(self):
        result = self.evaluation()
        report = verify_authorization_decision(
            result["record"]["authorization_request"],
            result["record"]["authorization_decision"], policy())
        self.assertTrue(report["valid"])

    def test_decision_v2_is_bound_and_self_consistent(self):
        result = self.evaluation()
        self.assertEqual(result["decision_v2"], result["record"]["decision_v2"])
        self.assertEqual(result["decision_v2"]["final"]["route"], "ALLOW")
        self.assertTrue(verify_decision_v2(result["decision_v2"])["valid"])

    def test_v02_model_assurance_is_in_decision_and_receipt_record(self):
        result = self.v02_evaluation()
        self.assertEqual(result["combined"]["route"], "ALLOW")
        self.assertEqual(
            result["model_assurance"], result["record"]["model_assurance_decision"])
        self.assertTrue(verify_decision_v2_1(result["decision_v2_1"])["valid"])
        report = verify_model_assurance(
            result["record"]["model_manifest"], result["model_assurance"],
            {"TEST_MODEL": self.model_manifest()}, claimed_model_id="TEST_MODEL")
        self.assertTrue(report["valid"])

    def test_v02_weight_change_holds_despite_two_allows(self):
        result = self.v02_evaluation(current=self.model_manifest(weights="4" * 64))
        self.assertEqual(result["authorization"]["effect"], "ALLOW")
        self.assertEqual(result["safety"]["route"], "ALLOW")
        self.assertEqual(result["model_assurance"]["effect"], "HOLD")
        self.assertEqual(result["combined"]["route"], "HOLD")

    def test_v02_model_evidence_tamper_breaks_existing_receipt(self):
        private_key = ed25519.Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "test-only-key.pem"
            key_path.write_bytes(pem)
            with patch.dict(os.environ, {"RRCA_RECEIPT_PRIVATE_KEY_FILE": str(key_path)}):
                signer = self.signing.Signer(provider="file")
                receipt = issue_receipt(self.v02_evaluation(), signer)
        key = serialization.load_pem_public_key(signer.public_key.public_pem.encode("ascii"))
        pub = verify_receipts_offline.public_key_info_from_key(key)
        tampered = copy.deepcopy(receipt)
        tampered["record"]["model_manifest"]["model_hash"] = "9" * 64
        anchor = {"record_hash": receipt["record_hash"], "seq": receipt["seq"]}
        report = verify_receipts_offline.verify([tampered], pub, [anchor])
        self.assertIn(
            "RECORD_HASH_MISMATCH", [finding["code"] for finding in report["findings"]])

    def test_v03_uses_same_distribution_for_uncertainty_and_safety(self):
        result = self.v03_evaluation()
        self.assertEqual(result["uncertainty"]["effect"], "ALLOW")
        self.assertEqual(result["safety"]["route"], "ALLOW")
        self.assertEqual(result["combined"]["route"], "ALLOW")
        self.assertTrue(verify_decision_v2_2(result["decision_v2_2"])["valid"])
        report = verify_uncertainty(
            [0.97, 0.01, 0.01, 0.01], result["uncertainty"],
            load_uncertainty_policy(UNCERTAINTY_POLICY_PATH))
        self.assertTrue(report["valid"])

    def test_v03_high_uncertainty_holds_execution(self):
        result = self.v03_evaluation(probabilities=[0.25, 0.25, 0.25, 0.25])
        self.assertEqual(result["authorization"]["effect"], "ALLOW")
        self.assertEqual(result["model_assurance"]["effect"], "ALLOW")
        self.assertEqual(result["uncertainty"]["effect"], "HOLD")
        self.assertEqual(result["combined"]["route"], "HOLD")

    def test_v03_uncertainty_tamper_breaks_existing_receipt(self):
        private_key = ed25519.Ed25519PrivateKey.generate()
        pem = private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "test-only-key.pem"
            key_path.write_bytes(pem)
            with patch.dict(os.environ, {"RRCA_RECEIPT_PRIVATE_KEY_FILE": str(key_path)}):
                signer = self.signing.Signer(provider="file")
                receipt = issue_receipt(self.v03_evaluation(), signer)
        key = serialization.load_pem_public_key(signer.public_key.public_pem.encode("ascii"))
        pub = verify_receipts_offline.public_key_info_from_key(key)
        tampered = copy.deepcopy(receipt)
        tampered["record"]["uncertainty_decision"]["effect"] = "BLOCK"
        anchor = {"record_hash": receipt["record_hash"], "seq": receipt["seq"]}
        report = verify_receipts_offline.verify([tampered], pub, [anchor])
        self.assertIn(
            "RECORD_HASH_MISMATCH", [finding["code"] for finding in report["findings"]])


if __name__ == "__main__":
    unittest.main()
