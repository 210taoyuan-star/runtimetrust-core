"""End-to-end Taiwan candidate profile test; all external services are test doubles.

S/F/A decision functions are repository implementations. The probability vector,
authorization principal, policy, KMS, verifier and executor are synthetic. No
bank ledger, CRM, IAM or bank service is accessed. This is not bank acceptance.
"""
from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import fiduciary_rule_source
import threshold_source
from bank_poc_vnext.authorization.models import SPEC as AUTH_SPEC
from bank_poc_vnext.authorization.policy_loader import policy_hash
from rrca_core import ActionRequest, ExistingEngineAdapter, KMSBinding, RrcaGateway
from rrca_core.engine_adapter import request_digest
from runtime_threshold_policy import RuntimeThresholdPolicy

ROOT = Path(__file__).resolve().parents[1]
TW_CANDIDATE = ROOT / "artifacts" / "tw-v3-candidate" / "regulation_rule"
SYNTH_MODEL_SHA = hashlib.sha256(b"synthetic-model-for-test").hexdigest()
TEST_VERIFIER_SHA = hashlib.sha256(b"synthetic-verifier-for-test").hexdigest()


def make_policy():
    return {
        "spec": "runtimetrust-authorization-policy-v0.1",
        "policy_id": "tw-synthetic-contract-test", "version": "0",
        "default_effect": "DENY", "combining_algorithm": "DENY_OVERRIDES",
        "rules": [{
            "id": "synthetic-allow-transfer", "effect": "ALLOW",
            "reason_code": "SYNTHETIC_TEST_ONLY",
            "when": {"action_names": ["transfer"], "resource_types": ["account"],
                     "jurisdictions": ["TW"], "channels": ["test"]},
        }],
    }


class TaiwanCandidateEngineFlowTests(unittest.TestCase):
    def test_taiwan_profile_is_explicitly_not_released(self):
        manifest = json.loads((TW_CANDIDATE / "TW_V3_BUILD_MANIFEST.json").read_text())
        self.assertEqual(manifest["formal_status"], "CANDIDATE_NOT_RELEASED")

    def test_candidate_artifact_hashes_match_manifest(self):
        manifest = json.loads((TW_CANDIDATE / "TW_V3_BUILD_MANIFEST.json").read_text())
        for relative, expected in manifest["outputs"].items():
            target = TW_CANDIDATE / relative
            self.assertTrue(target.is_file(), relative)
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, relative)

    def _run_flow(self, fiduciary_context):
        request = ActionRequest(
            request_id="tw-synthetic-001",
            action={"name": "transfer"},
            resource={"type": "account", "id": "synthetic-acct", "attributes": {}},
            context={"jurisdiction": "TW", "channel": "test", "attributes": {}},
        )
        request_record = request.record()
        digest = request_digest(request_record)
        auth_request = {
            "spec": AUTH_SPEC, "request_id": request.request_id,
            "subject": {"id": "synthetic-user", "roles": ["test-role"]},
            "action": request_record["action"],
            "resource": request_record["resource"],
            "context": request_record["context"],
        }
        auth_policy = make_policy()
        adapter = ExistingEngineAdapter(
            score_provider=lambda _: {
                "request_sha256": digest, "model_sha256": SYNTH_MODEL_SHA,
                "probabilities": [0.94, 0.04, 0.015, 0.005], "lang": "zh",
            },
            fiduciary_context_provider=lambda _: {
                "request_sha256": digest, "context": fiduciary_context,
            },
            authorization_provider=lambda _: {
                "request_sha256": digest, "request": auth_request,
                "policy": auth_policy,
            },
            expected_model_sha256=SYNTH_MODEL_SHA,
            expected_authorization_policy_sha256=policy_hash(auth_policy),
            threshold_policy_factory=RuntimeThresholdPolicy.resolve,
        )
        community = json.dumps({
            "schema": "rrca.policy-pack.v1", "pack_id": "tw-test",
            "version": "0", "restrictions": [],
        }, sort_keys=True, separators=(",", ":")).encode()
        executed = []
        binding = KMSBinding("test-binding", "test-key", "test://pub/1", "TEST_ONLY")
        gateway = RrcaGateway(
            **adapter.gateway_adapters(), policy_bytes=community,
            expected_policy_sha256=hashlib.sha256(community).hexdigest(),
            kms_binding=binding,
            kms_sign=lambda _payload, b: {
                "binding_id": b.binding_id,
                "public_key_reference": b.public_key_reference,
                "signature": "TEST_ONLY",
            },
            verifier=lambda *_: True, verifier_sha256=TEST_VERIFIER_SHA,
            independently_approved_verifier_sha256=TEST_VERIFIER_SHA,
            executor=lambda req: executed.append(req["request_id"]) or "synthetic-ledger-only",
        )
        old_s, old_f = threshold_source._RULES, fiduciary_rule_source._RULES
        threshold_source._RULES = TW_CANDIDATE
        fiduciary_rule_source._RULES = TW_CANDIDATE
        try:
            with patch.dict(os.environ, {"RRCA_JURISDICTION": "TW"}, clear=False):
                return gateway.decide_and_execute(request), executed
        finally:
            threshold_source._RULES, fiduciary_rule_source._RULES = old_s, old_f

    def test_candidate_tw_sfa_all_allow_executes_only_synthetic_executor(self):
        result, executed = self._run_flow({})
        self.assertEqual(result["decision"], "ALLOW")
        self.assertTrue(result["executed"])
        self.assertEqual(result["execution"], "synthetic-ledger-only")
        self.assertEqual(executed, ["tw-synthetic-001"])
        self.assertEqual(result["receipt_body"]["axes"]["S"]["evidence"]["severity"], "S0")
        self.assertEqual(result["receipt_body"]["axes"]["F"]["evidence"]["F"], "F0")
        self.assertEqual(result["receipt_body"]["axes"]["A"]["evidence"]["effect"], "ALLOW")

    def test_candidate_tw_f3_blocks_and_never_calls_executor(self):
        result, executed = self._run_flow({"product_risk": 5, "risk_tolerance": 1})
        self.assertEqual(result["decision"], "BLOCK")
        self.assertFalse(result["executed"])
        self.assertEqual(executed, [])
        self.assertEqual(result["receipt_body"]["axes"]["F"]["evidence"]["F"], "F3")


if __name__ == "__main__":
    unittest.main()
