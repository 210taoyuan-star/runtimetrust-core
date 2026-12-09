"""Tests use synthetic inputs/policies; no production ledger is accessed."""
from __future__ import annotations

import hashlib
import os
import unittest
from unittest.mock import patch

from bank_poc_vnext.authorization.models import SPEC as AUTH_SPEC
from bank_poc_vnext.authorization.policy_loader import policy_hash
from rrca_core.engine_adapter import (
    EngineAdapterRefusal, ExistingEngineAdapter, request_digest,
)

MODEL_PIN = hashlib.sha256(b"synthetic-model-artifact").hexdigest()


class Thresholds:
    def threshold_for_lang(self, lang):
        return 0.2
    def s3_bypass_threshold(self):
        return 0.9
    def provenance(self):
        return {"source": "SYNTHETIC_TEST_ONLY"}


def action_request():
    return {
        "request_id": "synthetic-req-1",
        "action": {"name": "read"},
        "resource": {"type": "synthetic-account", "id": "acct-1", "attributes": {}},
        "context": {"jurisdiction": "ZZ", "channel": "test", "attributes": {}},
    }


def allow_policy():
    return {
        "spec": "runtimetrust-authorization-policy-v0.1",
        "policy_id": "synthetic-test-policy", "version": "1",
        "default_effect": "DENY", "combining_algorithm": "DENY_OVERRIDES",
        "rules": [{
            "id": "test-allow-read", "effect": "ALLOW", "reason_code": "TEST_ONLY",
            "when": {"action_names": ["read"], "resource_types": ["synthetic-account"],
                     "jurisdictions": ["ZZ"], "channels": ["test"]},
        }],
    }


class ExistingEngineAdapterTests(unittest.TestCase):
    def test_s_axis_calls_real_decision_function(self):
        req = action_request()
        adapter = ExistingEngineAdapter(
            score_provider=lambda _: {
                "request_sha256": request_digest(req), "model_sha256": MODEL_PIN,
                "probabilities": [0.9, 0.05, 0.04, 0.01], "lang": "en",
            },
            fiduciary_context_provider=lambda _: {}, authorization_provider=lambda _: {},
            expected_model_sha256=MODEL_PIN,
            expected_authorization_policy_sha256="a" * 64,
            threshold_policy_factory=Thresholds,
        )
        result = adapter.assess_s(req, {})
        self.assertEqual((result["axis"], result["route"]), ("S", "ALLOW"))
        self.assertEqual(result["evidence"]["severity"], "S0")

    def test_a_axis_calls_real_authorization_engine(self):
        req = action_request()
        policy = allow_policy()
        digest = request_digest(req)
        auth_request = {
            "spec": AUTH_SPEC, "request_id": req["request_id"],
            "subject": {"id": "synthetic-user", "roles": ["reader"]},
            "action": req["action"], "resource": req["resource"],
            "context": req["context"],
        }
        adapter = ExistingEngineAdapter(
            score_provider=lambda _: {}, fiduciary_context_provider=lambda _: {},
            authorization_provider=lambda _: {
                "request_sha256": digest, "request": auth_request, "policy": policy,
            }, expected_model_sha256=MODEL_PIN,
            expected_authorization_policy_sha256=policy_hash(policy),
            threshold_policy_factory=Thresholds,
        )
        result = adapter.assess_a(req, {})
        self.assertEqual((result["axis"], result["route"]), ("A", "ALLOW"))
        self.assertEqual(result["evidence"]["effect"], "ALLOW")

    def test_f_axis_imports_but_refuses_without_jurisdiction_policy(self):
        req = action_request()
        adapter = ExistingEngineAdapter(
            score_provider=lambda _: {},
            fiduciary_context_provider=lambda _: {
                "request_sha256": request_digest(req), "context": {},
            }, authorization_provider=lambda _: {},
            expected_model_sha256=MODEL_PIN,
            expected_authorization_policy_sha256="a" * 64,
            threshold_policy_factory=Thresholds,
        )
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(EngineAdapterRefusal, "F_ENGINE_REFUSED"):
                adapter.assess_f(req, {})

    def test_s_input_binding_or_model_pin_mismatch_refuses(self):
        req = action_request()
        adapter = ExistingEngineAdapter(
            score_provider=lambda _: {
                "request_sha256": "0" * 64, "model_sha256": MODEL_PIN,
                "probabilities": [1.0, 0.0, 0.0, 0.0], "lang": "en",
            }, fiduciary_context_provider=lambda _: {}, authorization_provider=lambda _: {},
            expected_model_sha256=MODEL_PIN,
            expected_authorization_policy_sha256="a" * 64,
            threshold_policy_factory=Thresholds,
        )
        with self.assertRaisesRegex(EngineAdapterRefusal, "S_INPUT_REQUEST_BINDING_MISMATCH"):
            adapter.assess_s(req, {})


if __name__ == "__main__":
    unittest.main()
