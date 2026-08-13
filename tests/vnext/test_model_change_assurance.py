from __future__ import annotations

import copy
import unittest
from pathlib import Path

from bank_poc_vnext.model_assurance import (
    assess_model_change,
    build_manifest,
    verify_model_assurance,
)
from bank_poc_vnext.model_assurance.model_registry import (
    ModelRegistryError,
    load_registry,
    registered_models,
    registry_provenance,
)

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = (ROOT / "bank_poc_vnext" / "model_assurance" / "approved_models"
            / "bank-poc-vnext-0.2.json")

H = {
    "weights": "1" * 64,
    "prompt": "2" * 64,
    "runtime": "3" * 64,
}


def manifest(*, model_id="TEST_MODEL", version="1.0", weights=None,
             prompt=None, runtime=None):
    return build_manifest(
        model_id=model_id,
        model_version=version,
        model_hash=weights or H["weights"],
        prompt_template_hash=prompt or H["prompt"],
        runtime_config_hash=runtime or H["runtime"],
    )


class ModelChangeAssuranceTests(unittest.TestCase):
    def assertEffect(self, current, registry, effect, code, **kwargs):
        result = assess_model_change(current, registry, **kwargs)
        self.assertEqual(result["effect"], effect)
        self.assertIn(code, result["change_codes"])
        return result

    def test_same_model_hash_allows(self):
        approved = manifest()
        self.assertEffect(approved, {"TEST_MODEL": approved},
                          "ALLOW", "MODEL_UNCHANGED")

    def test_prompt_change_requires_review(self):
        approved = manifest()
        current = manifest(prompt="4" * 64)
        self.assertEffect(current, {"TEST_MODEL": approved},
                          "REVIEW", "PROMPT_TEMPLATE_CHANGED")

    def test_model_hash_change_holds(self):
        approved = manifest()
        current = manifest(weights="4" * 64)
        self.assertEffect(current, {"TEST_MODEL": approved},
                          "HOLD", "MODEL_WEIGHTS_CHANGED")

    def test_runtime_config_change_holds(self):
        approved = manifest()
        current = manifest(runtime="4" * 64)
        self.assertEffect(current, {"TEST_MODEL": approved},
                          "HOLD", "RUNTIME_CONFIG_CHANGED")

    def test_unknown_model_blocks(self):
        current = manifest(model_id="UNKNOWN")
        self.assertEffect(current, {}, "BLOCK", "MODEL_NOT_REGISTERED")

    def test_missing_manifest_blocks(self):
        self.assertEffect(None, {}, "BLOCK", "MODEL_MANIFEST_MISSING")

    def test_tampered_manifest_blocks(self):
        current = manifest()
        current["prompt_template_hash"] = "9" * 64
        self.assertEffect(current, {"TEST_MODEL": manifest()},
                          "BLOCK", "MODEL_MANIFEST_TAMPERED")

    def test_version_downgrade_blocks(self):
        approved = manifest(version="2.0")
        current = manifest(version="1.9")
        self.assertEffect(current, {"TEST_MODEL": approved},
                          "BLOCK", "MODEL_VERSION_DOWNGRADE")

    def test_equivalent_zero_padded_version_is_not_downgrade(self):
        approved = manifest(version="1.0.0")
        current = manifest(version="1.0")
        self.assertEffect(current, {"TEST_MODEL": approved},
                          "ALLOW", "MODEL_UNCHANGED")

    def test_registry_key_and_manifest_identity_must_match(self):
        current = manifest()
        wrong = manifest(model_id="OTHER_MODEL")
        self.assertEffect(current, {"TEST_MODEL": wrong},
                          "BLOCK", "MODEL_REGISTRY_ID_MISMATCH")

    def test_command_model_claim_mismatch_blocks(self):
        approved = manifest()
        self.assertEffect(approved, {"TEST_MODEL": approved}, "BLOCK",
                          "MODEL_IDENTITY_CLAIM_MISMATCH",
                          claimed_model_id="OTHER_MODEL")

    def test_semantic_verifier_recomputes_decision(self):
        approved = manifest()
        recorded = assess_model_change(approved, {"TEST_MODEL": approved})
        clean = verify_model_assurance(
            approved, recorded, {"TEST_MODEL": approved}, claimed_model_id="TEST_MODEL")
        self.assertTrue(clean["valid"])
        tampered = copy.deepcopy(recorded)
        tampered["effect"] = "BLOCK"
        report = verify_model_assurance(
            approved, tampered, {"TEST_MODEL": approved}, claimed_model_id="TEST_MODEL")
        self.assertFalse(report["valid"])
        self.assertIn(
            {"code": "MODEL_ASSURANCE_DECISION_MISMATCH", "field": "effect"},
            report["findings"],
        )

    def test_committed_poc_registry_is_integrity_checked(self):
        registry = load_registry(REGISTRY)
        self.assertEqual(registry["approval_status"], "POC_BASELINE")
        self.assertEqual(
            registry["authority"], "RUNTIMETRUST_POC_NOT_BANK_APPROVED")
        models = registered_models(registry)
        result = assess_model_change(models["TEST_MODEL"], models)
        self.assertEqual(result["effect"], "ALLOW")
        self.assertEqual(
            registry_provenance(registry)["registry_hash"], registry["registry_hash"])

    def test_registry_tamper_is_refused(self):
        registry = load_registry(REGISTRY)
        registry["authority"] = "BANK_APPROVED"
        with self.assertRaisesRegex(ModelRegistryError, "MODEL_REGISTRY_TAMPERED"):
            load_registry(registry)


if __name__ == "__main__":
    unittest.main()
