"""Independent semantic replay for model-assurance decisions."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .impact_checker import assess_model_change

_FIELDS = (
    "spec", "effect", "change_codes", "current_manifest_hash", "approved_manifest_hash",
)


def verify_model_assurance(current_manifest: Any, recorded: Any,
                           registered_models: Mapping[str, Any], *,
                           claimed_model_id: str | None = None) -> dict:
    expected = assess_model_change(
        current_manifest, registered_models, claimed_model_id=claimed_model_id)
    findings = []
    if not isinstance(recorded, Mapping):
        findings.append({"code": "MODEL_ASSURANCE_DECISION_NOT_OBJECT"})
    else:
        for field in _FIELDS:
            if recorded.get(field) != expected[field]:
                findings.append({
                    "code": "MODEL_ASSURANCE_DECISION_MISMATCH", "field": field})
    return {
        "spec": "runtimetrust-model-assurance-verification-v0.2",
        "valid": not findings,
        "findings": findings,
        "recomputed": expected,
    }
