"""Map model identity changes to deterministic governance outcomes."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .change_detector import detect_changes
from .model_manifest import ModelManifestError, validate_manifest

SPEC = "runtimetrust-model-assurance-decision-v0.2"
_IMPACT = {
    "MODEL_UNCHANGED": "ALLOW",
    "PROMPT_TEMPLATE_CHANGED": "REVIEW",
    "MODEL_VERSION_CHANGED": "REVIEW",
    "MODEL_WEIGHTS_CHANGED": "HOLD",
    "RUNTIME_CONFIG_CHANGED": "HOLD",
    "MODEL_VERSION_DOWNGRADE": "BLOCK",
    "MODEL_NOT_REGISTERED": "BLOCK",
    "MODEL_REGISTRY_ID_MISMATCH": "BLOCK",
    "MODEL_IDENTITY_CLAIM_MISMATCH": "BLOCK",
    "MODEL_MANIFEST_MISSING": "BLOCK",
    "MODEL_MANIFEST_NOT_OBJECT": "BLOCK",
    "MODEL_MANIFEST_FIELD_UNKNOWN": "BLOCK",
    "MODEL_MANIFEST_FIELD_MISSING": "BLOCK",
    "MODEL_MANIFEST_SPEC_UNKNOWN": "BLOCK",
    "MODEL_MANIFEST_STRING_INVALID": "BLOCK",
    "MODEL_MANIFEST_HASH_INVALID": "BLOCK",
    "MODEL_MANIFEST_TAMPERED": "BLOCK",
    "MODEL_VERSION_INVALID": "BLOCK",
}
_RANK = {"ALLOW": 1, "REVIEW": 2, "HOLD": 3, "BLOCK": 4}


def _decision(effect: str, codes: list[str], current_hash=None, approved_hash=None) -> dict:
    return {
        "spec": SPEC,
        "effect": effect,
        "change_codes": sorted(set(codes)),
        "current_manifest_hash": current_hash,
        "approved_manifest_hash": approved_hash,
    }


def assess_model_change(
    current_manifest: Any,
    registered_models: Mapping[str, Any],
    *,
    claimed_model_id: str | None = None,
) -> dict:
    try:
        current = validate_manifest(current_manifest)
    except ModelManifestError as exc:
        return _decision("BLOCK", [exc.code])
    if claimed_model_id is not None and claimed_model_id != current["model_id"]:
        return _decision(
            "BLOCK", ["MODEL_IDENTITY_CLAIM_MISMATCH"], current["manifest_hash"])
    if not isinstance(registered_models, Mapping) or current["model_id"] not in registered_models:
        return _decision("BLOCK", ["MODEL_NOT_REGISTERED"], current["manifest_hash"])
    try:
        approved = validate_manifest(registered_models[current["model_id"]])
    except ModelManifestError as exc:
        return _decision("BLOCK", [exc.code], current["manifest_hash"])
    if approved["model_id"] != current["model_id"]:
        return _decision(
            "BLOCK", ["MODEL_REGISTRY_ID_MISMATCH"],
            current["manifest_hash"], approved["manifest_hash"])
    changes = detect_changes(current, approved)
    effect = max((_IMPACT[code] for code in changes), key=_RANK.__getitem__)
    return _decision(effect, changes, current["manifest_hash"], approved["manifest_hash"])
