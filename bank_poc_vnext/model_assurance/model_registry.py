"""Versioned provenance contract for approved-model registry artifacts."""
from __future__ import annotations

import json
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from .model_hash import canonical, sha256_bytes
from .model_manifest import ModelManifestError, validate_manifest

SPEC = "runtimetrust-model-registry-v0.2"
_FIELDS = frozenset({
    "spec", "registry_id", "version", "approval_status", "authority",
    "models", "registry_hash",
})
_STATUSES = frozenset({"POC_BASELINE", "BANK_APPROVED"})


class ModelRegistryError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def registry_hash(value: Mapping[str, Any]) -> str:
    payload = {key: deepcopy(item) for key, item in value.items()
               if key != "registry_hash"}
    return sha256_bytes(canonical(payload))


def validate_registry(value: Any) -> dict:
    if not isinstance(value, Mapping):
        raise ModelRegistryError("MODEL_REGISTRY_NOT_OBJECT")
    unknown = sorted(set(value) - _FIELDS)
    missing = sorted(_FIELDS - set(value))
    if unknown:
        raise ModelRegistryError("MODEL_REGISTRY_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise ModelRegistryError("MODEL_REGISTRY_FIELD_MISSING", ",".join(missing))
    if value["spec"] != SPEC:
        raise ModelRegistryError("MODEL_REGISTRY_SPEC_UNKNOWN")
    for field in ("registry_id", "version", "authority"):
        if not isinstance(value[field], str) or not value[field].strip():
            raise ModelRegistryError("MODEL_REGISTRY_STRING_INVALID", field)
    if value["approval_status"] not in _STATUSES:
        raise ModelRegistryError("MODEL_REGISTRY_STATUS_INVALID")
    if not isinstance(value["models"], list) or not value["models"]:
        raise ModelRegistryError("MODEL_REGISTRY_MODELS_INVALID")
    models = []
    ids = set()
    for raw in value["models"]:
        try:
            manifest = validate_manifest(raw)
        except ModelManifestError as exc:
            raise ModelRegistryError("MODEL_REGISTRY_MANIFEST_INVALID", exc.code) from exc
        if manifest["model_id"] in ids:
            raise ModelRegistryError("MODEL_REGISTRY_MODEL_DUPLICATE", manifest["model_id"])
        ids.add(manifest["model_id"])
        models.append(manifest)
    supplied = value["registry_hash"]
    if (not isinstance(supplied, str) or len(supplied) != 64
            or any(ch not in "0123456789abcdef" for ch in supplied)):
        raise ModelRegistryError("MODEL_REGISTRY_HASH_INVALID")
    if supplied != registry_hash(value):
        raise ModelRegistryError("MODEL_REGISTRY_TAMPERED")
    checked = deepcopy(dict(value))
    checked["models"] = models
    return checked


def load_registry(source: str | Path | Mapping[str, Any]) -> dict:
    if isinstance(source, Mapping):
        return validate_registry(source)
    try:
        parsed = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ModelRegistryError("MODEL_REGISTRY_LOAD_FAILED", type(exc).__name__) from exc
    return validate_registry(parsed)


def registered_models(registry: Mapping[str, Any]) -> dict:
    checked = validate_registry(registry)
    return {manifest["model_id"]: manifest for manifest in checked["models"]}


def registry_provenance(registry: Mapping[str, Any]) -> dict:
    checked = validate_registry(registry)
    return {key: checked[key] for key in (
        "registry_id", "version", "approval_status", "authority", "registry_hash")}
