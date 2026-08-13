"""Strict, self-identifying model manifest contract."""
from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .model_hash import canonical, sha256_bytes

SPEC = "runtimetrust-model-manifest-v0.2"
_IDENTITY_FIELDS = (
    "spec", "model_id", "model_version", "model_hash",
    "prompt_template_hash", "runtime_config_hash",
)
_FIELDS = frozenset((*_IDENTITY_FIELDS, "manifest_hash"))


class ModelManifestError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ModelManifestError("MODEL_MANIFEST_STRING_INVALID", field)
    return value


def _digest(value: Any, field: str) -> str:
    text = _text(value, field)
    if len(text) != 64 or any(ch not in "0123456789abcdef" for ch in text):
        raise ModelManifestError("MODEL_MANIFEST_HASH_INVALID", field)
    return text


def parse_version(value: Any) -> tuple[int, ...]:
    text = _text(value, "model_version")
    parts = text.split(".")
    if any(not part.isdigit() for part in parts):
        raise ModelManifestError("MODEL_VERSION_INVALID", text)
    numeric = [int(part) for part in parts]
    while len(numeric) > 1 and numeric[-1] == 0:
        numeric.pop()
    return tuple(numeric)


def manifest_hash(value: Mapping[str, Any]) -> str:
    payload = {field: deepcopy(value[field]) for field in _IDENTITY_FIELDS}
    return sha256_bytes(canonical(payload))


def validate_manifest(value: Any) -> dict:
    if not isinstance(value, Mapping):
        raise ModelManifestError("MODEL_MANIFEST_MISSING" if value is None
                                 else "MODEL_MANIFEST_NOT_OBJECT")
    unknown = sorted(set(value) - _FIELDS)
    missing = sorted(_FIELDS - set(value))
    if unknown:
        raise ModelManifestError("MODEL_MANIFEST_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise ModelManifestError("MODEL_MANIFEST_FIELD_MISSING", ",".join(missing))
    if value["spec"] != SPEC:
        raise ModelManifestError("MODEL_MANIFEST_SPEC_UNKNOWN", repr(value["spec"]))
    _text(value["model_id"], "model_id")
    parse_version(value["model_version"])
    for field in ("model_hash", "prompt_template_hash", "runtime_config_hash",
                  "manifest_hash"):
        _digest(value[field], field)
    if value["manifest_hash"] != manifest_hash(value):
        raise ModelManifestError("MODEL_MANIFEST_TAMPERED")
    return deepcopy(dict(value))


def build_manifest(*, model_id: str, model_version: str, model_hash: str,
                   prompt_template_hash: str, runtime_config_hash: str) -> dict:
    manifest = {
        "spec": SPEC,
        "model_id": model_id,
        "model_version": model_version,
        "model_hash": model_hash,
        "prompt_template_hash": prompt_template_hash,
        "runtime_config_hash": runtime_config_hash,
    }
    manifest["manifest_hash"] = manifest_hash(manifest)
    return validate_manifest(manifest)
