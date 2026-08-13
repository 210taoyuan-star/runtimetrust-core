"""Strict policy contract for descriptive uncertainty metrics."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

SPEC = "runtimetrust-uncertainty-policy-v0.3"
_FIELDS = frozenset({
    "spec", "policy_id", "version", "authority", "review", "hold", "policy_hash",
})
_BOUND_FIELDS = frozenset({"max_normalized_entropy", "min_top1_top2_margin"})


class UncertaintyPolicyError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def policy_hash(value: Mapping[str, Any]) -> str:
    payload = {key: deepcopy(item) for key, item in value.items() if key != "policy_hash"}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _bound(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_BOUND_TYPE_INVALID", field)
    numeric = float(value)
    if not 0.0 <= numeric <= 1.0:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_BOUND_RANGE_INVALID", field)
    return numeric


def validate_policy(value: Any) -> dict:
    if not isinstance(value, Mapping):
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_NOT_OBJECT")
    unknown = sorted(set(value) - _FIELDS)
    missing = sorted(_FIELDS - set(value))
    if unknown:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_FIELD_MISSING", ",".join(missing))
    if value["spec"] != SPEC:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_SPEC_UNKNOWN")
    for field in ("policy_id", "version", "authority"):
        if not isinstance(value[field], str) or not value[field].strip():
            raise UncertaintyPolicyError("UNCERTAINTY_POLICY_STRING_INVALID", field)
    supplied = value["policy_hash"]
    if not isinstance(supplied, str) or supplied != policy_hash(value):
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_TAMPERED")
    for level in ("review", "hold"):
        bounds = value[level]
        if not isinstance(bounds, Mapping) or set(bounds) != _BOUND_FIELDS:
            raise UncertaintyPolicyError("UNCERTAINTY_POLICY_BOUNDS_INVALID", level)
        for field in _BOUND_FIELDS:
            _bound(bounds[field], f"{level}.{field}")
    if value["hold"]["max_normalized_entropy"] < value["review"]["max_normalized_entropy"]:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_ENTROPY_ORDER_INVALID")
    if value["hold"]["min_top1_top2_margin"] > value["review"]["min_top1_top2_margin"]:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_MARGIN_ORDER_INVALID")
    return deepcopy(dict(value))


def load_policy(source: str | Path | Mapping[str, Any]) -> dict:
    if isinstance(source, Mapping):
        return validate_policy(source)
    if not isinstance(source, (str, Path)):
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_NOT_OBJECT")
    try:
        parsed = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UncertaintyPolicyError("UNCERTAINTY_POLICY_LOAD_FAILED", type(exc).__name__) from exc
    return validate_policy(parsed)
