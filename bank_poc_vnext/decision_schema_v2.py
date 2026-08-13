"""Canonical Decision Schema v2 for the bank PoC control layer.

The schema binds authorization, safety and their composed final route into one
deterministic object. It intentionally carries no wall-clock timestamp: equal
trusted inputs must produce byte-identical decisions and the receipt supplies
ordering, signing and external time/anchor evidence.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .decision_controller import DecisionCompositionError, combine

SPEC = "runtimetrust-decision-v2"
_FIELDS = frozenset({
    "spec", "decision_id", "request_id", "authorization", "safety", "final",
})
_FINAL_FIELDS = frozenset({
    "route", "authorization_effect", "safety_route", "reason_codes",
})


class DecisionSchemaV2Error(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DecisionSchemaV2Error(
            "DECISION_V2_CANONICALIZATION_FAILED", type(exc).__name__) from exc


def _identity_payload(decision: Mapping[str, Any]) -> dict:
    return {key: deepcopy(value) for key, value in decision.items()
            if key != "decision_id"}


def decision_id(decision: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(_identity_payload(decision))).hexdigest()


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DecisionSchemaV2Error("DECISION_V2_STRING_INVALID", field)
    return value


def _require_mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DecisionSchemaV2Error("DECISION_V2_OBJECT_INVALID", field)
    return value


def _expected_final(authorization: Mapping[str, Any], safety: Mapping[str, Any]) -> dict:
    try:
        composed = combine(authorization, safety)
    except DecisionCompositionError as exc:
        raise DecisionSchemaV2Error("DECISION_V2_COMPOSITION_INVALID", str(exc)) from exc
    return {key: deepcopy(composed[key]) for key in _FINAL_FIELDS}


def validate_decision_v2(value: Any) -> dict:
    decision = _require_mapping(value, "decision")
    unknown = sorted(set(decision) - _FIELDS)
    missing = sorted(_FIELDS - set(decision))
    if unknown:
        raise DecisionSchemaV2Error("DECISION_V2_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise DecisionSchemaV2Error("DECISION_V2_FIELD_MISSING", ",".join(missing))
    if decision["spec"] != SPEC:
        raise DecisionSchemaV2Error("DECISION_V2_SPEC_UNKNOWN", repr(decision["spec"]))
    _text(decision["request_id"], "request_id")
    supplied_id = _text(decision["decision_id"], "decision_id")
    if len(supplied_id) != 64 or any(ch not in "0123456789abcdef" for ch in supplied_id):
        raise DecisionSchemaV2Error("DECISION_V2_ID_FORMAT_INVALID")

    authorization = _require_mapping(decision["authorization"], "authorization")
    safety = _require_mapping(decision["safety"], "safety")
    final = _require_mapping(decision["final"], "final")
    if set(final) != _FINAL_FIELDS:
        raise DecisionSchemaV2Error("DECISION_V2_FINAL_FIELDS_INVALID")
    if authorization.get("spec") != "runtimetrust-authorization-decision-v0.1":
        raise DecisionSchemaV2Error("DECISION_V2_AUTHORIZATION_SPEC_INVALID")
    if not isinstance(authorization.get("request_hash"), str):
        raise DecisionSchemaV2Error("DECISION_V2_REQUEST_HASH_MISSING")
    provenance = authorization.get("policy")
    if (not isinstance(provenance, Mapping)
            or not all(provenance.get(key) for key in ("policy_id", "version", "sha256"))):
        raise DecisionSchemaV2Error("DECISION_V2_AUTHORIZATION_PROVENANCE_MISSING")
    threshold = safety.get("threshold_provenance")
    if not isinstance(threshold, Mapping) or not threshold.get("source"):
        raise DecisionSchemaV2Error("DECISION_V2_THRESHOLD_PROVENANCE_MISSING")

    expected_final = _expected_final(authorization, safety)
    if dict(final) != expected_final:
        raise DecisionSchemaV2Error("DECISION_V2_FINAL_MISMATCH")
    expected_id = decision_id(decision)
    if supplied_id != expected_id:
        raise DecisionSchemaV2Error("DECISION_V2_ID_MISMATCH")
    return deepcopy(dict(decision))


def build_decision_v2(
    request_id: str,
    authorization: Mapping[str, Any],
    safety: Mapping[str, Any],
) -> dict:
    _text(request_id, "request_id")
    auth_copy = deepcopy(dict(_require_mapping(authorization, "authorization")))
    safety_copy = deepcopy(dict(_require_mapping(safety, "safety")))
    decision = {
        "spec": SPEC,
        "decision_id": "",
        "request_id": request_id,
        "authorization": auth_copy,
        "safety": safety_copy,
        "final": _expected_final(auth_copy, safety_copy),
    }
    decision["decision_id"] = decision_id(decision)
    return validate_decision_v2(decision)


def verify_decision_v2(value: Any) -> dict:
    try:
        checked = validate_decision_v2(value)
        return {
            "spec": "runtimetrust-decision-v2-verification-v1",
            "valid": True,
            "decision_id": checked["decision_id"],
            "findings": [],
        }
    except DecisionSchemaV2Error as exc:
        return {
            "spec": "runtimetrust-decision-v2-verification-v1",
            "valid": False,
            "decision_id": value.get("decision_id") if isinstance(value, Mapping) else None,
            "findings": [{"code": exc.code, "detail": exc.detail}],
        }
