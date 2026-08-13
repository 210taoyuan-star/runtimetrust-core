"""Decision Schema v2.1: v2 plus model-change assurance evidence."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .decision_controller import DecisionCompositionError, combine_with_model

SPEC = "runtimetrust-decision-v2.1"
_FIELDS = frozenset({
    "spec", "decision_id", "request_id", "authorization", "model_assurance",
    "safety", "final",
})
_FINAL_FIELDS = frozenset({
    "route", "authorization_effect", "model_assurance_effect", "safety_route",
    "reason_codes",
})


class DecisionSchemaV21Error(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DecisionSchemaV21Error(
            "DECISION_V21_CANONICALIZATION_FAILED", type(exc).__name__) from exc


def decision_id(value: Mapping[str, Any]) -> str:
    payload = {key: deepcopy(item) for key, item in value.items()
               if key != "decision_id"}
    return hashlib.sha256(canonical(payload)).hexdigest()


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DecisionSchemaV21Error("DECISION_V21_OBJECT_INVALID", field)
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DecisionSchemaV21Error("DECISION_V21_STRING_INVALID", field)
    return value


def _expected_final(authorization, model_assurance, safety) -> dict:
    try:
        combined = combine_with_model(authorization, model_assurance, safety)
    except DecisionCompositionError as exc:
        raise DecisionSchemaV21Error("DECISION_V21_COMPOSITION_INVALID", str(exc)) from exc
    return {key: deepcopy(combined[key]) for key in _FINAL_FIELDS}


def validate_decision_v2_1(value: Any) -> dict:
    decision = _mapping(value, "decision")
    unknown = sorted(set(decision) - _FIELDS)
    missing = sorted(_FIELDS - set(decision))
    if unknown:
        raise DecisionSchemaV21Error("DECISION_V21_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise DecisionSchemaV21Error("DECISION_V21_FIELD_MISSING", ",".join(missing))
    if decision["spec"] != SPEC:
        raise DecisionSchemaV21Error("DECISION_V21_SPEC_UNKNOWN")
    _text(decision["request_id"], "request_id")
    supplied_id = _text(decision["decision_id"], "decision_id")
    if len(supplied_id) != 64 or any(ch not in "0123456789abcdef" for ch in supplied_id):
        raise DecisionSchemaV21Error("DECISION_V21_ID_FORMAT_INVALID")

    authorization = _mapping(decision["authorization"], "authorization")
    assurance = _mapping(decision["model_assurance"], "model_assurance")
    safety = _mapping(decision["safety"], "safety")
    final = _mapping(decision["final"], "final")
    if authorization.get("spec") != "runtimetrust-authorization-decision-v0.1":
        raise DecisionSchemaV21Error("DECISION_V21_AUTHORIZATION_SPEC_INVALID")
    if assurance.get("spec") != "runtimetrust-model-assurance-decision-v0.2":
        raise DecisionSchemaV21Error("DECISION_V21_MODEL_ASSURANCE_SPEC_INVALID")
    if not isinstance(assurance.get("change_codes"), list):
        raise DecisionSchemaV21Error("DECISION_V21_MODEL_CHANGE_CODES_INVALID")
    threshold = safety.get("threshold_provenance")
    if not isinstance(threshold, Mapping) or not threshold.get("source"):
        raise DecisionSchemaV21Error("DECISION_V21_THRESHOLD_PROVENANCE_MISSING")
    if set(final) != _FINAL_FIELDS:
        raise DecisionSchemaV21Error("DECISION_V21_FINAL_FIELDS_INVALID")
    if dict(final) != _expected_final(authorization, assurance, safety):
        raise DecisionSchemaV21Error("DECISION_V21_FINAL_MISMATCH")
    if supplied_id != decision_id(decision):
        raise DecisionSchemaV21Error("DECISION_V21_ID_MISMATCH")
    return deepcopy(dict(decision))


def build_decision_v2_1(request_id: str, authorization: Mapping[str, Any],
                        model_assurance: Mapping[str, Any],
                        safety: Mapping[str, Any]) -> dict:
    _text(request_id, "request_id")
    auth_copy = deepcopy(dict(_mapping(authorization, "authorization")))
    assurance_copy = deepcopy(dict(_mapping(model_assurance, "model_assurance")))
    safety_copy = deepcopy(dict(_mapping(safety, "safety")))
    value = {
        "spec": SPEC,
        "decision_id": "",
        "request_id": request_id,
        "authorization": auth_copy,
        "model_assurance": assurance_copy,
        "safety": safety_copy,
        "final": _expected_final(auth_copy, assurance_copy, safety_copy),
    }
    value["decision_id"] = decision_id(value)
    return validate_decision_v2_1(value)


def verify_decision_v2_1(value: Any) -> dict:
    try:
        checked = validate_decision_v2_1(value)
        return {
            "spec": "runtimetrust-decision-v2.1-verification-v1",
            "valid": True,
            "decision_id": checked["decision_id"],
            "findings": [],
        }
    except DecisionSchemaV21Error as exc:
        return {
            "spec": "runtimetrust-decision-v2.1-verification-v1",
            "valid": False,
            "decision_id": value.get("decision_id") if isinstance(value, Mapping) else None,
            "findings": [{"code": exc.code, "detail": exc.detail}],
        }
