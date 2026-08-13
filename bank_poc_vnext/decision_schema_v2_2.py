"""Decision Schema v2.2 with descriptive uncertainty governance."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .decision_controller import DecisionCompositionError, combine_with_uncertainty

SPEC = "runtimetrust-decision-v2.2"
_FIELDS = frozenset({
    "spec", "decision_id", "request_id", "authorization", "model_assurance",
    "uncertainty", "safety", "final",
})
_FINAL_FIELDS = frozenset({
    "route", "authorization_effect", "model_assurance_effect", "uncertainty_effect",
    "safety_route", "reason_codes",
})


class DecisionSchemaV22Error(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DecisionSchemaV22Error("DECISION_V22_CANONICALIZATION_FAILED",
                                     type(exc).__name__) from exc


def decision_id(value: Mapping[str, Any]) -> str:
    payload = {key: deepcopy(item) for key, item in value.items() if key != "decision_id"}
    return hashlib.sha256(canonical(payload)).hexdigest()


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise DecisionSchemaV22Error("DECISION_V22_OBJECT_INVALID", field)
    return value


def _expected_final(authorization, model_assurance, uncertainty, safety) -> dict:
    try:
        combined = combine_with_uncertainty(
            authorization, model_assurance, uncertainty, safety)
    except DecisionCompositionError as exc:
        raise DecisionSchemaV22Error("DECISION_V22_COMPOSITION_INVALID", str(exc)) from exc
    return {key: deepcopy(combined[key]) for key in _FINAL_FIELDS}


def validate_decision_v2_2(value: Any) -> dict:
    decision = _mapping(value, "decision")
    if set(decision) - _FIELDS:
        raise DecisionSchemaV22Error("DECISION_V22_FIELD_UNKNOWN")
    if _FIELDS - set(decision):
        raise DecisionSchemaV22Error("DECISION_V22_FIELD_MISSING")
    if decision["spec"] != SPEC:
        raise DecisionSchemaV22Error("DECISION_V22_SPEC_UNKNOWN")
    if not isinstance(decision["request_id"], str) or not decision["request_id"].strip():
        raise DecisionSchemaV22Error("DECISION_V22_REQUEST_ID_INVALID")
    supplied_id = decision["decision_id"]
    if (not isinstance(supplied_id, str) or len(supplied_id) != 64
            or any(ch not in "0123456789abcdef" for ch in supplied_id)):
        raise DecisionSchemaV22Error("DECISION_V22_ID_FORMAT_INVALID")
    authorization = _mapping(decision["authorization"], "authorization")
    model = _mapping(decision["model_assurance"], "model_assurance")
    uncertainty = _mapping(decision["uncertainty"], "uncertainty")
    safety = _mapping(decision["safety"], "safety")
    final = _mapping(decision["final"], "final")
    if authorization.get("spec") != "runtimetrust-authorization-decision-v0.1":
        raise DecisionSchemaV22Error("DECISION_V22_AUTHORIZATION_SPEC_INVALID")
    if model.get("spec") != "runtimetrust-model-assurance-decision-v0.2":
        raise DecisionSchemaV22Error("DECISION_V22_MODEL_SPEC_INVALID")
    if not isinstance(model.get("change_codes"), list):
        raise DecisionSchemaV22Error("DECISION_V22_MODEL_CHANGE_CODES_INVALID")
    if uncertainty.get("spec") != "runtimetrust-uncertainty-decision-v0.3":
        raise DecisionSchemaV22Error("DECISION_V22_UNCERTAINTY_SPEC_INVALID")
    if uncertainty.get("effect") not in {"ALLOW", "REVIEW", "HOLD", "BLOCK"}:
        raise DecisionSchemaV22Error("DECISION_V22_UNCERTAINTY_EFFECT_INVALID")
    if not isinstance(uncertainty.get("reason_codes"), list):
        raise DecisionSchemaV22Error("DECISION_V22_UNCERTAINTY_REASONS_INVALID")
    if uncertainty.get("effect") != "BLOCK":
        distribution_hash = uncertainty.get("distribution_hash")
        if (not isinstance(distribution_hash, str) or len(distribution_hash) != 64
                or any(ch not in "0123456789abcdef" for ch in distribution_hash)):
            raise DecisionSchemaV22Error("DECISION_V22_DISTRIBUTION_HASH_INVALID")
        if not isinstance(uncertainty.get("metrics"), Mapping):
            raise DecisionSchemaV22Error("DECISION_V22_UNCERTAINTY_METRICS_INVALID")
        policy = uncertainty.get("policy")
        if not isinstance(policy, Mapping) or not policy.get("sha256"):
            raise DecisionSchemaV22Error("DECISION_V22_UNCERTAINTY_POLICY_MISSING")
    threshold = safety.get("threshold_provenance")
    if not isinstance(threshold, Mapping) or not threshold.get("source"):
        raise DecisionSchemaV22Error("DECISION_V22_THRESHOLD_PROVENANCE_MISSING")
    if set(final) != _FINAL_FIELDS:
        raise DecisionSchemaV22Error("DECISION_V22_FINAL_FIELDS_INVALID")
    if dict(final) != _expected_final(authorization, model, uncertainty, safety):
        raise DecisionSchemaV22Error("DECISION_V22_FINAL_MISMATCH")
    if supplied_id != decision_id(decision):
        raise DecisionSchemaV22Error("DECISION_V22_ID_MISMATCH")
    return deepcopy(dict(decision))


def build_decision_v2_2(request_id: str, authorization: Mapping[str, Any],
                        model_assurance: Mapping[str, Any], uncertainty: Mapping[str, Any],
                        safety: Mapping[str, Any]) -> dict:
    if not isinstance(request_id, str) or not request_id.strip():
        raise DecisionSchemaV22Error("DECISION_V22_REQUEST_ID_INVALID")
    authorization = _mapping(authorization, "authorization")
    model_assurance = _mapping(model_assurance, "model_assurance")
    uncertainty = _mapping(uncertainty, "uncertainty")
    safety = _mapping(safety, "safety")
    value = {
        "spec": SPEC,
        "decision_id": "",
        "request_id": request_id,
        "authorization": deepcopy(dict(authorization)),
        "model_assurance": deepcopy(dict(model_assurance)),
        "uncertainty": deepcopy(dict(uncertainty)),
        "safety": deepcopy(dict(safety)),
        "final": _expected_final(authorization, model_assurance, uncertainty, safety),
    }
    value["decision_id"] = decision_id(value)
    return validate_decision_v2_2(value)


def verify_decision_v2_2(value: Any) -> dict:
    try:
        checked = validate_decision_v2_2(value)
        return {"spec": "runtimetrust-decision-v2.2-verification-v1", "valid": True,
                "decision_id": checked["decision_id"], "findings": []}
    except DecisionSchemaV22Error as exc:
        return {"spec": "runtimetrust-decision-v2.2-verification-v1", "valid": False,
                "decision_id": value.get("decision_id") if isinstance(value, Mapping) else None,
                "findings": [{"code": exc.code, "detail": exc.detail}]}
