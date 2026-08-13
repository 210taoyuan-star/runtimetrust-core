"""Orchestration seam that adds authorization without changing RuntimeTrust core."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any

import safety_decision
from ai_command_validation import validate_ai_command

from .authorization.engine import authorize
from .authorization.models import validate_request
from .decision_controller import combine
from .decision_schema_v2 import build_decision_v2
from .decision_controller import combine_with_model
from .decision_schema_v2_1 import build_decision_v2_1
from .model_assurance.impact_checker import assess_model_change
from .decision_controller import combine_with_uncertainty
from .decision_schema_v2_2 import build_decision_v2_2
from .uncertainty.evaluator import evaluate_uncertainty


def evaluate(
    command: Mapping[str, Any],
    authorization_request: Mapping[str, Any],
    authorization_policy: Mapping[str, Any],
    probabilities: Sequence[float],
    lang: str,
    safety_policy: Any,
) -> dict:
    validated_command = validate_ai_command(command)
    validated_authorization_request = validate_request(authorization_request)
    authorization = authorize(validated_authorization_request, authorization_policy)
    safety = safety_decision.decide(probabilities, lang, safety_policy)
    combined = combine(authorization, safety)
    decision_v2 = build_decision_v2(
        validated_authorization_request["request_id"], authorization, safety)
    record = {
        "ai_proposal": validated_command,
        "authorization_request": validated_authorization_request,
        "authorization_decision": authorization,
        "runtime_decision": safety,
        "combined_decision": combined,
        "decision_v2": decision_v2,
        "poc_claim_boundary": "BANK_POC_VNEXT_0_1",
    }
    return {"authorization": authorization, "safety": safety,
            "combined": combined, "decision_v2": decision_v2, "record": record}


def issue_receipt(evaluation: Mapping[str, Any], signer: Any,
                  seq: int = 0, prev_hash: str = "") -> dict:
    """Use the existing receipt interface; signing failures propagate closed."""
    return signer.sign(dict(evaluation["record"]), seq, prev_hash)


def evaluate_with_model_assurance(
    command: Mapping[str, Any],
    authorization_request: Mapping[str, Any],
    authorization_policy: Mapping[str, Any],
    current_model_manifest: Any,
    registered_models: Mapping[str, Any],
    probabilities: Sequence[float],
    lang: str,
    safety_policy: Any,
) -> dict:
    """v0.2 entry; the v0.1 ``evaluate`` API remains unchanged."""
    validated_command = validate_ai_command(command)
    validated_request = validate_request(authorization_request)
    authorization = authorize(validated_request, authorization_policy)
    model_assurance = assess_model_change(
        current_model_manifest,
        registered_models,
        claimed_model_id=validated_command["model"],
    )
    safety = safety_decision.decide(probabilities, lang, safety_policy)
    combined = combine_with_model(authorization, model_assurance, safety)
    decision_v2_1 = build_decision_v2_1(
        validated_request["request_id"], authorization, model_assurance, safety)
    record = {
        "ai_proposal": validated_command,
        "authorization_request": validated_request,
        "authorization_decision": authorization,
        "model_manifest": deepcopy(current_model_manifest),
        "model_assurance_decision": model_assurance,
        "runtime_decision": safety,
        "combined_decision": combined,
        "decision_v2_1": decision_v2_1,
        "poc_claim_boundary": "BANK_POC_VNEXT_0_2_MODEL_CHANGE_ASSURANCE",
    }
    return {
        "authorization": authorization,
        "model_assurance": model_assurance,
        "safety": safety,
        "combined": combined,
        "decision_v2_1": decision_v2_1,
        "record": record,
    }


def evaluate_with_uncertainty_governance(
    command: Mapping[str, Any],
    authorization_request: Mapping[str, Any],
    authorization_policy: Mapping[str, Any],
    current_model_manifest: Any,
    registered_models: Mapping[str, Any],
    probabilities: Sequence[float],
    uncertainty_policy: Any,
    lang: str,
    safety_policy: Any,
) -> dict:
    """v0.3 entry; uncertainty is computed from the same S-axis distribution."""
    validated_command = validate_ai_command(command)
    validated_request = validate_request(authorization_request)
    authorization = authorize(validated_request, authorization_policy)
    model_assurance = assess_model_change(
        current_model_manifest, registered_models,
        claimed_model_id=validated_command["model"])
    uncertainty = evaluate_uncertainty(probabilities, uncertainty_policy)
    safety = safety_decision.decide(probabilities, lang, safety_policy)
    combined = combine_with_uncertainty(
        authorization, model_assurance, uncertainty, safety)
    decision_v2_2 = build_decision_v2_2(
        validated_request["request_id"], authorization, model_assurance,
        uncertainty, safety)
    record = {
        "ai_proposal": validated_command,
        "authorization_request": validated_request,
        "authorization_decision": authorization,
        "model_manifest": deepcopy(current_model_manifest),
        "model_assurance_decision": model_assurance,
        "uncertainty_decision": uncertainty,
        "runtime_decision": safety,
        "combined_decision": combined,
        "decision_v2_2": decision_v2_2,
        "poc_claim_boundary": "BANK_POC_VNEXT_0_3_DESCRIPTIVE_UNCERTAINTY_NOT_CALIBRATED",
    }
    return {
        "authorization": authorization,
        "model_assurance": model_assurance,
        "uncertainty": uncertainty,
        "safety": safety,
        "combined": combined,
        "decision_v2_2": decision_v2_2,
        "record": record,
    }
