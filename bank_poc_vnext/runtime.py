"""Orchestration seam that adds authorization without changing RuntimeTrust core."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import safety_decision
from ai_command_validation import validate_ai_command

from .authorization.engine import authorize
from .authorization.models import validate_request
from .decision_controller import combine
from .decision_schema_v2 import build_decision_v2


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
