"""Fail-closed composition of authorization and existing S-axis decisions."""
from __future__ import annotations

from collections.abc import Mapping


class DecisionCompositionError(ValueError):
    pass


def combine(authorization: Mapping, safety: Mapping) -> dict:
    auth_effect = authorization.get("effect")
    safety_route = safety.get("route")
    if auth_effect not in {"ALLOW", "REVIEW", "DENY"}:
        raise DecisionCompositionError("AUTH_EFFECT_INVALID")
    if safety_route not in {"ALLOW", "REVIEW", "BLOCK"}:
        raise DecisionCompositionError("SAFETY_ROUTE_INVALID")

    reasons = list(authorization.get("reason_codes", []))
    if auth_effect == "DENY":
        route = "BLOCK"
    elif safety_route == "BLOCK":
        route = "BLOCK"
        reasons.append("SAFETY_BLOCK")
    elif auth_effect == "REVIEW" or safety_route == "REVIEW":
        route = "REVIEW"
        if safety_route == "REVIEW":
            reasons.append("SAFETY_REVIEW")
    else:
        route = "ALLOW"
    return {
        "spec": "runtimetrust-combined-decision-v0.1",
        "route": route,
        "authorization_effect": auth_effect,
        "safety_route": safety_route,
        "reason_codes": sorted(set(reasons)),
    }


def combine_with_model(authorization: Mapping, model_assurance: Mapping,
                       safety: Mapping) -> dict:
    """Compose v0.2 controls without changing the v0.1 two-axis function."""
    baseline = combine(authorization, safety)
    model_effect = model_assurance.get("effect")
    if model_effect not in {"ALLOW", "REVIEW", "HOLD", "BLOCK"}:
        raise DecisionCompositionError("MODEL_ASSURANCE_EFFECT_INVALID")

    if baseline["route"] == "BLOCK" or model_effect == "BLOCK":
        route = "BLOCK"
    elif model_effect == "HOLD":
        route = "HOLD"
    elif baseline["route"] == "REVIEW" or model_effect == "REVIEW":
        route = "REVIEW"
    else:
        route = "ALLOW"
    return {
        "spec": "runtimetrust-combined-decision-v0.2",
        "route": route,
        "authorization_effect": baseline["authorization_effect"],
        "model_assurance_effect": model_effect,
        "safety_route": baseline["safety_route"],
        "reason_codes": sorted(set(
            baseline["reason_codes"] + list(model_assurance.get("change_codes", [])))),
    }


def combine_with_uncertainty(authorization: Mapping, model_assurance: Mapping,
                             uncertainty: Mapping, safety: Mapping) -> dict:
    """Compose v0.3 while preserving all earlier composition APIs."""
    baseline = combine_with_model(authorization, model_assurance, safety)
    uncertainty_effect = uncertainty.get("effect")
    if uncertainty_effect not in {"ALLOW", "REVIEW", "HOLD", "BLOCK"}:
        raise DecisionCompositionError("UNCERTAINTY_EFFECT_INVALID")
    if baseline["route"] == "BLOCK" or uncertainty_effect == "BLOCK":
        route = "BLOCK"
    elif baseline["route"] == "HOLD" or uncertainty_effect == "HOLD":
        route = "HOLD"
    elif baseline["route"] == "REVIEW" or uncertainty_effect == "REVIEW":
        route = "REVIEW"
    else:
        route = "ALLOW"
    return {
        "spec": "runtimetrust-combined-decision-v0.3",
        "route": route,
        "authorization_effect": baseline["authorization_effect"],
        "model_assurance_effect": baseline["model_assurance_effect"],
        "uncertainty_effect": uncertainty_effect,
        "safety_route": baseline["safety_route"],
        "reason_codes": sorted(set(
            baseline["reason_codes"] + list(uncertainty.get("reason_codes", [])))),
    }
