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
