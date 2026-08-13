"""Independent semantic replay for recorded authorization decisions."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .engine import authorize

_FIELDS = ("spec", "effect", "reason_codes", "matched_rule_ids", "request_hash", "policy")


def verify_authorization_decision(
    request: Mapping[str, Any], recorded: Any, trusted_policy: Mapping[str, Any]
) -> dict:
    expected = authorize(request, trusted_policy)
    findings = []
    if not isinstance(recorded, Mapping):
        findings.append({"code": "AUTH_DECISION_NOT_OBJECT"})
    else:
        for field in _FIELDS:
            if recorded.get(field) != expected[field]:
                findings.append({"code": "AUTH_DECISION_MISMATCH", "field": field})
    return {
        "spec": "runtimetrust-authorization-verification-v0.1",
        "valid": not findings,
        "findings": findings,
        "recomputed": expected,
    }
