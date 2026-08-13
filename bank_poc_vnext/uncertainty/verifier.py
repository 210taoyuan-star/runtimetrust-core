"""Independent replay of uncertainty metrics and policy outcome."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .distribution import LABELS
from .evaluator import evaluate_uncertainty

_FIELDS = ("spec", "effect", "reason_codes", "distribution_hash", "metrics", "policy")


def verify_uncertainty(probabilities: Any, recorded: Any, trusted_policy: Any,
                       *, labels: Any = LABELS) -> dict:
    expected = evaluate_uncertainty(probabilities, trusted_policy, labels=labels)
    findings = []
    if not isinstance(recorded, Mapping):
        findings.append({"code": "UNCERTAINTY_DECISION_NOT_OBJECT"})
    else:
        for field in _FIELDS:
            if recorded.get(field) != expected[field]:
                findings.append({"code": "UNCERTAINTY_DECISION_MISMATCH", "field": field})
    return {
        "spec": "runtimetrust-uncertainty-verification-v0.3",
        "valid": not findings,
        "findings": findings,
        "recomputed": expected,
    }
