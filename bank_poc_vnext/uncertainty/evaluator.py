"""Fail-closed evaluation of descriptive uncertainty evidence."""
from __future__ import annotations

from typing import Any

from .distribution import DistributionError, LABELS, validate_distribution
from .metrics import compute_metrics
from .policy import UncertaintyPolicyError, load_policy

SPEC = "runtimetrust-uncertainty-decision-v0.3"


def _blocked(code: str) -> dict:
    return {
        "spec": SPEC,
        "effect": "BLOCK",
        "reason_codes": [code],
        "distribution_hash": None,
        "metrics": None,
        "policy": None,
    }


def evaluate_uncertainty(probabilities: Any, policy: Any, *, labels: Any = LABELS) -> dict:
    try:
        distribution = validate_distribution(probabilities, labels)
    except DistributionError as exc:
        return _blocked(exc.code)
    try:
        checked_policy = load_policy(policy)
    except UncertaintyPolicyError as exc:
        return _blocked(exc.code)
    metrics = compute_metrics(distribution["probabilities"])
    hold = checked_policy["hold"]
    review = checked_policy["review"]
    reasons = []
    if metrics["normalized_entropy"] > hold["max_normalized_entropy"]:
        reasons.append("UNCERTAINTY_HIGH_ENTROPY")
    if metrics["top1_top2_margin"] < hold["min_top1_top2_margin"]:
        reasons.append("UNCERTAINTY_LOW_MARGIN")
    if reasons:
        effect = "HOLD"
    else:
        if metrics["normalized_entropy"] > review["max_normalized_entropy"]:
            reasons.append("UNCERTAINTY_ENTROPY_REVIEW")
        if metrics["top1_top2_margin"] < review["min_top1_top2_margin"]:
            reasons.append("UNCERTAINTY_MARGIN_REVIEW")
        effect = "REVIEW" if reasons else "ALLOW"
        if not reasons:
            reasons.append("UNCERTAINTY_WITHIN_POC_BOUNDS")
    return {
        "spec": SPEC,
        "effect": effect,
        "reason_codes": sorted(reasons),
        "distribution_hash": distribution["distribution_hash"],
        "metrics": metrics,
        "policy": {
            "policy_id": checked_policy["policy_id"],
            "version": checked_policy["version"],
            "authority": checked_policy["authority"],
            "sha256": checked_policy["policy_hash"],
        },
    }
