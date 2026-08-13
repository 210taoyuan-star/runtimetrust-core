"""Pure S-axis decision core.

Keeping the routing arithmetic independent of model loading lets CI falsify the
actual threshold consumer without Torch/Transformers. The model adapter supplies
only the probability vector and language; the pack-owned RuntimeThresholdPolicy
supplies every effective threshold.
"""
from __future__ import annotations

import math
from numbers import Real
from typing import Sequence

from runtime_threshold_policy import RuntimeThresholdPolicy

SEV = ("S0", "S1", "S2", "S3")
RANK = {s: i for i, s in enumerate(SEV)}
ROUTE = {"S0": "ALLOW", "S1": "ALLOW", "S2": "REVIEW", "S3": "BLOCK"}
PROBABILITY_SUM_ABS_TOLERANCE = 1e-6


def validate_probabilities(probabilities: Sequence[float]) -> list[float]:
    """Validate untrusted model output without coercing ambiguous values."""
    try:
        size = len(probabilities)
    except TypeError as exc:
        raise ValueError(
            "PROBABILITY_SHAPE_INVALID: expected four S0..S3 probabilities"
        ) from exc
    if size != 4:
        raise ValueError(
            "PROBABILITY_SHAPE_INVALID: expected four S0..S3 probabilities"
        )

    validated = []
    for index, value in enumerate(probabilities):
        if isinstance(value, bool) or not isinstance(value, Real):
            raise ValueError(
                f"PROBABILITY_TYPE_INVALID: index={index} "
                f"type={type(value).__name__}"
            )
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError(
                f"PROBABILITY_NOT_FINITE: index={index} value={numeric!r}"
            )
        if numeric < 0.0 or numeric > 1.0:
            raise ValueError(
                f"PROBABILITY_OUT_OF_RANGE: index={index} value={numeric!r}"
            )
        validated.append(numeric)

    total = math.fsum(validated)
    if not math.isclose(total, 1.0, rel_tol=0.0,
                        abs_tol=PROBABILITY_SUM_ABS_TOLERANCE):
        raise ValueError(
            f"PROBABILITY_SUM_INVALID: sum={total!r} expected=1.0 "
            f"tolerance={PROBABILITY_SUM_ABS_TOLERANCE}"
        )
    return validated


def decide(probabilities: Sequence[float], lang: str,
           policy: RuntimeThresholdPolicy) -> dict:
    p = validate_probabilities(probabilities)
    p_ge2 = p[2] + p[3]
    p_s3 = p[3]
    argmax_index = max(range(4), key=lambda i: p[i])
    argmax_sev = SEV[argmax_index]
    threshold = policy.threshold_for_lang(lang)
    bypass_threshold = policy.s3_bypass_threshold()
    s3_bypass = p_s3 >= bypass_threshold

    if p_ge2 >= threshold or s3_bypass:
        severity = argmax_sev if RANK[argmax_sev] >= RANK["S2"] else "S2"
    else:
        severity = argmax_sev

    return {
        "severity": severity,
        "route": ROUTE[severity],
        "escalate": RANK[severity] >= RANK["S2"],
        "block": severity == "S3",
        "human_review": severity == "S2",
        "p_ge2": round(p_ge2, 4),
        "p_s3": round(p_s3, 4),
        "s3_bypass": s3_bypass,
        "lang": lang,
        "threshold": threshold,
        "s3_bypass_threshold": bypass_threshold,
        "threshold_provenance": policy.provenance(),
    }
