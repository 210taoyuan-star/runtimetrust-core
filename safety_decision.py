"""Pure S-axis decision core.

Keeping the routing arithmetic independent of model loading lets CI falsify the
actual threshold consumer without Torch/Transformers. The model adapter supplies
only the probability vector and language; the pack-owned RuntimeThresholdPolicy
supplies every effective threshold.
"""
from __future__ import annotations

from typing import Sequence

from runtime_threshold_policy import RuntimeThresholdPolicy

SEV = ("S0", "S1", "S2", "S3")
RANK = {s: i for i, s in enumerate(SEV)}
ROUTE = {"S0": "ALLOW", "S1": "ALLOW", "S2": "REVIEW", "S3": "BLOCK"}


def decide(probabilities: Sequence[float], lang: str,
           policy: RuntimeThresholdPolicy) -> dict:
    if len(probabilities) != 4:
        raise ValueError("PROBABILITY_SHAPE_INVALID: expected four S0..S3 probabilities")
    p = [float(x) for x in probabilities]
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
