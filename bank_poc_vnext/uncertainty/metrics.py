"""Descriptive distribution metrics; no calibration or correctness claims."""
from __future__ import annotations

import math
from collections.abc import Sequence

ROUND_DIGITS = 12


def compute_metrics(probabilities: Sequence[float]) -> dict:
    ordered = sorted((float(value) for value in probabilities), reverse=True)
    entropy = -math.fsum(value * math.log(value, 2)
                         for value in probabilities if value > 0.0)
    normalized_entropy = entropy / math.log(len(probabilities), 2)
    return {
        "normalized_entropy": round(normalized_entropy, ROUND_DIGITS),
        "top1_probability": round(ordered[0], ROUND_DIGITS),
        "top1_top2_margin": round(ordered[0] - ordered[1], ROUND_DIGITS),
    }
