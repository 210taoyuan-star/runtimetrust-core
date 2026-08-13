"""Canonical probability-distribution contract independent of model claims."""
from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Sequence
from numbers import Real
from typing import Any

SPEC = "runtimetrust-prediction-distribution-v0.3"
LABELS = ("S0", "S1", "S2", "S3")
SUM_TOLERANCE = 1e-6


class DistributionError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def validate_distribution(probabilities: Any, labels: Any = LABELS) -> dict:
    try:
        checked_labels = tuple(labels)
    except TypeError as exc:
        raise DistributionError("UNCERTAINTY_LABEL_ORDER_INVALID") from exc
    if checked_labels != LABELS:
        raise DistributionError("UNCERTAINTY_LABEL_ORDER_INVALID")
    if isinstance(probabilities, (str, bytes)) or not isinstance(probabilities, Sequence):
        raise DistributionError("UNCERTAINTY_DISTRIBUTION_NOT_SEQUENCE")
    if len(probabilities) != len(LABELS):
        raise DistributionError("UNCERTAINTY_DISTRIBUTION_SHAPE_INVALID")
    values = []
    for index, value in enumerate(probabilities):
        if isinstance(value, bool) or not isinstance(value, Real):
            raise DistributionError("UNCERTAINTY_PROBABILITY_TYPE_INVALID", str(index))
        numeric = float(value)
        if not math.isfinite(numeric):
            raise DistributionError("UNCERTAINTY_PROBABILITY_NOT_FINITE", str(index))
        if numeric < 0.0 or numeric > 1.0:
            raise DistributionError("UNCERTAINTY_PROBABILITY_OUT_OF_RANGE", str(index))
        values.append(numeric)
    total = math.fsum(values)
    if not math.isclose(total, 1.0, rel_tol=0.0, abs_tol=SUM_TOLERANCE):
        raise DistributionError("UNCERTAINTY_PROBABILITY_SUM_INVALID", repr(total))
    payload = {"spec": SPEC, "labels": list(LABELS), "probabilities": values}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    payload["distribution_hash"] = hashlib.sha256(canonical).hexdigest()
    return payload
