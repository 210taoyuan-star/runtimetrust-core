"""Deployment-time enforcement for threshold source selection.

`probe_meta_only` is a migration/debug escape hatch, not a normal production
source. Visibility in provenance is necessary but insufficient: Active mode must
refuse it unless the approval artifact explicitly grants that capability.
"""
from __future__ import annotations

from collections.abc import Iterable

import threshold_source as ts

SPEC = "runtimetrust-deployment-threshold-gate-v1"
ESCAPE_CAPABILITY = "threshold_probe_meta_escape"


class DeploymentThresholdGateError(RuntimeError):
    pass


def validate_threshold_source(*, active_mode: bool,
                              approved_capabilities: Iterable[str] = ()) -> dict:
    approved = set(approved_capabilities)
    escape = ts.escape_hatch_active()

    if active_mode and escape and ESCAPE_CAPABILITY not in approved:
        raise DeploymentThresholdGateError(
            "ESCAPE_HATCH_NOT_APPROVED: Active mode requested with "
            "RRCA_THRESHOLD_SOURCE=probe_meta_only, but approval capabilities do not "
            f"include {ESCAPE_CAPABILITY}"
        )

    return {
        "spec": SPEC,
        "active_mode": bool(active_mode),
        "threshold_source": "PROBE_META_ONLY" if escape else "JURISDICTION_PACK",
        "escape_hatch_active": escape,
        "escape_hatch_approved": (not escape) or (ESCAPE_CAPABILITY in approved),
        "required_capability": ESCAPE_CAPABILITY if escape else None,
    }
