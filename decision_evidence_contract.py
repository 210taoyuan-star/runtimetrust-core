"""Shared decision-evidence payload contract.

The runtime decision, internal ledger, and asymmetric envelope must consume the
same canonical decision record. Threshold provenance is always required. When
F-axis fiduciary evaluation actually ran, the effective fiduciary rule
provenance is required too. Dropping either provenance field at an evidence
projection is a contract violation.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping, Optional

SPEC = "runtimetrust-decision-evidence-contract-v1"


class DecisionEvidenceContractError(RuntimeError):
    pass


def _require_threshold_provenance(record: Mapping[str, Any]) -> None:
    p = record.get("threshold_provenance")
    if not isinstance(p, Mapping) or not p.get("source"):
        raise DecisionEvidenceContractError(
            "THRESHOLD_PROVENANCE_MISSING: decision record must carry the effective threshold source"
        )


def _require_fiduciary_provenance_when_evaluated(record: Mapping[str, Any]) -> None:
    if not record.get("fiduciary_evaluated"):
        return
    p = record.get("fiduciary_rule_provenance")
    if not isinstance(p, Mapping) or not p.get("source"):
        raise DecisionEvidenceContractError(
            "FIDUCIARY_PROVENANCE_MISSING: F-axis evaluation ran but effective fiduciary rule source is absent"
        )


def _validate(record: Mapping[str, Any]) -> None:
    _require_threshold_provenance(record)
    _require_fiduciary_provenance_when_evaluated(record)


def build_decision_record(
    base_record: Mapping[str, Any], *,
    threshold_provenance: Mapping[str, Any],
    fiduciary_rule_provenance: Optional[Mapping[str, Any]] = None,
) -> dict:
    record = deepcopy(dict(base_record))
    record["threshold_provenance"] = deepcopy(dict(threshold_provenance))
    if fiduciary_rule_provenance is not None:
        record["fiduciary_rule_provenance"] = deepcopy(dict(fiduciary_rule_provenance))
    _validate(record)
    return record


def ledger_commit_input(record: Mapping[str, Any]) -> dict:
    """Exact record object the ledger layer must hash/seal."""
    _validate(record)
    return deepcopy(dict(record))


def envelope_commit_input(record: Mapping[str, Any], *, ledger_record_hash: str) -> dict:
    """Record payload the asymmetric envelope layer must sign."""
    _validate(record)
    if not ledger_record_hash:
        raise DecisionEvidenceContractError(
            "LEDGER_RECORD_HASH_MISSING: envelope must cross-bind to the ledger record"
        )
    return {
        "spec": SPEC,
        "record": deepcopy(dict(record)),
        "ledger_record_hash": str(ledger_record_hash),
    }
