"""Shared decision-evidence payload contract.

PR #1 owns the payload shape, not the asymmetric signature implementation.
Both the internal ledger and the future asymmetric envelope must consume the same
decision record, including threshold provenance. Dropping provenance at either
projection is a contract violation.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

SPEC = "runtimetrust-decision-evidence-contract-v1"


class DecisionEvidenceContractError(RuntimeError):
    pass


def _require_threshold_provenance(record: Mapping[str, Any]) -> None:
    p = record.get("threshold_provenance")
    if not isinstance(p, Mapping) or not p.get("source"):
        raise DecisionEvidenceContractError(
            "THRESHOLD_PROVENANCE_MISSING: decision record must carry the effective threshold source"
        )


def build_decision_record(base_record: Mapping[str, Any], *, threshold_provenance: Mapping[str, Any]) -> dict:
    record = deepcopy(dict(base_record))
    record["threshold_provenance"] = deepcopy(dict(threshold_provenance))
    _require_threshold_provenance(record)
    return record


def ledger_commit_input(record: Mapping[str, Any]) -> dict:
    """Exact record object the ledger layer must hash/seal."""
    _require_threshold_provenance(record)
    return deepcopy(dict(record))


def envelope_commit_input(record: Mapping[str, Any], *, ledger_record_hash: str) -> dict:
    """Record payload the asymmetric envelope layer must sign.

    The cryptographic envelope format belongs to the asymmetric-evidence PR. This
    contract only fixes the input boundary so provenance cannot disappear between
    the runtime decision and either evidence path.
    """
    _require_threshold_provenance(record)
    if not ledger_record_hash:
        raise DecisionEvidenceContractError(
            "LEDGER_RECORD_HASH_MISSING: envelope must cross-bind to the ledger record"
        )
    return {
        "spec": SPEC,
        "record": deepcopy(dict(record)),
        "ledger_record_hash": str(ledger_record_hash),
    }
