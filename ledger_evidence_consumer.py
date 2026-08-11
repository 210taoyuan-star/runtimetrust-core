"""Ledger evidence consumer for runtime decisions.

This module owns one boundary only: the record handed to the existing
``audit_integrity.append_sealed_record`` implementation must already satisfy the
shared decision-evidence contract.

It deliberately does NOT reimplement ledger canonicalisation, hashing, HMAC, or
normalisation. Those remain owned by ``audit_integrity``. Duplicating them here
would create exactly the second-source-of-truth problem this closure is meant to
remove.
"""
from __future__ import annotations

from typing import Any, Mapping

from decision_evidence_contract import ledger_commit_input

SPEC = "runtimetrust-ledger-evidence-consumer-v1"


class LedgerEvidenceConsumerError(RuntimeError):
    pass


def _die(code: str, detail: str) -> None:
    raise LedgerEvidenceConsumerError(f"{code}: {detail}")


def append_decision_record(record: Mapping[str, Any], ledger_path,
                           *, audit_integrity_module=None) -> dict:
    """Append one runtime decision through the existing ledger backend."""
    payload = ledger_commit_input(record)

    if audit_integrity_module is None:
        try:
            import audit_integrity as audit_integrity_module  # type: ignore
        except Exception as exc:  # noqa: BLE001
            _die("AUDIT_BACKEND_UNAVAILABLE",
                 f"cannot import audit_integrity: {type(exc).__name__}: {exc}")

    append = getattr(audit_integrity_module, "append_sealed_record", None)
    if not callable(append):
        _die("AUDIT_APPEND_UNAVAILABLE",
             "audit_integrity.append_sealed_record is not callable")

    sealed = append(payload, ledger_path)
    if not isinstance(sealed, Mapping):
        _die("LEDGER_SEAL_RESULT_INVALID",
             f"append_sealed_record returned {type(sealed).__name__}, expected mapping")

    # The existing ledger implementation deep-copies the input and adds seal
    # fields. Every provenance field present at the canonical decision boundary
    # must therefore survive byte-for-byte into the sealed record.
    for key, expected in payload.items():
        if not key.endswith("_provenance"):
            continue
        if sealed.get(key) != expected:
            _die("LEDGER_PROVENANCE_DROPPED",
                 f"sealed ledger record does not preserve {key}")

    record_hash = sealed.get("record_hash")
    if not record_hash:
        _die("LEDGER_RECORD_HASH_MISSING",
             "sealed ledger record did not return record_hash")

    return dict(sealed)
