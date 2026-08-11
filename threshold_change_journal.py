"""Single-writer governance journal for threshold changes.

`threshold_change_evidence.emit_threshold_change` owns review/evidence semantics.
This wrapper owns concurrency: all writers for one governance journal take the
same OS file lock around ledger seal, envelope sequence selection, signing, and
envelope append.

Use a dedicated threshold-change ledger/envelope pair. Do not point this journal
at an evidence file that has writers which do not participate in this lock.
"""
from __future__ import annotations

import fcntl
from pathlib import Path
from typing import Any, Mapping

import threshold_change_evidence as evidence

SPEC = "runtimetrust-threshold-change-journal-v1"


class ThresholdChangeJournal:
    def __init__(self, *, ledger_path: Path, envelope_path: Path,
                 signer: Any, audit_integrity_module=None,
                 receipt_envelope_module=None):
        self.ledger_path = Path(ledger_path)
        self.envelope_path = Path(envelope_path)
        self.lock_path = self.envelope_path.with_name(self.envelope_path.name + ".lock")
        self.signer = signer
        self.audit_integrity_module = audit_integrity_module
        self.receipt_envelope_module = receipt_envelope_module

    def change(self, *, change_id: str, threshold: Any, proposed: Any,
               by: str, threshold_provenance: Mapping[str, Any]) -> dict:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                return evidence.emit_threshold_change(
                    change_id=change_id,
                    threshold=threshold,
                    proposed=proposed,
                    by=by,
                    threshold_provenance=threshold_provenance,
                    ledger_path=self.ledger_path,
                    envelope_path=self.envelope_path,
                    signer=self.signer,
                    audit_integrity_module=self.audit_integrity_module,
                    receipt_envelope_module=self.receipt_envelope_module,
                )
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def replay(self, *, base_thresholds: Mapping[str, Any],
               threshold_provenance: Mapping[str, Any],
               verify_chain: Any, envelopes: list[dict]) -> dict:
        return evidence.replay_effective_thresholds(
            base_thresholds=base_thresholds,
            envelopes=envelopes,
            threshold_provenance=threshold_provenance,
            verify_chain=verify_chain,
        )
