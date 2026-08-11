"""Evidence-first coordinator for adjustable threshold changes.

A threshold review result is not an applied change. This module makes the
receipt boundary explicit:

    review -> ledger seal -> asymmetric receipt -> APPLIED return value

If the receipt cannot be produced, the caller does not receive a new effective
threshold. Rejected proposals are also sealed and receipted so refusal history
cannot disappear.

Restart state is derived by replaying a *verified* signed receipt chain. There is
no second mutable settings file that can silently disagree with the evidence.
FIXED thresholds remain pack-replacement-only.
"""
from __future__ import annotations

import copy
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping

import threshold_contract as tc
from decision_evidence_contract import envelope_commit_input
from ledger_evidence_consumer import append_decision_record

SPEC = "runtimetrust-threshold-change-evidence-v1"

CODES = (
    "CHANGE_ID_MISSING",
    "THRESHOLD_PROVENANCE_MISSING",
    "SIGNER_NOT_CONFIGURED",
    "ENVELOPE_BACKEND_UNAVAILABLE",
    "ENVELOPE_BACKEND_INVALID",
    "ENVELOPE_SINK_INVALID",
    "CHANGE_RECEIPT_REQUIRED",
    "CHANGE_ENVELOPE_WRITE_FAILED",
    "VERIFIER_REQUIRED",
    "CHANGE_RECEIPT_CHAIN_INVALID",
    "CHANGE_REPLAY_RECORD_INVALID",
    "CHANGE_REPLAY_PROVENANCE_MISMATCH",
    "CHANGE_REPLAY_DUPLICATE_ID",
    "CHANGE_REPLAY_THRESHOLD_UNKNOWN",
    "CHANGE_REPLAY_STATE_MISMATCH",
    "CHANGE_REPLAY_REVIEW_MISMATCH",
)


class ThresholdChangeEvidenceError(RuntimeError):
    pass


def _die(code: str, detail: str) -> None:
    raise ThresholdChangeEvidenceError(f"{code}: {detail}")


def _require_provenance(p: Mapping[str, Any]) -> dict:
    if not isinstance(p, Mapping) or not p.get("source"):
        _die("THRESHOLD_PROVENANCE_MISSING",
             "threshold change must identify the effective threshold source")
    return copy.deepcopy(dict(p))


def build_review_event(*, change_id: str, threshold: tc.Threshold,
                       proposed: Any, by: str,
                       threshold_provenance: Mapping[str, Any]) -> tuple[dict, dict]:
    if not str(change_id).strip():
        _die("CHANGE_ID_MISSING", "change_id is required")
    provenance = _require_provenance(threshold_provenance)
    review = tc.propose_change(threshold, proposed, by=by)
    event = {
        "record_id": str(change_id),
        "record_type": "THRESHOLD_CHANGE_REVIEW",
        "spec": SPEC,
        "threshold_name": threshold.name,
        "before": threshold.describe(),
        "proposed": review["proposed"],
        "by": str(by),
        "review_status": "REVIEW_ACCEPTED" if review["accepted"] else "REVIEW_REJECTED",
        "review": copy.deepcopy(review),
        "threshold_provenance": provenance,
        "effect_semantics": (
            "APPLY_ONLY_AFTER_SIGNED_RECEIPT"
            if review["accepted"] else "NO_CHANGE"
        ),
        "fiduciary_evaluated": False,
    }
    return event, review


def _load_envelope_backend(module=None):
    if module is not None:
        return module
    try:
        import receipt_envelope as module  # type: ignore
    except Exception as exc:  # noqa: BLE001
        _die("ENVELOPE_BACKEND_UNAVAILABLE",
             f"cannot import receipt_envelope: {type(exc).__name__}: {exc}")
    return module


def _envelope_position(path: Path) -> tuple[int, str]:
    if not path.exists():
        return 0, ""
    last = None
    with path.open("r", encoding="utf-8") as fh:
        for raw in fh:
            if not raw.strip():
                continue
            last = json.loads(raw)
    if last is None:
        return 0, ""
    seq = last.get("seq")
    rh = last.get("record_hash")
    if not isinstance(seq, int) or not isinstance(rh, str) or not rh:
        _die("ENVELOPE_SINK_INVALID",
             "existing envelope sink has invalid final seq/record_hash")
    return seq + 1, rh


def _append_envelope(path: Path, envelope: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(dict(envelope), ensure_ascii=False,
                                sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except Exception as exc:  # noqa: BLE001
        _die("CHANGE_ENVELOPE_WRITE_FAILED",
             f"{type(exc).__name__}: {exc}")


def emit_threshold_change(*, change_id: str, threshold: tc.Threshold,
                          proposed: Any, by: str,
                          threshold_provenance: Mapping[str, Any],
                          ledger_path: Path, envelope_path: Path,
                          signer: Any,
                          audit_integrity_module=None,
                          receipt_envelope_module=None) -> dict:
    """Review + seal + sign one threshold change attempt.

    REJECTED: refusal receipt exists, threshold is unchanged.
    APPLIED: review accepted and signed receipt exists; caller may activate the
             returned ``effective_threshold``.

    Receipt/signing failure raises and returns no effective change.
    """
    if signer is None or not hasattr(signer, "sign"):
        _die("SIGNER_NOT_CONFIGURED",
             "adjustable threshold change requires a signed receipt before activation")

    event, review = build_review_event(
        change_id=change_id,
        threshold=threshold,
        proposed=proposed,
        by=by,
        threshold_provenance=threshold_provenance,
    )

    sealed = append_decision_record(
        event, ledger_path, audit_integrity_module=audit_integrity_module)

    full_ledger_hash = str(sealed["record_hash"])
    commit = envelope_commit_input(event, ledger_record_hash=full_ledger_hash)
    payload = dict(commit["record"])
    payload["ledger_record_hash"] = commit["ledger_record_hash"]

    re = _load_envelope_backend(receipt_envelope_module)
    seal = getattr(re, "seal_envelope", None)
    if not callable(seal):
        _die("ENVELOPE_BACKEND_INVALID", "receipt_envelope.seal_envelope is not callable")

    seq, prev_hash = _envelope_position(Path(envelope_path))
    try:
        envelope = seal(payload, seq, prev_hash, signer)
    except Exception as exc:  # noqa: BLE001
        _die("CHANGE_RECEIPT_REQUIRED",
             f"signed receipt could not be produced: {type(exc).__name__}: {exc}")

    _append_envelope(Path(envelope_path), envelope)

    if not review["accepted"]:
        return {
            "spec": SPEC,
            "status": "REJECTED",
            "applied": False,
            "effective_threshold": threshold,
            "review": review,
            "ledger_record_hash": full_ledger_hash,
            "receipt_record_hash": envelope.get("record_hash"),
            "envelope": envelope,
        }

    effective = replace(threshold, value=float(review["proposed"]))
    return {
        "spec": SPEC,
        "status": "APPLIED",
        "applied": True,
        "effective_threshold": effective,
        "review": review,
        "ledger_record_hash": full_ledger_hash,
        "receipt_record_hash": envelope.get("record_hash"),
        "envelope": envelope,
    }


def _require_verified_chain(envelopes: list[dict], verify_chain: Any) -> None:
    """Require an external cryptographic verifier; never trust raw JSON by default."""
    if not callable(verify_chain):
        _die("VERIFIER_REQUIRED",
             "restart replay requires a verifier for the signed envelope chain")
    try:
        verdict = verify_chain(envelopes)
    except Exception as exc:  # noqa: BLE001
        _die("CHANGE_RECEIPT_CHAIN_INVALID",
             f"verifier raised {type(exc).__name__}: {exc}")
    ok = verdict.get("ok") if isinstance(verdict, Mapping) else bool(verdict)
    if ok is not True:
        _die("CHANGE_RECEIPT_CHAIN_INVALID", f"verifier verdict={verdict!r}")


def replay_effective_thresholds(*, base_thresholds: Mapping[str, tc.Threshold],
                                envelopes: list[dict],
                                threshold_provenance: Mapping[str, Any],
                                verify_chain: Any) -> dict[str, tc.Threshold]:
    """Reconstruct effective adjustable thresholds from verified signed receipts.

    The jurisdiction pack is the immutable baseline. Only a cryptographically
    verified `THRESHOLD_CHANGE_REVIEW` envelope whose stored review recomputes
    against the current replay state may advance an effective value. Rejected
    receipts remain history but do not change state.

    Pack replacement starts a new overlay baseline: every replayed change must
    carry exactly the supplied threshold provenance.
    """
    _require_verified_chain(envelopes, verify_chain)
    expected_provenance = _require_provenance(threshold_provenance)
    current = dict(base_thresholds)
    seen_ids: set[str] = set()

    for envelope in envelopes:
        if not isinstance(envelope, Mapping):
            _die("CHANGE_REPLAY_RECORD_INVALID", "envelope is not a mapping")
        record = envelope.get("record")
        if not isinstance(record, Mapping):
            _die("CHANGE_REPLAY_RECORD_INVALID", "envelope.record is not a mapping")
        if record.get("record_type") != "THRESHOLD_CHANGE_REVIEW":
            continue

        if record.get("threshold_provenance") != expected_provenance:
            _die("CHANGE_REPLAY_PROVENANCE_MISMATCH",
                 f"change {record.get('record_id')} belongs to a different pack baseline")

        change_id = str(record.get("record_id", ""))
        if not change_id:
            _die("CHANGE_REPLAY_RECORD_INVALID", "change record has no record_id")
        if change_id in seen_ids:
            _die("CHANGE_REPLAY_DUPLICATE_ID", change_id)
        seen_ids.add(change_id)

        name = record.get("threshold_name")
        if name not in current:
            _die("CHANGE_REPLAY_THRESHOLD_UNKNOWN", f"{name!r}")
        before = current[name]
        if record.get("before") != before.describe():
            _die("CHANGE_REPLAY_STATE_MISMATCH",
                 f"{change_id}: stored before state does not match replay state for {name}")

        try:
            recomputed = tc.propose_change(before, record.get("proposed"),
                                           by=str(record.get("by", "")))
        except Exception as exc:  # noqa: BLE001
            _die("CHANGE_REPLAY_REVIEW_MISMATCH",
                 f"{change_id}: review cannot be recomputed: {type(exc).__name__}: {exc}")

        expected_status = "REVIEW_ACCEPTED" if recomputed["accepted"] else "REVIEW_REJECTED"
        stored_review = record.get("review")
        if (record.get("review_status") != expected_status
                or not isinstance(stored_review, Mapping)
                or bool(stored_review.get("accepted")) != bool(recomputed["accepted"])
                or stored_review.get("code") != recomputed.get("code")
                or stored_review.get("proposed") != recomputed.get("proposed")):
            _die("CHANGE_REPLAY_REVIEW_MISMATCH",
                 f"{change_id}: stored review disagrees with current threshold contract")

        if recomputed["accepted"]:
            current[name] = replace(before, value=float(recomputed["proposed"]))

    return current
