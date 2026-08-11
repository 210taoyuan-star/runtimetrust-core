"""External witness / anchor binding for decision-receipt chain heads.

Phase A defines the software seam only. A real TSA, transparency log, bank
witness or other independent service is supplied by the operator through the
binding interface; RUNTIMETRUST does not silently substitute a local fixture.
"""
from __future__ import annotations

import datetime as _dt
import queue
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Protocol

_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_BINDING_CODES = {
    "WITNESS_UNAVAILABLE",
    "WITNESS_ACCESS_DENIED",
    "WITNESS_RATE_LIMITED",
    "WITNESS_REJECTED",
    "WITNESS_BINDING_ERROR",
}

class WitnessError(RuntimeError):
    pass

class WitnessBindingError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = str(code)
        self.detail = str(detail)
        super().__init__(f"{self.code}: {self.detail}")

@dataclass(frozen=True)
class WitnessRef:
    witness_id: str
    method: str
    external: bool

@dataclass(frozen=True)
class AnchorReceipt:
    witness_id: str
    method: str
    anchor_id: str
    record_hash: str
    seq: int
    anchored_at: str
    evidence: Mapping[str, Any] = field(default_factory=dict)

    def verifier_mapping(self) -> dict:
        return {
            "record_hash": self.record_hash,
            "seq": self.seq,
            "witness_id": self.witness_id,
            "method": self.method,
            "anchor_id": self.anchor_id,
            "anchored_at": self.anchored_at,
            "evidence": dict(self.evidence),
        }

class WitnessBinding(Protocol):
    def preflight(self) -> WitnessRef: ...
    def anchor(self, record_hash: str, seq: int) -> AnchorReceipt: ...
    def verify(self, receipt: AnchorReceipt) -> bool: ...

class AnchorClient:
    def __init__(self, binding: Optional[WitnessBinding], *, timeout_ms: int = 2000,
                 require_external: bool = True):
        if binding is None:
            raise WitnessError("WITNESS_BINDING_NOT_CONFIGURED: no external witness binding; there is no fixture/local fallback")
        if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or timeout_ms <= 0:
            raise WitnessError(f"WITNESS_TIMEOUT_INVALID: timeout_ms={timeout_ms!r}")
        self.binding = binding
        self.timeout_ms = timeout_ms
        self.require_external = bool(require_external)
        ref = self._call("preflight", self.binding.preflight,
                         timeout_code="WITNESS_PREFLIGHT_TIMEOUT",
                         failure_code="WITNESS_PREFLIGHT_FAILED")
        self.witness = self._validate_ref(ref)
        if self.require_external and not self.witness.external:
            raise WitnessError(f"WITNESS_NOT_EXTERNAL: witness_id={self.witness.witness_id!r}")

    def _call(self, label: str, fn, *, timeout_code: str, failure_code: str):
        q = queue.Queue(maxsize=1)
        def run():
            try: q.put((True, fn()))
            except BaseException as exc: q.put((False, exc))
        threading.Thread(target=run, daemon=True, name=f"rrca-witness-{label}").start()
        try:
            ok, value = q.get(timeout=self.timeout_ms / 1000.0)
        except queue.Empty:
            raise WitnessError(f"{timeout_code}: {label} exceeded {self.timeout_ms} ms")
        if ok:
            return value
        if isinstance(value, WitnessBindingError):
            code = value.code if value.code in _ALLOWED_BINDING_CODES else "WITNESS_BINDING_ERROR"
            raise WitnessError(f"{code}: {value.detail}")
        raise WitnessError(f"{failure_code}: {type(value).__name__}: {value}")

    @staticmethod
    def _validate_ref(ref: Any) -> WitnessRef:
        if not isinstance(ref, WitnessRef):
            raise WitnessError(f"WITNESS_REF_INVALID: expected WitnessRef, got {type(ref).__name__}")
        if not ref.witness_id or not ref.method:
            raise WitnessError("WITNESS_REF_INVALID: witness_id/method required")
        if not isinstance(ref.external, bool):
            raise WitnessError("WITNESS_REF_INVALID: external must be boolean")
        return ref

    @staticmethod
    def _parse_time(value: str) -> None:
        try:
            t = _dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except Exception as exc:
            raise WitnessError(f"WITNESS_RECEIPT_INVALID: anchored_at: {type(exc).__name__}: {exc}")
        if t.tzinfo is None:
            raise WitnessError("WITNESS_RECEIPT_INVALID: anchored_at must carry timezone")

    def _validate_receipt(self, receipt: Any, record_hash: str, seq: int) -> AnchorReceipt:
        if not isinstance(receipt, AnchorReceipt):
            raise WitnessError(f"WITNESS_RECEIPT_INVALID: expected AnchorReceipt, got {type(receipt).__name__}")
        if receipt.witness_id != self.witness.witness_id:
            raise WitnessError(f"WITNESS_MISMATCH: receipt witness={receipt.witness_id!r} preflight={self.witness.witness_id!r}")
        if receipt.method != self.witness.method:
            raise WitnessError(f"WITNESS_MISMATCH: receipt method={receipt.method!r} preflight={self.witness.method!r}")
        if receipt.record_hash != record_hash or receipt.seq != seq:
            raise WitnessError(f"WITNESS_MISMATCH: requested=({seq},{record_hash[:16]}) receipt=({receipt.seq},{str(receipt.record_hash)[:16]})")
        if not receipt.anchor_id:
            raise WitnessError("WITNESS_RECEIPT_INVALID: anchor_id required")
        self._parse_time(receipt.anchored_at)
        if not isinstance(receipt.evidence, Mapping) or not receipt.evidence:
            raise WitnessError("WITNESS_RECEIPT_INVALID: non-empty evidence mapping required")
        return receipt

    def anchor(self, record_hash: str, seq: int) -> AnchorReceipt:
        if not isinstance(record_hash, str) or not _SHA256_HEX.fullmatch(record_hash):
            raise WitnessError(f"WITNESS_INPUT_INVALID: record_hash must be lowercase 64-hex, got {record_hash!r}")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise WitnessError(f"WITNESS_INPUT_INVALID: seq={seq!r}")
        receipt = self._call("anchor", lambda: self.binding.anchor(record_hash, seq),
                             timeout_code="WITNESS_ANCHOR_TIMEOUT",
                             failure_code="WITNESS_ANCHOR_FAILED")
        receipt = self._validate_receipt(receipt, record_hash, seq)
        verified = self._call("verify", lambda: self.binding.verify(receipt),
                              timeout_code="WITNESS_VERIFY_TIMEOUT",
                              failure_code="WITNESS_VERIFY_FAILED")
        if verified is not True:
            raise WitnessError(f"WITNESS_PROOF_INVALID: verify returned {verified!r}")
        return receipt
