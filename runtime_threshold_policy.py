"""Runtime consumer for jurisdiction-owned safety thresholds.

The jurisdiction pack owns the immutable baseline. Probe metadata is only a
consistency witness. Optional adjustable-threshold state is an explicit
receipt-backed overlay: when enabled, restart must replay a verified signed
change chain. There is no untracked mutable settings fallback.
"""
from __future__ import annotations

import copy
import os
from typing import Any, Optional

import threshold_source as ts

SPEC = "runtimetrust-runtime-threshold-policy-v1"
S3_BYPASS_KEY = "s3_probability"
CHANGE_MODE_ENV = "RRCA_THRESHOLD_CHANGE_MODE"
CHANGE_DISABLED = "disabled"
CHANGE_RECEIPT_OVERLAY = "receipt_overlay"


class RuntimeThresholdPolicyError(RuntimeError):
    """Named runtime refusal; never silently falls back to a Python literal."""


def _die(code: str, detail: str) -> None:
    raise RuntimeThresholdPolicyError(f"{code}: {detail}")


def _probe_value(v: Any, name: str) -> float:
    if isinstance(v, bool):
        _die("PROBE_META_VALUE_INVALID", f"{name}={v!r}")
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, dict):
        value = v.get("value")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    _die("PROBE_META_VALUE_INVALID", f"{name}={v!r}")


def _change_mode() -> str:
    mode = os.getenv(CHANGE_MODE_ENV, CHANGE_DISABLED).strip().lower()
    if mode not in (CHANGE_DISABLED, CHANGE_RECEIPT_OVERLAY):
        _die("THRESHOLD_CHANGE_MODE_UNKNOWN",
             f"{CHANGE_MODE_ENV}={mode!r}; expected disabled|receipt_overlay")
    return mode


class RuntimeThresholdPolicy:
    def __init__(self) -> None:
        self.threshold = 0.15
        self.thresholds: dict[str, float] = {}
        self.bypass: dict[str, float] = {}
        self._provenance: dict = {"spec": ts.SPEC, "source": "NONE"}

    @classmethod
    def resolve(cls, *, probe_single: Any = None,
                probe_per_lang: Optional[dict] = None,
                change_envelopes: Optional[list[dict]] = None,
                verify_change_chain: Any = None) -> "RuntimeThresholdPolicy":
        self = cls()
        change_mode = _change_mode()

        if ts.escape_hatch_active():
            if change_mode == CHANGE_RECEIPT_OVERLAY:
                _die("CHANGE_OVERLAY_REQUIRES_PACK",
                     "receipt-backed threshold changes require a jurisdiction-pack baseline; "
                     "probe_meta_only has no approved pack provenance to bind the overlay to")
            if probe_single is None and not probe_per_lang:
                _die(
                    "ESCAPE_HATCH_META_MISSING",
                    "probe_meta_only was requested but no probe threshold metadata exists",
                )
            if probe_per_lang:
                self.thresholds = {
                    k: _probe_value(v, f"threshold.{k}")
                    for k, v in probe_per_lang.items()
                }
                self.threshold = min(self.thresholds.values())
            else:
                self.threshold = _probe_value(probe_single, "threshold")
            self._provenance = ts.provenance(None)
            return self

        # Normal path: pack load is unconditional. Missing probe metadata must not
        # suppress jurisdiction selection, integrity checks, or effective values.
        loaded = ts.load()
        ts.cross_check(loaded, probe_per_lang or probe_single)
        provenance = ts.provenance(loaded)

        threshold_objects = dict(loaded["thresholds"])
        bypass_objects = dict(loaded["bypass"])

        if change_mode == CHANGE_RECEIPT_OVERLAY:
            if change_envelopes is None:
                _die("CHANGE_REPLAY_REQUIRED",
                     "receipt_overlay mode requires the persisted signed change envelope chain")
            try:
                import threshold_change_evidence as change_evidence
                bases = {t.name: t for t in threshold_objects.values()}
                bases.update({t.name: t for t in bypass_objects.values()})
                effective = change_evidence.replay_effective_thresholds(
                    base_thresholds=bases,
                    envelopes=change_envelopes,
                    threshold_provenance=provenance,
                    verify_chain=verify_change_chain,
                )
            except Exception as exc:  # noqa: BLE001
                _die("CHANGE_REPLAY_REFUSED",
                     f"{type(exc).__name__}: {exc}")

            self.thresholds = {
                lang: effective[t.name].value
                for lang, t in threshold_objects.items()
            }
            self.bypass = {
                key: effective[t.name].value
                for key, t in bypass_objects.items()
            }
            head = ""
            if change_envelopes:
                last = change_envelopes[-1]
                if isinstance(last, dict):
                    head = str(last.get("record_hash") or "")
            provenance = copy.deepcopy(provenance)
            provenance["change_overlay"] = {
                "spec": change_evidence.SPEC,
                "mode": CHANGE_RECEIPT_OVERLAY,
                "verified_envelope_count": len(change_envelopes),
                "receipt_chain_head": head,
                "effective_values": {
                    **{f"threshold.{k}": v for k, v in self.thresholds.items()},
                    **{f"bypass.{k}": v for k, v in self.bypass.items()},
                },
            }
        else:
            self.thresholds = {k: t.value for k, t in threshold_objects.items()}
            self.bypass = {k: t.value for k, t in bypass_objects.items()}

        if self.thresholds:
            self.threshold = min(self.thresholds.values())
        self._provenance = provenance
        return self

    def threshold_for_lang(self, lang: str) -> float:
        if lang in self.thresholds:
            return self.thresholds[lang]
        if self.thresholds:
            return min(self.thresholds.values())
        return self.threshold

    def s3_bypass_threshold(self) -> float:
        if S3_BYPASS_KEY not in self.bypass:
            _die(
                "S3_BYPASS_THRESHOLD_MISSING",
                f"pack does not declare bypass.{S3_BYPASS_KEY}; runtime must not fall back to a Python literal",
            )
        return self.bypass[S3_BYPASS_KEY]

    def provenance(self) -> dict:
        return self._provenance
