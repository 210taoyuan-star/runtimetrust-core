"""Runtime consumer for jurisdiction-owned safety thresholds.

The jurisdiction pack owns effective values. Probe metadata is only a
consistency witness. The escape hatch is explicit and cannot fabricate values
when probe metadata is absent.
"""
from __future__ import annotations

from typing import Any, Optional

import threshold_source as ts

SPEC = "runtimetrust-runtime-threshold-policy-v1"
S3_BYPASS_KEY = "s3_probability"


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


class RuntimeThresholdPolicy:
    def __init__(self) -> None:
        self.threshold = 0.15
        self.thresholds: dict[str, float] = {}
        self.bypass: dict[str, float] = {}
        self._provenance: dict = {"spec": ts.SPEC, "source": "NONE"}

    @classmethod
    def resolve(cls, *, probe_single: Any = None,
                probe_per_lang: Optional[dict] = None) -> "RuntimeThresholdPolicy":
        self = cls()

        if ts.escape_hatch_active():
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
        self.thresholds = {k: t.value for k, t in loaded["thresholds"].items()}
        if self.thresholds:
            self.threshold = min(self.thresholds.values())
        self.bypass = {k: t.value for k, t in loaded["bypass"].items()}
        self._provenance = ts.provenance(loaded)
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
