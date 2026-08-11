"""Typed threshold contract.

A threshold is not just a number. It declares who may change it, whether it is
fixed/bounded/free, which side of a bounded value is unsafe, and whether a
ratchet additionally forbids loosening after a safe-direction change.

`bound` and `ratchet` are intentionally separate:
- bound: an immutable hard limit; movement inside the envelope may be bidirectional.
- ratchet: optional monotonicity; once tightened, it may not be loosened.

The earlier name ONE_WAY was semantically wrong when ratchet=False, because that
mode permits both directions inside the hard envelope. The contract therefore
uses BOUNDED instead of ONE_WAY and does not silently alias the old name.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

SPEC = "runtimetrust-threshold-contract-v1"

FIXED, BOUNDED, FREE = "FIXED", "BOUNDED", "FREE"
ADJUSTABILITY = (FIXED, BOUNDED, FREE)
DOWN_IS_SAFE, UP_IS_SAFE = "DOWN_IS_SAFE", "UP_IS_SAFE"
DIRECTIONS = (DOWN_IS_SAFE, UP_IS_SAFE)

CODES = (
    "VALUE_NOT_NUMERIC", "ADJUSTABILITY_MISSING", "ADJUSTABILITY_UNKNOWN",
    "DIRECTION_MISSING", "DIRECTION_UNKNOWN", "BOUND_MISSING",
    "BOUND_ON_WRONG_SIDE", "AUTHORITY_MISSING",
    "FIXED_CHANGE_REFUSED", "RATCHET_LOOSENING_REFUSED", "CHANGE_EXCEEDS_BOUND",
    "SOURCE_CONFLICT", "CHANGE_AUTHORITY_MISMATCH",
)


class ThresholdContractError(RuntimeError):
    """Named refusal; never collapse 'not checked' into False."""


def _die(code: str, detail: str) -> None:
    raise ThresholdContractError(f"{code}: {detail}")


@dataclass(frozen=True)
class Threshold:
    name: str
    value: float
    adjustability: str
    authority: str
    mechanism: str = ""
    direction: Optional[str] = None
    bound: Optional[float] = None
    ratchet: bool = False

    def describe(self) -> dict:
        d = {
            "name": self.name,
            "value": self.value,
            "adjustability": self.adjustability,
            "authority": self.authority,
            "mechanism": self.mechanism,
        }
        if self.adjustability == BOUNDED:
            d["direction"] = self.direction
            d["bound"] = self.bound
            d["ratchet"] = self.ratchet
        return d


def _num(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        _die("VALUE_NOT_NUMERIC", f"{what}={v!r}")
    return float(v)


def parse(name: str, spec: Any) -> Threshold:
    """Parse one typed threshold. Missing adjustability never defaults to FREE."""
    if not isinstance(spec, Mapping):
        _die(
            "ADJUSTABILITY_MISSING",
            f"{name} has only bare value {spec!r}; unclassified thresholds must not default to FREE",
        )

    value = _num(spec.get("value"), f"{name}.value")
    adj = spec.get("adjustability")
    if adj is None:
        _die("ADJUSTABILITY_MISSING", f"{name} missing adjustability")
    if adj not in ADJUSTABILITY:
        _die("ADJUSTABILITY_UNKNOWN", f"{name}.adjustability={adj!r}; expected {ADJUSTABILITY}")

    authority = spec.get("authority")
    if not authority:
        _die("AUTHORITY_MISSING", f"{name} missing authority")

    direction = None
    bound = None
    if adj == BOUNDED:
        direction = spec.get("direction")
        if direction is None:
            _die("DIRECTION_MISSING", f"{name} is BOUNDED but has no direction")
        if direction not in DIRECTIONS:
            _die("DIRECTION_UNKNOWN", f"{name}.direction={direction!r}")
        if "bound" not in spec:
            _die("BOUND_MISSING", f"{name} is BOUNDED but has no hard bound")
        bound = _num(spec.get("bound"), f"{name}.bound")
        # The bound must sit on the unsafe side so it can actually constrain loosening.
        if direction == DOWN_IS_SAFE and bound < value:
            _die(
                "BOUND_ON_WRONG_SIDE",
                f"{name}: DOWN_IS_SAFE but bound {bound} is below current value {value}",
            )
        if direction == UP_IS_SAFE and bound > value:
            _die(
                "BOUND_ON_WRONG_SIDE",
                f"{name}: UP_IS_SAFE but bound {bound} is above current value {value}",
            )

    return Threshold(
        name=name,
        value=value,
        adjustability=adj,
        authority=str(authority),
        mechanism=str(spec.get("mechanism", "")),
        direction=direction,
        bound=bound,
        ratchet=bool(spec.get("ratchet", False)),
    )


def propose_change(t: Threshold, new_value: Any, *, by: str) -> dict:
    """Review a change proposal. Accepted and rejected proposals are both evidence."""
    new = _num(new_value, f"{t.name}.new_value")
    rec = {"spec": SPEC, "threshold": t.describe(), "proposed": new, "by": by}

    if t.adjustability == FIXED:
        rec.update(
            accepted=False,
            code="FIXED_CHANGE_REFUSED",
            detail=f"{t.name} is FIXED; change requires replacing the approved pack",
        )
        return rec

    if str(by) != t.authority:
        rec.update(
            accepted=False,
            code="CHANGE_AUTHORITY_MISMATCH",
            detail=f"{t.name} authority={t.authority}; actual by={by!r}",
        )
        return rec

    if t.adjustability == BOUNDED:
        beyond = (new > t.bound) if t.direction == DOWN_IS_SAFE else (new < t.bound)
        if beyond:
            rec.update(
                accepted=False,
                code="CHANGE_EXCEEDS_BOUND",
                detail=f"{t.name} proposal {new} crosses immutable bound {t.bound}",
            )
            return rec

        if t.ratchet and new != t.value:
            loosening = (new > t.value) if t.direction == DOWN_IS_SAFE else (new < t.value)
            if loosening:
                rec.update(
                    accepted=False,
                    code="RATCHET_LOOSENING_REFUSED",
                    detail=f"{t.name} ratchet forbids loosening {t.value} -> {new}",
                )
                return rec

    rec.update(accepted=True, code=None, detail="")
    return rec


def resolve(name: str, pack_spec: Any, probe_value: Any) -> Threshold:
    """Pack is authoritative; probe metadata is an optional consistency witness."""
    t = parse(name, pack_spec)
    if probe_value is None:
        return t
    pv = probe_value.get("value") if isinstance(probe_value, Mapping) else probe_value
    pv = _num(pv, f"{name}.probe_meta")
    if abs(pv - t.value) > 1e-12:
        _die(
            "SOURCE_CONFLICT",
            f"{name}: pack={t.value}, probe_meta={pv}; sources disagree and runtime must not choose silently",
        )
    return t
