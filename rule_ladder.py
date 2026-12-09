"""Resolve ladder constants from the Regulation Rule module.

Fail-closed by construction: a missing module, a missing file entry, or a
missing constant raises. There is no default and no fallback to a literal -- a
loader that quietly returns something sensible would let the runtime keep
working while reading nothing, and the wiring would be unfalsifiable.

Candidate-only source: the recovered ladder evidence is hash-pinned. It is not an approved jurisdiction policy.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MODULE = _HERE / "evidence/recovered_runtime/runtimetrust-severity-ladder-v1.json"
_SOURCE_SHA256 = "1913cdecbb52c8196de4a063630d0b4bade0d0e41d2f51e7cc5c097dc43982a0"

MODULE_ID = "runtimetrust-severity-ladder-v1"
MODULE_TYPE = "THRESHOLD"

_EXPECTED_LADDERS = {
    "S": ["S0", "S1", "S2", "S3"],
    "F": ["F0", "F1", "F2", "F3"],
    "A": ["A0", "A1", "A2", "A3"],
}


class LadderRuleError(RuntimeError):
    """Raised instead of returning a default. Named codes, never a bare False."""


def _require_exact_keys(mapping, expected, *, code, label):
    got = list(mapping)
    if len(got) != len(set(got)):
        raise LadderRuleError(f"{code}: {label} has duplicate keys")
    if set(got) != set(expected):
        raise LadderRuleError(
            f"{code}: {label} expected={list(expected)!r} got={got!r}"
        )


def _validate_ladder(name: str, values):
    expected = _EXPECTED_LADDERS[name]
    if not isinstance(values, list):
        raise LadderRuleError(
            f"LADDER_SHAPE_INVALID: payload.ladders.{name} must be a list"
        )
    if len(values) != len(set(values)):
        raise LadderRuleError(
            f"LADDER_DUPLICATE_SEVERITY: payload.ladders.{name}={values!r}"
        )
    if values != expected:
        missing = [v for v in expected if v not in values]
        extra = [v for v in values if v not in expected]
        raise LadderRuleError(
            f"LADDER_SEVERITY_SET_INVALID: payload.ladders.{name} "
            f"expected={expected!r} got={values!r} missing={missing!r} extra={extra!r}"
        )


def _validate_payload(payload):
    ladders = payload.get("ladders")
    copies = payload.get("in_code_copies")
    routes = payload.get("route_vocabularies")
    if not isinstance(ladders, dict) or not isinstance(copies, dict):
        raise LadderRuleError(
            "LADDER_MODULE_PAYLOAD_MISSING: payload.ladders/in_code_copies"
        )
    if not isinstance(routes, dict):
        raise LadderRuleError(
            "LADDER_MODULE_PAYLOAD_MISSING: payload.route_vocabularies"
        )

    for axis in ("S", "F", "A"):
        if axis not in ladders:
            raise LadderRuleError(f"LADDER_AXIS_MISSING: {axis}")
        _validate_ladder(axis, ladders[axis])

    required = {
        "decision_receipt.py": ("DECISION_BY_SEVERITY",),
        "policy_loader.py": ("VALID_SEVERITY", "FUZZY_THRESHOLD_RANGE"),
        "vr12_agent_guard.py": ("ARANK", "AROUTE"),
        "vr12_fiduciary_l1.py": ("FSEV",),
        "vr12_fiduciary_l3.py": ("FSEV",),
        "vr12_gate_server.py": ("_ACTION", "_QSHORT"),
        "vr12_orchestrator.py": ("ROUTE_RANK", "S_ROUTE", "F_ROUTE", "A_ROUTE"),
        "vr12_safety_gate.py": ("SEV", "ROUTE", "ACTION"),
        "deployment_gate.py": ("ACTIVE_ALLOWED_RISK_TIERS",),
    }
    for file_name, constants in required.items():
        entry = copies.get(file_name)
        if not isinstance(entry, dict):
            raise LadderRuleError(f"LADDER_FILE_NOT_IN_MODULE: {file_name}")
        for constant in constants:
            if constant not in entry:
                raise LadderRuleError(
                    f"LADDER_CONSTANT_NOT_IN_MODULE: {file_name}:{constant}"
                )

    S, F, A = ladders["S"], ladders["F"], ladders["A"]
    if copies["policy_loader.py"]["VALID_SEVERITY"] != S:
        raise LadderRuleError("LADDER_COPY_DRIFT: policy_loader.py:VALID_SEVERITY")
    if copies["vr12_fiduciary_l1.py"]["FSEV"] != F:
        raise LadderRuleError("LADDER_COPY_DRIFT: vr12_fiduciary_l1.py:FSEV")
    if copies["vr12_fiduciary_l3.py"]["FSEV"] != F:
        raise LadderRuleError("LADDER_COPY_DRIFT: vr12_fiduciary_l3.py:FSEV")
    if copies["vr12_safety_gate.py"]["SEV"] != S:
        raise LadderRuleError("LADDER_COPY_DRIFT: vr12_safety_gate.py:SEV")

    keyed = (
        ("decision_receipt.py", "DECISION_BY_SEVERITY", S),
        ("vr12_agent_guard.py", "ARANK", A),
        ("vr12_agent_guard.py", "AROUTE", A),
        ("vr12_gate_server.py", "_ACTION", S),
        ("vr12_gate_server.py", "_QSHORT", S),
        ("vr12_orchestrator.py", "S_ROUTE", S),
        ("vr12_orchestrator.py", "F_ROUTE", F),
        ("vr12_orchestrator.py", "A_ROUTE", A),
        ("vr12_safety_gate.py", "ROUTE", S),
        ("vr12_safety_gate.py", "ACTION", S),
    )
    for file_name, constant, expected in keyed:
        value = copies[file_name][constant]
        if not isinstance(value, dict):
            raise LadderRuleError(
                f"LADDER_SHAPE_INVALID: {file_name}:{constant} must be mapping"
            )
        if set(value) != set(expected):
            raise LadderRuleError(
                f"LADDER_SEVERITY_KEYS_INVALID: {file_name}:{constant} "
                f"expected={expected!r} got={list(value)!r}"
            )

    route_rank = copies["vr12_orchestrator.py"]["ROUTE_RANK"]
    declared_rank = routes.get("orchestrator", {}).get("rank")
    if route_rank != declared_rank:
        raise LadderRuleError("LADDER_COPY_DRIFT: vr12_orchestrator.py:ROUTE_RANK")

    fuzzy = copies["policy_loader.py"]["FUZZY_THRESHOLD_RANGE"]
    if (
        not isinstance(fuzzy, list) or len(fuzzy) != 2
        or any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in fuzzy)
        or not (0 <= fuzzy[0] <= fuzzy[1] <= 1)
    ):
        raise LadderRuleError(
            f"LADDER_AUX_RANGE_INVALID: policy_loader.py:FUZZY_THRESHOLD_RANGE={fuzzy!r}"
        )
    return copies


def _payload():
    if not _MODULE.exists():
        raise LadderRuleError(f"LADDER_MODULE_ABSENT: {_MODULE}")
    if hashlib.sha256(_MODULE.read_bytes()).hexdigest() != _SOURCE_SHA256:
        raise LadderRuleError("LADDER_SOURCE_HASH_MISMATCH")
    try:
        mod = json.loads(_MODULE.read_text(encoding="utf-8"))
    except Exception as e:
        raise LadderRuleError(f"LADDER_MODULE_UNREADABLE: {type(e).__name__}: {e}")
    if mod.get("module_id") != MODULE_ID:
        raise LadderRuleError(f"LADDER_MODULE_ID_MISMATCH: {mod.get('module_id')}")
    if mod.get("module_type") != MODULE_TYPE:
        raise LadderRuleError(f"LADDER_MODULE_TYPE_MISMATCH: {mod.get('module_type')}")
    return _validate_payload(mod.get("payload", {}))


_CACHE = None


def ladder(file_name: str, constant: str, *, as_tuple: bool = False,
           as_set: bool = False):
    """Return the module's value for one runtime constant.

    as_tuple / as_set restore the container type JSON cannot carry. They are
    declared at the call site rather than guessed, so a tuple that should have
    stayed a tuple cannot silently become a list.
    """
    global _CACHE
    if _CACHE is None:
        _CACHE = _payload()
    if file_name not in _CACHE:
        raise LadderRuleError(f"LADDER_FILE_NOT_IN_MODULE: {file_name}")
    entry = _CACHE[file_name]
    if constant not in entry:
        raise LadderRuleError(f"LADDER_CONSTANT_NOT_IN_MODULE: {file_name}:{constant}")
    v = entry[constant]
    if as_set:
        return set(v)
    if as_tuple:
        return tuple(v)
    return v
