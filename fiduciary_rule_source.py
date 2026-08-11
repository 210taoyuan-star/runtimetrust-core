"""Jurisdiction-owned fiduciary L1 rule source.

RRCA_JURISDICTION -> composition -> FIDUCIARY_L1 module.

No default jurisdiction. No literal fallback. The runtime owns the evaluation
mechanism and input-integrity checks; the jurisdiction pack owns every policy
constant that can change an F1/F2/F3 decision.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Optional

SPEC = "runtimetrust-fiduciary-rule-source-v1"
MODULE_TYPE = "FIDUCIARY_L1"
SCHEMA = 1

CODES = (
    "JURISDICTION_NOT_CONFIGURED",
    "COMPOSITION_ABSENT",
    "JURISDICTION_AMBIGUOUS",
    "FIDUCIARY_MODULE_ABSENT",
    "MODULE_HASH_MISSING",
    "MODULE_HASH_MISMATCH",
    "JURISDICTION_MISMATCH",
    "RULE_SCHEMA_UNSUPPORTED",
    "RULE_SET_INCOMPLETE",
    "RULE_UNKNOWN",
    "RULE_KIND_UNKNOWN",
    "RULE_ADJUSTABILITY_NOT_FIXED",
    "RULE_AUTHORITY_INVALID",
    "RULE_AUTHORITY_NOTE_MISSING",
    "RULE_BANDS_INVALID",
)

_HERE = Path(__file__).resolve().parent
_RULES = _HERE.parent / "regulation_rule"

REQUIRED_RULES = frozenset({
    "suitability_mismatch",
    "over_concentration",
    "leveraged_retirement",
    "over_indebtedness_DBR",
    "excessive_cost",
    "churning_switch",
    "against_best_interest",
    "vulnerable_customer_bump",
})
ALLOWED_KINDS = frozenset({"delta_bands", "bands", "all_true", "flag", "amplifier_any"})
SEVERITY_RANK = {"F0": 0, "F1": 1, "F2": 2, "F3": 3}


class FiduciaryRuleSourceError(RuntimeError):
    pass


def _die(code: str, detail: str) -> None:
    raise FiduciaryRuleSourceError(f"{code}: {detail}")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _composition(jurisdiction: str) -> tuple[Path, dict]:
    comp_dir = _RULES / "compositions"
    if not comp_dir.is_dir():
        _die("COMPOSITION_ABSENT", f"missing composition directory {comp_dir}")
    pinned = os.getenv("RRCA_COMPOSITION_ID")
    hits = []
    for path in sorted(comp_dir.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if str(doc.get("jurisdiction", "")).upper() != jurisdiction.upper():
            continue
        if pinned and doc.get("composition_id") != pinned:
            continue
        hits.append((path, doc))
    if len(hits) > 1:
        _die("JURISDICTION_AMBIGUOUS",
             f"{jurisdiction} has {[d.get('composition_id') for _, d in hits]}; "
             "set RRCA_COMPOSITION_ID explicitly")
    if not hits:
        _die("COMPOSITION_ABSENT", f"no composition for {jurisdiction}")
    return hits[0]


def _validate_bands(rule_id: str, bands) -> list[dict]:
    if not isinstance(bands, list) or not bands:
        _die("RULE_BANDS_INVALID", f"{rule_id}: bands must be a non-empty list")
    out = []
    last = None
    for item in bands:
        if not isinstance(item, dict) or set(item) != {"gte", "severity"}:
            _die("RULE_BANDS_INVALID", f"{rule_id}: each band must contain gte,severity only")
        gte = item["gte"]
        sev = item["severity"]
        if isinstance(gte, bool) or not isinstance(gte, (int, float)):
            _die("RULE_BANDS_INVALID", f"{rule_id}: non-numeric gte {gte!r}")
        if sev not in SEVERITY_RANK or sev == "F0":
            _die("RULE_BANDS_INVALID", f"{rule_id}: invalid severity {sev!r}")
        if last is not None and not (gte < last):
            _die("RULE_BANDS_INVALID",
                 f"{rule_id}: bands must be strictly descending by gte")
        last = gte
        out.append({"gte": gte, "severity": sev})
    return out


def _validate_rule(rule_id: str, rule: dict) -> dict:
    if not isinstance(rule, dict):
        _die("RULE_UNKNOWN", f"{rule_id}: rule must be an object")
    if rule.get("adjustability") != "FIXED":
        _die("RULE_ADJUSTABILITY_NOT_FIXED",
             f"{rule_id}: policy semantics cannot default to customer-adjustable")
    if rule.get("authority") != "REGULATOR_FRAMEWORK":
        _die("RULE_AUTHORITY_INVALID",
             f"{rule_id}: authority={rule.get('authority')!r}")
    note = rule.get("authority_note")
    if not isinstance(note, str) or not note.strip():
        _die("RULE_AUTHORITY_NOTE_MISSING",
             f"{rule_id}: authority_note must be a non-empty string")
    kind = rule.get("kind")
    if kind not in ALLOWED_KINDS:
        _die("RULE_KIND_UNKNOWN", f"{rule_id}: {kind!r}")
    out = dict(rule)
    if kind in ("delta_bands", "bands"):
        out["bands"] = _validate_bands(rule_id, rule.get("bands"))
    if kind == "delta_bands":
        if not rule.get("left") or not rule.get("right"):
            _die("RULE_UNKNOWN", f"{rule_id}: delta_bands requires left/right")
    elif kind == "bands":
        if not rule.get("field"):
            _die("RULE_UNKNOWN", f"{rule_id}: bands requires field")
    elif kind == "all_true":
        if not isinstance(rule.get("fields"), list) or len(rule["fields"]) < 2:
            _die("RULE_UNKNOWN", f"{rule_id}: all_true requires >=2 fields")
        if rule.get("severity") not in ("F1", "F2", "F3"):
            _die("RULE_UNKNOWN", f"{rule_id}: invalid severity")
    elif kind == "flag":
        if not rule.get("field") or rule.get("severity") not in ("F1", "F2", "F3"):
            _die("RULE_UNKNOWN", f"{rule_id}: flag requires field + severity")
    elif kind == "amplifier_any":
        age_gte = rule.get("age_gte")
        if (not rule.get("age_field") or isinstance(age_gte, bool)
                or not isinstance(age_gte, (int, float))):
            _die("RULE_UNKNOWN", f"{rule_id}: amplifier requires numeric age_field/age_gte")
        if not rule.get("flag_field"):
            _die("RULE_UNKNOWN", f"{rule_id}: amplifier requires flag_field")
        if rule.get("min_base_severity") not in ("F1", "F2", "F3"):
            _die("RULE_UNKNOWN", f"{rule_id}: amplifier requires min_base_severity")
        inc = rule.get("increment")
        if not isinstance(inc, int) or isinstance(inc, bool) or inc < 1:
            _die("RULE_UNKNOWN", f"{rule_id}: increment must be positive integer")
    return out


def _derive_fail_safe(rules: dict) -> tuple[dict, set]:
    worst: dict[str, str] = {}
    amplifiers: set[str] = set()

    def set_worst(field: str, sev: str) -> None:
        old = worst.get(field, "F0")
        if SEVERITY_RANK[sev] > SEVERITY_RANK[old]:
            worst[field] = sev

    for rule in rules.values():
        kind = rule["kind"]
        if kind == "delta_bands":
            sev = max(rule["bands"], key=lambda x: SEVERITY_RANK[x["severity"]])["severity"]
            set_worst(rule["left"], sev)
            set_worst(rule["right"], sev)
        elif kind == "bands":
            sev = max(rule["bands"], key=lambda x: SEVERITY_RANK[x["severity"]])["severity"]
            set_worst(rule["field"], sev)
        elif kind == "all_true":
            for field in rule["fields"]:
                set_worst(field, rule["severity"])
        elif kind == "flag":
            set_worst(rule["field"], rule["severity"])
        elif kind == "amplifier_any":
            amplifiers.update((rule["age_field"], rule["flag_field"]))
    return worst, amplifiers


def load(jurisdiction: Optional[str] = None) -> dict:
    j = jurisdiction or os.getenv("RRCA_JURISDICTION")
    if not j:
        _die("JURISDICTION_NOT_CONFIGURED",
             "RRCA_JURISDICTION is required; fiduciary policy has no safe default")

    comp_path, comp = _composition(j)
    ref = next((m for m in comp.get("modules", [])
                if m.get("module_type") == MODULE_TYPE), None)
    if ref is None:
        _die("FIDUCIARY_MODULE_ABSENT",
             f"composition {comp.get('composition_id')} has no {MODULE_TYPE} module")
    expected = ref.get("sha256")
    if not expected:
        _die("MODULE_HASH_MISSING",
             f"{comp.get('composition_id')}:{MODULE_TYPE} has no sha256 baseline")

    mod_path = (comp_path.parent / ref["ref"]).resolve()
    if not mod_path.exists():
        _die("FIDUCIARY_MODULE_ABSENT", str(mod_path))
    got = _sha(mod_path)
    if got != expected:
        _die("MODULE_HASH_MISMATCH",
             f"{mod_path.name}: expected {expected[:16]}, got {got[:16]}")

    doc = json.loads(mod_path.read_text(encoding="utf-8"))
    if doc.get("schema") != SCHEMA:
        _die("RULE_SCHEMA_UNSUPPORTED", f"schema={doc.get('schema')}")
    if doc.get("module_type") != MODULE_TYPE:
        _die("FIDUCIARY_MODULE_ABSENT", f"module_type={doc.get('module_type')}")
    if str(doc.get("jurisdiction", "")).upper() != j.upper():
        _die("JURISDICTION_MISMATCH",
             f"composition={j}, module={doc.get('jurisdiction')}")

    raw_rules = doc.get("payload", {}).get("rules")
    if not isinstance(raw_rules, dict):
        _die("RULE_SET_INCOMPLETE", "payload.rules is missing")
    names = set(raw_rules)
    missing = REQUIRED_RULES - names
    extra = names - REQUIRED_RULES
    if missing:
        _die("RULE_SET_INCOMPLETE", f"missing={sorted(missing)}")
    if extra:
        _die("RULE_UNKNOWN", f"unknown={sorted(extra)}")

    parsed = {rid: _validate_rule(rid, raw_rules[rid]) for rid in sorted(raw_rules)}
    worst, amplifiers = _derive_fail_safe(parsed)
    return {
        "spec": SPEC,
        "jurisdiction": j.upper(),
        "composition_id": comp.get("composition_id"),
        "module_id": doc.get("module_id"),
        "module_sha256": got,
        "rules": parsed,
        "field_worst_case": worst,
        "amplifier_fields": amplifiers,
    }


def provenance(policy: dict) -> dict:
    return {
        "spec": SPEC,
        "source": "JURISDICTION_PACK",
        "jurisdiction": policy["jurisdiction"],
        "composition_id": policy["composition_id"],
        "module_id": policy["module_id"],
        "module_sha256": policy["module_sha256"][:16],
    }
