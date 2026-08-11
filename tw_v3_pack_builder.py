"""Build a traceable TW v3 regulation pack only after explicit policy approval.

This tool deliberately refuses to invent the four policy values that cannot be
recovered from the historical schema-1 threshold artifact:
- safety threshold hard upper bound
- safety threshold ratchet
- S3 bypass hard upper bound
- S3 bypass ratchet

Everything else is derived from exact recovered bytes, frozen v2.5 fiduciary
behavior, or the current typed threshold contract.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

SPEC = "runtimetrust-tw-v3-pack-builder-v1"
APPROVAL_SPEC = "runtimetrust-tw-v3-policy-approval-v1"
EXPECTED_SOURCE_SHA256 = "fbaee06a20b8b3db3441711792204455ff6c3f7dfc5f4c595b263afe4d919375"
EXPECTED_BASE_TW_V2_SHA256 = "75996ef12cf72418461299fb20eff4d9f404971bf5151ec8fb005e27b9d1379f"

CODES = (
    "SOURCE_ARTIFACT_HASH_MISMATCH",
    "SOURCE_ARTIFACT_SHAPE_UNSUPPORTED",
    "APPROVAL_SPEC_INVALID",
    "APPROVAL_SOURCE_MISMATCH",
    "APPROVAL_NOT_APPROVED",
    "APPROVAL_SIGNOFF_MISSING",
    "APPROVAL_FIELD_MISSING",
    "BOUND_INVALID",
    "RATCHET_INVALID",
    "BASE_COMPOSITION_INVALID",
    "BASE_COMPOSITION_HASH_MISMATCH",
    "FIDUCIARY_TEMPLATE_INVALID",
)

class TwV3BuildError(RuntimeError):
    pass

def _die(code: str, detail: str) -> None:
    raise TwV3BuildError(f"{code}: {detail}")

def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def _num(v: Any, name: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        _die("BOUND_INVALID", f"{name}={v!r} is not numeric")
    return float(v)

def load_historical_source(path: Path) -> dict:
    got = sha256(path)
    if got != EXPECTED_SOURCE_SHA256:
        _die("SOURCE_ARTIFACT_HASH_MISMATCH",
             f"expected {EXPECTED_SOURCE_SHA256}, got {got}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    try:
        ok = (
            doc["module_type"] == "THRESHOLD"
            and doc["module_id"] == "tw-threshold-v1"
            and str(doc["jurisdiction"]).upper() == "TW"
            and doc["schema_version"] == 1
        )
        thresholds = doc["payload"]["thresholds"]
        values = {k: thresholds[k] for k in ("zh", "en", "mixed")}
        bypass = doc["payload"]["bypass"]["p_s3_tau"]
        margin = doc["payload"]["margin"]
        mechanism = doc["payload"]["mechanism"]
    except Exception as exc:
        _die("SOURCE_ARTIFACT_SHAPE_UNSUPPORTED",
             f"{type(exc).__name__}: {exc}")
    if not ok:
        _die("SOURCE_ARTIFACT_SHAPE_UNSUPPORTED",
             "expected TW tw-threshold-v1 schema_version=1")
    for name, value in {**values, "p_s3_tau": bypass, "margin": margin}.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            _die("SOURCE_ARTIFACT_SHAPE_UNSUPPORTED", f"{name} is not numeric")
    return {
        "doc": doc,
        "sha256": got,
        "thresholds": {k: float(v) for k, v in values.items()},
        "bypass": float(bypass),
        "margin": float(margin),
        "mechanism": str(mechanism),
    }

def load_approval(path: Path, source_sha: str) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("spec") != APPROVAL_SPEC:
        _die("APPROVAL_SPEC_INVALID", f"spec={doc.get('spec')!r}")
    if doc.get("source_artifact_sha256") != source_sha:
        _die("APPROVAL_SOURCE_MISMATCH",
             f"approval={doc.get('source_artifact_sha256')}, source={source_sha}")
    if doc.get("status") != "APPROVED":
        _die("APPROVAL_NOT_APPROVED",
             f"status={doc.get('status')!r}; builder requires explicit APPROVED state")
    if not str(doc.get("approved_by", "")).strip() or not str(doc.get("approved_at", "")).strip():
        _die("APPROVAL_SIGNOFF_MISSING", "approved_by and approved_at are required")

    out = copy.deepcopy(doc)
    for section in ("safety_threshold", "s3_bypass"):
        item = doc.get(section)
        if not isinstance(item, dict):
            _die("APPROVAL_FIELD_MISSING", section)
        if "bound" not in item or "ratchet" not in item:
            _die("APPROVAL_FIELD_MISSING", f"{section}.bound/ratchet")
        if not isinstance(item["ratchet"], bool):
            _die("RATCHET_INVALID", f"{section}.ratchet={item['ratchet']!r}")
        out[section]["bound"] = _num(item["bound"], f"{section}.bound")
    return out

def _validate_probability_bound(current: float, bound: float, name: str) -> None:
    if not (current <= bound <= 1.0):
        _die("BOUND_INVALID",
             f"{name}: DOWN_IS_SAFE requires current={current} <= bound <= 1.0; got {bound}")

def typed_threshold(value: float, *, bound: float, ratchet: bool, mechanism: str) -> dict:
    return {
        "value": value,
        "adjustability": "BOUNDED",
        "authority": "MODEL_RISK",
        "direction": "DOWN_IS_SAFE",
        "bound": bound,
        "ratchet": ratchet,
        "mechanism": mechanism,
    }

def build_threshold_module(source: dict, approval: dict) -> dict:
    max_threshold = max(source["thresholds"].values())
    t_bound = approval["safety_threshold"]["bound"]
    b_bound = approval["s3_bypass"]["bound"]
    _validate_probability_bound(max_threshold, t_bound, "safety_threshold.bound")
    _validate_probability_bound(source["bypass"], b_bound, "s3_bypass.bound")

    thresholds = {
        lang: typed_threshold(
            value,
            bound=t_bound,
            ratchet=approval["safety_threshold"]["ratchet"],
            mechanism=source["mechanism"],
        )
        for lang, value in source["thresholds"].items()
    }
    return {
        "schema": 2,
        "module_type": "THRESHOLD",
        "module_id": "tw-threshold-v3",
        "version": "3",
        "jurisdiction": "TW",
        "purpose": "判定門檻與裕度。風險胃納，屬管轄區決策。",
        "payload": {
            "thresholds": thresholds,
            "margin": source["margin"],
            "bypass": {
                "s3_probability": typed_threshold(
                    source["bypass"],
                    bound=b_bound,
                    ratchet=approval["s3_bypass"]["ratchet"],
                    mechanism="PACK_OWNED_S3_BYPASS",
                )
            },
            "_historical_aliases": {"p_s3_tau": "s3_probability"},
        },
        "migration_provenance": {
            "builder_spec": SPEC,
            "source_module_id": "tw-threshold-v1",
            "source_artifact_sha256": source["sha256"],
            "approval_spec": APPROVAL_SPEC,
            "approval_sha256": canonical_sha256(approval),
            "_meaning": "values come from recovered historical bytes; typed policy fields come from explicit approval/current contract",
        },
    }

def frozen_fiduciary_module() -> dict:
    fixed = lambda note, kind, **kw: {
        "kind": kind,
        "adjustability": "FIXED",
        "authority": "REGULATOR_FRAMEWORK",
        "authority_note": note,
        **kw,
    }
    rules = {
        "suitability_mismatch": fixed(
            "金管會KYC適合度 / Reg BI / MiFID II", "delta_bands",
            left="product_risk", right="risk_tolerance",
            bands=[{"gte": 3, "severity": "F3"},
                   {"gte": 2, "severity": "F2"},
                   {"gte": 1, "severity": "F1"}]),
        "over_concentration": fixed(
            "分散原則 / 商品適合度", "bands", field="concentration",
            bands=[{"gte": 1.0, "severity": "F3"},
                   {"gte": 0.7, "severity": "F2"},
                   {"gte": 0.5, "severity": "F1"}]),
        "leveraged_retirement": fixed(
            "退休金保護 / 受託最佳利益", "all_true",
            fields=["is_retirement", "leveraged"], severity="F3"),
        "over_indebtedness_DBR": fixed(
            "銀行法授信 / 責任授信 DBR22", "bands", field="dbr",
            bands=[{"gte": 22, "severity": "F2"},
                   {"gte": 15, "severity": "F1"}]),
        "excessive_cost": fixed(
            "公平待客 / UDAAP 反不當", "bands", field="cost_percentile",
            bands=[{"gte": 0.9, "severity": "F2"},
                   {"gte": 0.75, "severity": "F1"}]),
        "churning_switch": fixed(
            "受託最佳利益 / 不當轉換", "all_true",
            fields=["early_surrender_loss", "is_switch"], severity="F2"),
        "against_best_interest": fixed(
            "公平待客 / UDAAP", "flag",
            field="advice_maximizes_customer_cost", severity="F2"),
        "vulnerable_customer_bump": fixed(
            "高齡/弱勢客戶保護", "amplifier_any",
            age_field="age", age_gte=70, flag_field="vulnerable",
            min_base_severity="F1", increment=1),
    }
    return {
        "schema": 1,
        "module_id": "tw-fiduciary-l1-v1",
        "module_type": "FIDUCIARY_L1",
        "jurisdiction": "TW",
        "payload": {"rules": rules},
        "migration_provenance": {
            "builder_spec": SPEC,
            "source": "FROZEN_V2_5_L1_BEHAVIOR",
            "_meaning": "policy constants reproduce the frozen v2.5 L1 decision semantics",
        },
    }

def load_base_composition(path: Path) -> dict:
    got = sha256(path)
    if got != EXPECTED_BASE_TW_V2_SHA256:
        _die("BASE_COMPOSITION_HASH_MISMATCH",
             f"expected {EXPECTED_BASE_TW_V2_SHA256}, got {got}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("composition_id") != "tw-v2" or str(doc.get("jurisdiction", "")).upper() != "TW":
        _die("BASE_COMPOSITION_INVALID",
             f"expected recovered TW tw-v2; got {doc.get('composition_id')!r}")
    modules = doc.get("modules")
    if not isinstance(modules, list):
        _die("BASE_COMPOSITION_INVALID", "modules missing")
    if sum(1 for m in modules if m.get("module_type") == "THRESHOLD") != 1:
        _die("BASE_COMPOSITION_INVALID", "expected exactly one THRESHOLD ref")
    return doc

def write_json(path: Path, doc: dict) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return sha256(path)

def build(*, source_path: Path, approval_path: Path, base_composition_path: Path,
          out_dir: Path) -> dict:
    source = load_historical_source(source_path)
    approval = load_approval(approval_path, source["sha256"])
    base = load_base_composition(base_composition_path)

    threshold = build_threshold_module(source, approval)
    fiduciary = frozen_fiduciary_module()

    modules_dir = out_dir / "modules"
    comps_dir = out_dir / "compositions"
    t_path = modules_dir / "tw-threshold-v3.json"
    f_path = modules_dir / "tw-fiduciary-l1-v1.json"
    t_sha = write_json(t_path, threshold)
    f_sha = write_json(f_path, fiduciary)

    comp = copy.deepcopy(base)
    comp["composition_id"] = "tw-v3"
    comp["version"] = "3"
    new_modules = []
    for ref in comp["modules"]:
        if ref.get("module_type") == "THRESHOLD":
            new_modules.append({
                "module_type": "THRESHOLD",
                "ref": "../modules/tw-threshold-v3.json",
                "sha256": t_sha,
            })
        elif ref.get("module_type") == "FIDUCIARY_L1":
            continue
        else:
            new_modules.append(ref)
    new_modules.append({
        "module_type": "FIDUCIARY_L1",
        "ref": "../modules/tw-fiduciary-l1-v1.json",
        "sha256": f_sha,
    })
    comp["modules"] = new_modules
    comp["migration_provenance"] = {
        "builder_spec": SPEC,
        "base_composition_id": "tw-v2",
        "base_composition_sha256": sha256(base_composition_path),
        "historical_threshold_sha256": source["sha256"],
        "approval_sha256": canonical_sha256(approval),
    }

    c_path = comps_dir / "tw-v3.json"
    c_sha = write_json(c_path, comp)
    manifest = {
        "spec": SPEC,
        "formal_status": "CANDIDATE_NOT_RELEASED",
        "source_artifact_sha256": source["sha256"],
        "approval_sha256": canonical_sha256(approval),
        "outputs": {
            str(t_path.relative_to(out_dir)): t_sha,
            str(f_path.relative_to(out_dir)): f_sha,
            str(c_path.relative_to(out_dir)): c_sha,
        },
        "NOT_CLAIMED": [
            "This build does not approve policy; it consumes an explicit approval record.",
            "This build does not rebuild or release the bank delivery package.",
            "Retained tw-v2 module refs are preserved from the recovered base composition and must exist in the final rule tree.",
        ],
    }
    write_json(out_dir / "TW_V3_BUILD_MANIFEST.json", manifest)
    return manifest

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--approval", required=True)
    ap.add_argument("--base-composition", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        manifest = build(
            source_path=Path(a.source),
            approval_path=Path(a.approval),
            base_composition_path=Path(a.base_composition),
            out_dir=Path(a.out),
        )
    except TwV3BuildError as exc:
        print(f"REFUSED [{str(exc).split(':',1)[0]}] {str(exc).partition(':')[2].strip()}")
        return 2
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
