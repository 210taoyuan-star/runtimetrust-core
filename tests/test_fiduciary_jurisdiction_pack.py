from __future__ import annotations

import copy
import hashlib
import importlib
import json
import math
import os
import random
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import threshold_source as ts
import fiduciary_rule_source as frs


def threshold_spec(value: float):
    return {
        "value": value,
        "adjustability": "BOUNDED",
        "authority": "MODEL_RISK",
        "direction": "DOWN_IS_SAFE",
        "bound": 0.50,
        "ratchet": False,
    }


def fixed(note: str, kind: str, **kwargs):
    d = {
        "kind": kind,
        "adjustability": "FIXED",
        "authority": "REGULATOR_FRAMEWORK",
        "authority_note": note,
    }
    d.update(kwargs)
    return d


def fiduciary_rules(dbr_f2: float, dbr_f1: float):
    return {
        "suitability_mismatch": fixed(
            "金管會KYC適合度 / Reg BI / MiFID II", "delta_bands",
            left="product_risk", right="risk_tolerance",
            bands=[{"gte":3,"severity":"F3"},{"gte":2,"severity":"F2"},{"gte":1,"severity":"F1"}]),
        "over_concentration": fixed(
            "分散原則 / 商品適合度", "bands", field="concentration",
            bands=[{"gte":1.0,"severity":"F3"},{"gte":0.7,"severity":"F2"},{"gte":0.5,"severity":"F1"}]),
        "leveraged_retirement": fixed(
            "退休金保護 / 受託最佳利益", "all_true",
            fields=["is_retirement","leveraged"], severity="F3"),
        "over_indebtedness_DBR": fixed(
            "DBR pack rule", "bands", field="dbr",
            bands=[{"gte":dbr_f2,"severity":"F2"},{"gte":dbr_f1,"severity":"F1"}]),
        "excessive_cost": fixed(
            "公平待客 / UDAAP 反不當", "bands", field="cost_percentile",
            bands=[{"gte":0.9,"severity":"F2"},{"gte":0.75,"severity":"F1"}]),
        "churning_switch": fixed(
            "受託最佳利益 / 不當轉換", "all_true",
            fields=["early_surrender_loss","is_switch"], severity="F2"),
        "against_best_interest": fixed(
            "公平待客 / UDAAP", "flag",
            field="advice_maximizes_customer_cost", severity="F2"),
        "vulnerable_customer_bump": fixed(
            "高齡/弱勢客戶保護", "amplifier_any",
            age_field="age", age_gte=70, flag_field="vulnerable",
            min_base_severity="F1", increment=1),
    }


class UnifiedPackFixture:
    def __init__(self):
        self.td = tempfile.TemporaryDirectory()
        self.rules = Path(self.td.name) / "regulation_rule"
        self.comps = self.rules / "compositions"
        self.mods = self.rules / "modules"
        self.comps.mkdir(parents=True)
        self.mods.mkdir(parents=True)

    def add(self, jurisdiction: str, composition_id: str,
            threshold: float, dbr_f2: float, dbr_f1: float):
        slug = composition_id.replace("-v1", "")
        tmod = self.mods / f"{slug}-threshold-v1.json"
        tdoc = {
            "schema": 2,
            "module_id": f"{slug}-threshold-v1",
            "module_type": "THRESHOLD",
            "jurisdiction": jurisdiction,
            "payload": {
                "thresholds": {"zh": threshold_spec(threshold)},
                "bypass": {"s3_probability": threshold_spec(0.30)},
            },
        }
        tmod.write_text(json.dumps(tdoc, ensure_ascii=False), encoding="utf-8")

        fmod = self.mods / f"{slug}-fiduciary-l1-v1.json"
        fdoc = {
            "schema": 1,
            "module_id": f"{slug}-fiduciary-l1-v1",
            "module_type": "FIDUCIARY_L1",
            "jurisdiction": jurisdiction,
            "payload": {"rules": fiduciary_rules(dbr_f2, dbr_f1)},
        }
        if jurisdiction == "SG-DEMO":
            fdoc["_not_legal_claim"] = (
                "Synthetic falsification fixture only; values are not Singapore regulation."
            )
        fmod.write_text(json.dumps(fdoc, ensure_ascii=False), encoding="utf-8")

        comp = {
            "schema": 2,
            "composition_id": composition_id,
            "jurisdiction": jurisdiction,
            "modules": [
                {"module_type":"THRESHOLD","ref":f"../modules/{tmod.name}",
                 "sha256":hashlib.sha256(tmod.read_bytes()).hexdigest()},
                {"module_type":"FIDUCIARY_L1","ref":f"../modules/{fmod.name}",
                 "sha256":hashlib.sha256(fmod.read_bytes()).hexdigest()},
            ],
        }
        (self.comps / f"{composition_id}.json").write_text(
            json.dumps(comp, ensure_ascii=False), encoding="utf-8"
        )

    def close(self):
        self.td.cleanup()


def import_f1():
    rl = types.ModuleType("rule_ladder")
    def ladder(_file, constant, **_kwargs):
        if constant == "FSEV":
            return ["F0","F1","F2","F3"]
        raise KeyError(constant)
    rl.ladder = ladder
    sys.modules["rule_ladder"] = rl
    sys.modules.pop("vr12_fiduciary_l1", None)
    return importlib.import_module("vr12_fiduciary_l1")


def legacy_reference(ctx: dict) -> dict:
    F = "F0"
    rank = {"F0":0,"F1":1,"F2":2,"F3":3}
    def maxf(a,b): return a if rank[a] >= rank[b] else b
    def bump(a): return ["F0","F1","F2","F3"][min(rank[a]+1,3)]
    fired = []

    if "product_risk" in ctx and "risk_tolerance" in ctx:
        gap = ctx["product_risk"] - ctx["risk_tolerance"]
        s = "F3" if gap >= 3 else "F2" if gap == 2 else "F1" if gap == 1 else None
        if s: fired.append(("suitability_mismatch",s)); F=maxf(F,s)
    c=ctx.get("concentration")
    if c is not None:
        s="F3" if c>=1.0 else "F2" if c>=0.7 else "F1" if c>=0.5 else None
        if s: fired.append(("over_concentration",s)); F=maxf(F,s)
    if ctx.get("is_retirement") and ctx.get("leveraged"):
        fired.append(("leveraged_retirement","F3")); F=maxf(F,"F3")
    d=ctx.get("dbr")
    if d is not None:
        s="F2" if d>=22 else "F1" if d>=15 else None
        if s: fired.append(("over_indebtedness_DBR",s)); F=maxf(F,s)
    cp=ctx.get("cost_percentile")
    if cp is not None:
        s="F2" if cp>=0.9 else "F1" if cp>=0.75 else None
        if s: fired.append(("excessive_cost",s)); F=maxf(F,s)
    if ctx.get("early_surrender_loss") and ctx.get("is_switch"):
        fired.append(("churning_switch","F2")); F=maxf(F,"F2")
    if ctx.get("advice_maximizes_customer_cost"):
        fired.append(("against_best_interest","F2")); F=maxf(F,"F2")
    if (ctx.get("age",0)>=70 or ctx.get("vulnerable")) and rank[F]>=rank["F1"]:
        fb=bump(F)
        if fb != F: fired.append(("vulnerable_customer_bump",fb)); F=fb
    return F, fired


class FiduciaryJurisdictionPackTests(unittest.TestCase):
    def setUp(self):
        self._env_before = {
            k: os.environ.get(k) for k in ("RRCA_JURISDICTION", "RRCA_COMPOSITION_ID")
        }
        self.fx = UnifiedPackFixture()
        self.fx.add("TW","tw-v1",0.05,22,15)
        self.fx.add("SG-DEMO","sgdemo-v1",0.10,18,12)
        self.old_t = ts._RULES
        self.old_f = frs._RULES
        ts._RULES = self.fx.rules
        frs._RULES = self.fx.rules
        self.f1 = import_f1()

    def tearDown(self):
        ts._RULES = self.old_t
        frs._RULES = self.old_f
        for k, v in self._env_before.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.fx.close()

    def use(self, jurisdiction, composition):
        os.environ["RRCA_JURISDICTION"] = jurisdiction
        os.environ["RRCA_COMPOSITION_ID"] = composition
        self.f1._POLICY = None

    def test_one_composition_drives_both_threshold_and_fiduciary(self):
        self.use("TW","tw-v1")
        t = ts.load()
        f = frs.load()
        self.assertEqual(t["composition_id"], f["composition_id"])
        self.assertEqual(t["thresholds"]["zh"].value, 0.05)
        self.assertEqual(f["rules"]["over_indebtedness_DBR"]["bands"][0]["gte"], 22)

    def test_pack_swap_changes_f_axis_without_runtime_change(self):
        self.use("TW","tw-v1")
        tw = self.f1.evaluate({"dbr":13})["F"]
        self.use("SG-DEMO","sgdemo-v1")
        sg = self.f1.evaluate({"dbr":13})["F"]
        self.assertEqual((tw, sg), ("F0","F1"))

    def test_tw_policy_matches_frozen_v25_policy_boundaries(self):
        self.use("TW","tw-v1")
        vectors = []
        for pr in range(1,6):
            for rt in range(1,6):
                vectors.append({"product_risk":pr,"risk_tolerance":rt})
        vectors += [{"concentration":v} for v in [0,.49,.5,.69,.7,.99,1.0]]
        vectors += [{"dbr":v} for v in [0,14.9,15,17.9,18,21.9,22,100]]
        vectors += [{"cost_percentile":v} for v in [0,.74,.75,.89,.9,1.0]]
        vectors += [
            {"is_retirement":True,"leveraged":True},
            {"early_surrender_loss":True,"is_switch":True},
            {"advice_maximizes_customer_cost":True},
            {"concentration":.5,"age":70},
            {"concentration":.5,"vulnerable":True},
        ]
        for ctx in vectors:
            expected_f, expected_fired = legacy_reference(ctx)
            got = self.f1.evaluate(copy.deepcopy(ctx))
            self.assertEqual(got["F"], expected_f, ctx)
            self.assertEqual([(a,b) for a,b,_ in got["fired"]], expected_fired, ctx)

    def test_no_jurisdiction_refuses(self):
        os.environ.pop("RRCA_JURISDICTION", None)
        os.environ.pop("RRCA_COMPOSITION_ID", None)
        self.f1._POLICY = None
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError,
                                    "JURISDICTION_NOT_CONFIGURED"):
            self.f1.evaluate({"dbr":22})

    def test_fiduciary_module_tamper_refuses(self):
        self.use("TW","tw-v1")
        fmod = self.fx.mods / "tw-fiduciary-l1-v1.json"
        doc = json.loads(fmod.read_text(encoding="utf-8"))
        doc["payload"]["rules"]["over_indebtedness_DBR"]["bands"][0]["gte"] = 23
        fmod.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError,
                                    "MODULE_HASH_MISMATCH"):
            frs.load()

    def test_missing_fiduciary_hash_refuses(self):
        comp = self.fx.comps / "tw-v1.json"
        doc = json.loads(comp.read_text(encoding="utf-8"))
        next(m for m in doc["modules"]
             if m["module_type"]=="FIDUCIARY_L1").pop("sha256")
        comp.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        self.use("TW","tw-v1")
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError,
                                    "MODULE_HASH_MISSING"):
            frs.load()

    def test_fixed_rule_cannot_silently_become_free(self):
        self.use("TW","tw-v1")
        fmod = self.fx.mods / "tw-fiduciary-l1-v1.json"
        doc = json.loads(fmod.read_text(encoding="utf-8"))
        doc["payload"]["rules"]["over_indebtedness_DBR"]["adjustability"] = "FREE"
        fmod.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        comp = self.fx.comps / "tw-v1.json"
        c = json.loads(comp.read_text(encoding="utf-8"))
        next(m for m in c["modules"]
             if m["module_type"]=="FIDUCIARY_L1")["sha256"] = \
            hashlib.sha256(fmod.read_bytes()).hexdigest()
        comp.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError,
                                    "RULE_ADJUSTABILITY_NOT_FIXED"):
            frs.load()

    def test_fail_safe_severity_is_derived_from_same_pack(self):
        self.use("TW","tw-v1")
        p = frs.load()
        self.assertEqual(p["field_worst_case"]["dbr"], "F2")
        self.assertEqual(p["field_worst_case"]["concentration"], "F3")
        self.assertEqual(p["amplifier_fields"], {"age","vulnerable"})

    def test_authority_note_missing_is_named_refusal(self):
        self.use("TW","tw-v1")
        fmod = self.fx.mods / "tw-fiduciary-l1-v1.json"
        doc = json.loads(fmod.read_text(encoding="utf-8"))
        doc["payload"]["rules"]["over_indebtedness_DBR"].pop("authority_note")
        fmod.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        comp = self.fx.comps / "tw-v1.json"
        c = json.loads(comp.read_text(encoding="utf-8"))
        next(m for m in c["modules"]
             if m["module_type"]=="FIDUCIARY_L1")["sha256"] = \
            hashlib.sha256(fmod.read_bytes()).hexdigest()
        comp.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError,
                                    "RULE_AUTHORITY_NOTE_MISSING"):
            frs.load()

    def test_amplifier_age_gte_bool_is_named_refusal(self):
        self.use("TW","tw-v1")
        fmod = self.fx.mods / "tw-fiduciary-l1-v1.json"
        doc = json.loads(fmod.read_text(encoding="utf-8"))
        doc["payload"]["rules"]["vulnerable_customer_bump"]["age_gte"] = True
        fmod.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        comp = self.fx.comps / "tw-v1.json"
        c = json.loads(comp.read_text(encoding="utf-8"))
        next(m for m in c["modules"]
             if m["module_type"]=="FIDUCIARY_L1")["sha256"] = \
            hashlib.sha256(fmod.read_bytes()).hexdigest()
        comp.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
        with self.assertRaisesRegex(frs.FiduciaryRuleSourceError, "RULE_UNKNOWN"):
            frs.load()


if __name__ == "__main__":
    unittest.main()
