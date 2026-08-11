from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import threshold_contract as tc
import threshold_source as ts
from runtime_threshold_policy import RuntimeThresholdPolicy, RuntimeThresholdPolicyError


def bounded(value=0.05, **overrides):
    d = {
        "value": value,
        "adjustability": "BOUNDED",
        "authority": "MODEL_RISK",
        "direction": "DOWN_IS_SAFE",
        "bound": 0.20,
        "ratchet": False,
    }
    d.update(overrides)
    return d


def code_from_exception(fn):
    try:
        fn()
    except Exception as e:
        return str(e).split(":", 1)[0]
    return None


class ReachabilityTests(unittest.TestCase):
    def test_all_declared_threshold_contract_codes_are_reachable(self):
        seen = set()
        cases = [
            lambda: tc.parse("x", {**bounded(), "value": "bad"}),
            lambda: tc.parse("x", 0.05),
            lambda: tc.parse("x", {**bounded(), "adjustability": "ONE_WAY"}),
            lambda: tc.parse("x", {k: v for k, v in bounded().items() if k != "direction"}),
            lambda: tc.parse("x", {**bounded(), "direction": "SIDEWAYS"}),
            lambda: tc.parse("x", {k: v for k, v in bounded().items() if k != "bound"}),
            lambda: tc.parse("x", {**bounded(), "bound": 0.01}),
            lambda: tc.parse("x", {k: v for k, v in bounded().items() if k != "authority"}),
            lambda: tc.resolve("x", bounded(), 0.06),
        ]
        for fn in cases:
            code = code_from_exception(fn)
            if code:
                seen.add(code)

        fixed = tc.parse("fixed", {
            "value": 1.0, "adjustability": "FIXED", "authority": "REGULATOR"
        })
        seen.add(tc.propose_change(fixed, 2.0, by="REGULATOR")["code"])

        normal = tc.parse("b", bounded())
        seen.add(tc.propose_change(normal, 0.21, by="MODEL_RISK")["code"])
        seen.add(tc.propose_change(normal, 0.04, by="INTERN")["code"])

        ratchet = tc.parse("r", bounded(ratchet=True))
        seen.add(tc.propose_change(ratchet, 0.10, by="MODEL_RISK")["code"])

        self.assertEqual(set(tc.CODES), seen)

    def test_all_declared_threshold_source_codes_are_reachable(self):
        seen = set()

        # No jurisdiction.
        env = dict(os.environ)
        env.pop("RRCA_JURISDICTION", None)
        env.pop("RRCA_THRESHOLD_SOURCE", None)
        with patch.dict(os.environ, env, clear=True):
            seen.add(code_from_exception(lambda: ts.load()))

        # No composition directory.
        with tempfile.TemporaryDirectory() as td:
            old = ts._RULES
            ts._RULES = Path(td) / "missing"
            try:
                seen.add(code_from_exception(lambda: ts.load("TW")))
            finally:
                ts._RULES = old

        def fixture(*, two=False, no_threshold=False, no_sha=False,
                    wrong_sha=False, module_jurisdiction="TW", missing_module=False):
            td = tempfile.TemporaryDirectory()
            rules = Path(td.name) / "regulation_rule"
            comps = rules / "compositions"
            mods = rules / "modules"
            comps.mkdir(parents=True)
            mods.mkdir(parents=True)
            mod = mods / "tw-threshold-v1.json"
            doc = {
                "module_id": "tw-threshold-v1",
                "jurisdiction": module_jurisdiction,
                "payload": {"thresholds": {"zh": bounded()}, "bypass": {}},
            }
            if not missing_module:
                mod.write_text(json.dumps(doc), encoding="utf-8")
            digest = hashlib.sha256(mod.read_bytes()).hexdigest() if mod.exists() else "a" * 64
            modules = [] if no_threshold else [{
                "module_type": "THRESHOLD",
                "ref": "../modules/tw-threshold-v1.json",
                **({} if no_sha else {"sha256": ("0" * 64 if wrong_sha else digest)}),
            }]
            comp = {"composition_id": "tw-v1", "jurisdiction": "TW", "modules": modules}
            (comps / "tw-v1.json").write_text(json.dumps(comp), encoding="utf-8")
            if two:
                comp2 = dict(comp)
                comp2["composition_id"] = "tw-v2"
                (comps / "tw-v2.json").write_text(json.dumps(comp2), encoding="utf-8")
            return td, rules

        for kwargs in (
            {"two": True},
            {"no_threshold": True},
            {"missing_module": True},
            {"no_sha": True},
            {"wrong_sha": True},
            {"module_jurisdiction": "SG-DEMO"},
        ):
            td, rules = fixture(**kwargs)
            old = ts._RULES
            ts._RULES = rules
            try:
                seen.add(code_from_exception(lambda: ts.load("TW")))
            finally:
                ts._RULES = old
                td.cleanup()

        with patch.object(ts, "escape_hatch_active", return_value=True):
            seen.add(ts.provenance(None)["code"])
            seen.add(code_from_exception(lambda: RuntimeThresholdPolicy.resolve()))

        self.assertEqual(set(ts.CODES), seen)


if __name__ == "__main__":
    unittest.main()
