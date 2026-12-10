from __future__ import annotations

import hashlib
import json
import shutil
import subprocess  # nosec B404 -- launches the fixed interpreter on generated fixture trees
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEVERITY = ROOT / "evidence" / "recovered_runtime" / "runtimetrust-severity-ladder-v1.json"
RULE_LADDER = ROOT / "artifacts" / "tw-v3-candidate" / "runtime" / "rule_ladder.py"
EXPECTED_SEVERITY_SHA = "1913cdecbb52c8196de4a063630d0b4bade0d0e41d2f51e7cc5c097dc43982a0"
MANIFEST = ROOT / "evidence" / "BANK_RULE_ARTIFACT_MANIFEST.json"


class SeverityLadderArtifactTests(unittest.TestCase):
    def _mini_tree(self, mutate=None, remove=False):
        td = tempfile.TemporaryDirectory()
        base = Path(td.name)
        runtime = base / "runtime"
        modules = base / "regulation_rule" / "modules"
        runtime.mkdir(parents=True)
        modules.mkdir(parents=True)
        shutil.copy2(RULE_LADDER, runtime / "rule_ladder.py")
        if not remove:
            doc = json.loads(SEVERITY.read_text(encoding="utf-8"))
            if mutate:
                mutate(doc)
            (modules / "runtimetrust-severity-ladder-v1.json").write_text(
                json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        return td, base

    def _probe(self, mutate=None, remove=False):
        td, base = self._mini_tree(mutate=mutate, remove=remove)
        script = (
            'import sys;sys.path.insert(0,r"%s");'
            'import rule_ladder;'
            'print(rule_ladder.ladder("vr12_fiduciary_l1.py","FSEV"))'
        ) % (base / "runtime")
        cp = subprocess.run(  # nosec B603 -- fixed interpreter and generated test script, no shell
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=30, shell=False
        )
        td.cleanup()
        return cp

    def test_exact_recovered_artifact_sha(self):
        self.assertEqual(hashlib.sha256(SEVERITY.read_bytes()).hexdigest(),
                         EXPECTED_SEVERITY_SHA)

    def test_all_declared_runtime_constants_round_trip(self):
        td, base = self._mini_tree()
        script = (
            "import json,sys;"
            "from pathlib import Path;"
            "runtime=Path(sys.argv[1]);severity=Path(sys.argv[2]);"
            "sys.path.insert(0,str(runtime));"
            "import rule_ladder;"
            "doc=json.loads(severity.read_text(encoding='utf-8'));"
            "pairs=[(f,c,e) for f,cs in doc['payload']['in_code_copies'].items() "
            "for c,e in cs.items()];\n"
            "if not all(rule_ladder.ladder(f,c)==e for f,c,e in pairs):\n"
            " raise SystemExit('LADDER_ROUND_TRIP_FAILED')\n"
            "print(len(pairs))"
        )
        cp = subprocess.run(  # nosec B603 -- fixed interpreter and generated fixture script, no shell
            [sys.executable, "-c", script, str(base / "runtime"),
             str(base / "regulation_rule/modules/runtimetrust-severity-ladder-v1.json")],
            capture_output=True, text=True, timeout=30, shell=False
        )
        td.cleanup()
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(cp.stdout.strip(), "17")

    def test_missing_module_refuses(self):
        cp = self._probe(remove=True)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_MODULE_ABSENT", cp.stderr)

    def test_wrong_module_type_refuses(self):
        cp = self._probe(lambda d: d.__setitem__("module_type", "LEXICON"))
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_MODULE_TYPE_MISMATCH", cp.stderr)

    def test_duplicate_severity_refuses(self):
        def mut(d):
            d["payload"]["ladders"]["S"] = ["S0", "S1", "S1", "S3"]
        cp = self._probe(mut)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_DUPLICATE_SEVERITY", cp.stderr)

    def test_missing_severity_refuses(self):
        def mut(d):
            d["payload"]["ladders"]["F"] = ["F0", "F1", "F2"]
        cp = self._probe(mut)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_SEVERITY_SET_INVALID", cp.stderr)

    def test_route_key_gap_refuses(self):
        def mut(d):
            d["payload"]["in_code_copies"]["vr12_orchestrator.py"]["S_ROUTE"].pop("S2")
        cp = self._probe(mut)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_SEVERITY_KEYS_INVALID", cp.stderr)

    def test_copy_drift_refuses(self):
        def mut(d):
            d["payload"]["in_code_copies"]["vr12_fiduciary_l1.py"]["FSEV"] = [
                "F0", "F1", "F3", "F2"
            ]
        cp = self._probe(mut)
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("LADDER_COPY_DRIFT", cp.stderr)

    def test_delivery_manifest_pins_exact_artifact_and_loader(self):
        m = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(m["severity_ladder"]["sha256"],
                         EXPECTED_SEVERITY_SHA)
        self.assertEqual(
            m["runtime_rule_ladder"]["sha256"],
            hashlib.sha256(RULE_LADDER.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            m["regulation_rule_tree_sha256"],
            "4f451aa21e8511bcf287b905f202ce1b0a74cb5d51ca97829b5100ff279392ba",
        )


if __name__ == "__main__":
    unittest.main()
