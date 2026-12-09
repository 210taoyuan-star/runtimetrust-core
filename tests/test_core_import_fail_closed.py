"""Regression: importing the F-axis module must not fail on missing live policy.

Evaluation remains fail-closed unless an explicit jurisdiction rule tree exists.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CoreImportFailClosedTests(unittest.TestCase):
    def _run(self, code: str, jurisdiction: str | None):
        env = dict(os.environ)
        env.pop("RRCA_JURISDICTION", None)
        if jurisdiction is not None:
            env["RRCA_JURISDICTION"] = jurisdiction
        return subprocess.run(
            [sys.executable, "-c", code], cwd=ROOT, env=env,
            capture_output=True, text=True, check=False,
        )

    def test_fiduciary_module_imports_without_jurisdiction(self):
        cp = self._run(
            "import vr12_fiduciary_l1; print('IMPORT_OK')", jurisdiction=None
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("IMPORT_OK", cp.stdout)

    def test_missing_live_rule_tree_fails_closed_on_evaluation(self):
        cp = self._run(
            "import vr12_fiduciary_l1; vr12_fiduciary_l1.evaluate({})",
            jurisdiction="TW",
        )
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("COMPOSITION_ABSENT", cp.stderr)


if __name__ == "__main__":
    unittest.main()
