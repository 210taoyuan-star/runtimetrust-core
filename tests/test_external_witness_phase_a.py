from __future__ import annotations

import subprocess  # nosec B404 -- fixed acceptance script invocation
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tests" / "witness_phase_a_acceptance.py"


class ExternalWitnessPhaseATests(unittest.TestCase):
    def test_phase_a_20_controls(self):
        cp = subprocess.run(  # nosec B603 -- repository-owned script, fixed interpreter argv, no shell
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            shell=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
        self.assertIn("RESULT 20/20 PASS", cp.stdout)


if __name__ == "__main__":
    unittest.main()
