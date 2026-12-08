import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "required_verifier_gate.sh"


class RequiredVerifierGateTests(unittest.TestCase):
    def setUp(self):
        bash = shutil.which("bash")
        sha256sum = shutil.which("sha256sum")
        python3 = shutil.which("python3")
        self.assertIsNotNone(bash, "REQUIRED_BASH_MISSING")
        self.assertIsNotNone(sha256sum, "REQUIRED_SHA256SUM_MISSING")
        self.assertIsNotNone(python3, "REQUIRED_PYTHON3_MISSING")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "sha256sum").symlink_to(sha256sum)
        # The isolated PATH must include the interpreter used by the real CLI's
        # /usr/bin/env shebang, or a pinned executable test can fail spuriously.
        (self.root / "python3").symlink_to(python3)
        self.env = dict(os.environ)
        self.env["PATH"] = str(self.root)
        self.bash = bash
        self.real_verifier = shutil.which("rrca-verify")
        self.operator_pin = os.environ.get("RRCA_VERIFIER_SHA256", "")

    def require_real_verifier(self, *, require_pin=False):
        self.assertIsNotNone(
            self.real_verifier,
            "REQUIRED_VERIFIER_NOT_PROVISIONED: install the approved rrca-verify executable",
        )
        if require_pin:
            self.assertRegex(
                self.operator_pin,
                r"^[0-9a-f]{64}$",
                "REQUIRED_VERIFIER_PIN_NOT_PROVISIONED: RRCA_VERIFIER_SHA256 must be supplied independently",
            )
        (self.root / "rrca-verify").symlink_to(self.real_verifier)

    def run_gate(self):
        return subprocess.run(
            [self.bash, str(SCRIPT)],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_missing_real_executable_fails(self):
        self.env["RRCA_VERIFIER_SHA256"] = "0" * 64
        self.assertEqual(self.run_gate().returncode, 31)

    def test_missing_independent_pin_fails(self):
        self.require_real_verifier()
        self.env.pop("RRCA_VERIFIER_SHA256", None)
        self.assertEqual(self.run_gate().returncode, 30)

    def test_wrong_pin_rejects_real_executable(self):
        self.require_real_verifier()
        self.env["RRCA_VERIFIER_SHA256"] = "0" * 64
        self.assertEqual(self.run_gate().returncode, 33)

    def test_real_executable_runs_tamper_self_test(self):
        self.require_real_verifier(require_pin=True)
        self.env["RRCA_VERIFIER_SHA256"] = self.operator_pin
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS: REQUIRED_VERIFIER_TEST", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
