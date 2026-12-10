import hashlib
import os
from pathlib import Path
import shutil
import subprocess  # nosec B404 -- test invokes the repository-owned verifier gate script
import tempfile
import unittest

SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"required_verifier_gate.sh"

class RequiredVerifierGateTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(Path("/usr/bin/bash").is_file(), "REQUIRED_BASH_MISSING")
        self.assertTrue(Path("/usr/bin/sha256sum").is_file(), "REQUIRED_SHA256SUM_MISSING")
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        (self.root/"sha256sum").symlink_to("/usr/bin/sha256sum")
        self.env=dict(os.environ,PATH=str(self.root),RRCA_VERIFIER_SHA256="0"*64)
    def fixture(self,code):
        p=self.root/"rrca-verify"
        p.write_text("#!/bin/sh\n"+code+"\n")
        p.chmod(0o700)
        self.env["RRCA_VERIFIER_SHA256"]=hashlib.sha256(p.read_bytes()).hexdigest()
    def run_gate(self):
        return subprocess.run(["/usr/bin/bash",str(SCRIPT)],env=self.env,capture_output=True,text=True,timeout=5,shell=False)  # nosec B603 -- fixed shell and repository-owned script
    def test_missing(self):
        self.assertEqual(self.run_gate().returncode,31)
    def test_missing_pin(self):
        del self.env["RRCA_VERIFIER_SHA256"]
        self.assertEqual(self.run_gate().returncode,30)
    def test_wrong_hash(self):
        self.fixture("exit 0")
        self.env["RRCA_VERIFIER_SHA256"]="0"*64
        self.assertEqual(self.run_gate().returncode,33)
    def test_failed_selftest(self):
        self.fixture("exit 9")
        self.assertEqual(self.run_gate().returncode,32)
    def test_pass_requires_invocation(self):
        self.fixture('test "$1" = "--self-test-tamper"')
        r=self.run_gate()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn("PASS: REQUIRED_VERIFIER_TEST",r.stdout)
