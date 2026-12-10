"""P0-03: real Linux filesystem and subprocess controls; no subprocess mocks."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engineering import repository_inventory as inv
from rrca_utl import control_center as cc


class GitLinuxBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(sys.platform, "linux", "Linux acceptance is mandatory")
        self.assertTrue(Path("/usr/bin/git").is_file())
        self.assertNotEqual(os.geteuid(), 0, "non-root acceptance is mandatory")

    def test_inventory_git_wrapper_rejects_unlisted_commands(self):
        with self.assertRaisesRegex(ValueError, "GIT_COMMAND_NOT_ALLOWED"):
            inv.git("--exec-path")

    def test_real_path_hijack_and_git_dir_poisoning(self):
        expected = inv.git("rev-parse", "HEAD").decode().strip()
        self.assertRegex(expected, r"^[0-9a-f]{40}$")
        self.assertEqual(cc.source_identity()["commit"], expected)
        with tempfile.TemporaryDirectory(prefix="rrca-git-boundary-") as directory:
            root = Path(directory)
            marker = root / "executed"
            fake = root / "git"
            fake.write_text('#!/bin/sh\nprintf "executed" > "' + str(marker) +
                            '"\nprintf "%040d\\n" 0\n')
            fake.chmod(0o700)
            # Positive control: the synthetic executable really runs.
            self.assertEqual(os.spawnve(os.P_WAIT, str(fake), [str(fake)],  # nosec B606 -- deliberate positive control for the generated fake Git executable
                                        {"PATH":"/usr/bin:/bin"}), 0)
            self.assertEqual(marker.read_text(), "executed")
            marker.unlink()
            with patch.dict(os.environ, {"PATH":str(root),
                                        "GIT_DIR":str(root / "nonexistent"),
                                        "GIT_OBJECT_DIRECTORY":str(root / "objects"),
                                        "GIT_CONFIG_COUNT":"1",
                                        "GIT_CONFIG_KEY_0":"core.bare",
                                        "GIT_CONFIG_VALUE_0":"true"}):
                self.assertEqual(inv.git("rev-parse","HEAD").decode().strip(), expected)
                self.assertEqual(cc.source_identity()["commit"], expected)
                self.assertFalse(marker.exists(), "untrusted executable ran")
        print("GIT_REAL_PATH_HIJACK_DENIED", flush=True)

    def test_real_untrusted_executable_rejected(self):
        with tempfile.TemporaryDirectory(prefix="rrca-git-untrusted-") as directory:
            fake = Path(directory) / "git"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o700)
            self.assertEqual(fake.stat().st_uid, os.geteuid())
            with patch.object(inv, "GIT_EXECUTABLE", fake):
                with self.assertRaisesRegex(ValueError,"UNTRUSTED_GIT_PATH"):
                    inv.git("rev-parse","HEAD")
        print("GIT_REAL_UNTRUSTED_OWNER_DENIED", flush=True)
