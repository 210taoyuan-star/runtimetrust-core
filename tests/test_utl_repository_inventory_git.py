"""Repository inventory executable and environment trust controls."""
import os
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engineering import repository_inventory as inv


class RepositoryInventoryGitTests(unittest.TestCase):
    def test_path_and_git_environment_not_inherited(self):
        poisoned = {"PATH": "/untrusted", "GIT_DIR": "/untrusted",
                    "GIT_OBJECT_DIRECTORY": "/untrusted",
                    "GIT_CONFIG_COUNT": "1", "LD_PRELOAD": "/untrusted"}
        with patch.dict(os.environ, poisoned), \
             patch.object(inv, "trusted_git", return_value="/usr/bin/git"), \
             patch.object(inv.subprocess, "check_output", return_value=b"ok") as run:
            self.assertEqual(inv.git("rev-parse", "HEAD"), b"ok")
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["/usr/bin/git", "rev-parse", "HEAD"])
        self.assertEqual(kwargs["timeout"], 120)
        self.assertEqual(kwargs["env"]["PATH"], "/usr/bin:/bin")
        self.assertEqual(kwargs["env"]["GIT_NO_REPLACE_OBJECTS"], "1")
        self.assertEqual(kwargs["env"]["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(kwargs["env"]["GIT_CONFIG_GLOBAL"], "/dev/null")
        for key in poisoned.keys() - {"PATH"}:
            self.assertNotIn(key, kwargs["env"])

    def test_untrusted_owner_is_denied(self):
        with patch.object(Path, "resolve", return_value=Path("/usr/bin/git")), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=1000, st_mode=stat.S_IFREG | 0o755)):
            with self.assertRaisesRegex(ValueError, "UNTRUSTED_GIT_PATH"):
                inv.trusted_git()

    def test_group_writable_path_is_denied(self):
        with patch.object(Path, "resolve", return_value=Path("/usr/bin/git")), \
             patch.object(Path, "stat", return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o775)):
            with self.assertRaisesRegex(ValueError, "UNTRUSTED_GIT_PATH"):
                inv.trusted_git()

    def test_missing_executable_is_denied(self):
        with patch.object(Path, "resolve", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):
                inv.trusted_git()

    def test_denial_prevents_subprocess(self):
        with patch.object(inv, "trusted_git", side_effect=ValueError("UNTRUSTED_GIT_PATH")), \
             patch.object(inv.subprocess, "check_output") as run:
            with self.assertRaisesRegex(ValueError, "UNTRUSTED_GIT_PATH"):
                inv.git("rev-parse", "HEAD")
            run.assert_not_called()
