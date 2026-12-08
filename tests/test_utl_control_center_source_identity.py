"""Source identity must not trust caller-controlled Git environment."""
import os
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rrca_utl import control_center as cc


class ControlCenterSourceIdentityTests(unittest.TestCase):
    def test_fixed_executable_and_sanitized_environment(self):
        with patch.dict(os.environ, {"PATH":"/untrusted","GIT_DIR":"/untrusted",
                                     "GIT_CONFIG_COUNT":"1","LD_PRELOAD":"/untrusted"}), \
             patch.object(Path,"resolve",return_value=Path("/usr/bin/git")), \
             patch.object(Path,"stat",return_value=SimpleNamespace(st_uid=0,st_mode=stat.S_IFREG|0o755)), \
             patch.object(cc.os,"access",return_value=True), \
             patch.object(cc.subprocess,"run",return_value=SimpleNamespace(stdout=b"ok")) as run:
            self.assertEqual(cc._source_git("rev-parse","HEAD"),b"ok")
        args,kw=run.call_args
        self.assertEqual(args[0],["/usr/bin/git","rev-parse","HEAD"])
        self.assertEqual(kw["env"]["PATH"],"/usr/bin:/bin")
        self.assertEqual(kw["env"]["GIT_NO_REPLACE_OBJECTS"],"1")
        for key in ("GIT_DIR","GIT_CONFIG_COUNT","LD_PRELOAD"):
            self.assertNotIn(key,kw["env"])

    def test_untrusted_executable_does_not_produce_identity(self):
        with patch.object(Path,"resolve",return_value=Path("/usr/bin/git")), \
             patch.object(Path,"stat",return_value=SimpleNamespace(st_uid=1000,st_mode=stat.S_IFREG|0o755)), \
             patch.object(cc.subprocess,"run") as run:
            self.assertEqual(cc.source_identity(),{"commit":None,"working_tree_clean":None})
            run.assert_not_called()

    def test_invalid_commit_output_is_not_a_commit(self):
        with patch.object(cc,"_source_git",side_effect=[b"invalid",b""]):
            self.assertIsNone(cc.source_identity()["commit"])
