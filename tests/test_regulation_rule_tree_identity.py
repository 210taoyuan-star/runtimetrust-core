from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from regulation_rule_tree_identity import (
    RuleTreeIdentityError,
    regulation_rule_tree_sha256,
    validate_split_binding,
)


def make_tree(base: Path) -> Path:
    r = base / "regulation_rule"
    (r / "modules").mkdir(parents=True)
    (r / "compositions").mkdir()
    (r / "modules" / "tw-threshold-v1.json").write_text('{"value":0.05}\n', encoding="utf-8")
    (r / "compositions" / "tw-v3.json").write_text('{"composition_id":"tw-v3"}\n', encoding="utf-8")
    (r / "rule_composition.py").write_text("RULE=1\n", encoding="utf-8")
    (r / "verify_engine_rule_split.py").write_text("PASS=True\n", encoding="utf-8")
    return r


class RuleTreeIdentityTests(unittest.TestCase):
    def test_exact_binding_passes(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            h = regulation_rule_tree_sha256(r)
            self.assertEqual(validate_split_binding(
                {"regulation_rule_tree_sha256": h}, r), h)

    def test_missing_binding_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            with self.assertRaisesRegex(RuleTreeIdentityError, "SPLIT_RULE_TREE_UNBOUND"):
                validate_split_binding({}, r)

    def test_shipped_module_mutation_refuses_stale_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            h = regulation_rule_tree_sha256(r)
            (r / "modules" / "tw-threshold-v1.json").write_text(
                '{"value":0.06}\n', encoding="utf-8")
            with self.assertRaisesRegex(RuleTreeIdentityError, "SPLIT_RULE_TREE_MISMATCH"):
                validate_split_binding({"regulation_rule_tree_sha256": h}, r)

    def test_shipped_root_file_mutation_changes_identity(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            before = regulation_rule_tree_sha256(r)
            (r / "rule_composition.py").write_text("RULE=2\n", encoding="utf-8")
            self.assertNotEqual(before, regulation_rule_tree_sha256(r))

    def test_unshipped_source_note_does_not_change_identity(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            before = regulation_rule_tree_sha256(r)
            (r / "INTERNAL_NOTES.md").write_text("changed\n", encoding="utf-8")
            self.assertEqual(before, regulation_rule_tree_sha256(r))

    def test_junk_file_does_not_change_identity(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            before = regulation_rule_tree_sha256(r)
            (r / "modules" / ".DS_Store").write_text("junk", encoding="utf-8")
            self.assertEqual(before, regulation_rule_tree_sha256(r))

    def test_required_root_file_missing_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            (r / "verify_engine_rule_split.py").unlink()
            with self.assertRaisesRegex(RuleTreeIdentityError, "RULE_TREE_REQUIRED_FILE_MISSING"):
                regulation_rule_tree_sha256(r)

    def test_required_dir_missing_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            r = make_tree(Path(d))
            for p in (r / "compositions").iterdir():
                p.unlink()
            (r / "compositions").rmdir()
            with self.assertRaisesRegex(RuleTreeIdentityError, "RULE_TREE_REQUIRED_DIR_MISSING"):
                regulation_rule_tree_sha256(r)


if __name__ == "__main__":
    unittest.main()
