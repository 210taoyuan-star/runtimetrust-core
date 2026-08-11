from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import tw_v3_pack_builder as builder

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "evidence" / "recovered_tw" / "tw-threshold-v1.schema1.json"
BASE = ROOT / "evidence" / "recovered_tw" / "tw-v2.json"
APPROVAL = ROOT / "evidence" / "TW_V3_POLICY_APPROVAL.json"
COMMITTED = ROOT / "artifacts" / "tw-v3-candidate" / "regulation_rule"


class TwV3CommittedArtifactTests(unittest.TestCase):
    def test_committed_candidate_is_exact_builder_output(self):
        with tempfile.TemporaryDirectory() as d:
            rebuilt = Path(d) / "regulation_rule"
            builder.build(
                source_path=SOURCE,
                approval_path=APPROVAL,
                base_composition_path=BASE,
                out_dir=rebuilt,
            )
            paths = (
                "modules/tw-threshold-v3.json",
                "modules/tw-fiduciary-l1-v1.json",
                "compositions/tw-v3.json",
                "TW_V3_BUILD_MANIFEST.json",
            )
            for rel in paths:
                self.assertEqual(
                    (COMMITTED / rel).read_bytes(),
                    (rebuilt / rel).read_bytes(),
                    f"committed artifact drifted from builder output: {rel}",
                )

    def test_candidate_does_not_pretend_retained_modules_are_present(self):
        # The builder intentionally preserves retained tw-v2 refs but this
        # candidate directory carries only newly generated artifacts. A full
        # rule-tree identity / fresh SPLIT acceptance therefore remains a later
        # closure step against the canonical delivery rule tree.
        retained = (
            "tw-lexicon-v2.json",
            "tw-entity-scope-v1.json",
            "tw-role-permission-v1.json",
            "tw-reason-code-v1.json",
            "tw-framework-moda-v4.json",
            "tw-scope-v5.json",
        )
        for name in retained:
            self.assertFalse((COMMITTED / "modules" / name).exists())


if __name__ == "__main__":
    unittest.main()
