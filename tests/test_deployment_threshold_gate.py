from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import threshold_source as ts
from deployment_threshold_gate import (
    ESCAPE_CAPABILITY,
    DeploymentThresholdGateError,
    validate_threshold_source,
)


class DeploymentThresholdGateTests(unittest.TestCase):
    def test_active_mode_refuses_unapproved_probe_meta_escape(self):
        with patch.object(ts, "escape_hatch_active", return_value=True):
            with self.assertRaisesRegex(
                DeploymentThresholdGateError, "ESCAPE_HATCH_NOT_APPROVED"
            ):
                validate_threshold_source(active_mode=True, approved_capabilities=())

    def test_active_mode_allows_explicitly_approved_escape(self):
        with patch.object(ts, "escape_hatch_active", return_value=True):
            result = validate_threshold_source(
                active_mode=True,
                approved_capabilities={ESCAPE_CAPABILITY},
            )
        self.assertTrue(result["escape_hatch_active"])
        self.assertTrue(result["escape_hatch_approved"])

    def test_shadow_mode_can_use_escape_but_reports_it(self):
        with patch.object(ts, "escape_hatch_active", return_value=True):
            result = validate_threshold_source(active_mode=False, approved_capabilities=())
        self.assertEqual(result["threshold_source"], "PROBE_META_ONLY")
        self.assertFalse(result["escape_hatch_approved"])

    def test_normal_pack_source_needs_no_escape_capability(self):
        with patch.object(ts, "escape_hatch_active", return_value=False):
            result = validate_threshold_source(active_mode=True, approved_capabilities=())
        self.assertEqual(result["threshold_source"], "JURISDICTION_PACK")
        self.assertTrue(result["escape_hatch_approved"])


if __name__ == "__main__":
    unittest.main()
