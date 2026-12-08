from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from independent_verification import verify_receipts
from independent_verification import verify_receipts_offline_v2
from demo_edition import runtime_demo_v2
from offline_demo import build_offline_bundle


class V2VerifierEntryTests(unittest.TestCase):
    def test_public_entry_routes_to_v2_without_legacy_fallback(self):
        self.assertEqual(verify_receipts.ENTRYPOINT_VERSION, "v2")
        self.assertIs(verify_receipts.verify, verify_receipts_offline_v2.verify)
        self.assertIs(verify_receipts.record_hash, verify_receipts_offline_v2.record_hash)
        self.assertIs(runtime_demo_v2.offline_verifier, verify_receipts)
        self.assertIn("independent_verification/verify_receipts.py", build_offline_bundle.FILES)

    def test_frozen_legacy_verifier_is_not_delivered(self):
        self.assertNotIn(
            "independent_verification/verify_receipts_offline.py",
            build_offline_bundle.FILES,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
