from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from offline_demo import build_offline_bundle
from demo_edition import runtime_demo_v2


class OfflineDeliveryIsolationTests(unittest.TestCase):
    def test_bundle_allows_v2_and_hardened_runtime_only(self):
        files = set(build_offline_bundle.FILES)
        self.assertIn("demo_edition/runtime_demo_v2.py", files)
        self.assertIn("demo_edition/test_demo_v2.py", files)
        self.assertIn("artifacts/kms-binding-phase-a/receipt_signing_hardened.py", files)
        self.assertIn("independent_verification/verify_receipts.py", files)
        self.assertIn("independent_verification/verify_receipts_offline_v2.py", files)
        for frozen in (
            "demo_edition/runtime_demo.py",
            "demo_edition/test_demo.py",
            "artifacts/kms-binding-phase-a/receipt_signing.py",
            "independent_verification/verify_receipts_offline.py",
        ):
            self.assertNotIn(frozen, files)

    def test_bundle_does_not_deliver_evidence_or_recovered_assets(self):
        files = build_offline_bundle.FILES
        self.assertFalse(any(path.startswith("evidence/") for path in files))
        self.assertFalse(any(path.startswith("tests/") for path in files))
        self.assertFalse(any(path.startswith("evidence/recovered_runtime/") for path in files))

    def test_v2_demo_loads_the_hardened_signer(self):
        signer_module = runtime_demo_v2._load_receipt_signing()
        expected = ROOT / "artifacts" / "kms-binding-phase-a" / "receipt_signing_hardened.py"
        self.assertEqual(Path(signer_module.__file__).resolve(), expected.resolve())
        self.assertIsNone(getattr(signer_module, "_priv", None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
