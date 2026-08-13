from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Frozen demo-edition-v1@4133595 bytes for control-layer development.
FROZEN = {
    "safety_decision.py": "600f3afcc151199a6a2aa1c2b02539fecc4d842252754cffb6d178f4e36c73bb",
    "demo_edition/runtime_demo.py": "0208f0c7f0c8898f56516f1e2fbd7783b5d1d962d1152e65fbb0c4dc5c02ad30",
    "artifacts/kms-binding-phase-a/receipt_signing.py": "c7b50945d3051168193ae4da7183bdefa6e3ab1473566a0e21f1e6dae0d59314",
    "independent_verification/verify_receipts_offline.py": "0ff98163205030d039caf7675e483b48a8b778c592d79ee1d0e9acc99fa6198a",
}


class BaselineCompatibilityTests(unittest.TestCase):
    def test_frozen_runtime_files_are_unchanged(self):
        for relative, expected in FROZEN.items():
            with self.subTest(relative=relative):
                actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
