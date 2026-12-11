from __future__ import annotations

import hashlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Candidate baseline after replacing optimization-sensitive asserts with runtime checks.
# Historical v1@4133595 SHA-256 values remain c7b50945... and 0ff98163... in Git history.
HARDENED_CANDIDATE = {
    "safety_decision.py": "600f3afcc151199a6a2aa1c2b02539fecc4d842252754cffb6d178f4e36c73bb",
    "demo_edition/runtime_demo.py": "0208f0c7f0c8898f56516f1e2fbd7783b5d1d962d1152e65fbb0c4dc5c02ad30",
    "artifacts/kms-binding-phase-a/receipt_signing.py": "c7e9960f78694925643cbcdb152de7d8aa7f7e49abd4cc339bf72157b1269be5",
    "independent_verification/verify_receipts_offline.py": "f0da3514f535360851b2050086ff2bf5646da7c5ec3b14688d993b49d8e0ae3d",
}


class BaselineCompatibilityTests(unittest.TestCase):
    def test_hardened_runtime_files_match_candidate_baseline(self):
        for relative, expected in HARDENED_CANDIDATE.items():
            with self.subTest(relative=relative):
                actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
