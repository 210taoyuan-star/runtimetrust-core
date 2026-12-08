"""Witness verification failures must be observable and fail closed."""
import unittest
from unittest.mock import patch

from rrca_utl.control_witness import verify_archive


class WitnessErrorObservationTests(unittest.TestCase):
    def test_inventory_exception_is_denied_and_redacted(self):
        with patch("rrca_utl.control_witness.verify_signature", return_value=True), \
             patch("rrca_utl.control_witness.digest", return_value="a" * 64), \
             patch("rrca_utl.control_witness.sha256", return_value="a" * 64), \
             patch("rrca_utl.control_witness.inventory",
                   side_effect=RuntimeError("synthetic-sensitive-marker")):
            result = verify_archive(
                None, {"body": {"items": []}},
                expected_key="a" * 64, archive_id="lab",
                expected_checkpoint_digest="a" * 64)
        self.assertFalse(result["verified"])
        self.assertFalse(result["production_approved"])
        self.assertEqual(result["verification_error"], "RuntimeError")
        self.assertNotIn("synthetic-sensitive-marker", str(result))

    def test_bad_signature_remains_denied(self):
        result = verify_archive(None, {}, expected_key="a" * 64,
                                archive_id="lab", expected_checkpoint_digest="b" * 64)
        self.assertFalse(result["verified"])
        self.assertFalse(result["signature_valid"])
        self.assertIsNone(result["verification_error"])
