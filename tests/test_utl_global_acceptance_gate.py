import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("global_acceptance_gate", Path(__file__).resolve().parents[1] / "scripts/global_acceptance_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

class GlobalAcceptanceTests(unittest.TestCase):
    def test_good(self):
        self.assertTrue(gate.assess(0, "Ran 4 tests in 0.1s\nOK\nMARKER", 4, ("MARKER",)))
    def test_missing_execution(self):
        self.assertFalse(gate.assess(0, "OK", 4, ()))
    def test_zero_or_short(self):
        for n in (0, 3):
            self.assertFalse(gate.assess(0, f"Ran {n} tests in 0.1s\nOK", 4, ()))
    def test_skip(self):
        self.assertFalse(gate.assess(0, "Ran 4 tests in 0.1s\nOK (skipped=1)", 4, ()))
    def test_failure(self):
        self.assertFalse(gate.assess(1, "Ran 4 tests in 0.1s\nOK", 4, ()))
    def test_missing_marker(self):
        self.assertFalse(gate.assess(0, "Ran 4 tests in 0.1s\nOK", 4, ("MARKER",)))
    def test_registry(self):
        self.assertEqual(len(gate.DOMAINS), 9)
        self.assertEqual(len(set(gate.DOMAINS)), 9)
        self.assertEqual(len(gate.CHECKS), 6)
