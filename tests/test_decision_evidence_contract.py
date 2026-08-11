from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decision_evidence_contract import (
    DecisionEvidenceContractError,
    build_decision_record,
    envelope_commit_input,
    ledger_commit_input,
)


class DecisionEvidenceContractTests(unittest.TestCase):
    def setUp(self):
        self.base = {
            "record_id": "req-1",
            "axes": {"S": "S2", "F": "F0", "A": "A0"},
            "final_route": "REVIEW",
            "fiduciary_evaluated": False,
        }
        self.provenance = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v1",
            "module_id": "tw-threshold-v1",
            "module_sha256": "0123456789abcdef",
        }
        self.f_provenance = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-fiduciary-l1-v1",
            "module_sha256": "fedcba9876543210",
        }

    def test_same_threshold_provenance_enters_ledger_and_envelope_inputs(self):
        record = build_decision_record(self.base, threshold_provenance=self.provenance)
        ledger = ledger_commit_input(record)
        envelope = envelope_commit_input(record, ledger_record_hash="ledger-hash-1")
        self.assertEqual(ledger["threshold_provenance"], self.provenance)
        self.assertEqual(envelope["record"]["threshold_provenance"], self.provenance)

    def test_missing_provenance_is_refused_by_both_consumers(self):
        with self.assertRaisesRegex(DecisionEvidenceContractError, "THRESHOLD_PROVENANCE_MISSING"):
            ledger_commit_input(self.base)
        with self.assertRaisesRegex(DecisionEvidenceContractError, "THRESHOLD_PROVENANCE_MISSING"):
            envelope_commit_input(self.base, ledger_record_hash="ledger-hash-1")

    def test_envelope_requires_cross_binding_to_ledger_hash(self):
        record = build_decision_record(self.base, threshold_provenance=self.provenance)
        with self.assertRaisesRegex(DecisionEvidenceContractError, "LEDGER_RECORD_HASH_MISSING"):
            envelope_commit_input(record, ledger_record_hash="")

    def test_provenance_mutation_changes_both_commit_inputs(self):
        record_a = build_decision_record(self.base, threshold_provenance=self.provenance)
        changed = dict(self.provenance)
        changed["composition_id"] = "tw-v2"
        record_b = build_decision_record(self.base, threshold_provenance=changed)

        self.assertNotEqual(ledger_commit_input(record_a), ledger_commit_input(record_b))
        self.assertNotEqual(
            envelope_commit_input(record_a, ledger_record_hash="h"),
            envelope_commit_input(record_b, ledger_record_hash="h"),
        )

    def test_fiduciary_provenance_required_only_when_f_axis_ran(self):
        record = build_decision_record(self.base, threshold_provenance=self.provenance)
        self.assertNotIn("fiduciary_rule_provenance", record)

        evaluated = dict(self.base)
        evaluated["fiduciary_evaluated"] = True
        with self.assertRaisesRegex(DecisionEvidenceContractError, "FIDUCIARY_PROVENANCE_MISSING"):
            build_decision_record(evaluated, threshold_provenance=self.provenance)

    def test_same_fiduciary_provenance_enters_ledger_and_envelope_inputs(self):
        evaluated = dict(self.base)
        evaluated["fiduciary_evaluated"] = True
        record = build_decision_record(
            evaluated,
            threshold_provenance=self.provenance,
            fiduciary_rule_provenance=self.f_provenance,
        )
        ledger = ledger_commit_input(record)
        envelope = envelope_commit_input(record, ledger_record_hash="ledger-hash-1")
        self.assertEqual(ledger["fiduciary_rule_provenance"], self.f_provenance)
        self.assertEqual(envelope["record"]["fiduciary_rule_provenance"], self.f_provenance)

    def test_fiduciary_provenance_mutation_changes_both_commit_inputs(self):
        evaluated = dict(self.base)
        evaluated["fiduciary_evaluated"] = True
        record_a = build_decision_record(
            evaluated,
            threshold_provenance=self.provenance,
            fiduciary_rule_provenance=self.f_provenance,
        )
        changed = dict(self.f_provenance)
        changed["composition_id"] = "tw-v4"
        record_b = build_decision_record(
            evaluated,
            threshold_provenance=self.provenance,
            fiduciary_rule_provenance=changed,
        )
        self.assertNotEqual(ledger_commit_input(record_a), ledger_commit_input(record_b))
        self.assertNotEqual(
            envelope_commit_input(record_a, ledger_record_hash="h"),
            envelope_commit_input(record_b, ledger_record_hash="h"),
        )


if __name__ == "__main__":
    unittest.main()
