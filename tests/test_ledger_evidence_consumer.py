from __future__ import annotations

import copy
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decision_evidence_contract import build_decision_record
from ledger_evidence_consumer import LedgerEvidenceConsumerError, append_decision_record


class LedgerEvidenceConsumerTests(unittest.TestCase):
    def setUp(self):
        self.threshold = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-threshold-v3",
            "module_sha256": "0123456789abcdef",
        }
        self.fiduciary = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-fiduciary-l1-v1",
            "module_sha256": "fedcba9876543210",
        }
        self.base = {
            "record_id": "req-f-1",
            "axes": {"S": "S0", "F": "F2", "A": "A0"},
            "final_route": "REVIEW",
            "fiduciary_evaluated": True,
        }

    @staticmethod
    def backend(*, drop=None):
        m = types.SimpleNamespace()
        def append(payload, _path):
            out = copy.deepcopy(payload)
            if drop:
                out.pop(drop, None)
            out["record_hash"] = "a" * 64
            return out
        m.append_sealed_record = append
        return m

    def record(self):
        return build_decision_record(
            self.base,
            threshold_provenance=self.threshold,
            fiduciary_rule_provenance=self.fiduciary,
        )

    def test_preserves_both_provenance_fields(self):
        with tempfile.TemporaryDirectory() as d:
            sealed = append_decision_record(
                self.record(), Path(d)/"ledger.jsonl",
                audit_integrity_module=self.backend(),
            )
        self.assertEqual(sealed["threshold_provenance"], self.threshold)
        self.assertEqual(sealed["fiduciary_rule_provenance"], self.fiduciary)

    def test_dropping_threshold_provenance_is_named_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(LedgerEvidenceConsumerError,
                                        "LEDGER_PROVENANCE_DROPPED.*threshold_provenance"):
                append_decision_record(
                    self.record(), Path(d)/"ledger.jsonl",
                    audit_integrity_module=self.backend(drop="threshold_provenance"),
                )

    def test_dropping_fiduciary_provenance_is_named_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(LedgerEvidenceConsumerError,
                                        "LEDGER_PROVENANCE_DROPPED.*fiduciary_rule_provenance"):
                append_decision_record(
                    self.record(), Path(d)/"ledger.jsonl",
                    audit_integrity_module=self.backend(drop="fiduciary_rule_provenance"),
                )


if __name__ == "__main__":
    unittest.main()
