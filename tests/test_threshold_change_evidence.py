from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

import threshold_contract as tc
import threshold_change_evidence as ce


class FakeAudit:
    @staticmethod
    def append_sealed_record(payload, _path):
        out = copy.deepcopy(payload)
        out["record_hash"] = "a" * 64
        return out


class FakeSigner:
    def sign(self, record, seq, prev_hash):
        return {
            "spec": "runtimetrust-receipt-v1",
            "seq": seq,
            "prev_hash": prev_hash,
            "record": copy.deepcopy(record),
            "record_hash": f"env-{seq}",
            "signature": {"algorithm": "TEST", "key_id": "test", "value": "x"},
        }


class FailingSigner:
    def sign(self, *_a, **_k):
        raise RuntimeError("HSM unavailable")


class FakeEnvelope:
    @staticmethod
    def seal_envelope(record, seq, prev_hash, signer):
        return signer.sign(record, seq, prev_hash)


class ThresholdChangeEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.provenance = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-threshold-v3",
            "module_sha256": "0123456789abcdef",
        }
        self.threshold = tc.parse("threshold.zh", {
            "value": 0.05,
            "adjustability": "BOUNDED",
            "authority": "MODEL_RISK",
            "direction": "DOWN_IS_SAFE",
            "bound": 0.20,
            "ratchet": False,
        })

    def emit(self, td, proposed, by="MODEL_RISK", signer=None):
        return ce.emit_threshold_change(
            change_id=f"chg-{proposed}-{by}",
            threshold=self.threshold,
            proposed=proposed,
            by=by,
            threshold_provenance=self.provenance,
            ledger_path=Path(td) / "ledger.jsonl",
            envelope_path=Path(td) / "env.jsonl",
            signer=signer or FakeSigner(),
            audit_integrity_module=FakeAudit,
            receipt_envelope_module=FakeEnvelope,
        )

    def test_accepted_change_only_returns_applied_after_receipt(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.emit(d, 0.10)
        self.assertEqual(result["status"], "APPLIED")
        self.assertTrue(result["applied"])
        self.assertEqual(result["effective_threshold"].value, 0.10)
        self.assertEqual(result["envelope"]["record"]["ledger_record_hash"], "a" * 64)

    def test_rejected_authority_change_is_still_receipted(self):
        with tempfile.TemporaryDirectory() as d:
            result = self.emit(d, 0.10, by="INTERN")
        self.assertEqual(result["status"], "REJECTED")
        self.assertFalse(result["applied"])
        self.assertEqual(result["review"]["code"], "CHANGE_AUTHORITY_MISMATCH")
        self.assertEqual(result["effective_threshold"].value, 0.05)
        self.assertTrue(result["receipt_record_hash"])

    def test_fixed_change_is_receipted_rejection(self):
        fixed = tc.parse("rule.regulatory", {
            "value": 22,
            "adjustability": "FIXED",
            "authority": "REGULATOR_FRAMEWORK",
        })
        with tempfile.TemporaryDirectory() as d:
            result = ce.emit_threshold_change(
                change_id="fixed-1", threshold=fixed, proposed=23,
                by="REGULATOR_FRAMEWORK", threshold_provenance=self.provenance,
                ledger_path=Path(d) / "ledger", envelope_path=Path(d) / "env",
                signer=FakeSigner(), audit_integrity_module=FakeAudit,
                receipt_envelope_module=FakeEnvelope,
            )
        self.assertEqual(result["status"], "REJECTED")
        self.assertEqual(result["review"]["code"], "FIXED_CHANGE_REFUSED")

    def test_missing_signer_never_returns_new_effective_value(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ce.ThresholdChangeEvidenceError,
                                        "SIGNER_NOT_CONFIGURED"):
                ce.emit_threshold_change(
                    change_id="no-signer", threshold=self.threshold,
                    proposed=0.10, by="MODEL_RISK",
                    threshold_provenance=self.provenance,
                    ledger_path=Path(d) / "ledger", envelope_path=Path(d) / "env",
                    signer=None, audit_integrity_module=FakeAudit,
                    receipt_envelope_module=FakeEnvelope,
                )

    def test_signer_failure_never_returns_new_effective_value(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ce.ThresholdChangeEvidenceError,
                                        "CHANGE_RECEIPT_REQUIRED"):
                self.emit(d, 0.10, signer=FailingSigner())

    def test_envelope_sequence_is_append_only(self):
        with tempfile.TemporaryDirectory() as d:
            first = self.emit(d, 0.10)
            second = self.emit(d, 0.11)
        self.assertEqual(first["envelope"]["seq"], 0)
        self.assertEqual(second["envelope"]["seq"], 1)
        self.assertEqual(second["envelope"]["prev_hash"],
                         first["envelope"]["record_hash"])

    def test_event_itself_never_claims_applied_before_receipt(self):
        event, review = ce.build_review_event(
            change_id="pre-1", threshold=self.threshold, proposed=0.10,
            by="MODEL_RISK", threshold_provenance=self.provenance)
        self.assertTrue(review["accepted"])
        self.assertEqual(event["review_status"], "REVIEW_ACCEPTED")
        self.assertEqual(event["effect_semantics"], "APPLY_ONLY_AFTER_SIGNED_RECEIPT")
        self.assertNotIn("APPLIED", event.values())


if __name__ == "__main__":
    unittest.main()
