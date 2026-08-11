from __future__ import annotations

import copy
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import threshold_contract as tc
from threshold_change_journal import ThresholdChangeJournal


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
            "record_hash": f"env-{seq:04d}",
            "signature": {"algorithm": "TEST", "key_id": "test", "value": "x"},
        }


class FakeEnvelope:
    @staticmethod
    def seal_envelope(record, seq, prev_hash, signer):
        return signer.sign(record, seq, prev_hash)


class ThresholdChangeJournalTests(unittest.TestCase):
    def test_concurrent_writers_get_unique_contiguous_envelope_sequence(self):
        provenance = {
            "source": "JURISDICTION_PACK",
            "jurisdiction": "TW",
            "composition_id": "tw-v3",
            "module_id": "tw-threshold-v3",
            "module_sha256": "0123456789abcdef",
        }
        threshold = tc.parse("threshold.zh", {
            "value": 0.05,
            "adjustability": "BOUNDED",
            "authority": "MODEL_RISK",
            "direction": "DOWN_IS_SAFE",
            "bound": 0.20,
            "ratchet": False,
        })
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            journal = ThresholdChangeJournal(
                ledger_path=root / "changes-ledger.jsonl",
                envelope_path=root / "changes-envelope.jsonl",
                signer=FakeSigner(),
                audit_integrity_module=FakeAudit,
                receipt_envelope_module=FakeEnvelope,
            )

            def one(i):
                return journal.change(
                    change_id=f"concurrent-{i}",
                    threshold=threshold,
                    proposed=0.06 + (i * 0.001),
                    by="MODEL_RISK",
                    threshold_provenance=provenance,
                )

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(one, range(8)))

            envelopes = [json.loads(x) for x in
                         (root / "changes-envelope.jsonl").read_text(encoding="utf-8").splitlines()
                         if x.strip()]

        self.assertEqual(len(results), 8)
        self.assertTrue(all(r["status"] == "APPLIED" for r in results))
        self.assertEqual([e["seq"] for e in envelopes], list(range(8)))
        for i, env in enumerate(envelopes):
            self.assertEqual(env["prev_hash"], "" if i == 0 else envelopes[i-1]["record_hash"])


if __name__ == "__main__":
    unittest.main()
