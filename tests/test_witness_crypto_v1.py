import base64
import copy
import unittest
from datetime import datetime, timedelta, timezone
from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from independent_verification import verify_receipts_offline as legacy
from independent_verification import witness_crypto_v1 as W


class WitnessClosure(unittest.TestCase):
    def setUp(self):
        self.event = datetime(2026, 12, 7, tzinfo=timezone.utc)
        self.now = self.event + timedelta(seconds=120)
        self.runtime = Ed25519PrivateKey.generate()
        self.witness = Ed25519PrivateKey.generate()
        self.pub = legacy.public_key_info_from_key(self.runtime.public_key())
        self.kid = W.key_fingerprint(self.witness.public_key())
        self.trust = W.WitnessTrust("TEST-WITNESS", self.witness.public_key(),
                                    self.event-timedelta(days=1),
                                    self.event+timedelta(days=1), external=True)
        self.keys = {self.kid: self.trust}
        self.chain = self.make_chain("chain-A")
        self.anchor = self.make_anchor(self.chain, "chain-A")

    def make_chain(self, chain_id):
        rows, prev = [], ""
        for seq in range(3):
            record = {"chain_id": chain_id, "record_id": str(seq), "decision": "REVIEW"}
            rh = legacy.record_hash(record, seq, prev)
            rows.append({"spec": legacy.SPEC_VERSION, "seq": seq, "prev_hash": prev,
                         "record": record, "record_hash": rh,
                         "signature": {"algorithm": "Ed25519", "key_id": self.pub.key_id,
                         "signed_over": "record_hash",
                         "value": base64.b64encode(self.runtime.sign(rh.encode("ascii"))).decode()}})
            prev = rh
        return rows

    def make_anchor(self, chain, chain_id, signer=None, key_id=None, seconds=10):
        p = {"spec": W.SPEC, "chain_id": chain_id,
             "record_hash": chain[-1]["record_hash"], "seq": chain[-1]["seq"],
             "anchored_at": (self.event+timedelta(seconds=seconds)).isoformat(),
             "witness_id": "TEST-WITNESS", "key_id": key_id or self.kid,
             "algorithm": "Ed25519"}
        return {"payload": p, "signature": base64.b64encode(
                (signer or self.witness).sign(W.signed_bytes(p))).decode()}

    def check(self, expected, code, anchor=None, chain=None, **kw):
        args = dict(trusted_witnesses=self.keys, expected_chain_id="chain-A",
                    trusted_event_time=self.event, trusted_now=self.now,
                    max_delay_seconds=60)
        args.update(kw)
        r = W.verify_chain(self.chain if chain is None else chain, self.pub,
                           self.anchor if anchor is None else anchor, **args)
        self.assertEqual((r["status"], r["code"]), (expected, code))
        self.assertIs(r["production_approved"], False)
        self.assertIs(r["formal_clean_room"], False)

    def test_W01_valid(self):
        self.check("VALID", "WITNESS_CONTRACT_VERIFIED")

    def test_W02_unsigned(self):
        a = copy.deepcopy(self.anchor); del a["signature"]
        self.check("INCOMPLETE", "WITNESS_SIGNATURE_MISSING", a)

    def test_W03_tampered_signature(self):
        a = copy.deepcopy(self.anchor)
        sig = bytearray(base64.b64decode(a["signature"])); sig[0] ^= 1
        a["signature"] = base64.b64encode(sig).decode()
        self.check("FAIL", "WITNESS_SIGNATURE_INVALID", a)

    def test_W04_untrusted_key(self):
        other = Ed25519PrivateKey.generate()
        a = self.make_anchor(self.chain, "chain-A", other, W.key_fingerprint(other.public_key()))
        self.check("FAIL", "WITNESS_KEY_UNTRUSTED", a)

    def test_W05_key_id_mismatch(self):
        self.check("FAIL", "WITNESS_KEY_ID_MISMATCH",
                   trusted_witnesses={self.kid: replace(self.trust, public_key=Ed25519PrivateKey.generate().public_key())})

    def test_W06_hash_tamper(self):
        a = copy.deepcopy(self.anchor); a["payload"]["record_hash"] = "0"*64
        self.check("FAIL", "WITNESS_SIGNATURE_INVALID", a)

    def test_W07_seq_tamper(self):
        a = copy.deepcopy(self.anchor); a["payload"]["seq"] += 1
        self.check("FAIL", "WITNESS_SIGNATURE_INVALID", a)

    def test_W08_time_tamper(self):
        a = copy.deepcopy(self.anchor); a["payload"]["anchored_at"] = self.event.isoformat()
        self.check("FAIL", "WITNESS_SIGNATURE_INVALID", a)

    def test_W09_other_chain(self):
        a = self.make_anchor(self.make_chain("chain-B"), "chain-B")
        self.check("FAIL", "CHAIN_ID_MISMATCH", a)

    def test_W10_revoked(self):
        self.check("FAIL", "WITNESS_KEY_REVOKED",
                   trusted_witnesses={self.kid: replace(self.trust, revoked=True)})

    def test_W11_invalid_tsa(self):
        a = copy.deepcopy(self.anchor); a["tsa_proof"] = "synthetic-invalid"
        self.check("FAIL", "TSA_PROOF_INVALID", a, require_tsa=True,
                   tsa_verifier=lambda imprint, proof: False)

    def test_W12_missing_tsa(self):
        self.check("INCOMPLETE", "TSA_PROOF_MISSING", require_tsa=True)

    def test_W13_mock(self):
        self.check("FAIL", "WITNESS_NOT_EXTERNAL",
                   trusted_witnesses={self.kid: replace(self.trust, external=False)})

    def test_W14_truncation(self):
        self.check("FAIL", "ANCHOR_TERMINAL_MISMATCH", chain=self.chain[:-1])

    def test_W15_same_key(self):
        kid = W.key_fingerprint(self.runtime.public_key())
        a = self.make_anchor(self.chain, "chain-A", self.runtime, kid)
        self.check("FAIL", "KEY_ISOLATION_VIOLATION", a,
                   trusted_witnesses={kid: replace(self.trust, public_key=self.runtime.public_key())})

    def test_W16_delayed(self):
        a = self.make_anchor(self.chain, "chain-A", seconds=61)
        self.check("FAIL", "WITNESS_DELAY_EXCEEDED", a)

if __name__ == "__main__":
    unittest.main()
