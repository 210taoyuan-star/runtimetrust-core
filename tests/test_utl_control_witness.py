from rrca_utl.sqlite_lifecycle import managed_db
import hashlib
import sqlite3
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import sign_report,public_hex
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_witness import sign_checkpoint,verify_archive,inventory
from rrca_utl.ir import sha256,canonical

class ControlWitnessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"vault.db";self.v=EvidenceVault(self.path,create=True)
        self.signer=Ed25519PrivateKey.generate();self.witness=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.witness.public_key())
        self.add("a"*32)
        self.c=self.seal()
    def add(self,rid,key=None,status="PASS"):
        key=key or self.signer
        r={"run_id":rid,"status":status,"raw_log":"lab","log_sha256":hashlib.sha256(b"lab").hexdigest()}
        obj=sign_report({"report":r,"sha256":sha256(r)},key)
        self.v.append(obj,trusted_key=public_hex(key.public_key()))
        return obj
    def seal(self,previous=None):
        return sign_checkpoint(self.v,key=self.witness,archive_id="vault-A",previous=previous)
    def check(self,c=None,expected=None,key=None,archive="vault-A"):
        c=self.c if c is None else c
        return verify_archive(self.v,c,expected_key=key or self.pub,archive_id=archive,
                              expected_checkpoint_digest=sha256(c) if expected is None else expected)
    def test_valid(self):
        self.assertTrue(self.check()["verified"])
    def test_delete(self):
        with managed_db(self.path) as db:db.execute("DELETE FROM reports")
        self.assertFalse(self.check()["verified"])
    def test_replace_key_and_payload(self):
        with managed_db(self.path) as db:db.execute("DELETE FROM reports")
        self.add("a"*32,Ed25519PrivateKey.generate(),"FAIL")
        self.assertFalse(self.check()["verified"])
    def test_append_and_latest(self):
        self.add("b"*32);new=self.seal(self.c)
        self.assertTrue(self.check(new)["verified"])
        self.assertFalse(self.check()["verified"])
        self.assertEqual(new["body"]["parent_checkpoint"],sha256(self.c))
    def test_rollback_both_store_and_checkpoint(self):
        backup=self.path.with_name("backup.db")
        with managed_db(self.path) as src,managed_db(backup) as dst:src.backup(dst)
        self.add("b"*32);new=self.seal(self.c)
        with managed_db(backup) as src,managed_db(self.path) as dst:src.backup(dst)
        r=self.check(expected=sha256(new))
        self.assertTrue(r["signature_valid"]);self.assertTrue(r["archive_matches"])
        self.assertFalse(r["verified"])
    def test_nonappend_reseal(self):
        with managed_db(self.path) as db:db.execute("DELETE FROM reports")
        self.add("b"*32);self.add("c"*32)
        with self.assertRaises(ValueError):self.seal(self.c)
    def test_sequence_gap(self):
        self.add("b"*32)
        with managed_db(self.path) as db:db.execute("DELETE FROM reports WHERE seq=1")
        with self.assertRaises(ValueError):inventory(self.v)
        self.assertFalse(self.check()["verified"])
    def test_checkpoint_tamper(self):
        c=deepcopy(self.c);c["body"]["count"]=0
        self.assertFalse(self.check(c)["verified"])
    def test_wrong_key_and_archive(self):
        self.assertFalse(self.check(key=public_hex(Ed25519PrivateKey.generate().public_key()))["verified"])
        self.assertFalse(self.check(archive="vault-B")["verified"])
    def test_same_state_no_reseal(self):
        with self.assertRaises(ValueError):self.seal(self.c)
    def test_missing_anchor(self):
        self.assertFalse(self.check(expected="")["verified"])
    def test_claim_boundary(self):
        r=self.check()
        for k in ("external_witness_integrated","trusted_timestamp","production_approved"):
            self.assertFalse(r[k])
