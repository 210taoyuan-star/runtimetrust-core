from rrca_utl.sqlite_lifecycle import managed_db
import sqlite3
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.demo_sqlite_gate import SQLiteDemoGate
from rrca_utl.demo_resource_gate import DESTINATION
from rrca_utl.demo_integrity_checkpoint import seal,verify
from rrca_utl.ir import sha256

class IntegrityCheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"demo.db"
        self.g=SQLiteDemoGate(self.path,create=True)
        self.g.submit("a","baseline",DESTINATION)
        self.key=Ed25519PrivateKey.generate()
        self.checkpoint=seal(self.path,private_key=self.key,store_id="lab",sequence=1)
        self.expected=sha256(self.checkpoint)
    def check(self,checkpoint=None,seq=1,expected=None,key=None):
        return verify(self.path,self.checkpoint if checkpoint is None else checkpoint,
            public_key=key or self.key.public_key(),expected_store_id="lab",
            expected_sequence=seq,expected_checkpoint_digest=expected or self.expected)
    def test_valid(self):
        self.assertTrue(self.check()["verified"])
    def test_payload_tamper(self):
        with managed_db(self.path) as db:
            db.execute("UPDATE entries SET payload='{}'")
        self.assertFalse(self.check()["verified"])
    def test_delete(self):
        with managed_db(self.path) as db:
            db.execute("DELETE FROM entries")
            db.execute("DELETE FROM requests")
        self.assertFalse(self.check()["verified"])
    def test_stop_tamper(self):
        self.g.stop()
        self.assertFalse(self.check()["verified"])
    def test_journal_tamper(self):
        with managed_db(self.path) as db:
            db.execute("UPDATE requests SET result='{}'")
        self.assertFalse(self.check()["verified"])
    def test_schema_tamper(self):
        with managed_db(self.path) as db:
            db.execute("CREATE TABLE extra(x)")
        self.assertFalse(self.check()["verified"])
    def test_checkpoint_tamper(self):
        c=deepcopy(self.checkpoint)
        c["body"]["state_digest"]="0"*64
        self.assertFalse(self.check(c)["verified"])
    def test_wrong_key(self):
        self.assertFalse(self.check(key=Ed25519PrivateKey.generate().public_key())["verified"])
    def test_old_checkpoint_rejected(self):
        self.g.submit("b","baseline",DESTINATION)
        newer=seal(self.path,private_key=self.key,store_id="lab",sequence=2)
        self.assertTrue(self.check(newer,2,sha256(newer))["verified"])
        self.assertFalse(self.check(seq=2,expected=sha256(newer))["verified"])
    def test_limit_claim(self):
        self.assertFalse(self.check()["live_enforcement"])
        self.assertFalse(self.check()["production_approved"])
