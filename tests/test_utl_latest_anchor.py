from rrca_utl.sqlite_lifecycle import managed_db
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import sign_report,public_hex
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.witness_service import WitnessStore
from rrca_utl.witness_bridge import WitnessBridge
from rrca_utl.latest_anchor import AnchoredBridge,check_floor
from rrca_utl.ir import sha256

class LocalClient:
    def __init__(self,store):
        self.store=store;self.expected_key=store.pub;self.archive_id=store.archive_id
    def latest(self):return self.store.latest()
    def append(self,*args):return self.store.append(*args)

class LatestAnchorTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.p=Path(t.name)
        self.key=Ed25519PrivateKey.generate();self.wkey=Ed25519PrivateKey.generate()
        self.v=EvidenceVault(self.p/"v.db",create=True)
        self.w=WitnessStore(self.p/"w.db",key=self.wkey,archive_id="lab",writer_key=public_hex(self.key.public_key()),create=True)
        self.b=WitnessBridge(self.v,LocalClient(self.w),writer_key=self.key)
        self.add("a"*32);self.old=self.w.latest()
        self.backup(self.v.path,self.p/"v-old.db");self.backup(self.w.path,self.p/"w-old.db")
        self.add("b"*32);self.anchor=self.w.latest();self.pin=sha256(self.anchor)
    def backup(self,a,b):
        with managed_db(a) as x,managed_db(b) as y:x.backup(y)
    def add(self,rid):
        r={"run_id":rid,"raw_log":"lab","log_sha256":hashlib.sha256(b"lab").hexdigest()}
        e=sign_report({"report":r,"sha256":sha256(r)},self.key)
        self.v.append(e,trusted_key=public_hex(self.key.public_key()))
        old=self.w.latest();self.w.append(e,sha256(old) if old else None)
    def verify(self,**kw):
        return AnchoredBridge(self.b,anchor=kw.get("anchor",self.anchor),expected_anchor_digest=kw.get("pin",self.pin)).verify()
    def test_valid(self):self.assertTrue(self.verify()["verified"])
    def test_dual_rollback(self):
        self.backup(self.p/"v-old.db",self.v.path);self.backup(self.p/"w-old.db",self.w.path)
        self.assertEqual(self.b.reconcile()["status"],"MATCHED")
        self.assertEqual(self.verify()["status"],"ROLLBACK")
    def test_vault_only_rollback(self):
        self.backup(self.p/"v-old.db",self.v.path)
        self.assertEqual(self.verify()["status"],"ARCHIVE_MISMATCH")
    def test_witness_only_rollback(self):
        self.backup(self.p/"w-old.db",self.w.path)
        self.assertEqual(self.verify()["status"],"ROLLBACK")
    def test_stale_anchor_substitution(self):
        self.assertEqual(self.verify(anchor=self.old)["status"],"ANCHOR_INVALID")
    def test_missing_pin(self):self.assertFalse(self.verify(pin=None)["verified"])
    def test_newer_head_requires_review(self):
        self.add("c"*32)
        self.assertEqual(self.verify()["status"],"UNPINNED_EXTENSION")
        self.assertTrue(self.verify(anchor=self.w.latest(),pin=sha256(self.w.latest()))["verified"])
    def test_empty_head(self):
        self.assertEqual(check_floor(None,self.anchor,expected_key=self.w.pub,archive_id="lab",expected_anchor_digest=self.pin),"ROLLBACK")
    def test_claim_boundary(self):
        r=self.verify()
        for k in ("external_anchor_deployed","trusted_timestamp","production_approved"):self.assertFalse(r[k])
    def test_changed_head(self):
        old=self.b._head;calls=[0]
        def changed():
            calls[0]+=1
            return old() if calls[0]==1 else self.old
        self.b._head=changed
        self.assertEqual(self.verify()["status"],"HEAD_CHANGED")
