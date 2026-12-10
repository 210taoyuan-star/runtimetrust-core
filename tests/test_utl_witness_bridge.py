from rrca_utl.sqlite_lifecycle import managed_db
import hashlib
import json
import re
import sqlite3
import tempfile
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
import urllib.error
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import sign_report,public_hex
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_center import create_server
from rrca_utl.witness_service import WitnessStore,WitnessClient,create_server as witness_server
from rrca_utl.witness_bridge import WitnessBridge,create_writer_key,load_writer_key
from rrca_utl.ir import sha256

class BridgeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.key=Ed25519PrivateKey.generate();self.pub=public_hex(self.key.public_key())
        self.wkey=Ed25519PrivateKey.generate()
        self.v=EvidenceVault(self.root/"v.db",create=True)
        self.store=WitnessStore(self.root/"w.db",key=self.wkey,archive_id="lab",writer_key=self.pub,create=True)
        self.server=witness_server(self.store,"a"*64)
        self.start(self.server)
        self.client=WitnessClient(self.server.server_port,secret="a"*64,expected_key=self.store.pub,archive_id="lab")
        self.b=WitnessBridge(self.v,self.client,writer_key=self.key)
    def start(self,s):
        t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        self.addCleanup(s.server_close);self.addCleanup(t.join,5);self.addCleanup(s.shutdown)
    def add(self,rid="a"*32,key=None):
        k=key or self.key
        r={"run_id":rid,"raw_log":"lab","log_sha256":hashlib.sha256(b"lab").hexdigest()}
        e=sign_report({"report":r,"sha256":sha256(r)},k)
        self.v.append(e,trusted_key=public_hex(k.public_key()))
        return e
    def test_pending_and_reconcile(self):
        self.add()
        self.assertEqual(self.b.reconcile()["status"],"PENDING")
        self.assertEqual(self.b.reconcile(advance=True)["status"],"MATCHED")
    def test_multiple_pending(self):
        self.add();self.add("b"*32)
        self.assertEqual(self.b.reconcile(advance=True)["witness_count"],2)
        self.assertEqual(self.b.reconcile(advance=True)["witness_count"],2)
    def test_response_lost_after_commit(self):
        self.add()
        real=self.client.append
        def lost(*a):
            real(*a);raise ConnectionError("injected response loss")
        self.client.append=lost
        self.assertNotEqual(self.b.reconcile(advance=True)["status"],"MATCHED")
        self.client.append=real
        self.assertEqual(self.b.reconcile(advance=True)["status"],"MATCHED")
        self.assertEqual(self.store.latest()["body"]["count"],1)
    def test_unavailable(self):
        self.add()
        original=self.client.latest
        self.client.latest=lambda: (_ for _ in ()).throw(ConnectionError())
        self.assertEqual(self.b.reconcile(advance=True)["status"],"UNAVAILABLE_OR_INCONSISTENT")
        self.client.latest=original
        self.assertEqual(self.b.reconcile(advance=True)["status"],"MATCHED")
    def test_deleted_archive(self):
        self.add();self.b.reconcile(advance=True)
        with managed_db(self.v.path) as db:db.execute("DELETE FROM reports")
        self.assertEqual(self.b.reconcile(advance=True)["status"],"HISTORY_MISMATCH")
    def test_wrong_local_writer(self):
        self.add(key=Ed25519PrivateKey.generate())
        self.assertNotEqual(self.b.reconcile(advance=True)["status"],"MATCHED")
        self.assertIsNone(self.store.latest())
    def test_bridge_reopen(self):
        self.add();self.b.reconcile(advance=True)
        b=WitnessBridge(EvidenceVault(self.v.path),self.client,writer_key=self.key)
        self.assertEqual(b.reconcile()["status"],"MATCHED")
    def test_key_file(self):
        path=self.root/"writer.key";pub=create_writer_key(path)
        self.assertEqual(public_hex(load_writer_key(path).public_key()),pub)
        with self.assertRaises(FileExistsError):create_writer_key(path)
        path.chmod(0o644)
        with self.assertRaises(ValueError):load_writer_key(path)
    def test_http_end_to_end(self):
        s=create_server(vault=self.v,bridge=self.b);self.start(s)
        url=f"http://127.0.0.1:{s.server_port}"
        with loopback_open(url,timeout=5) as r:token=re.search(r'const token="([0-9a-f]{64})"',r.read().decode()).group(1)
        headers={"X-RRCA-Token":token,"Content-Type":"application/json","Origin":url}
        req=urllib.request.Request(url+"/api/run",data=b'{"suite":"replay"}',headers=headers)
        with loopback_open(req,timeout=100) as r:e=json.load(r)
        self.assertEqual(e["report"]["status"],"PASS")
        self.assertEqual(self.store.latest()["body"]["items"][0]["envelope_digest"],sha256(e))
        req=urllib.request.Request(url+"/api/witness",headers=headers)
        with loopback_open(req,timeout=5) as r:self.assertEqual(json.load(r)["status"],"MATCHED")
    def test_claim_boundary(self):
        r=self.b.reconcile()
        self.assertFalse(r["external_witness"]);self.assertFalse(r["trusted_timestamp"]);self.assertFalse(r["production_approved"])
