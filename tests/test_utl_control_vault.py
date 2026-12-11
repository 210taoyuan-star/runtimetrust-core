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
from rrca_utl.ir import sha256

class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"vault.db"
        self.v=EvidenceVault(self.path,create=True)
        self.key=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.key.public_key())
    def report(self,rid="a"*32,key=None):
        r={"run_id":rid,"suite":"replay","status":"PASS","level":"LAB",
           "started_at":"synthetic","elapsed_ms":1,"source":{},"raw_log":"lab",
           "log_sha256":hashlib.sha256(b"lab").hexdigest()}
        return sign_report({"report":r,"sha256":sha256(r)},key or self.key)
    def test_reopen(self):
        obj=self.report();self.v.append(obj,trusted_key=self.pub)
        self.assertEqual(EvidenceVault(self.path).read("a"*32),obj)
    def test_duplicate(self):
        obj=self.report();self.v.append(obj,trusted_key=self.pub)
        with self.assertRaises(sqlite3.IntegrityError):self.v.append(obj,trusted_key=self.pub)
        self.assertEqual(len(self.v.history()["reports"]),1)
    def test_wrong_key(self):
        with self.assertRaises(ValueError):self.v.append(self.report(),trusted_key="0"*64)
    def test_changed_payload(self):
        self.v.append(self.report(),trusted_key=self.pub)
        with managed_db(self.path) as db:db.execute("UPDATE reports SET payload=?",(b"{}",))
        with self.assertRaises(ValueError):self.v.history()
    def test_multiple_signers(self):
        self.v.append(self.report(),trusted_key=self.pub)
        other=Ed25519PrivateKey.generate()
        self.v.append(self.report("b"*32,other),trusted_key=public_hex(other.public_key()))
        self.assertEqual([x["run_id"] for x in self.v.history()["reports"]],["b"*32,"a"*32])
    def test_missing(self):
        with self.assertRaises(KeyError):self.v.read("a"*32)
        with self.assertRaises(ValueError):self.v.read("../x")
    def test_no_independent_claim(self):
        h=self.v.history()
        self.assertFalse(h["independent_witness"]);self.assertFalse(h["rollback_detection"])
        self.assertFalse(h["deletion_detection"]);self.assertFalse(h["production_approved"])
    def test_http_archive(self):
        server=create_server(vault=self.v)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(thread.join,5);self.addCleanup(server.shutdown)
        url="http://127.0.0.1:"+str(server.server_port)
        with loopback_open(url,timeout=5) as r:token=re.search(r'const token="([0-9a-f]{64})"',r.read().decode()).group(1)
        headers={"X-RRCA-Token":token}
        with self.assertRaises(urllib.error.HTTPError) as e:loopback_open(url+"/api/history",timeout=5)
        self.assertEqual(e.exception.code,403)
        req=urllib.request.Request(url+"/api/run",data=b'{"suite":"replay"}',headers={**headers,"Content-Type":"application/json","Origin":url})
        with loopback_open(req,timeout=100) as r:obj=json.load(r)
        self.assertEqual(obj["report"]["status"],"PASS")
        rid=obj["report"]["run_id"]
        with loopback_open(urllib.request.Request(url+"/api/history",headers=headers),timeout=5) as r:self.assertEqual(json.load(r)["reports"][0]["run_id"],rid)
        with loopback_open(urllib.request.Request(url+"/api/report/"+rid,headers=headers),timeout=5) as r:self.assertEqual(json.load(r),obj)
