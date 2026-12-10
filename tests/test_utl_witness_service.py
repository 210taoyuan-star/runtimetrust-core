from rrca_utl.sqlite_lifecycle import managed_db
import hashlib
import json
import os
import subprocess  # nosec B404 -- launches a fixed synthetic local witness service
import sys
import tempfile
import unittest
import select
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from rrca_utl.control_evidence import sign_report,public_hex
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.witness_service import WitnessStore,WitnessClient
from rrca_utl.ir import sha256

class WitnessServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.writer=Ed25519PrivateKey.generate();self.key=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.writer.public_key());self.wpub=public_hex(self.key.public_key())
        self.secret="a"*64;self.db=self.root/"w.db";self.kpath=self.root/"key"
        self.kpath.write_bytes(self.key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        WitnessStore(self.db,key=self.key,archive_id="lab",writer_key=self.pub,create=True)
        self.proc=None;self.addCleanup(self.stop);self.start()
    def start(self):
        self.proc=subprocess.Popen([sys.executable,"-m","rrca_utl.witness_service","--db",str(self.db),"--key",str(self.kpath),"--archive","lab","--writer-key",self.pub,"--port","0"],  # nosec B603 -- fixed module/args, local fixtures, no shell
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,
            cwd=Path(__file__).resolve().parents[1],
            env={"PATH":"/usr/bin:/bin","LANG":"C","PYTHONPATH":str(Path(__file__).resolve().parents[1]),"PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1","RRCA_WITNESS_TOKEN":self.secret},shell=False)
        self.assertTrue(select.select([self.proc.stdout],[],[],10)[0])
        info=json.loads(self.proc.stdout.readline());self.assertEqual(info["public_key"],self.wpub)
        self.client=WitnessClient(info["port"],secret=self.secret,expected_key=self.wpub,archive_id="lab")
    def stop(self):
        if self.proc:
            self.proc.terminate();self.proc.wait(timeout=5);self.proc.stdout.close();self.proc=None
    def report(self,rid="a"*32,key=None):
        r={"run_id":rid,"raw_log":"lab","log_sha256":hashlib.sha256(b"lab").hexdigest()}
        return sign_report({"report":r,"sha256":sha256(r)},key or self.writer)
    def test_restart(self):
        c=self.client.append(self.report(),None);self.stop();self.start()
        self.assertEqual(self.client.latest(),c)
    def test_retry(self):
        r=self.report();c=self.client.append(r,None)
        self.assertEqual(self.client.append(r,None),c)
    def test_stale_parent(self):
        c=self.client.append(self.report(),None)
        with self.assertRaises(Exception):self.client.append(self.report("b"*32),None)
        self.assertEqual(self.client.latest(),c)
    def test_append_chain(self):
        c=self.client.append(self.report(),None)
        n=self.client.append(self.report("b"*32),sha256(c))
        self.assertEqual(n["body"]["count"],2)
        self.assertEqual(n["body"]["parent_checkpoint"],sha256(c))
    def test_wrong_writer(self):
        with self.assertRaises(Exception):self.client.append(self.report(key=Ed25519PrivateKey.generate()),None)
        self.assertIsNone(self.client.latest())
    def test_wrong_token(self):
        bad=WitnessClient(int(self.client.url.rsplit(":",1)[1]),secret="b"*64,expected_key=self.wpub,archive_id="lab")
        with self.assertRaises(Exception):bad.latest()
    def test_wrong_witness_key(self):
        self.client.append(self.report(),None)
        bad=WitnessClient(int(self.client.url.rsplit(":",1)[1]),secret=self.secret,expected_key=self.pub,archive_id="lab")
        with self.assertRaises(ValueError):bad.latest()
    def test_archive_deletion(self):
        v=EvidenceVault(self.root/"v.db",create=True);r=self.report();v.append(r,trusted_key=self.pub)
        self.client.append(r,None);self.assertTrue(self.client.status(v)["matches"])
        import sqlite3
        with managed_db(v.path) as db:db.execute("DELETE FROM reports")
        self.assertFalse(self.client.status(v)["matches"])
    def test_outage(self):
        self.stop()
        with self.assertRaises(Exception):self.client.latest()
    def test_missing_db(self):
        self.stop();self.db.unlink()
        with self.assertRaises(sqlite3.Error):WitnessStore(self.db,key=self.key,archive_id="lab",writer_key=self.pub)
        self.assertFalse(self.db.exists())
import sqlite3
