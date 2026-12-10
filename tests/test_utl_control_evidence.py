import copy
import hashlib
import json
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import sign_report,verify_report,public_hex,unique_pairs
from rrca_utl.control_center import create_server,run_suite
from rrca_utl.ir import sha256

class ControlEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.key.public_key())
        r={"raw_log":"lab output","log_sha256":hashlib.sha256(b"lab output").hexdigest(),"status":"PASS","claims":{"bank_production_approved":False}}
        self.result={"report":r,"sha256":sha256(r)}
        self.signed=sign_report(self.result,self.key)
    def test_valid(self):
        self.assertTrue(verify_report(self.signed,expected_public_key=self.pub))
    def test_wrong_key(self):
        self.assertFalse(verify_report(self.signed,expected_public_key=public_hex(Ed25519PrivateKey.generate().public_key())))
    def test_report_mutation(self):
        x=copy.deepcopy(self.signed);x["report"]["status"]="FAIL";x["sha256"]=sha256(x["report"])
        self.assertFalse(verify_report(x,expected_public_key=self.pub))
    def test_log_mutation(self):
        x=copy.deepcopy(self.signed);x["report"]["raw_log"]="changed"
        self.assertFalse(verify_report(x,expected_public_key=self.pub))
    def test_signature_mutation(self):
        x=copy.deepcopy(self.signed);x["signature"]="00"*64
        self.assertFalse(verify_report(x,expected_public_key=self.pub))
    def test_expected_digest(self):
        self.assertFalse(verify_report(self.signed,expected_public_key=self.pub,expected_digest="0"*64))
    def test_substitution(self):
        x=sign_report(self.result,Ed25519PrivateKey.generate())
        self.assertFalse(verify_report(x,expected_public_key=self.pub))
    def test_duplicate_json(self):
        with self.assertRaises(ValueError):json.loads('{"a":1,"a":2}',object_pairs_hook=unique_pairs)
    def test_real_report(self):
        r=run_suite("replay")
        self.assertEqual(r["report"]["status"],"PASS")
        self.assertTrue(verify_report(sign_report(r,self.key),expected_public_key=self.pub))
    def test_http_signed_report(self):
        server=create_server()
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(thread.join,5);self.addCleanup(server.shutdown)
        url="http://127.0.0.1:"+str(server.server_port)
        with loopback_open(url,timeout=5) as r:page=r.read().decode()
        token=re.search(r'const token="([0-9a-f]{64})"',page).group(1)
        with loopback_open(url+"/api/public-key",timeout=5) as r:pub=json.load(r)["public_key"]
        req=urllib.request.Request(url+"/api/run",data=b'{"suite":"replay"}',headers={"Content-Type":"application/json","Origin":url,"X-RRCA-Token":token})
        with loopback_open(req,timeout=100) as r:obj=json.load(r)
        self.assertEqual(obj["report"]["status"],"PASS")
        self.assertTrue(verify_report(obj,expected_public_key=pub))
