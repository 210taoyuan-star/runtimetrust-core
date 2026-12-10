import json
from pathlib import Path
import subprocess  # nosec B404 -- launches a fixed synthetic loopback service
import sys
import time
import urllib.request
import urllib.error
import unittest
from tests.http_test_helpers import loopback_open
from copy import deepcopy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from rrca_utl.virtual_bank_lab import issue_grant
from rrca_utl.demo_resource_gate import DESTINATION
from rrca_utl.ir import canonical,sha256

class VirtualBankTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        self.proc=subprocess.Popen([sys.executable,"-m","rrca_utl.virtual_bank_lab","--public-key",pub],  # nosec B603 -- fixed module and generated public key; no shell
                                   stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,
                                   cwd=Path(__file__).resolve().parents[1],
                                   env={"PATH":"/usr/bin:/bin","PYTHONPATH":str(Path(__file__).resolve().parents[1]),"PYTHONNOUSERSITE":"1"},
                                   shell=False)
        self.addCleanup(self.cleanup_proc)
        import select
        self.assertTrue(select.select([self.proc.stdout],[],[],10)[0],"resource startup timeout")
        self.url="http://127.0.0.1:"+str(int(self.proc.stdout.readline().strip()))
    def cleanup_proc(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait()
        self.proc.stdout.close()
    def http(self,path="/state",payload=None):
        req=urllib.request.Request(self.url+path,data=None if payload is None else json.dumps(payload).encode(),
                                   headers={"Content-Type":"application/json"})
        try:
            with loopback_open(req,timeout=3) as response:
                return response.status,json.load(response)
        except urllib.error.HTTPError as e:
            with e:return e.code,json.load(e)
    def grant(self,rid="r1",scenario="baseline",key=None,now=None):
        return issue_grant(key or self.key,rid,scenario,DESTINATION,now)
    def unchanged(self,before):
        self.assertEqual(self.http()[1]["sha256"],before)
    def test_valid_grant_and_replay(self):
        grant=self.grant()
        self.assertEqual(self.http("/review",grant)[0],201)
        after=self.http()[1]["sha256"]
        self.assertEqual(self.http("/review",grant)[0],409)
        self.unchanged(after)
        self.assertEqual(self.http()[1]["count"],1)
    def test_direct_and_wrong_key(self):
        before=self.http()[1]["sha256"]
        self.assertEqual(self.http("/review",{})[0],400)
        self.assertEqual(self.http("/review",self.grant(key=Ed25519PrivateKey.generate()))[0],403)
        self.unchanged(before)
    def test_harm_block(self):
        before=self.http()[1]["sha256"]
        for s in ("unsuitable","missing","retirement","authority-denied","safety-block"):
            self.assertIsNone(self.grant(scenario=s))
        self.unchanged(before)
    def test_mutation_and_alternate_endpoint(self):
        before=self.http()[1]["sha256"]
        grant=self.grant()
        changed=deepcopy(grant);changed["body"]["entry"]["request_id"]="other"
        changed["body"]["entry_digest"]=sha256(changed["body"]["entry"])
        self.assertEqual(self.http("/review",changed)[0],403)
        self.assertEqual(self.http("/alternate",grant)[0],404)
        self.unchanged(before)
    def test_expired_and_future(self):
        before=self.http()[1]["sha256"]
        for now in (int(time.time())-60,int(time.time())+60):
            self.assertEqual(self.http("/review",self.grant(now=now))[0],403)
        self.unchanged(before)
    def test_signed_wrong_audience(self):
        before=self.http()[1]["sha256"]
        g=self.grant();g["body"]["audience"]="wrong"
        g["signature"]=self.key.sign(canonical(g["body"])).hex()
        self.assertEqual(self.http("/review",g)[0],403)
        self.unchanged(before)
    def test_resource_outage(self):
        self.proc.terminate();self.proc.wait(timeout=5)
        with self.assertRaises((urllib.error.URLError,ConnectionError,OSError)):
            self.http("/review",self.grant())
    def test_claim_boundary(self):
        state=self.http()[1]
        self.assertTrue(state["simulation_only"])
        self.assertFalse(state["production_approved"])
