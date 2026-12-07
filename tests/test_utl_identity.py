import base64
import json
import unittest
from dataclasses import replace
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from rrca_utl.identity import PinnedAccessTokenAdapter,IdentityError
from rrca_utl.identity_sdk import IdentityTrustRuntime
from rrca_utl import TrustIR
from rrca_utl.evidence import matches_expected_digest

def enc(value):
    return base64.urlsafe_b64encode(json.dumps(value,separators=(",",":")).encode()).decode().rstrip("=")

class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.adapter=PinnedAccessTokenAdapter(issuer="https://lab.invalid",tenant="t1",audience="rrca",keys={"k1":cls.key.public_key()},allowed_clients=["agent-app"])
        cls.runtime=IdentityTrustRuntime(cls.adapter,{"READ":"record.read"})
        cls.ir=TrustIR("agent","READ","record","a"*64,"b"*64,("TW",),"zh-TW")
        cls.ok=dict(safety="ALLOW",harm="ALLOW",model="ALLOW",uncertainty="ALLOW")
    def credential(self, changes=None, header=None, key=None):
        claims=dict(iss="https://lab.invalid",tid="t1",aud="rrca",sub="agent",client_id="agent-app",iat=100,nbf=100,exp=200,scope="record.read")
        claims.update(changes or {})
        h=dict(alg="RS256",kid="k1",typ="at+jwt")
        h.update(header or {})
        data=enc(h)+"."+enc(claims)
        sig=(key or self.key).sign(data.encode(),padding.PKCS1v15(),hashes.SHA256())
        return data+"."+base64.urlsafe_b64encode(sig).decode().rstrip("=")
    def test_valid_identity_not_execution(self):
        token=self.credential()
        result=self.runtime.evaluate(self.ir,token,now=150,**self.ok)
        self.assertEqual("REVIEW",result["body"]["decision"]["route"])
        self.assertFalse(result["body"]["decision"]["execution_authorized"])
        self.assertNotIn(token,json.dumps(result))
        self.assertTrue(matches_expected_digest(result,result["sha256"]))
    def test_wrong_signature(self):
        with self.assertRaises(IdentityError):
            self.adapter.verify(self.credential(key=self.other),now=150)
    def test_claim_failures(self):
        for changes in ({"iss":"bad"},{"tid":"t2"},{"aud":"other"},{"sub":""},{"client_id":"bad"},{"exp":150},{"nbf":151},{"iat":151},{"iat":True},{"exp":1000},{"scope":""},{"scope":"record.read record.read"},{"act":{}}):
            with self.subTest(changes=changes),self.assertRaises(IdentityError):
                self.adapter.verify(self.credential(changes),now=150)
    def test_header_failures(self):
        for header in ({"alg":"none"},{"alg":"HS256"},{"kid":"unknown"},{"typ":"JWT"},{"jku":"https://bad.invalid"}):
            with self.subTest(header=header),self.assertRaises(IdentityError):
                self.adapter.verify(self.credential(header=header),now=150)
    def test_scope_actor_binding(self):
        for ir,token in ((replace(self.ir,actor="other"),self.credential()),(replace(self.ir,action="WRITE"),self.credential()),(self.ir,self.credential({"scope":"record.write"}))):
            self.assertEqual("BLOCK",self.runtime.evaluate(ir,token,now=150,**self.ok)["body"]["decision"]["route"])
    def test_harm_block_preserved(self):
        self.assertEqual("BLOCK",self.runtime.evaluate(self.ir,self.credential(),now=150,**dict(self.ok,harm="BLOCK"))["body"]["decision"]["route"])
    def test_malformed_and_clock(self):
        for token in ("","x.y.z","a.b.c.d",None):
            with self.assertRaises(IdentityError):
                self.adapter.verify(token,now=150)
        with self.assertRaises(IdentityError):
            self.adapter.verify(self.credential(),now=True)
