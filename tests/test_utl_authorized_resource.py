import base64
import json
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.identity import PinnedAccessTokenAdapter
from rrca_utl.authorized_resource import AuthorizedResource,LabPolicy
from rrca_utl.versioned_resource import VersionedResource
from rrca_utl.control_evidence import public_hex
from rrca_utl.ir import sha256

class AuthorizedResourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idkey=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.now=100;self.issuer=Ed25519PrivateKey.generate()
        self.policy=LabPolicy((("alice","synthetic",80),),80)
        self.adapter=PinnedAccessTokenAdapter(issuer="issuer",tenant="tenant",audience="resource",
            keys={"k":self.idkey.public_key()},allowed_clients=["app"])
        self.r=VersionedResource(Path(tmp.name)/"r.db",resource="synthetic",instance="b"*64,
            policy=sha256(self.policy.record()),issuer_public=public_hex(self.issuer.public_key()),initial=100,clock=lambda:self.now)
        self.service=AuthorizedResource(adapter=self.adapter,policy=self.policy,resource=self.r,issuer=self.issuer)
    def credential(self,**kw):
        def enc(v):return base64.urlsafe_b64encode(v).decode().rstrip("=")
        header=enc(json.dumps({"alg":"RS256","kid":"k","typ":"at+jwt"}).encode())
        claims=enc(json.dumps(dict(iss="issuer",tid="tenant",aud="resource",sub="alice",client_id="app",
            iat=90,nbf=90,exp=120,scope="synthetic.consume")|kw).encode())
        msg=header+"."+claims
        return msg+"."+enc(self.idkey.sign(msg.encode(),padding.PKCS1v15(),hashes.SHA256()))
    def test_valid_chain(self):
        x=self.service.execute(self.credential(),units=80)
        self.assertEqual(x["status"],"APPLIED",x)
        self.assertEqual(x["decision"]["route"],"ALLOW")
        self.assertFalse(x["decision"]["execution_authorized"])
        self.assertEqual(x["permit_digest"],x["receipt"]["permit_digest"])
        self.assertEqual(self.r.snapshot()["balance"],20)
    def test_identity_scope_and_business_denial(self):
        for changes in ({"sub":"bob"},{"scope":"read"},{"tid":"other"},{"aud":"other"},{"exp":100}):
            x=self.service.execute(self.credential(**changes),units=10)
            self.assertEqual(x["status"],"REJECTED");self.assertIsNone(x["permit_digest"])
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_capability_limit(self):
        x=self.service.execute(self.credential(),units=81)
        self.assertEqual(x["reason"],"AUTHORITY_DENIED")
        self.assertIsNone(x["permit_digest"])
    def test_invalid_input(self):
        for n in (False,0,-1,1.5):
            self.assertEqual(self.service.execute(self.credential(),units=n)["status"],"REJECTED")
        self.assertEqual(self.service.execute("invalid",units=1)["status"],"REJECTED")
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_resource_harm_denial(self):
        self.assertEqual(self.service.execute(self.credential(),units=80)["status"],"APPLIED")
        x=self.service.execute(self.credential(),units=30)
        self.assertEqual(x["reason"],"DECISION_DENIED")
        self.assertEqual(x["decision"]["route"],"BLOCK")
        self.assertIsNone(x["permit_digest"]);self.assertEqual(self.r.snapshot()["balance"],20)
    def test_config_pin(self):
        with self.assertRaises(ValueError):
            AuthorizedResource(adapter=self.adapter,policy=LabPolicy((("alice","synthetic",10),),10),resource=self.r,issuer=self.issuer)
        with self.assertRaises(ValueError):
            AuthorizedResource(adapter=self.adapter,policy=self.policy,resource=self.r,issuer=Ed25519PrivateKey.generate())
