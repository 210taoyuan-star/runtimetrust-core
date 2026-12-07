import unittest
import tempfile
import base64
import json
from copy import deepcopy
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import hashes
from rrca_utl.causal_resource import CausalResource,CausalRuntime,verify_chain
from rrca_utl.authorized_resource import LabPolicy
from rrca_utl.identity import PinnedAccessTokenAdapter
from rrca_utl.control_evidence import public_hex
from rrca_utl.ir import sha256

class CausalResourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rsa=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.issuer=Ed25519PrivateKey.generate();self.receipt=Ed25519PrivateKey.generate()
        self.policy=LabPolicy((("alice","resource",80),),80)
        self.adapter=PinnedAccessTokenAdapter(issuer="issuer",tenant="tenant",audience="aud",keys={"k":self.rsa.public_key()},allowed_clients=["app"])
        self.r=CausalResource(Path(t.name)/"v2.db",receipt_key=self.receipt,resource="resource",policy=sha256(self.policy.record()),issuer_public=public_hex(self.issuer.public_key()),instance="b"*64,initial=100,clock=lambda:100)
        self.runtime=CausalRuntime(adapter=self.adapter,policy=self.policy,resource=self.r,issuer=self.issuer)
    def credential(self):
        def enc(x):return base64.urlsafe_b64encode(x).decode().rstrip("=")
        h=enc(json.dumps({"alg":"RS256","kid":"k","typ":"at+jwt"}).encode())
        c=enc(json.dumps({"iss":"issuer","tid":"tenant","aud":"aud","sub":"alice","client_id":"app","scope":"synthetic.consume","iat":90,"nbf":90,"exp":120}).encode())
        m=h+"."+c
        return m+"."+enc(self.rsa.sign(m.encode(),padding.PKCS1v15(),hashes.SHA256()))
    def verify(self,c,**kw):
        return verify_chain(c,**(dict(issuer_public=self.r.pub,receipt_public=self.r.receipt_public,expected_instance=self.r.instance,expected_policy=self.r.policy)|kw))
    def applied(self):
        result=self.runtime.execute(self.credential(),units=80)
        self.assertEqual(result["status"],"APPLIED",result)
        return result["chain"]
    def test_chain_and_journal(self):
        c=self.applied();self.assertTrue(self.verify(c))
        self.assertEqual(self.r.snapshot()["balance"],20)
        with closing(self.r.connect()) as db:
            self.assertEqual(json.loads(db.execute("SELECT receipt FROM journal").fetchone()[0]),c)
    def test_each_layer_tamper(self):
        c=self.applied()
        for key,field,value in (("identity","subject","bob"),("decision","instance","c"*64)):
            x=deepcopy(c);x[key][field]=value;self.assertFalse(self.verify(x))
        for key,field,value in (("permit","units",1),("receipt","executed_at",101)):
            x=deepcopy(c);x[key]["body"][field]=value;self.assertFalse(self.verify(x))
    def test_pins(self):
        c=self.applied()
        for change in ({"expected_instance":"c"*64},{"expected_policy":"c"*64},{"receipt_public":self.r.pub},{"issuer_public":"c"*64}):
            self.assertFalse(self.verify(c,**change))
    def test_replay(self):
        c=self.applied()
        self.assertEqual(self.r.apply(permit=c["permit"],identity=c["identity"],decision=c["decision"])["status"],"REJECTED")
        self.assertEqual(self.r.snapshot()["balance"],20)
    def test_denied(self):
        self.assertEqual(self.runtime.execute(self.credential(),units=81)["status"],"REJECTED")
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_rollback(self):
        with closing(self.r.connect()) as db:
            db.execute("CREATE TRIGGER fail BEFORE INSERT ON journal BEGIN SELECT RAISE(ABORT,'test'); END");db.commit()
        self.assertEqual(self.runtime.execute(self.credential(),units=80)["status"],"UNKNOWN")
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_legacy_rejected(self):
        self.assertEqual(self.r.execute({},actor="alice")["reason"],"LEGACY_PROTOCOL_DISABLED")
