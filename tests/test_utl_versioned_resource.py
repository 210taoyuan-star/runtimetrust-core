import tempfile
import unittest
from pathlib import Path
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import public_hex
from rrca_utl.versioned_resource import VersionedResource,issue

class VersionedResourceTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"resource.db";self.key=Ed25519PrivateKey.generate();self.now=100
        self.config=dict(resource="synthetic",policy="a"*64,instance="b"*64,issuer_public=public_hex(self.key.public_key()),clock=lambda:self.now)
        self.r=VersionedResource(self.path,initial=100,**self.config)
    def permit(self,**kw):
        return issue(self.key,**(dict(actor="A",resource="synthetic",instance="b"*64,policy="a"*64,version=0,units=80,now=100)|kw))
    def test_conservation(self):
        x=self.r.execute(self.permit(),actor="A")
        self.assertEqual(x["status"],"APPLIED");self.assertEqual(self.r.snapshot(),{"initial":100,"balance":20,"version":1,"consumed":80})
    def test_concurrent_stale(self):
        a,b=self.permit(),self.permit(actor="B")
        with ThreadPoolExecutor(max_workers=2) as p:
            x=p.submit(self.r.execute,a,actor="A");y=p.submit(self.r.execute,b,actor="B")
            results=[x.result(),y.result()]
        self.assertEqual(sorted(r["status"] for r in results),["APPLIED","REJECTED"])
        self.assertIn("STALE_VERSION",[r.get("reason") for r in results])
        self.assertEqual(self.r.snapshot()["balance"],20)
    def test_durable_replay(self):
        p=self.permit();self.assertEqual(self.r.execute(p,actor="A")["status"],"APPLIED")
        r=VersionedResource(self.path,**self.config)
        self.assertEqual(r.execute(p,actor="A")["reason"],"REPLAY")
        self.assertEqual(r.snapshot()["balance"],20)
    def test_tamper(self):
        p=self.permit();p["body"]["units"]=1
        self.assertEqual(self.r.execute(p,actor="A")["reason"],"INVALID_PERMIT")
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_actor_scope(self):
        self.assertEqual(self.r.execute(self.permit(),actor="B")["reason"],"INVALID_PERMIT")
    def test_policy_and_instance(self):
        for change in ({"policy":"c"*64},{"instance":"c"*64},{"resource":"other"}):
            self.assertEqual(self.r.execute(self.permit(**change),actor="A")["reason"],"INVALID_PERMIT")
    def test_wrong_key(self):
        p=self.permit();p["signature"]=Ed25519PrivateKey.generate().sign(b"other").hex()
        self.assertEqual(self.r.execute(p,actor="A")["reason"],"INVALID_PERMIT")
    def test_expiry_and_future(self):
        self.now=130
        self.assertEqual(self.r.execute(self.permit(),actor="A")["reason"],"TIME_DENIED")
        self.now=99
        self.assertEqual(self.r.execute(self.permit(),actor="A")["reason"],"TIME_DENIED")
    def test_insufficient(self):
        self.assertEqual(self.r.execute(self.permit(units=101),actor="A")["reason"],"INSUFFICIENT_RESOURCE")
        self.assertEqual(self.r.snapshot()["balance"],100)
    def test_atomic_rollback(self):
        with closing(self.r.connect()) as db:
            db.execute("CREATE TRIGGER fail BEFORE INSERT ON journal BEGIN SELECT RAISE(ABORT,'test'); END")
            db.commit()
        self.assertEqual(self.r.execute(self.permit(),actor="A")["status"],"UNKNOWN")
        self.assertEqual(self.r.snapshot(),{"initial":100,"balance":100,"version":0,"consumed":0})
    def test_corrupt_state(self):
        with closing(self.r.connect()) as db:
            db.execute("UPDATE state SET balance=99");db.commit()
        self.assertEqual(self.r.execute(self.permit(),actor="A")["status"],"UNKNOWN")
    def test_invalid_units(self):
        for x in (0,-1,True,1.5):
            with self.assertRaises(ValueError):self.permit(units=x)
    def test_successive_versions(self):
        self.assertEqual(self.r.execute(self.permit(),actor="A")["status"],"APPLIED")
        self.assertEqual(self.r.execute(self.permit(version=1,units=20),actor="A")["status"],"APPLIED")
        self.assertEqual(self.r.snapshot(),{"initial":100,"balance":0,"version":2,"consumed":100})
