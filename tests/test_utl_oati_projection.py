import unittest
import hashlib
from copy import deepcopy
from datetime import datetime,timezone
from rrca_utl import TrustIR
from rrca_utl.oati_projection import project

class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.p=dict(oati_version="1.0",id="oati:agent:a",organisation_id="oati:org:a",issuer="lab",status="active",issued_at="2026-12-07T00:00:00Z",expires_at="2026-12-07T01:00:00Z",verification_methods=[{}])
        self.m=dict(oati_version="1.0",id="oati:mandate:m",issuer="lab",subject=self.p["id"],purpose="inventory",actions=["read"],resources=["inventory"],not_before=self.p["issued_at"],expires_at=self.p["expires_at"],status="active")
        self.body=b"synthetic request"
        d=hashlib.sha256(self.body).hexdigest()
        self.t=dict(oati_version="1.0",id="oati:tx:t",agent_id=self.p["id"],organisation_id=self.p["organisation_id"],mandate_id=self.m["id"],action="read",resource="inventory",issued_at="2026-12-07T00:01:00Z",nonce="1234567890123456",purpose="inventory",request_digest=d)
        self.ir=TrustIR(self.p["id"],"read","inventory",d,"a"*64,("TW",),"zh-TW")
        self.now=datetime(2026,12,7,0,2,tzinfo=timezone.utc)
    def run_projection(self):
        return project(self.p,self.m,self.t,ir=self.ir,now=self.now,request_bytes=self.body)
    def test_unsigned_is_review_only(self):
        r=self.run_projection()
        self.assertEqual(r["route"],"REVIEW")
        self.assertTrue(all(r[k] is False for k in ("execution_authorized","identity_verified","mandate_verified","transaction_verified","replay_verified","business_authority_verified")))
    def test_binding_and_status(self):
        for obj,key,value in [(self.p,"status","revoked"),(self.m,"status","consumed"),(self.t,"agent_id","oati:agent:b"),(self.t,"organisation_id","oati:org:b"),(self.t,"mandate_id","oati:mandate:b"),(self.t,"purpose","other"),(self.t,"action","write"),(self.t,"resource","other"),(self.t,"request_digest","b"*64),(self.m,"expires_at","2026-12-07T00:02:00Z")]:
            with self.subTest(key=key):
                old=obj[key];obj[key]=value
                self.assertEqual(self.run_projection()["route"],"BLOCK")
                obj[key]=old
    def test_unsupported_constraints(self):
        for k,v in [("limits",{"amount":10}),("parent_mandate","oati:mandate:p"),("delegation",{"allowed":False,"max_depth":0}),("data_use",{}),("destinations",["other"]),("counterparties",["other"]),("extensions",{}),("profile","https://example.invalid")]:
            self.m[k]=v
            self.assertEqual(self.run_projection()["route"],"BLOCK")
            del self.m[k]
    def test_missing_resources(self):
        del self.m["resources"]
        self.assertEqual(self.run_projection()["route"],"BLOCK")
    def test_changed_body(self):
        self.body=b"changed"
        self.assertEqual(self.run_projection()["route"],"BLOCK")
    def test_fake_proof_does_not_escalate(self):
        self.m["proof"]={"verified":True}
        self.assertEqual(self.run_projection()["route"],"REVIEW")
        self.assertFalse(self.run_projection()["mandate_verified"])
    def test_unknown_version(self):
        self.t["oati_version"]="2.0"
        self.assertEqual(self.run_projection()["route"],"BLOCK")
