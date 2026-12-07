import unittest
import sqlite3
from contextlib import closing
import test_utl_risk_budget as fixtures
from rrca_utl.resource_history import audit_history

class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.RiskBudgetTests.setUpClass()
    def setUp(self):
        self.f=fixtures.RiskBudgetTests();self.f.setUp();self.addCleanup(self.f.doCleanups)
        r=self.f.b.resource
        self.pins=dict(issuer_public=r.pub,receipt_public=r.receipt_public,instance=r.instance,
                       policy=r.policy,resource=r.resource,initial=100,ceiling=100,unit_cost=2)
    def audit(self,**kw):return audit_history(self.f.path,**(self.pins|kw))
    def apply(self,n=20):self.assertEqual(self.f.runtime.execute(self.f.credential,units=n)["status"],"APPLIED")
    def sql(self,statement):
        with closing(sqlite3.connect(self.f.path)) as db:
            db.execute(statement);db.commit()
    def test_valid_history_and_pin(self):
        self.apply();self.apply(10)
        a=self.audit();self.assertEqual(a["status"],"VERIFIED");self.assertEqual(a["spent"],60)
        self.assertTrue(self.audit(expected_head=a["head"])["expected_head_matched"])
    def test_receipt_tamper(self):
        self.apply();self.sql("UPDATE journal SET receipt='{}'")
        self.assertEqual(self.audit()["status"],"REJECTED")
    def test_metadata_tamper(self):
        self.apply();self.sql("UPDATE journal SET permit_digest='fake'")
        self.assertEqual(self.audit()["status"],"REJECTED")
    def test_balanced_forgery(self):
        self.apply();self.sql("UPDATE state SET balance=90");self.sql("UPDATE journal SET units=10");self.sql("UPDATE risk_budget SET spent=20")
        self.assertEqual(self.audit()["status"],"REJECTED")
    def test_consistent_suffix_rollback_requires_pin(self):
        self.apply();old=self.audit()["head"];self.apply(10);latest=self.audit()["head"]
        self.sql("DELETE FROM journal WHERE before_version=1")
        self.sql("UPDATE state SET balance=80,version=1")
        self.sql("UPDATE risk_budget SET spent=40")
        self.assertEqual(self.audit()["head"],old)
        self.assertEqual(self.audit(expected_head=latest)["status"],"REJECTED")
    def test_wrong_config(self):
        self.apply();self.assertEqual(self.audit(initial=101)["status"],"REJECTED")
        self.assertEqual(self.audit(ceiling=200)["status"],"REJECTED")
