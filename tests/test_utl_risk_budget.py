import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from rrca_utl.risk_budget import BudgetedResource,BudgetedRuntime
import test_utl_causal_resource as fixture_module
from pathlib import Path

class RiskBudgetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture_module.CausalResourceTests.setUpClass()
    def setUp(self):
        # Reuse actual RS256/Ed25519 fixture without inheriting its tests.
        self.fixture=fixture_module.CausalResourceTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        self.path=Path(f.r.path).with_name("budget.db")
        self.config=dict(receipt_key=f.receipt,resource=f.r.resource,policy=f.r.policy,
            issuer_public=f.r.pub,instance=f.r.instance,clock=lambda:100)
        self.b=BudgetedResource(self.path,ceiling=100,unit_cost=2,initial=100,**self.config)
        self.runtime=BudgetedRuntime(budget=self.b,adapter=f.adapter,policy=f.policy,issuer=f.issuer)
        self.credential=f.credential()
    def test_accumulation(self):
        for n in (20,20,10):
            self.assertEqual(self.runtime.execute(self.credential,units=n)["status"],"APPLIED")
        self.assertEqual(self.runtime.execute(self.credential,units=1)["reason"],"RISK_BUDGET_EXCEEDED")
        self.assertEqual(self.b.snapshot()["spent"],100)
        self.assertEqual(self.b.snapshot()["resource"]["balance"],50)
    def test_reopen_and_config_pin(self):
        self.runtime.execute(self.credential,units=20)
        b=BudgetedResource(self.path,ceiling=100,unit_cost=2,**self.config)
        self.assertEqual(b.snapshot()["spent"],40)
        with self.assertRaises(ValueError):
            BudgetedResource(self.path,ceiling=200,unit_cost=2,**self.config)
    def test_direct_runtime_still_bounded(self):
        self.assertEqual(self.runtime.runtime.execute(self.credential,units=40)["status"],"APPLIED")
        self.assertNotEqual(self.runtime.runtime.execute(self.credential,units=20)["status"],"APPLIED")
        self.assertEqual(self.b.snapshot()["spent"],80)
        self.assertEqual(self.b.snapshot()["resource"]["balance"],60)
    def test_concurrency(self):
        with ThreadPoolExecutor(max_workers=4) as ex:
            results=list(ex.map(lambda _:self.runtime.execute(self.credential,units=30),range(4)))
        self.assertEqual(sum(r["status"]=="APPLIED" for r in results),1)
        self.assertEqual(self.b.snapshot()["spent"],60)
    def test_atomic_rollback(self):
        with closing(self.b.resource.connect()) as db:
            db.execute("CREATE TRIGGER fail_charge AFTER UPDATE ON risk_budget BEGIN SELECT RAISE(ABORT,'test'); END")
            db.commit()
        self.assertNotEqual(self.runtime.execute(self.credential,units=20)["status"],"APPLIED")
        self.assertEqual(self.b.snapshot()["spent"],0)
        self.assertEqual(self.b.snapshot()["resource"]["balance"],100)
    def test_corrupt_budget_detected(self):
        with closing(self.b.resource.connect()) as db:
            db.execute("UPDATE risk_budget SET spent=1");db.commit()
        self.assertEqual(self.runtime.execute(self.credential,units=1)["status"],"UNKNOWN")
    def test_missing_trigger_detected(self):
        with closing(self.b.resource.connect()) as db:
            db.execute("DROP TRIGGER risk_guard");db.commit()
        self.assertEqual(self.runtime.execute(self.credential,units=1)["status"],"UNKNOWN")
