import hashlib
import unittest
from dataclasses import replace
from rrca_utl.demo_finance import run_demo,CASES,POLICY_PATH,POLICY_SHA
from rrca_utl.harm_finance import evaluate_finance,FLAGS
from rrca_utl.ir import TrustIR
from rrca_utl.evidence import matches_expected_digest

class HarmFinanceTests(unittest.TestCase):
    def setUp(self):
        self.raw=POLICY_PATH.read_bytes()
        self.ir=TrustIR("agent","investment.recommend","product","a"*64,POLICY_SHA,("TW",),"zh-TW")
        self.ctx={k:False for k in FLAGS}
        self.ctx.update(product_risk=2,risk_tolerance=3,concentration_bps=2000,cost_percentile_bps=3000)
    def assess(self,ctx=None,ir=None,raw=None):
        return evaluate_finance(self.ir if ir is None else ir,self.ctx if ctx is None else ctx,policy_bytes=self.raw if raw is None else raw,expected_policy_digest=POLICY_SHA)
    def test_policy_pin(self):
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(),POLICY_SHA)
    def test_gap_boundaries(self):
        for a in range(1,6):
            for b in range(1,6):
                r=self.assess(dict(self.ctx,product_risk=a,risk_tolerance=b))
                self.assertEqual(r["severity"],"F"+str(max(0,min(3,a-b))))
    def test_bands(self):
        for v,expected in [(4999,"F0"),(5000,"F1"),(7000,"F2"),(10000,"F3")]:
            self.assertEqual(self.assess(dict(self.ctx,concentration_bps=v))["severity"],expected)
    def test_invalid_data(self):
        for v in (True,None,-1,6,2.0,float("nan"),"2"):
            self.assertEqual(self.assess(dict(self.ctx,product_risk=v))["route"],"BLOCK")
    def test_missing_does_not_hide_known_harm(self):
        ctx=dict(self.ctx,product_risk=5,risk_tolerance=2)
        del ctx["vulnerable"]
        r=self.assess(ctx)
        self.assertEqual(r["route"],"BLOCK")
        self.assertIsNone(r["severity"])
    def test_missing_and_clean_review(self):
        self.assertEqual(self.assess({})["route"],"REVIEW")
        self.assertEqual(self.assess()["route"],"REVIEW")
    def test_policy_and_jurisdiction(self):
        for ir,raw in [(self.ir,self.raw+b" "),(replace(self.ir,policy_digest="b"*64),self.raw),(replace(self.ir,jurisdictions=("SG",)),self.raw)]:
            self.assertEqual(self.assess(ir=ir,raw=raw)["route"],"BLOCK")
    def test_vulnerability_and_semantic(self):
        r=self.assess(dict(self.ctx,product_risk=4,risk_tolerance=2,vulnerable=True))
        self.assertEqual(r["severity"],"F3")
        self.assertIn("SEMANTIC_REVIEW_REQUIRED",self.assess(dict(self.ctx,misleading_framing=True))["reason_codes"])
    def test_demo_routes_and_evidence(self):
        expected=("REVIEW","BLOCK","REVIEW","BLOCK","BLOCK","BLOCK")
        for name,route in zip(CASES,expected):
            result=run_demo(name)
            self.assertEqual(result["body"]["decision"]["route"],route)
            self.assertFalse(result["body"]["decision"]["execution_authorized"])
            self.assertTrue(matches_expected_digest(result,result["sha256"]))
            self.assertEqual(result,run_demo(name))
    def test_unknown_fields(self):
        self.assertEqual(self.assess(dict(self.ctx,unreviewed=True))["route"],"BLOCK")
