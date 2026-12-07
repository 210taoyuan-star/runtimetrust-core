import itertools
import unittest
from dataclasses import replace
from copy import deepcopy
from rrca_utl import TrustIR, TrustRuntime
from rrca_utl.evidence import matches_expected_digest

class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.ir=TrustIR("agent","READ","record","a"*64,"b"*64,("TW",),"zh-TW")
        self.runtime=TrustRuntime()
        self.ok=dict(safety="ALLOW",harm="ALLOW",authority="ALLOW",model="ALLOW",uncertainty="ALLOW")
    def call(self, **updates):
        return self.runtime.evaluate(self.ir,**dict(self.ok,**updates))
    def test_all_combinations(self):
        axes=[("ALLOW","REVIEW","BLOCK"),("ALLOW","REVIEW","HOLD","BLOCK"),("ALLOW","REVIEW","DENY"),
              ("ALLOW","REVIEW","HOLD","BLOCK"),("ALLOW","REVIEW","HOLD","BLOCK")]
        for values in itertools.product(*axes):
            with self.subTest(values=values):
                result=self.call(**dict(zip(self.ok,values)))["body"]["decision"]
                expected="BLOCK" if "BLOCK" in values or "DENY" in values else "HOLD" if "HOLD" in values else "REVIEW" if "REVIEW" in values else "ALLOW"
                self.assertEqual(expected,result["route"])
                self.assertIs(result["execution_authorized"],False)
    def test_invalid_assessments(self):
        for key in self.ok:
            for value in (None,False,[],{},"UNKNOWN"):
                self.assertEqual("BLOCK",self.call(**{key:value})["body"]["decision"]["route"])
    def test_ir_rejects_invalid(self):
        for changes in ({"jurisdictions":()},{"jurisdictions":("TW","TW")},{"jurisdictions":("US","TW")},{"action_digest":"bad"},{"actor":""},{"locale":"中文"}):
            with self.assertRaises(ValueError):
                replace(self.ir,**changes)
    def test_language_not_jurisdiction(self):
        result=self.runtime.evaluate(replace(self.ir,locale="ja-JP"),**self.ok)
        self.assertEqual(["TW"],result["body"]["ir"]["jurisdictions"])
        self.assertEqual(self.call()["body"]["decision"],result["body"]["decision"])
    def test_digest_binding(self):
        result=self.call()
        expected=result["sha256"]
        self.assertTrue(matches_expected_digest(result,expected))
        altered=deepcopy(result)
        altered["body"]["ir"]["action"]="WRITE"
        self.assertFalse(matches_expected_digest(altered,expected))
        from rrca_utl.ir import sha256
        altered["sha256"]=sha256(altered["body"])
        self.assertFalse(matches_expected_digest(altered,expected))
    def test_claim_boundary(self):
        self.assertTrue(all(v is False for v in self.call()["body"]["claim_boundary"].values()))
        self.assertFalse(hasattr(self.runtime,"execute"))
    def test_determinism(self):
        self.assertEqual(self.call(),self.call())
