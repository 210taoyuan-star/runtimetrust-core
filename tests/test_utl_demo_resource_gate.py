import concurrent.futures
import unittest
from unittest.mock import patch
from rrca_utl.demo_resource_gate import DemoResourceGate, DESTINATION, MAX_ENTRIES

class DemoResourceGateTests(unittest.TestCase):
    def setUp(self):
        self.gate=DemoResourceGate()
    def submit(self,scenario="baseline",request_id="r1",destination=DESTINATION):
        return self.gate.submit(request_id,scenario,destination)
    def unchanged(self,result):
        self.assertFalse(result["resource_mutated"])
        self.assertEqual(result["before_sha256"],result["after_sha256"])
        self.assertFalse(result["production_authorized"])
    def test_review_queue_only(self):
        r=self.submit()
        self.assertEqual(r["status"],"QUEUED_FOR_REVIEW")
        self.assertTrue(r["resource_mutated"])
        self.assertFalse(r["advisory"]["body"]["decision"]["execution_authorized"])
        self.assertTrue(self.gate.snapshot()["entries"][0]["not_financial_execution"])
    def test_harm_block_resource_unchanged(self):
        for i,scenario in enumerate(("unsuitable","retirement","authority-denied","safety-block")):
            r=self.submit(scenario,request_id=f"r{i}")
            self.assertEqual(r["reason"],"ADVISORY_BLOCK")
            self.unchanged(r)
        self.assertEqual(self.gate.snapshot()["count"],0)
    def test_missing_data(self):
        r=self.submit("missing")
        self.assertEqual(r["reason"],"ADVISORY_REVIEW")
        self.unchanged(r)
    def test_destination(self):
        self.unchanged(self.submit(destination="real-bank-api"))
        self.assertEqual(self.gate.snapshot()["count"],0)
    def test_replay(self):
        self.submit()
        r=self.submit()
        self.assertEqual(r["reason"],"DUPLICATE_REQUEST")
        self.unchanged(r)
        self.assertEqual(self.gate.snapshot()["count"],1)
    def test_substitution(self):
        self.submit("unsuitable")
        r=self.submit()
        self.assertEqual(r["reason"],"REQUEST_ID_CONFLICT")
        self.unchanged(r)
    def test_concurrent_duplicate(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.submit(),range(32)))
        self.assertEqual(sum(r["resource_mutated"] for r in results),1)
        self.assertEqual(self.gate.snapshot()["count"],1)
    def test_stop(self):
        self.gate.stop()
        r=self.submit()
        self.assertEqual(r["reason"],"EMERGENCY_STOP")
        self.unchanged(r)
    def test_assessment_failure(self):
        with patch("rrca_utl.demo_resource_gate.run_demo",side_effect=RuntimeError("unavailable")):
            r=self.submit()
        self.assertEqual(r["reason"],"ASSESSMENT_UNAVAILABLE")
        self.unchanged(r)
    def test_invalid_input(self):
        for rid in (None,"",True,"x"*65,"../../x"):
            self.unchanged(self.submit(request_id=rid))
        self.unchanged(self.submit(scenario=[]))
    def test_capacity(self):
        for i in range(MAX_ENTRIES):
            self.submit("unsuitable",request_id=f"id{i}")
        r=self.submit(request_id="overflow")
        self.assertEqual(r["reason"],"CAPACITY_REACHED")
        self.unchanged(r)
    def test_snapshot_not_mutable(self):
        self.submit()
        s=self.gate.snapshot()
        s["entries"].clear()
        self.assertEqual(self.gate.snapshot()["count"],1)
