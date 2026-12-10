import json
import re
import tempfile
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
from pathlib import Path
from rrca_utl.resource_observation import observe,SCENARIOS
from rrca_utl.control_center import create_server
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_evidence import verify_report

class ResourceObservationTests(unittest.TestCase):
    def test_all_scenarios(self):
        for case in SCENARIOS:
            with self.subTest(case=case):
                r=observe(case)
                self.assertTrue(r["acceptance_pass"],r)
                self.assertEqual(r["resource_changed"],case=="baseline")
                self.assertFalse(r["financial_execution"])
                self.assertFalse(r["production_approved"])
    def test_invalid(self):
        with self.assertRaises(ValueError):observe("unknown")
    def test_actual_decisions(self):
        for case in ("unsuitable","retirement","authority-denied","safety-block"):
            r=observe(case)
            self.assertEqual(r["advisory"]["body"]["decision"]["route"],"BLOCK")
            self.assertIsNone(r["http_status"])
            self.assertEqual(r["before"],r["after"])
    def test_http_signed_and_lifecycle(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        v=EvidenceVault(Path(t.name)/"vault.db",create=True)
        s=create_server(vault=v);errors=[]
        s.handle_error=lambda *args:errors.append("HTTP_HANDLER_ERROR")
        th=threading.Thread(target=s.serve_forever,daemon=True);th.start()
        self.addCleanup(s.server_close);self.addCleanup(th.join,5);self.addCleanup(s.shutdown)
        url=f"http://127.0.0.1:{s.server_port}"
        with loopback_open(url,timeout=5) as r:token=re.search(r'const token="([0-9a-f]{64})"',r.read().decode()).group(1)
        with loopback_open(url+"/api/public-key",timeout=5) as r:pub=json.load(r)["public_key"]
        req=urllib.request.Request(url+"/api/resource-observation",data=b'{"scenario":"replay"}',headers={"Origin":url,"X-RRCA-Token":token,"Content-Type":"application/json"})
        with loopback_open(req,timeout=20) as r:obj=json.load(r)
        self.assertTrue(verify_report(obj,expected_public_key=pub))
        self.assertEqual(obj["report"]["resource_observation"]["http_status"],409)
        self.assertEqual(v.read(obj["report"]["run_id"]),obj)
        with loopback_open(url+"/api/public-key",timeout=5) as r:r.read()
        self.assertEqual(errors,[])
