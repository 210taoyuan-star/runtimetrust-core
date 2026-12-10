import json
import re
import tempfile
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
import urllib.error
from pathlib import Path
from rrca_utl.control_center import create_server,run_suite
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_evidence import verify_report

class ControlStreamTests(unittest.TestCase):
    def test_runner_log_matches_final(self):
        chunks=[]
        r=run_suite("crash",on_log=chunks.append)["report"]
        self.assertEqual(r["status"],"PASS",r["raw_log"])
        self.assertEqual("".join(chunks),r["raw_log"])
        self.assertTrue(chunks)
    def test_stream_http_and_archive(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        vault=EvidenceVault(Path(tmp.name)/"vault.db",create=True)
        s=create_server(vault=vault)
        t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        self.addCleanup(s.server_close);self.addCleanup(t.join,5);self.addCleanup(s.shutdown)
        url=f"http://127.0.0.1:{s.server_port}"
        with loopback_open(url,timeout=5) as r:token=re.search(r'const token="([0-9a-f]{64})"',r.read().decode()).group(1)
        with loopback_open(url+"/api/public-key",timeout=5) as r:pub=json.load(r)["public_key"]
        headers={"Origin":url,"X-RRCA-Token":token,"Content-Type":"application/json"}
        def req(suite,headers=headers):
            return urllib.request.Request(url+"/api/run-stream",data=json.dumps({"suite":suite}).encode(),headers=headers)
        with self.assertRaises(urllib.error.HTTPError) as e:loopback_open(req("replay",{"Origin":url,"Content-Type":"application/json"}),timeout=5)
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as e:loopback_open(req("unknown"),timeout=5)
        self.assertEqual(e.exception.code,400)
        with loopback_open(req("crash"),timeout=100) as r:
            self.assertEqual(r.headers.get_content_type(),"application/x-ndjson")
            events=[json.loads(line) for line in r]
        self.assertEqual(events[0]["type"],"start")
        self.assertEqual(events[-1]["type"],"final")
        self.assertEqual(events[-1]["http_equivalent"],200)
        obj=events[-1]["result"]
        self.assertEqual(obj["report"]["status"],"PASS")
        self.assertEqual("".join(x["text"] for x in events if x["type"]=="log"),obj["report"]["raw_log"])
        self.assertTrue(verify_report(obj,expected_public_key=pub))
        self.assertEqual(vault.read(obj["report"]["run_id"]),obj)
