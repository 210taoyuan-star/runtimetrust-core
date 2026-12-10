import hashlib
import json
import re
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
import urllib.error
from rrca_utl.control_center import create_server,run_suite,SUITES
from rrca_utl.ir import sha256

class ControlCenterTests(unittest.TestCase):
    def test_all_real_backends(self):
        for name in SUITES:
            with self.subTest(suite=name):
                obj=run_suite(name);r=obj["report"]
                self.assertEqual(r["status"],"PASS",r["raw_log"])
                self.assertEqual(r["test_methods"],SUITES[name][1])
                self.assertEqual(obj["sha256"],sha256(r))
                self.assertEqual(r["log_sha256"],hashlib.sha256(r["raw_log"].encode()).hexdigest())
                self.assertTrue(all(v is False for v in r["claims"].values()))
    def test_unknown_suite(self):
        for value in ("../../x","; ls",None,[]):
            with self.assertRaises(ValueError):run_suite(value)
    def test_http_real_route(self):
        server=create_server()
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join,5)
        self.addCleanup(server.shutdown)
        url="http://127.0.0.1:"+str(server.server_port)
        with loopback_open(url,timeout=5) as r:page=r.read().decode()
        token=re.search(r'const token="([0-9a-f]{64})"',page).group(1)
        def post(suite,auth=True):
            headers={"Content-Type":"application/json","Origin":url}
            if auth:headers["X-RRCA-Token"]=token
            req=urllib.request.Request(url+"/api/run",data=json.dumps({"suite":suite}).encode(),headers=headers)
            with loopback_open(req,timeout=100) as r:return json.load(r)
        with self.assertRaises(urllib.error.HTTPError) as e:post("replay",False)
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(urllib.error.HTTPError) as e:post("arbitrary")
        self.assertEqual(e.exception.code,400)
        self.assertEqual(post("replay")["report"]["status"],"PASS")
