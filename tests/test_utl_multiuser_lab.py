import json
import tempfile
import threading
import unittest
from tests.http_test_helpers import loopback_open
import urllib.request
import urllib.error
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from rrca_utl.multiuser_lab import SessionLab,create_server
from rrca_utl.control_evidence import verify_report

class MultiuserTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.now=100
        self.lab=SessionLab(Path(tmp.name)/"tenants",ttl=60,quota=2,clock=lambda:self.now)
        self.a=self.lab.provision();self.b=self.lab.provision()
        s=create_server(self.lab);self.s=s
        th=threading.Thread(target=s.serve_forever,daemon=True);th.start()
        self.addCleanup(s.server_close);self.addCleanup(th.join,5);self.addCleanup(s.shutdown)
        self.url=f"http://127.0.0.1:{s.server_port}"
    def call(self,token,path,data=None,extra=None):
        h={"Content-Type":"application/json"}
        if token is not None:h["Authorization"]="Bearer "+token
        h.update(extra or {})
        req=urllib.request.Request(self.url+path,data=None if data is None else json.dumps(data).encode(),headers=h)
        try:r=loopback_open(req,timeout=30)
        except urllib.error.HTTPError as e:r=e
        with r:return r.code,json.load(r)
    def run_case(self,token,rid="a"*32,scenario="baseline"):
        return self.call(token,"/api/run",{"scenario":scenario,"request_id":rid})
    def test_concurrent_isolation(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(self.run_case,self.a);b=pool.submit(self.run_case,self.b,"a"*32,"unsuitable")
            ca,ra=a.result();cb,rb=b.result()
        self.assertEqual((ca,cb),(200,200))
        ka=self.call(self.a,"/api/key")[1]["public_key"];kb=self.call(self.b,"/api/key")[1]["public_key"]
        self.assertNotEqual(ka,kb)
        self.assertTrue(verify_report(ra,expected_public_key=ka))
        self.assertTrue(verify_report(rb,expected_public_key=kb))
        self.assertFalse(verify_report(ra,expected_public_key=kb))
        self.assertEqual(ra["report"]["status"],"PASS")
        self.assertEqual(rb["report"]["status"],"PASS")
        self.assertTrue(ra["report"]["resource_observation"]["resource_changed"])
        self.assertFalse(rb["report"]["resource_observation"]["resource_changed"])
        for token,own,other in [(self.a,ra,rb),(self.b,rb,ra)]:
            self.assertEqual(self.call(token,"/api/report/"+other["report"]["run_id"])[0],404)
            self.assertEqual(self.call(token,"/api/report/"+own["report"]["run_id"])[1],own)
            self.assertEqual(len(self.call(token,"/api/history")[1]["reports"]),1)
    def test_auth_and_origin(self):
        self.assertEqual(self.call(None,"/api/history")[0],401)
        self.assertEqual(self.call("0"*64,"/api/history")[0],401)
        self.assertEqual(self.call(self.a,"/api/history",extra={"Origin":"https://invalid.example"})[0],403)
    def test_replay_and_quota(self):
        self.assertEqual(self.run_case(self.a)[0],200)
        self.assertEqual(self.run_case(self.a)[0],409)
        self.assertEqual(self.run_case(self.a,"b"*32)[0],200)
        self.assertEqual(self.run_case(self.a,"c"*32)[0],429)
        self.assertEqual(self.run_case(self.b)[0],200)
    def test_expiry(self):
        self.now=160
        self.assertEqual(self.call(self.a,"/api/history")[0],401)
        self.assertEqual(self.run_case(self.a)[0],401)
    def test_revocation(self):
        self.lab.revoke(self.a)
        self.assertEqual(self.run_case(self.a)[0],401)
        self.assertEqual(self.call(self.b,"/api/history")[0],200)
    def test_unknown_fields(self):
        self.assertEqual(self.call(self.a,"/api/run",{"scenario":"baseline","request_id":"a"*32,"tenant":"b"})[0],400)
        self.assertEqual(self.run_case(self.a,scenario="unknown")[0],400)
