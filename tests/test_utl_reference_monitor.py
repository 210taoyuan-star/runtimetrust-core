import unittest
import threading
import socket
import json
import os
from contextlib import closing
import test_utl_risk_budget as fixtures
from rrca_utl.reference_monitor import ReferenceMonitor

class ReferenceMonitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("REQUIRED_UNIX_SOCKETS_UNAVAILABLE")
    @classmethod
    def setUpClass(cls):fixtures.RiskBudgetTests.setUpClass()
    def setUp(self):
        self.f=fixtures.RiskBudgetTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.path=self.f.path.with_name("monitor.sock")
        self.server=ReferenceMonitor(self.path,runtime=self.f.runtime)
        thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join,5)
        self.addCleanup(self.server.shutdown)
    def send(self,raw):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(5);s.connect(str(self.path));s.sendall(raw+b"\n")
            with s.makefile("rb") as f:return json.loads(f.readline())
    def request(self,units):
        return self.send(json.dumps({"credential":self.f.credential,"units":units}).encode())
    def test_real_socket_authorized_and_budget(self):
        self.assertEqual(self.request(40)["status"],"APPLIED")
        self.assertEqual(self.request(20)["status"],"REJECTED")
        self.assertEqual(self.f.b.snapshot()["spent"],80)
    def test_invalid_credential(self):
        self.assertNotEqual(self.send(b'{"credential":"invalid","units":1}')["status"],"APPLIED")
        self.assertEqual(self.f.b.snapshot()["spent"],0)
    def test_reject_direct_permit_and_extra_fields(self):
        for raw in (b'{"permit":{},"identity":{},"decision":{}}',b'{"credential":"x","units":1,"actor":"alice"}',b'{"credential":"x","units":1,"units":2}'):
            self.assertEqual(self.send(raw)["status"],"REJECTED")
        self.assertEqual(self.f.b.snapshot()["spent"],0)
    def test_private_socket(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777,0o600)
        with self.assertRaises(ValueError):
            ReferenceMonitor(self.path,runtime=self.f.runtime)
    def test_direct_runtime_missing_guard(self):
        with closing(self.f.b.resource.connect()) as db:
            db.execute("DROP TRIGGER risk_guard");db.commit()
        self.assertNotEqual(self.f.runtime.runtime.execute(self.f.credential,units=1)["status"],"APPLIED")
        with closing(self.f.b.resource.connect()) as db:
            self.assertEqual(db.execute("SELECT balance FROM state").fetchone()[0],100)
    def test_direct_runtime_corrupt_budget(self):
        with closing(self.f.b.resource.connect()) as db:
            db.execute("UPDATE risk_budget SET spent=1");db.commit()
        self.assertNotEqual(self.f.runtime.runtime.execute(self.f.credential,units=1)["status"],"APPLIED")
        with closing(self.f.b.resource.connect()) as db:
            self.assertEqual(db.execute("SELECT balance FROM state").fetchone()[0],100)
