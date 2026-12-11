"""Explicit privileged CI lab; never silently skip if privilege is unavailable."""
import os
import sys
import json
import socket
import tempfile
import subprocess  # nosec B404 -- fixed inline UID-boundary test client
import threading
import unittest
from pathlib import Path
from contextlib import closing

# sudo runs the test harness only; children have no supplementary groups.
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import test_utl_risk_budget as fixtures
from rrca_utl.isolated_monitor import IsolatedMonitor

AGENT=65534
OTHER=65533
CLIENT=r'''
import os,sys,json,socket
cfg=json.loads(sys.stdin.read())
out={"uid":os.getuid(),"gid":os.getgid(),"groups":os.getgroups()}
for name,path in cfg["files"].items():
    for mode in ("rb","r+b"):
        try:
            with open(path,mode):pass
            out[name+mode]="OPENED"
        except PermissionError:out[name+mode]="DENIED"
        except OSError as e:out[name+mode]="ERROR:"+str(e.errno)
try:
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(5);s.connect(cfg["socket"])
        s.sendall((json.dumps(cfg["request"])+"\n").encode())
        with s.makefile("rb") as f:
            line=f.readline()
        out["reply"]=json.loads(line) if line else {"status":"CLOSED"}
except OSError as e:out["reply"]={"status":"DENIED","errno":e.errno}
print(json.dumps(out))
'''

class LinuxUidBoundary(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform!="linux" or os.geteuid()!=0:
            raise RuntimeError("REQUIRED_LINUX_ROOT_HARNESS_UNAVAILABLE")
        fixtures.RiskBudgetTests.setUpClass()
    def setUp(self):
        self.f=fixtures.RiskBudgetTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.tmp=tempfile.TemporaryDirectory(prefix="rrca-uid-")
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name);root.chmod(0o711)
        self.directory=root/"ipc";self.directory.mkdir(mode=0o710)
        os.chown(self.directory,0,AGENT)
        self.private=root/"private";self.private.mkdir(mode=0o700)
        self.key=self.private/"issuer.fixture";self.key.write_bytes(b"synthetic secret fixture");self.key.chmod(0o600)
        self.policy=self.private/"policy.fixture";self.policy.write_bytes(b"synthetic policy fixture");self.policy.chmod(0o600)
        self.path=self.directory/"monitor.sock"
        self.server=IsolatedMonitor(self.path,runtime=self.f.runtime,agent_uid=AGENT,agent_gid=AGENT)
        self.assertEqual(self.path.stat().st_mode & 0o777,0o620)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join,5)
        self.addCleanup(self.server.shutdown)
    def child(self,uid=AGENT,request=None):
        cfg={"files":{"db":str(self.f.path),"key":str(self.key),"policy":str(self.policy)},
             "socket":str(self.path),"request":request if request is not None else {"credential":self.f.credential,"units":20}}
        p=subprocess.run([sys.executable,"-I","-c",CLIENT],input=json.dumps(cfg),text=True,  # nosec B603 -- fixed client, generated config, no shell

            capture_output=True,timeout=15,user=uid,group=AGENT,extra_groups=[],cwd=str(self.directory),
            env={"PATH":"/usr/bin:/bin","LANG":"C"},check=True,shell=False)
        out=json.loads(p.stdout)
        self.assertEqual(out["uid"],uid);self.assertEqual(out["gid"],AGENT);self.assertEqual(out["groups"],[])
        return out
    def test_agent_direct_files_denied_but_mediated_action_allowed(self):
        out=self.child()
        for name in ("db","key","policy"):
            for mode in ("rb","r+b"):self.assertEqual(out[name+mode],"DENIED",out)
        self.assertEqual(out["reply"]["status"],"APPLIED",out)
        self.assertEqual(self.f.b.snapshot()["spent"],40)
        print("UID_BOUNDARY_FILE_DENIAL_AND_MEDIATED_ACTION_PASS",flush=True)
    def test_wrong_uid_same_group_denied(self):
        out=self.child(OTHER)
        self.assertIn(out["reply"]["status"],("CLOSED","DENIED"),out)
        self.assertEqual(self.f.b.snapshot()["spent"],0)
        print("UID_BOUNDARY_PEER_UID_DENIAL_PASS",flush=True)
    def test_agent_cannot_submit_direct_permit(self):
        out=self.child(request={"permit":{},"identity":{},"decision":{}})
        self.assertEqual(out["reply"]["status"],"REJECTED")
        self.assertEqual(self.f.b.snapshot()["spent"],0)
    def test_budget_and_invalid_credential(self):
        self.assertEqual(self.child(request={"credential":"invalid","units":1})["reply"]["status"],"UNKNOWN")
        self.assertEqual(self.child(request={"credential":self.f.credential,"units":50})["reply"]["status"],"APPLIED")
        self.assertEqual(self.child(request={"credential":self.f.credential,"units":1})["reply"]["status"],"REJECTED")
        self.assertEqual(self.f.b.snapshot()["spent"],100)

if __name__=="__main__":
    unittest.main(verbosity=2)
