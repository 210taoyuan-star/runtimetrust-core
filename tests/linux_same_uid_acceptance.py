"""Mandatory actual Linux kernel acceptance; no silent skips."""
import json
import os
import subprocess  # nosec B404 -- fixed synthetic Landlock test worker
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=str(Path(__file__).resolve().parents[1])
WORKER=r'''
import os,sys,json,ctypes
sys.path.insert(0,sys.argv[1])
from rrca_utl.linux_agent_guard import restrict_files,no_new_privileges
cfg=json.loads(sys.stdin.read())
def access(path,mode):
    try:
        with open(path,mode) as f:
            if mode=="rb":f.read()
        return "OPEN"
    except PermissionError:return "DENIED"
before=[access(cfg["secret"],m) for m in ("rb","r+b")]
abi=restrict_files(read_roots=(cfg["allowed"],))
after=[access(cfg["secret"],m) for m in ("rb","r+b")]
allowed=access(cfg["public"],"rb")
write=access(cfg["public"],"r+b")
# Stacking a more permissive policy cannot remove the original restriction.
restrict_files(write_roots=(cfg["parent"],))
again=access(cfg["secret"],"rb")
try:
    os.truncate(cfg["secret"],0);truncate="OPEN"
except PermissionError:truncate="DENIED"
print(json.dumps(dict(uid=os.getuid(),abi=abi,before=before,after=after,
    allowed=allowed,write=write,again=again,truncate=truncate,nnp=no_new_privileges())))
'''
class SameUidAcceptance(unittest.TestCase):
    def test_real_landlock_same_uid(self):
        if sys.platform!="linux" or os.getuid()==0:
            self.fail("REQUIRED_NONROOT_LINUX_RUNNER")
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);allowed=p/"allowed";allowed.mkdir()
            secret=p/"private";secret.write_text("synthetic private fixture")
            public=allowed/"public";public.write_text("allowed fixture")
            cfg=dict(secret=str(secret),public=str(public),allowed=str(allowed),parent=d)
            proc=subprocess.run([sys.executable,"-I","-c",WORKER,ROOT],input=json.dumps(cfg),  # nosec B603 -- fixed inline worker, generated fixture config, no shell

                text=True,capture_output=True,timeout=15,check=True,close_fds=True,shell=False)
            out=json.loads(proc.stdout)
            self.assertEqual(out["uid"],os.getuid())
            self.assertEqual(out["before"],["OPEN","OPEN"])
            self.assertEqual(out["after"],["DENIED","DENIED"])
            self.assertEqual(out["allowed"],"OPEN")
            self.assertEqual(out["write"],"DENIED")
            self.assertEqual(out["again"],"DENIED")
            self.assertEqual(out["truncate"],"DENIED")
            self.assertTrue(out["nnp"])
            self.assertEqual(secret.read_text(),"synthetic private fixture")
            print("SAME_UID_LANDLOCK_PASS ABI="+str(out["abi"]),flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
