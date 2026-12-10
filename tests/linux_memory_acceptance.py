"""Actual non-root Linux process-memory boundary acceptance."""
import os
import sys
import json
import subprocess  # nosec B404 -- subprocesses are fixed synthetic Linux test workers
import unittest
from pathlib import Path
ROOT=str(Path(__file__).resolve().parents[1])
TARGET=r'''
import sys,os,ctypes,json
sys.path.insert(0,sys.argv[1])
from rrca_utl.linux_agent_guard import protect_process,process_protected
buf=ctypes.create_string_buffer(b"synthetic-memory-fixture")
print(json.dumps({"pid":os.getpid(),"address":ctypes.addressof(buf),"uid":os.getuid()}),flush=True)
sys.stdin.readline()
protect_process()
print(json.dumps({"protected":process_protected()}),flush=True)
sys.stdin.readline()
'''
class MemoryAcceptance(unittest.TestCase):
    def test_parent_same_uid_memory_denied_after_protection(self):
        if sys.platform!="linux" or os.getuid()==0:
            self.fail("NONROOT_LINUX_REQUIRED")
        with subprocess.Popen([sys.executable,"-I","-c",TARGET,ROOT],  # nosec B603 -- fixed inline test worker, no shell

                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,shell=False) as child:
            try:
                info=json.loads(child.stdout.readline())
                self.assertEqual(info["uid"],os.getuid())
                path=f"/proc/{info['pid']}/mem"
                # Positive control: parent can read its same-UID dumpable child.
                with open(path,"rb",buffering=0) as mem:
                    mem.seek(info["address"])
                    self.assertEqual(mem.read(24),b"synthetic-memory-fixture")
                child.stdin.write("\n");child.stdin.flush()
                self.assertTrue(json.loads(child.stdout.readline())["protected"])
                for mode in ("rb","r+b"):
                    with self.assertRaises(PermissionError):
                        with open(path,mode):pass
                print("TRUSTED_PROCESS_MEMORY_DENIAL_PASS",flush=True)
            finally:
                child.kill();child.wait(timeout=5)
    def test_protection_before_factory(self):
        code=r'''
import sys,json
sys.path.insert(0,sys.argv[1])
from rrca_utl.protected_monitor import run_protected_monitor
from rrca_utl.linux_agent_guard import process_protected
class Service:
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def serve_forever(self):print("PROTECTED_SERVICE_STARTED")
def factory():
    assert process_protected()
    return Service()
run_protected_monitor(factory)
'''
        p=subprocess.run([sys.executable,"-I","-c",code,ROOT],capture_output=True,text=True,timeout=10,shell=False)  # nosec B603 -- fixed inline test worker, no shell
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertIn("PROTECTED_SERVICE_STARTED",p.stdout)
if __name__=="__main__":unittest.main(verbosity=2)
