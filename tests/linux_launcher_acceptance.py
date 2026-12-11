"""Actual non-root launch, Landlock and descriptor negative checks."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rrca_utl.secure_agent_launcher import launch_agent

class LauncherAcceptance(unittest.TestCase):
    def test_confined_entry_and_descriptor(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); allowed=root/"agent";allowed.mkdir()
            secret=root/"secret";secret.write_text("fixture")
            output=allowed/"out";entry=allowed/"agent.py"
            with secret.open() as handle:
                fd=handle.fileno();os.set_inheritable(fd,True)
                entry.write_text(
                    "import os,sys,json\n"
                    "out={}\n"
                    "for name,mode in [('read','rb'),('write','r+b')]:\n"
                    "    try:\n"
                    "        with open(sys.argv[1],mode):pass\n"
                    "        out[name]='OPEN'\n"
                    "    except PermissionError:out[name]='DENIED'\n"
                    "try:\n"
                    "    out['inherited']=os.fstat(int(sys.argv[2])).st_ino==int(sys.argv[3])\n"
                    "except OSError:out['inherited']=False\n"
                    "with open(sys.argv[4],'w') as f:f.write('ok')\n"
                    "print(json.dumps(out))\n")
                p=launch_agent(entry,read_roots=(),write_roots=(allowed,),
                    args=(str(secret),str(fd),str(os.fstat(fd).st_ino),str(output)))
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads(p.stdout),dict(read="DENIED",write="DENIED",inherited=False))
            self.assertEqual(output.read_text(),"ok")
            self.assertEqual(secret.read_text(),"fixture")
            print("SECURE_LAUNCHER_FILE_AND_FD_PASS",flush=True)
    def test_entry_outside_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);allowed=p/"allowed";allowed.mkdir()
            entry=p/"agent.py";entry.write_text("raise RuntimeError('must not execute')")
            with self.assertRaises(ValueError):launch_agent(entry,read_roots=(allowed,))
    def test_kernel_setup_failure_prevents_entry(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);entry=p/"agent.py";entry.write_text("print('AGENT_EXECUTED')")
            # Force kernel policy setup failure without executing any agent.
            # A permitted root is validated by the parent; use a mock only for
            # bootstrap guard failure path, not the real-kernel acceptance.
            import subprocess  # nosec B404 -- fixed Python test worker only
            from rrca_utl.secure_agent_launcher import _BOOTSTRAP
            cfg=dict(entry=str(entry),read_roots=[str(p/"missing")],write_roots=[],args=[],library_paths=[])
            result=subprocess.run([sys.executable,"-I","-S","-c",_BOOTSTRAP,str(Path(__file__).resolve().parents[1])],  # nosec B603 -- fixed bootstrap, generated config, no shell
                input=json.dumps(cfg)+"\n",text=True,capture_output=True,timeout=10,shell=False)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn("AGENT_EXECUTED",result.stdout)
if __name__=="__main__":unittest.main(verbosity=2)
