"""LAUNCHER-01: trusted bootstrap for a confined Python agent lab.
Operator controls interpreter, bootstrap, roots and entrypoint. Not a full sandbox.
"""
import json
import os
import subprocess  # nosec B404 -- confined launcher uses fixed Python/bootstrap argv
import sys
from pathlib import Path

_BOOTSTRAP = r'''
import json,sys,os
sys.path.insert(0,sys.argv[1])
from rrca_utl.linux_agent_guard import restrict_files,no_new_privileges
cfg=json.loads(sys.stdin.readline())
# No agent import or source evaluation before successful kernel restriction.
abi=restrict_files(read_roots=tuple(cfg["read_roots"]),write_roots=tuple(cfg["write_roots"]))
if not no_new_privileges():
    raise RuntimeError("NNP_REQUIRED")
with open(cfg["entry"],"rb") as f:
    source=f.read(1048577)
if len(source)>1048576:
    raise ValueError("ENTRY_TOO_LARGE")
sys.argv=[cfg["entry"]]+cfg["args"]
sys.path[:]=[os.path.dirname(cfg["entry"])]+cfg["library_paths"]
exec(compile(source,cfg["entry"],"exec"),{"__name__":"__main__","__file__":cfg["entry"],"__package__":None})
'''

def launch_agent(entry,*,read_roots,write_roots=(),args=(),timeout=15):
    """Launch bounded lab task, fail closed on setup failure. No shell.
    All roots are trusted operator configuration, not caller/agent requests.
    stdout/stderr are captured; use only for bounded lab workloads.
    """
    if sys.platform!="linux" or os.geteuid()==0:
        raise ValueError("NONROOT_LINUX_REQUIRED")
    if type(timeout) is not int or not 1<=timeout<=60:
        raise ValueError("TIMEOUT_INVALID")
    if type(args) not in (tuple,list) or any(type(a) is not str for a in args):
        raise ValueError("ARGS_INVALID")
    def roots(values):
        if type(values) not in (tuple,list):raise ValueError("ROOTS_INVALID")
        result=[]
        for item in values:
            p=Path(item).resolve(strict=True)
            if not p.is_dir() or p==Path("/"):raise ValueError("UNSAFE_ROOT")
            result.append(str(p))
        return result
    rd=roots(read_roots);wr=roots(write_roots)
    path=Path(entry).resolve(strict=True)
    if not path.is_file() or not any(path.is_relative_to(p) for p in rd+wr):
        raise ValueError("ENTRY_OUTSIDE_ROOTS")
    # Interpreter libraries are operator-trusted and read-only to this worker.
    libraries=[str(Path(p).resolve()) for p in sys.path if p and Path(p).is_dir() and Path(p).resolve().is_relative_to(Path(sys.base_prefix).resolve())]
    rd+=libraries
    cfg=dict(entry=str(path),read_roots=rd,write_roots=wr,args=list(args),library_paths=libraries)
    trusted_root=str(Path(__file__).resolve().parents[1])
    return subprocess.run([sys.executable,"-I","-S","-c",_BOOTSTRAP,trusted_root],  # nosec B603 -- fixed bootstrap and bounded trusted roots
        input=json.dumps(cfg)+"\n",text=True,capture_output=True,close_fds=True,
        cwd="/",env={"PATH":"/usr/bin:/bin","LANG":"C","PYTHONDONTWRITEBYTECODE":"1"},
        timeout=timeout,check=False,shell=False)  # nosec B603 -- operator-trusted roots, fixed bootstrap and bounded argv
