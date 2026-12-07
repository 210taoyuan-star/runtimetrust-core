"""REF-MONITOR-01: narrow local Unix socket service boundary.
Trusted operator provisions private socket directory, keys, DB and runtime.
No OS namespace, peer identity mapping, TLS or external API isolation claim.
"""
import json
import os
import socket
import socketserver
import stat
from pathlib import Path
from .control_evidence import unique_pairs
from .risk_budget import BudgetedRuntime
from .ir import canonical

MAX_REQUEST=20000

class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            raw=self.rfile.readline(MAX_REQUEST+1)
            if not raw.endswith(b"\n") or len(raw)>MAX_REQUEST:
                raise ValueError("FRAME_INVALID")
            req=json.loads(raw,object_pairs_hook=unique_pairs)
            if type(req) is not dict or set(req)!={"credential","units"}:
                raise ValueError("REQUEST_INVALID")
            if type(req["credential"]) is not str or type(req["units"]) is not int:
                raise ValueError("REQUEST_INVALID")
            result=self.server.runtime.execute(req["credential"],units=req["units"])
        except (ValueError,TypeError,UnicodeError,RecursionError,TimeoutError,OSError):
            result={"status":"REJECTED","reason":"INVALID_REQUEST"}
        except Exception:
            result={"status":"UNKNOWN","reason":"SERVICE_FAILURE"}
        try:self.wfile.write(canonical(result)+b"\n")
        except OSError:pass

class ReferenceMonitor(socketserver.UnixStreamServer):
    """One request per connection, bounded frame, serial service.
    Unix permissions restrict socket directory, not untrusted same-UID processes.
    """
    def __init__(self,path,*,runtime):
        if type(runtime) is not BudgetedRuntime:raise ValueError("RUNTIME_REQUIRED")
        path=Path(path)
        parent=path.parent
        info=parent.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError("PRIVATE_DIRECTORY_REQUIRED")
        if os.path.lexists(path):raise ValueError("SOCKET_EXISTS")
        self.runtime=runtime
        super().__init__(str(path),_Handler)
        os.chmod(path,0o600)
        self._socket_path=path
    def server_close(self):
        super().server_close()
        path=getattr(self,"_socket_path",None)
        if path is not None:
            try:
                if stat.S_ISSOCK(path.lstat().st_mode):path.unlink()
            except FileNotFoundError:pass
