""""SEC-BYPASS-01 Linux DAC + SO_PEERCRED service profile, not a sandbox."""
import os
import socket
import socketserver
import stat
import struct
import sys
from pathlib import Path
from .reference_monitor import ReferenceMonitor,_Handler
from .risk_budget import BudgetedRuntime

class IsolatedMonitor(ReferenceMonitor):
    """Operator-provisioned dedicated directory; peer UID is an additional gate.
    JWT business identity is still verified by the runtime.
    """
    def __init__(self,path,*,runtime,agent_uid,agent_gid):
        if sys.platform!="linux" or not hasattr(socket,"SO_PEERCRED"):
            raise ValueError("LINUX_PEER_CREDENTIALS_REQUIRED")
        if type(runtime) is not BudgetedRuntime:
            raise ValueError("RUNTIME_REQUIRED")
        if any(type(v) is not int or not 0<v<2**31 for v in (agent_uid,agent_gid)) or agent_uid==os.getuid():
            raise ValueError("SEPARATE_AGENT_PRINCIPAL_REQUIRED")
        path=Path(path)
        info=path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_gid!=agent_gid or stat.S_IMODE(info.st_mode)!=0o710:
            raise ValueError("DEDICATED_SOCKET_DIRECTORY_REQUIRED")
        if os.path.lexists(path):raise ValueError("SOCKET_EXISTS")
        self.runtime=runtime
        self._agent_uid=agent_uid
        socketserver.UnixStreamServer.__init__(self,str(path),_Handler)
        self._socket_path=path
        try:
            os.chown(path,-1,agent_gid)
            # The agent group needs write access to connect; it does not need read access.
            os.chmod(path,0o620)
        except Exception:
            self.server_close()
            raise
    def verify_request(self,request,client_address):
        try:
            raw=request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i"))
            pid,uid,gid=struct.unpack("3i",raw)
            return pid>0 and uid==self._agent_uid
        except (OSError,struct.error):
            return False
