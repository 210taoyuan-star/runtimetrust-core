"""Linux x86_64/aarch64 Landlock lab guard. Apply before untrusted code.
Not a complete sandbox: no syscall, IPC, network or inherited FD mediation.
"""
import ctypes as C
import os
import platform
import sys

LIB=C.CDLL(None,use_errno=True)
LIB.syscall.restype=C.c_long
LIB.prctl.restype=C.c_int
PR_SET_NO_NEW_PRIVS=38
PR_SET_DUMPABLE=4
PR_GET_NO_NEW_PRIVS=39
CREATE,ADD,RESTRICT=444,445,446

class Ruleset(C.Structure):
    _fields_=[("handled_access_fs",C.c_uint64)]
class PathRule(C.Structure):
    _pack_=1
    _fields_=[("allowed_access",C.c_uint64),("parent_fd",C.c_int32)]

def _check(result):
    if result<0:
        err=C.get_errno()
        raise OSError(err,os.strerror(err))
    return result

def protect_process():
    """Trusted process calls after final UID changes. Not root protection."""
    _check(LIB.prctl(PR_SET_DUMPABLE,0,0,0,0))
    if not process_protected():raise RuntimeError("NON_DUMPABLE_REQUIRED")

def process_protected():
    return _check(LIB.prctl(3,0,0,0,0))==0

def restrict_files(*,read_roots=(),write_roots=()):
    """Irreversibly restrict handled filesystem operations for calling thread
    and descendants. Single-threaded fresh worker, no inherited sensitive FDs.
    Requires ABI >=3 (includes truncate); ABI 5 adds ioctl on device files.
    No application path canonicalization substitutes for kernel enforcement.
    """
    if sys.platform!="linux" or platform.machine() not in ("x86_64","aarch64"):
        raise RuntimeError("UNSUPPORTED_LINUX_ARCH")
    abi=_check(LIB.syscall(C.c_long(CREATE),C.c_void_p(),C.c_size_t(0),C.c_uint(1)))
    if abi<3:raise RuntimeError("LANDLOCK_ABI_3_REQUIRED")
    mask=(1<<15)-1
    if abi>=5:mask|=1<<15
    read=(1<<0)|(1<<2)|(1<<3)
    attr=Ruleset(mask)
    fd=_check(LIB.syscall(C.c_long(CREATE),C.byref(attr),C.c_size_t(C.sizeof(attr)),C.c_uint(0)))
    try:
        for roots,access in ((read_roots,read),(write_roots,mask)):
            for root in roots:
                p=os.open(root,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
                try:
                    rule=PathRule(access,p)
                    _check(LIB.syscall(C.c_long(ADD),C.c_int(fd),C.c_int(1),C.byref(rule),C.c_uint(0)))
                finally:os.close(p)
        _check(LIB.prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0))
        _check(LIB.syscall(C.c_long(RESTRICT),C.c_int(fd),C.c_uint(0)))
    finally:os.close(fd)
    return abi

def no_new_privileges():
    return _check(LIB.prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0))==1
