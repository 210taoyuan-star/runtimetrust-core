"""Opt-in dedicated trusted Linux monitor process entry.
Call after final credential changes, before loading secrets or accepting agents.
Not suitable for a shared application process.
"""
import os
import sys
import threading
from .linux_agent_guard import protect_process,process_protected

def run_protected_monitor(factory):
    """Trusted factory provisions keys, runtime and server after hardening."""
    if sys.platform!="linux" or os.geteuid()==0:
        raise ValueError("NONROOT_LINUX_REQUIRED")
    if threading.active_count()!=1:
        raise ValueError("FRESH_PROCESS_REQUIRED")
    if not callable(factory):
        raise ValueError("FACTORY_REQUIRED")
    protect_process()
    with factory() as server:
        if not process_protected():
            raise RuntimeError("MEMORY_PROTECTION_LOST")
        server.serve_forever()
