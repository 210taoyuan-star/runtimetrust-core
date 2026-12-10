from rrca_utl.sqlite_lifecycle import managed_db
"""Real abrupt child-process termination, NOT physical power loss."""
import os
import signal
import sqlite3
import subprocess  # nosec B404 -- executes a fixed synthetic crash worker
import sys
import tempfile
import unittest
from pathlib import Path
from rrca_utl.demo_sqlite_gate import SQLiteDemoGate
from rrca_utl.demo_resource_gate import DESTINATION

CHILD = """
import os, signal, sqlite3, sys
from rrca_utl.demo_sqlite_gate import SQLiteDemoGate
from rrca_utl.demo_resource_gate import DESTINATION
path, phase = sys.argv[1:]
g = SQLiteDemoGate(path)
original = g._connect
class CrashConnection:
    def __init__(self, db): self.db = db
    def __getattr__(self, k): return getattr(self.db, k)
    def execute(self, sql, params=()):
        value = self.db.execute(sql, params)
        if phase == 'after_request' and sql.startswith('INSERT INTO requests'):
            os.kill(os.getpid(), signal.SIGKILL)
        if phase == 'after_entry' and sql.startswith('INSERT INTO entries'):
            os.kill(os.getpid(), signal.SIGKILL)
        if phase == 'after_result' and sql.startswith('UPDATE requests SET result'):
            os.kill(os.getpid(), signal.SIGKILL)
        return value
    def commit(self):
        if phase == 'before_commit':
            os.kill(os.getpid(), signal.SIGKILL)
        self.db.commit()
        if phase == 'after_commit':
            os.kill(os.getpid(), signal.SIGKILL)
g._connect = lambda: CrashConnection(original())
g.submit('crash-id', 'baseline', DESTINATION)
sys.exit(99)
"""

@unittest.skipUnless(os.name=="posix","SIGKILL lab requires POSIX")
class CrashRecoveryTests(unittest.TestCase):
    def exercise(self, phase, committed, journal_mode):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"demo.db"
            gate=SQLiteDemoGate(path,create=True)
            self.assertTrue(gate.submit("anchor","baseline",DESTINATION)["resource_mutated"])
            with managed_db(path) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode="+journal_mode).fetchone()[0],journal_mode.lower())
            p=subprocess.run([sys.executable,"-c",CHILD,str(path),phase],capture_output=True,timeout=20,shell=False)  # nosec B603 -- fixed child script and generated temp database path
            self.assertEqual(p.returncode,-signal.SIGKILL,p.stderr.decode(errors="replace"))
            recovered=SQLiteDemoGate(path)
            with managed_db(path) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
                self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM requests").fetchone()[0],1+committed)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],1+committed)
            self.assertEqual(recovered.snapshot()["count"],1+committed)
            retry=recovered.submit("crash-id","baseline",DESTINATION)
            self.assertEqual(retry["reason"],"DUPLICATE_REQUEST" if committed else "SYNTHETIC_REVIEW_ONLY")
            self.assertEqual(recovered.snapshot()["count"],2)
    def test_delete_journal_precommit(self):
        for phase in ("after_request","after_entry","after_result","before_commit"):
            with self.subTest(phase=phase):
                self.exercise(phase,0,"DELETE")
    def test_delete_journal_postcommit(self):
        self.exercise("after_commit",1,"DELETE")
    def test_wal_precommit(self):
        for phase in ("after_request","after_entry","after_result","before_commit"):
            with self.subTest(phase=phase):
                self.exercise(phase,0,"WAL")
    def test_wal_postcommit(self):
        self.exercise("after_commit",1,"WAL")
