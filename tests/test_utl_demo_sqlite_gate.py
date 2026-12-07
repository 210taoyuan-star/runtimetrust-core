from rrca_utl.sqlite_lifecycle import managed_db
import concurrent.futures
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from rrca_utl.demo_sqlite_gate import SQLiteDemoGate
from rrca_utl.demo_resource_gate import DESTINATION

class SQLiteGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"review.db"
        self.gate=SQLiteDemoGate(self.path,create=True)
    def submit(self,scenario="baseline",request_id="r1",gate=None):
        return (gate or self.gate).submit(request_id,scenario,DESTINATION)
    def test_persistent_replay(self):
        self.assertTrue(self.submit()["resource_mutated"])
        new=SQLiteDemoGate(self.path)
        r=self.submit(gate=new)
        self.assertEqual(r["reason"],"DUPLICATE_REQUEST")
        self.assertEqual(new.snapshot()["count"],1)
    def test_persistent_denial(self):
        r=self.submit("unsuitable")
        self.assertFalse(r["resource_mutated"])
        self.assertEqual(r["before_sha256"],r["after_sha256"])
        self.assertEqual(self.submit(gate=SQLiteDemoGate(self.path))["reason"],"REQUEST_ID_CONFLICT")
    def test_concurrent_connections(self):
        def task(_):
            return self.submit(gate=SQLiteDemoGate(self.path))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as p:
            results=list(p.map(task,range(32)))
        self.assertEqual(sum(r["resource_mutated"] is True for r in results),1)
        self.assertTrue(all(r["state_verified"] for r in results))
        self.assertEqual(self.gate.snapshot()["count"],1)
    def test_stop_persists(self):
        self.gate.stop()
        self.assertEqual(self.submit(gate=SQLiteDemoGate(self.path))["reason"],"EMERGENCY_STOP")
    def test_missing_store_not_recreated(self):
        self.path.unlink()
        r=self.submit()
        self.assertFalse(r["state_verified"])
        self.assertIsNone(r["resource_mutated"])
        self.assertFalse(self.path.exists())
        with self.assertRaises(sqlite3.Error):
            SQLiteDemoGate(self.path)
    def test_create_refuses_existing(self):
        with self.assertRaises(FileExistsError):
            SQLiteDemoGate(self.path,create=True)
    def test_rollback_entry_failure(self):
        with managed_db(self.path) as db:
            db.execute("CREATE TRIGGER fail_entry BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT,'injected'); END")
        r=self.submit()
        self.assertFalse(r["state_verified"])
        self.assertEqual(self.gate.snapshot()["count"],0)
        with managed_db(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM requests").fetchone()[0],0)
            db.execute("DROP TRIGGER fail_entry")
        self.assertTrue(self.submit()["resource_mutated"])
    def test_policy_mismatch(self):
        with managed_db(self.path) as db:
            db.execute("UPDATE meta SET policy_digest='wrong'")
        self.assertFalse(self.submit()["state_verified"])
        with self.assertRaises(RuntimeError):
            SQLiteDemoGate(self.path)
    def test_journal_and_queue_atomic(self):
        r=self.submit()
        with managed_db(self.path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM requests").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM entries").fetchone()[0],1)
            import json
            stored=json.loads(db.execute("SELECT result FROM requests").fetchone()[0])
            self.assertEqual(stored,r)
    def test_missing_context_no_mutation(self):
        r=self.submit("missing")
        self.assertEqual(r["reason"],"ADVISORY_REVIEW")
        self.assertEqual(r["before_sha256"],r["after_sha256"])
        self.assertEqual(self.gate.snapshot()["count"],0)
