import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from rrca_utl.sqlite_lifecycle import managed_db,configured_db
from rrca_utl.demo_sqlite_gate import SQLiteDemoGate
from rrca_utl.control_vault import EvidenceVault

class SQLiteLifecycleTests(unittest.TestCase):
    def test_commit_and_close(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"db"
            with managed_db(p) as db:
                db.execute("CREATE TABLE x(n)")
                db.execute("INSERT INTO x VALUES(1)")
            with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
            with managed_db(p) as c:self.assertEqual(c.execute("SELECT n FROM x").fetchone(),(1,))
    def test_rollback_and_close(self):
        with managed_db(":memory:") as db:db.execute("CREATE TABLE x(n)")
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"db"
            with managed_db(p) as c:c.execute("CREATE TABLE x(n)")
            with self.assertRaises(RuntimeError):
                with managed_db(p) as db:
                    db.execute("INSERT INTO x VALUES(1)")
                    raise RuntimeError()
            with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
            with managed_db(p) as c:self.assertEqual(c.execute("SELECT COUNT(*) FROM x").fetchone(),(0,))
    def test_configuration_failure_closes(self):
        db=sqlite3.connect(":memory:")
        with patch("rrca_utl.sqlite_lifecycle.sqlite3.connect",return_value=db):
            with self.assertRaises(sqlite3.Error):configured_db(":memory:",pragmas=("INVALID SQL",))
        with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
    def test_repeated_operations_close_every_connection(self):
        original=sqlite3.connect
        opened=[]
        def tracked(*a,**k):
            db=original(*a,**k);opened.append(db);return db
        with tempfile.TemporaryDirectory() as t:
            with patch("sqlite3.connect",side_effect=tracked):
                gate=SQLiteDemoGate(Path(t)/"gate",create=True)
                vault=EvidenceVault(Path(t)/"vault",create=True)
                for _ in range(100):
                    gate.snapshot();vault.history()
            self.assertGreaterEqual(len(opened),200)
            for db in opened:
                with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")
