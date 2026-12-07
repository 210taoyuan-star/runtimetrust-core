"""Persistent synthetic review queue. Local SQLite transaction lab only.
Trusted host owns the database path and lifecycle. No real financial execution.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from .demo_resource_gate import DemoResourceGate, DESTINATION, MAX_ENTRIES, REQUEST_ID
from .demo_finance import CASES, POLICY_SHA
from .ir import sha256

class SQLiteDemoGate:
    def __init__(self, path, *, create=False):
        self.path=Path(path).resolve()
        if create:
            # Never silently recreate a missing established database.
            with self.path.open("xb"):
                pass
            with closing(sqlite3.connect(self.path)) as db:
                db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1),
                    schema_version INTEGER NOT NULL CHECK(schema_version=1),
                    policy_digest TEXT NOT NULL, stopped INTEGER NOT NULL CHECK(stopped IN (0,1)));
                CREATE TABLE requests (request_id TEXT PRIMARY KEY NOT NULL,
                    fingerprint TEXT NOT NULL, result TEXT NOT NULL);
                CREATE TABLE entries (seq INTEGER PRIMARY KEY, request_id TEXT UNIQUE NOT NULL
                    REFERENCES requests(request_id), payload TEXT NOT NULL);
                """)
                db.execute("INSERT INTO meta VALUES(1,1,?,0)",(POLICY_SHA,))
                db.commit()
        with closing(self._connect()) as db:
            self._meta(db)

    def _connect(self):
        db=sqlite3.connect(self.path.as_uri()+"?mode=rw",uri=True,timeout=5,
                           isolation_level=None)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _meta(self,db):
        row=db.execute("SELECT schema_version,policy_digest,stopped FROM meta WHERE id=1").fetchone()
        if row is None or row[0]!=1 or row[1]!=POLICY_SHA or row[2] not in (0,1):
            raise RuntimeError("DATABASE_POLICY_OR_SCHEMA_MISMATCH")
        return row[2]

    def _snapshot(self,db):
        entries=[json.loads(row[0]) for row in db.execute("SELECT payload FROM entries ORDER BY seq")]
        return {"entries":entries,"count":len(entries),"sha256":sha256(entries)}

    def snapshot(self):
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            self._meta(db)
            return self._snapshot(db)

    def stop(self):
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            self._meta(db)
            db.execute("UPDATE meta SET stopped=1 WHERE id=1")
            db.commit()

    def submit(self, request_id, scenario, destination):
        # Unknown database state is never reported as unchanged.
        result={"schema":"rrca.synthetic-sqlite-gate.v0.1","status":"REJECTED",
                "reason":"STORAGE_UNAVAILABLE_OR_STATE_UNKNOWN",
                "resource_mutated":None,"before_sha256":None,"after_sha256":None,
                "resource_count":None,"production_authorized":False,
                "external_execution_verified":False,"policy_digest":POLICY_SHA,
                "advisory":None,"state_verified":False}
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                stopped=self._meta(db)
                before=self._snapshot(db)
                result.update(resource_mutated=False,before_sha256=before["sha256"],
                              after_sha256=before["sha256"],resource_count=before["count"],
                              state_verified=True)
                def reject(code):
                    result["reason"]=code
                    return result
                if stopped:
                    return reject("EMERGENCY_STOP")
                if type(request_id) is not str or REQUEST_ID.fullmatch(request_id) is None:
                    return reject("INVALID_REQUEST_ID")
                if type(scenario) is not str or scenario not in CASES:
                    return reject("INVALID_SCENARIO")
                if type(destination) is not str or destination!=DESTINATION:
                    return reject("DESTINATION_DENIED")
                fingerprint=sha256({"scenario":scenario,"destination":destination})
                previous=db.execute("SELECT fingerprint FROM requests WHERE request_id=?",(request_id,)).fetchone()
                if previous:
                    return reject("DUPLICATE_REQUEST" if previous[0]==fingerprint else "REQUEST_ID_CONFLICT")
                if db.execute("SELECT COUNT(*) FROM requests").fetchone()[0]>=MAX_ENTRIES:
                    return reject("CAPACITY_REACHED")
                # Reuse v0.1 policy mediation, but persist only the synthetic
                # entry and request journal within the same SQLite transaction.
                local=DemoResourceGate()
                checked=local.submit(request_id,scenario,destination)
                result["advisory"]=checked["advisory"]
                result["reason"]=checked["reason"]
                if checked["reason"] not in ("SYNTHETIC_REVIEW_ONLY","ADVISORY_BLOCK","ADVISORY_HOLD","ADVISORY_REVIEW"):
                    return result
                if checked["resource_mutated"]:
                    entry=local.snapshot()["entries"][0]
                    result.update(status="QUEUED_FOR_REVIEW",resource_mutated=True)
                # Insert provisional request, entry and final result atomically.
                db.execute("INSERT INTO requests VALUES(?,?,?)",(request_id,fingerprint,"{}"))
                if checked["resource_mutated"]:
                    db.execute("INSERT INTO entries(request_id,payload) VALUES(?,?)",
                               (request_id,json.dumps(entry,sort_keys=True)))
                after=self._snapshot(db)
                result.update(after_sha256=after["sha256"],resource_count=after["count"])
                db.execute("UPDATE requests SET result=? WHERE request_id=?",
                           (json.dumps(result,sort_keys=True),request_id))
                db.commit()
                return result
        except Exception:
            # Closing the connection rolls back pending transactions. A commit
            # failure may be ambiguous; do not assert that the state is unchanged.
            result.update(status="REJECTED",reason="STORAGE_UNAVAILABLE_OR_STATE_UNKNOWN",
                          resource_mutated=None,before_sha256=None,after_sha256=None,
                          resource_count=None,state_verified=False,advisory=None)
            return result
