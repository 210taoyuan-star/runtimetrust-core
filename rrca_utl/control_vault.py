"""Bounded local archive. Not an independent witness or trusted timestamp."""
import json
import re
import sqlite3
from .sqlite_lifecycle import configured_db
from contextlib import closing
from pathlib import Path
from .control_evidence import verify_report, unique_pairs
from .ir import sha256, canonical

LIMIT=256
MAX_BYTES=1048576
RUN_ID=re.compile(r"[0-9a-f]{32}\Z")

class EvidenceVault:
    def __init__(self,path,*,create=False):
        self.path=Path(path).resolve()
        if create and not self.path.exists():
            with self.path.open("xb"):pass
            with closing(self.connect()) as db:
                db.execute("CREATE TABLE reports(seq INTEGER PRIMARY KEY,run_id TEXT UNIQUE NOT NULL,pinned_key TEXT NOT NULL,digest TEXT NOT NULL,payload BLOB NOT NULL)")
                db.commit()
        with closing(self.connect()) as db:
            db.execute("SELECT seq,run_id,pinned_key,digest,payload FROM reports LIMIT 0")
    def connect(self):
        return configured_db(self.path.as_uri()+"?mode=rw",uri=True,timeout=5,pragmas=("PRAGMA synchronous=FULL",))
    def append(self,envelope,*,trusted_key):
        if not verify_report(envelope,expected_public_key=trusted_key):
            raise ValueError("SIGNATURE_INVALID")
        rid=envelope["report"]["run_id"]
        if type(rid) is not str or not RUN_ID.fullmatch(rid):
            raise ValueError("RUN_ID_INVALID")
        raw=canonical(envelope)
        if len(raw)>MAX_BYTES:raise ValueError("REPORT_TOO_LARGE")
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM reports").fetchone()[0]>=LIMIT:
                raise ValueError("VAULT_CAPACITY")
            db.execute("INSERT INTO reports(run_id,pinned_key,digest,payload) VALUES(?,?,?,?)",
                       (rid,trusted_key,sha256(envelope),raw))
            db.commit()
    def decode(self,row):
        rid,key,digest,raw=row
        if type(raw) is not bytes or len(raw)>MAX_BYTES:raise ValueError("ARCHIVE_INVALID")
        obj=json.loads(raw,object_pairs_hook=unique_pairs)
        if sha256(obj)!=digest or not verify_report(obj,expected_public_key=key) or obj["report"]["run_id"]!=rid:
            raise ValueError("ARCHIVE_INTEGRITY_FAILED")
        return obj
    def read(self,rid):
        if type(rid) is not str or not RUN_ID.fullmatch(rid):raise ValueError("RUN_ID_INVALID")
        with closing(self.connect()) as db:
            row=db.execute("SELECT run_id,pinned_key,digest,payload FROM reports WHERE run_id=?",(rid,)).fetchone()
            if row is None:raise KeyError("REPORT_NOT_FOUND")
            return self.decode(row)
    def history(self):
        with closing(self.connect()) as db:
            rows=db.execute("SELECT run_id,pinned_key,digest,payload FROM reports ORDER BY seq DESC LIMIT ?",(LIMIT+1,)).fetchall()
        if len(rows)>LIMIT:raise ValueError("VAULT_CAPACITY")
        history=[]
        for row in rows:
            obj=self.decode(row)
            r=obj["report"]
            history.append({"run_id":r["run_id"],"suite":r["suite"],"status":r["status"],
                "level":r["level"],"started_at":r["started_at"],"elapsed_ms":r["elapsed_ms"],
                "source":r["source"],"sha256":obj["sha256"],
                "signer_public_key":obj["signer_public_key"],
                "verification_scope":"LOCAL_ARCHIVE_KEY_ONLY"})
        return {"reports":history,"independent_witness":False,"deletion_detection":False,
                "rollback_detection":False,"production_approved":False}
