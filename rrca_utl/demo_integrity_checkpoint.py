"""Independent pinned Ed25519 checkpoint for a synthetic SQLite store.
Detects changed logical state against an externally retained expected checkpoint.
No live enforcement, key custody, freshness service, or rollback protection if
the verifier accepts a stale checkpoint. Never sign an untrusted store blindly.
"""
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .ir import canonical,sha256
from .demo_finance import POLICY_SHA

def state(path):
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("BEGIN")
        if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)] or db.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("DATABASE_INTEGRITY_INVALID")
        meta=db.execute("SELECT id,schema_version,policy_digest,stopped FROM meta ORDER BY id").fetchall()
        if len(meta)!=1 or meta[0][:3]!=(1,1,POLICY_SHA):
            raise ValueError("META_INVALID")
        schema=db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name").fetchall()
        requests=db.execute("SELECT request_id,fingerprint,result FROM requests ORDER BY request_id").fetchall()
        entries=db.execute("SELECT seq,request_id,payload FROM entries ORDER BY seq").fetchall()
        return {"meta":meta,"schema":schema,"requests":requests,"entries":entries}

def seal(path, *, private_key, store_id, sequence):
    if not isinstance(private_key,Ed25519PrivateKey) or type(store_id) is not str or not store_id or type(sequence) is not int or sequence<1:
        raise ValueError("CHECKPOINT_CONFIG_INVALID")
    body={"schema":"rrca.sqlite-checkpoint.lab.v0.1","store_id":store_id,
          "sequence":sequence,"state_digest":sha256(state(path)),"policy_digest":POLICY_SHA}
    return {"body":body,"signature":private_key.sign(canonical(body)).hex()}

def verify(path, checkpoint, *, public_key, expected_store_id, expected_sequence, expected_checkpoint_digest):
    result={"checkpoint_signature_valid":False,"state_matches":False,"expected_checkpoint_matches":False,
            "verified":False,"live_enforcement":False,"production_approved":False}
    try:
        if not isinstance(public_key,Ed25519PublicKey) or type(expected_sequence) is not int or expected_sequence<1:
            return result
        body=checkpoint["body"]
        if set(checkpoint)!={"body","signature"} or set(body)!={"schema","store_id","sequence","state_digest","policy_digest"}:
            return result
        if body["schema"]!="rrca.sqlite-checkpoint.lab.v0.1" or body["policy_digest"]!=POLICY_SHA:
            return result
        public_key.verify(bytes.fromhex(checkpoint["signature"]),canonical(body))
        result["checkpoint_signature_valid"]=True
        result["expected_checkpoint_matches"]=(body["store_id"]==expected_store_id and type(body["sequence"]) is int
           and body["sequence"]==expected_sequence and sha256(checkpoint)==expected_checkpoint_digest)
        result["state_matches"]=(sha256(state(path))==body["state_digest"])
        result["verified"]=result["expected_checkpoint_matches"] and result["state_matches"]
    except (InvalidSignature,ValueError,TypeError,KeyError,OSError,sqlite3.Error,OverflowError,AttributeError):
        pass
    return result
