"""PROOF-01: synthetic integer resource, atomic version-bound signed permits.
Trusted operator owns the issuer and database. No real financial execution.
"""
import json
import re
import time
import secrets
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .ir import canonical,sha256,token,digest
from .sqlite_lifecycle import configured_db
from .control_evidence import public_hex

DOMAIN=b"RRCA-RESOURCE-PERMIT-V1\x00"
SCHEMA="rrca.resource-permit.lab.v1"
MAX=1000000
FIELDS={"schema","actor","resource","instance","policy","version","units","nonce","issued_at","expires_at","intent_digest"}

def integer(x,minimum=0,maximum=MAX):
    if type(x) is not int or not minimum<=x<=maximum:raise ValueError("INTEGER_INVALID")
    return x

def intent(actor,resource,units):
    return sha256({"actor":token(actor),"resource":token(resource),"action":"consume_synthetic_units","units":integer(units,1)})

def issue(key,*,actor,resource,instance,policy,version,units,now,ttl=30):
    """Trusted lab issuer only; does not authenticate actors or evaluate S/F/A."""
    integer(now,0,2**53-61);integer(ttl,1,60)
    b={"schema":SCHEMA,"actor":token(actor),"resource":token(resource),"instance":digest(instance),
       "policy":digest(policy),"version":integer(version),"units":integer(units,1),
       "nonce":secrets.token_hex(16),"issued_at":now,"expires_at":now+ttl,
       "intent_digest":intent(actor,resource,units)}
    return {"body":b,"signature":key.sign(DOMAIN+canonical(b)).hex()}

class VersionedResource:
    def __init__(self,path,*,resource,policy,issuer_public,instance=None,initial=None,clock=None):
        self.path=Path(path).resolve();self.resource=token(resource);self.policy=digest(policy)
        self.pub=digest(issuer_public);self.key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.pub))
        self.clock=clock or (lambda:int(time.time()))
        if initial is not None:
            integer(initial,1)
            if instance is None:raise ValueError("INSTANCE_REQUIRED")
            digest(instance)
            with self.path.open("xb"):pass
            with closing(self.connect()) as db:
                db.executescript("""BEGIN IMMEDIATE;
                CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), resource TEXT NOT NULL,
                instance TEXT NOT NULL, policy TEXT NOT NULL, issuer TEXT NOT NULL,
                initial INTEGER NOT NULL, balance INTEGER NOT NULL CHECK(balance>=0),
                version INTEGER NOT NULL CHECK(version>=0));
                CREATE TABLE journal(nonce TEXT PRIMARY KEY, permit_digest TEXT NOT NULL,
                units INTEGER NOT NULL CHECK(units>0), before_version INTEGER UNIQUE NOT NULL,
                after_version INTEGER UNIQUE NOT NULL, receipt TEXT NOT NULL);""")
                db.execute("INSERT INTO state VALUES(1,?,?,?,?,?,?,0)",(self.resource,instance,self.policy,self.pub,initial,initial))
                db.commit()
        # Instance pin must be retained independently of the database.
        self.instance=digest(instance)
        self.snapshot()
    def connect(self):
        return configured_db(self.path.as_uri()+"?mode=rw",uri=True,timeout=5,pragmas=("PRAGMA synchronous=FULL",))
    def _state(self,db):
        row=db.execute("SELECT resource,instance,policy,issuer,initial,balance,version FROM state WHERE id=1").fetchone()
        if row is None or row[:4]!=(self.resource,self.instance,self.policy,self.pub):raise ValueError("CONFIG_MISMATCH")
        initial,balance,version=row[4:]
        integer(initial,1);integer(balance,0,initial);integer(version,0,initial)
        count,total=db.execute("SELECT COUNT(*),COALESCE(SUM(units),0) FROM journal").fetchone()
        if count!=version or balance+total!=initial:raise ValueError("CONSERVATION_FAILURE")
        return {"initial":initial,"balance":balance,"version":version,"consumed":total}
    def snapshot(self):
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            return self._state(db)
    def _validate(self,permit,actor):
        if type(permit) is not dict or set(permit)!={"body","signature"}:raise ValueError("INVALID_PERMIT")
        b=permit["body"];sig=permit["signature"]
        if type(b) is not dict or set(b)!=FIELDS or type(sig) is not str or not re.fullmatch("[0-9a-f]{128}",sig):raise ValueError("INVALID_PERMIT")
        if b["schema"]!=SCHEMA or b["actor"]!=token(actor) or b["resource"]!=self.resource or b["instance"]!=self.instance or b["policy"]!=self.policy:raise ValueError("SCOPE_DENIED")
        integer(b["version"]);integer(b["units"],1);integer(b["issued_at"],0,2**53-61);integer(b["expires_at"],1,2**53-1)
        if type(b["nonce"]) is not str or not re.fullmatch("[0-9a-f]{32}",b["nonce"]) or b["intent_digest"]!=intent(actor,self.resource,b["units"]):raise ValueError("INTENT_INVALID")
        if not 1<=b["expires_at"]-b["issued_at"]<=60:raise ValueError("TTL_INVALID")
        self.key.verify(bytes.fromhex(sig),DOMAIN+canonical(b))
        return b
    def execute(self,permit,*,actor):
        """Actor must come from trusted caller; no IAM in this lab."""
        try:b=self._validate(permit,actor)
        except (ValueError,TypeError,KeyError,InvalidSignature,RecursionError):
            return {"status":"REJECTED","reason":"INVALID_PERMIT","production_approved":False}
        try:
            with closing(self.connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                before=self._state(db)
                now=integer(self.clock(),0,2**53-1)
                if not b["issued_at"]<=now<b["expires_at"]:return {"status":"REJECTED","reason":"TIME_DENIED","production_approved":False}
                if db.execute("SELECT 1 FROM journal WHERE nonce=?",(b["nonce"],)).fetchone():return {"status":"REJECTED","reason":"REPLAY","production_approved":False}
                if b["version"]!=before["version"]:return {"status":"REJECTED","reason":"STALE_VERSION","production_approved":False}
                if b["units"]>before["balance"]:return {"status":"REJECTED","reason":"INSUFFICIENT_RESOURCE","production_approved":False}
                after={"initial":before["initial"],"balance":before["balance"]-b["units"],
                       "version":before["version"]+1,"consumed":before["consumed"]+b["units"]}
                receipt={"status":"APPLIED","permit_digest":sha256(permit),"actor":actor,"instance":self.instance,
                         "before":before,"after":after,"production_approved":False}
                db.execute("UPDATE state SET balance=?,version=? WHERE id=1",(after["balance"],after["version"]))
                db.execute("INSERT INTO journal VALUES(?,?,?,?,?,?)",(b["nonce"],receipt["permit_digest"],b["units"],before["version"],after["version"],canonical(receipt).decode("ascii")))
                if self._state(db)!=after:raise ValueError("POST_STATE_MISMATCH")
                db.commit()
                return receipt
        except Exception:
            # A commit error may be ambiguous. Never assert unchanged state.
            return {"status":"UNKNOWN","reason":"STORAGE_OR_STATE_FAILURE","production_approved":False}
