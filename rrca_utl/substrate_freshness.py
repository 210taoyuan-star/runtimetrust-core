"""Trusted-host SQLite challenge lifecycle; authenticated claims only.
No external freshness, actual evidence verification or execution authorization.
"""
import json
from pathlib import Path
from .ir import canonical,sha256,digest,token
from .substrate import EnvironmentBinding,challenge,verify_claim,CAPABILITIES,KINDS
from .versioned_resource import integer
from .sqlite_lifecycle import managed_db

class ChallengeStore:
    def __init__(self,path,*,create=False):
        self.path=Path(path).absolute()
        if create:
            with self.path.open("xb"):pass
            with self._db() as db:
                db.execute("CREATE TABLE environments (id TEXT PRIMARY KEY, generation INTEGER NOT NULL, revoked INTEGER NOT NULL CHECK(revoked IN (0,1)))")
                db.execute("CREATE TABLE challenges (nonce TEXT PRIMARY KEY, environment TEXT NOT NULL, generation INTEGER NOT NULL, context TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL, consumed TEXT)")
        else:
            with self._db() as db:
                db.execute("SELECT generation,revoked FROM environments LIMIT 0")
                db.execute("SELECT nonce,consumed FROM challenges LIMIT 0")
    def _db(self):
        return managed_db(self.path.as_uri()+"?mode=rw",uri=True,timeout=5)
    def activate(self,environment):
        token(environment)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO environments VALUES (?,0,0)",(environment,))
    def revoke(self,environment):
        token(environment)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("UPDATE environments SET generation=generation+1,revoked=1 WHERE id=?",(environment,)).rowcount!=1:raise ValueError("UNKNOWN_ENVIRONMENT")
    def reopen_for_revalidation(self,environment):
        """Trusted operator only; does not establish safety."""
        token(environment)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("UPDATE environments SET generation=generation+1,revoked=0 WHERE id=? AND revoked=1",(environment,)).rowcount!=1:raise ValueError("NOT_REVOKED")
    @staticmethod
    def _context(binding,verifier_public,requirements):
        if type(binding) is not EnvironmentBinding:raise ValueError("BINDING_REQUIRED")
        digest(verifier_public)
        if type(requirements) is not frozenset or not requirements:raise ValueError("REQUIREMENTS_REQUIRED")
        for c,k in requirements:
            if c not in CAPABILITIES or k not in KINDS:raise ValueError("REQUIREMENT_INVALID")
        return sha256({"binding":binding.record(),"verifier":verifier_public,"requirements":sorted(requirements)})
    def issue(self,*,binding,verifier_public,requirements,now,ttl=30):
        integer(now,0,2**53-301);integer(ttl,1,300)
        context=self._context(binding,verifier_public,requirements)
        nonce=challenge()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            state=db.execute("SELECT generation,revoked FROM environments WHERE id=?",(binding.environment,)).fetchone()
            if state is None or state[1]!=0:raise ValueError("ENVIRONMENT_UNAVAILABLE")
            db.execute("INSERT INTO challenges VALUES (?,?,?,?,?,?,NULL)",(nonce,binding.environment,state[0],context,now,now+ttl))
        return nonce
    def consume(self,envelope,*,binding,verifier_public,requirements,nonce,now):
        denied={"status":"REJECTED","execution_authorized":False,"environment_safety_verified":False}
        try:
            digest(nonce);integer(now,0,2**53-1)
            context=self._context(binding,verifier_public,requirements)
            # Freeze before validation and use the same signed bytes throughout.
            envelope=json.loads(canonical(envelope))
            with self._db() as db:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute("SELECT environment,generation,context,issued,expires,consumed FROM challenges WHERE nonce=?",(nonce,)).fetchone()
                state=db.execute("SELECT generation,revoked FROM environments WHERE id=?",(binding.environment,)).fetchone()
                if row is None or state is None or state[1]!=0 or row[:3]!=(binding.environment,state[0],context) or row[5] is not None or not row[3]<=now<row[4]:return denied
                result=verify_claim(envelope,verifier_public=verifier_public,expected_binding=binding,expected_challenge=nonce,requirements=requirements,now=now)
                if result["status"]!="CLAIM_MATCHED":return result
                body=envelope["body"]
                if not row[3]<=body["issued_at"]<body["expires_at"]<=row[4]:return denied
                if db.execute("UPDATE challenges SET consumed=? WHERE nonce=? AND consumed IS NULL",(result["claim_digest"],nonce)).rowcount!=1:raise ValueError("CHALLENGE_RACE")
                return dict(result,challenge_consumed=True,generation=state[0])
        except Exception:
            return dict(denied,status="UNKNOWN")
