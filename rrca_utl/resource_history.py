"""SEC-DB-01: verify a complete causal journal against independent pins.
Read-only audit; does not prevent a database administrator writing bytes.
"""
import json
from contextlib import closing
from .causal_resource import verify_chain
from .control_evidence import unique_pairs
from .ir import sha256,digest,token
from .versioned_resource import integer
from .risk_budget import _audit_budget
from .sqlite_lifecycle import configured_db
from pathlib import Path

def audit_history(path,*,issuer_public,receipt_public,instance,policy,resource,initial,ceiling,unit_cost,expected_head=None):
    """Independent initial and optional latest head pins are caller-managed.
    No freshness claim without a separately retained latest head.
    """
    try:
        initial=integer(initial,1);ceiling=integer(ceiling,1);unit_cost=integer(unit_cost,1)
        for v in (issuer_public,receipt_public,instance,policy):digest(v)
        token(resource)
        if issuer_public==receipt_public:raise ValueError("KEYS_NOT_DISTINCT")
        state={"initial":initial,"balance":initial,"version":0,"consumed":0}
        head=sha256({"schema":"rrca.history-genesis.v1","issuer":issuer_public,"receipt":receipt_public,
                     "instance":instance,"policy":policy,"resource":resource,"initial":initial,
                     "ceiling":ceiling,"unit_cost":unit_cost})
        nonces=set()
        with closing(configured_db(Path(path).resolve().as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
            db.execute("BEGIN")
            for nonce,pd,units,bv,av,raw in db.execute("SELECT nonce,permit_digest,units,before_version,after_version,receipt FROM journal ORDER BY before_version"):
                if type(raw) is not str or len(raw)>100000:raise ValueError("RECEIPT_SIZE")
                chain=json.loads(raw,object_pairs_hook=unique_pairs)
                if not verify_chain(chain,issuer_public=issuer_public,receipt_public=receipt_public,expected_instance=instance,expected_policy=policy):
                    raise ValueError("INVALID_CHAIN")
                p=chain["permit"]["body"];r=chain["receipt"]["body"]
                if nonce in nonces or nonce!=p["nonce"] or pd!=sha256(chain["permit"]) or units!=p["units"] or p["resource"]!=resource:
                    raise ValueError("JOURNAL_BINDING")
                if bv!=state["version"] or av!=bv+1 or r["before"]!=state:raise ValueError("HISTORY_GAP")
                nonces.add(nonce)
                state=r["after"]
                head=sha256({"previous":head,"chain":sha256(chain),"state":state})
            rows=db.execute("SELECT resource,instance,policy,issuer,initial,balance,version FROM state").fetchall()
            if rows!=[(resource,instance,policy,issuer_public,initial,state["balance"],state["version"])]:
                raise ValueError("STATE_BINDING")
            risk=_audit_budget(db,state,ceiling,unit_cost)
            if expected_head is not None and digest(expected_head)!=head:raise ValueError("HEAD_MISMATCH")
        return {"status":"VERIFIED","head":head,"version":state["version"],"spent":risk["spent"],
                "external_freshness_verified":False,"expected_head_matched":expected_head is not None}
    except Exception:
        return {"status":"REJECTED","reason":"HISTORY_OR_PIN_INVALID","external_freshness_verified":False}
