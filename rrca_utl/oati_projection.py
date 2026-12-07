"""Untrusted OATI core projection, not a verifier or authorization adapter.
Pinned schema study: d8499baba24cd5aaa05aa07dc0113a7023e85972.
No external code imported. Only REVIEW/BLOCK, never execution authority.
"""
import hashlib
import json
import re
from datetime import datetime, timezone
from .ir import TrustIR, sha256

MANDATE_REQUIRED=set("oati_version id issuer subject purpose actions not_before expires_at status".split())
TX_REQUIRED=set("oati_version id agent_id organisation_id mandate_id action resource issued_at nonce".split())
PASSPORT_REQUIRED=set("oati_version id organisation_id issuer status issued_at expires_at verification_methods".split())
MANDATE_OPTIONAL=set("resources proof".split())
TX_OPTIONAL=set("purpose request_digest proof".split())
PASSPORT_OPTIONAL={"proof"}

def require(ok, code):
    if not ok:
        raise ValueError(code)

def instant(value):
    require(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",value) is not None,"TIME_FORMAT")
    return datetime.fromisoformat(value.replace("Z","+00:00"))

def identifier(value,prefix):
    require(type(value) is str and re.fullmatch(re.escape(prefix)+r"[A-Za-z0-9._:-]+",value) is not None,"IDENTIFIER_INVALID")

def fields(obj,required,optional):
    require(type(obj) is dict and required<=obj.keys(),"REQUIRED_FIELDS_MISSING")
    require(set(obj)<=required|optional,"UNSUPPORTED_FIELDS")
    require(obj["oati_version"]=="1.0","VERSION_UNSUPPORTED")

def strings(value):
    require(type(value) is list and bool(value) and all(type(v) is str and v for v in value),"SCOPE_INVALID")
    require(len(set(value))==len(value),"SCOPE_INVALID")

def project(passport,mandate,transaction,*,ir,now,request_bytes):
    """Inputs are untrusted decoded objects; caller must not treat REVIEW as approval.
    Narrow root-mandate profile only. Unsupported constraints block; original
    wire bytes/signatures, replay, revocation and consumption not verified.
    """
    result={"route":"BLOCK","execution_authorized":False,"identity_verified":False,
            "mandate_verified":False,"transaction_verified":False,"replay_verified":False,
            "business_authority_verified":False,"projection":None}
    try:
        require(type(ir) is TrustIR and type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None,"HOST_CONTEXT_INVALID")
        require(type(request_bytes) is bytes,"REQUEST_BYTES_REQUIRED")
        fields(passport,PASSPORT_REQUIRED,PASSPORT_OPTIONAL)
        fields(mandate,MANDATE_REQUIRED,MANDATE_OPTIONAL)
        fields(transaction,TX_REQUIRED,TX_OPTIONAL)
        for value,prefix in ((passport["id"],"oati:agent:"),(passport["organisation_id"],"oati:org:"),(mandate["id"],"oati:mandate:"),(transaction["id"],"oati:tx:")):
            identifier(value,prefix)
        require(passport["status"]==mandate["status"]=="active","STATUS_NOT_ACTIVE")
        require(passport["id"]==mandate["subject"]==transaction["agent_id"]==ir.actor,"ACTOR_MISMATCH")
        require(passport["organisation_id"]==transaction["organisation_id"],"ORG_MISMATCH")
        require(mandate["id"]==transaction["mandate_id"],"MANDATE_MISMATCH")
        require(all(type(x) is str and x for x in (passport["issuer"],mandate["issuer"],mandate["purpose"])),"CLAIM_INVALID")
        require(type(passport["verification_methods"]) is list and bool(passport["verification_methods"]),"METHODS_MISSING")
        pstart,pend=instant(passport["issued_at"]),instant(passport["expires_at"])
        mstart,mend=instant(mandate["not_before"]),instant(mandate["expires_at"])
        tx=instant(transaction["issued_at"])
        require(pstart<=tx<=now<pend and mstart<=tx<=now<mend,"TIME_INVALID")
        strings(mandate["actions"])
        strings(mandate.get("resources"))
        require(transaction["action"]==ir.action and ir.action in mandate["actions"],"ACTION_DENIED")
        require(transaction["resource"]==ir.resource and ir.resource in mandate["resources"],"RESOURCE_DENIED")
        require(transaction.get("purpose")==mandate["purpose"],"PURPOSE_MISMATCH")
        require(type(transaction["nonce"]) is str and len(transaction["nonce"])>=16,"NONCE_INVALID")
        # RRCA-specific lab digest convention, not a claim about OATI canonicalization.
        actual=hashlib.sha256(request_bytes).hexdigest()
        require(transaction.get("request_digest")==actual==ir.action_digest,"DIGEST_MISMATCH")
        result["projection"]={"actor":ir.actor,"organisation":passport["organisation_id"],
          "passport_issuer":passport["issuer"],"mandate_issuer":mandate["issuer"],
          "mandate_id":mandate["id"],"transaction_id":transaction["id"],
          "purpose":mandate["purpose"],"action":ir.action,"resource":ir.resource,
          "action_digest":actual,"policy_digest":ir.policy_digest,
          "jurisdictions":list(ir.jurisdictions),"locale":ir.locale,
          "decoded_object_digest":sha256({"passport":passport,"mandate":mandate,"transaction":transaction})}
        result["route"]="REVIEW"
        result["reason"]="UNVERIFIED_EXTERNAL_AUTHORITY"
    except (ValueError,TypeError,KeyError,OverflowError,RecursionError) as exc:
        result["reason"]="PROJECTION_REJECTED"
        result["projection"]=None
    return result
