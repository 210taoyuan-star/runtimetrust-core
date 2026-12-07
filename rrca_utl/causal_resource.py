"""PROOF-03 separate v2 synthetic resource protocol. Trusted host lab only."""
import secrets
import re
import json
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .ir import canonical,sha256,digest,token,TrustIR
from .versioned_resource import VersionedResource,integer,intent
from .control_evidence import public_hex,unique_pairs
from .authorized_resource import LabPolicy,ACTION,SCOPE
from .identity import PinnedAccessTokenAdapter
from .kernel import evaluate

PD=b"RRCA-CAUSAL-PERMIT-V2\x00"
RD=b"RRCA-CAUSAL-RECEIPT-V2\x00"
def sign(key,domain,body):
    return {"body":body,"signature":key.sign(domain+canonical(body)).hex()}
def checked(obj,domain,pub):
    if type(obj) is not dict or set(obj)!={"body","signature"} or type(obj["body"]) is not dict or type(obj["signature"]) is not str or not re.fullmatch("[0-9a-f]{128}",obj["signature"]):
        raise ValueError("BAD_ENVELOPE")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(digest(pub))).verify(bytes.fromhex(obj["signature"]),domain+canonical(obj["body"]))
    return obj["body"]

def decision_record(identity,policy,resource,instance,before,units):
    actor=token(identity["subject"]);integer(units,1)
    ir=TrustIR(actor,ACTION,resource,intent(actor,resource,units),sha256(policy.record()),("TW",),"zh-TW")
    authority="ALLOW" if SCOPE in identity["scopes"] and policy.allows(actor,resource,units) else "DENY"
    harm="ALLOW" if units<=before["balance"] and units<=policy.max_units else "BLOCK"
    decision=evaluate(ir,safety="ALLOW",harm=harm,authority=authority,model="ALLOW",uncertainty="ALLOW")
    return {"identity_digest":sha256(identity),"ir":ir.record(),"instance":instance,"before":before,"decision":decision}

def verify_chain(chain,*,issuer_public,receipt_public,expected_instance,expected_policy):
    """Verify signatures, exact binding and arithmetic, not external truth or freshness."""
    try:
        if issuer_public==receipt_public:return False
        if type(chain) is not dict or set(chain)!={"identity","decision","permit","receipt"}:return False
        p=checked(chain["permit"],PD,issuer_public);r=checked(chain["receipt"],RD,receipt_public)
        d=chain["decision"];i=chain["identity"]
        if set(p)!={"schema","actor","resource","instance","policy","version","units","nonce","issued_at","expires_at","intent_digest","decision_digest"}:return False
        if set(r)!={"schema","permit_digest","decision_digest","before","after","executed_at","status"}:return False
        if p["schema"]!="rrca.causal-permit.lab.v2" or r["schema"]!="rrca.causal-receipt.lab.v2" or r["status"]!="APPLIED":return False
        if p["instance"]!=digest(expected_instance) or p["policy"]!=digest(expected_policy):return False
        if p["actor"]!=i["subject"] or SCOPE not in i["scopes"] or d["identity_digest"]!=sha256(i) or d["instance"]!=p["instance"]:return False
        if p["decision_digest"]!=sha256(d) or r["decision_digest"]!=sha256(d) or r["permit_digest"]!=sha256(chain["permit"]):return False
        if d["decision"]["route"]!="ALLOW" or d["decision"]["execution_authorized"] is not False:return False
        ir=TrustIR(p["actor"],ACTION,p["resource"],intent(p["actor"],p["resource"],p["units"]),p["policy"],("TW",),"zh-TW")
        if d["ir"]!=ir.record() or p["intent_digest"]!=ir.action_digest:return False
        if not re.fullmatch("[0-9a-f]{32}",p["nonce"]):return False
        for x in (i["issued_at"],i["expires_at"],p["issued_at"],p["expires_at"],r["executed_at"]):integer(x,0,2**53-1)
        if not i["issued_at"]<=p["issued_at"]<=r["executed_at"]<p["expires_at"]<=i["expires_at"] or not 1<=p["expires_at"]-p["issued_at"]<=30:return False
        before=r["before"];after=r["after"];n=integer(p["units"],1)
        if before!=d["before"] or before["version"]!=integer(p["version"]):return False
        for state in (before,after):
            if set(state)!={"initial","balance","version","consumed"}:return False
            initial=integer(state["initial"],1)
            integer(state["balance"],0,initial);integer(state["version"],0,initial);integer(state["consumed"],0,initial)
            if state["balance"]+state["consumed"]!=initial:return False
        return after=={"initial":before["initial"],"balance":before["balance"]-n,"version":before["version"]+1,"consumed":before["consumed"]+n}
    except (ValueError,TypeError,KeyError,AttributeError,InvalidSignature,RecursionError):
        return False

class CausalResource(VersionedResource):
    """Separate database; v1 execution forbidden. Resource signs inside transaction."""
    def __init__(self,path,*,receipt_key,**kwargs):
        if not isinstance(receipt_key,Ed25519PrivateKey):raise ValueError("RECEIPT_KEY_REQUIRED")
        self._receipt_key=receipt_key;self.receipt_public=public_hex(receipt_key.public_key())
        if self.receipt_public==kwargs["issuer_public"]:raise ValueError("DISTINCT_KEYS_REQUIRED")
        super().__init__(path,**kwargs)
    def execute(self,*args,**kwargs):
        return {"status":"REJECTED","reason":"LEGACY_PROTOCOL_DISABLED"}
    def apply(self,*,permit,identity,decision):
        try:
            # Copy to detach from caller mutation.
            data=json.loads(canonical({"permit":permit,"identity":identity,"decision":decision}),object_pairs_hook=unique_pairs)
            p=checked(data["permit"],PD,self.pub)
            with closing(self.connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                before=self._state(db)
                n=integer(p["units"],1)
                if p["resource"]!=self.resource or p["policy"]!=self.policy or p["instance"]!=self.instance or p["version"]!=before["version"] or n>before["balance"]:
                    return {"status":"REJECTED","reason":"STATE_OR_SCOPE_DENIED"}
                if db.execute("SELECT 1 FROM journal WHERE nonce=?",(p["nonce"],)).fetchone():return {"status":"REJECTED","reason":"REPLAY"}
                now=integer(self.clock(),0,2**53-1)
                after={"initial":before["initial"],"balance":before["balance"]-n,"version":before["version"]+1,"consumed":before["consumed"]+n}
                data["receipt"]=sign(self._receipt_key,RD,{"schema":"rrca.causal-receipt.lab.v2","permit_digest":sha256(data["permit"]),"decision_digest":sha256(data["decision"]),"before":before,"after":after,"executed_at":now,"status":"APPLIED"})
                if not verify_chain(data,issuer_public=self.pub,receipt_public=self.receipt_public,expected_instance=self.instance,expected_policy=self.policy):
                    return {"status":"REJECTED","reason":"CHAIN_INVALID"}
                db.execute("UPDATE state SET balance=?,version=? WHERE id=1",(after["balance"],after["version"]))
                db.execute("INSERT INTO journal VALUES(?,?,?,?,?,?)",(p["nonce"],sha256(data["permit"]),n,before["version"],after["version"],canonical(data).decode("ascii")))
                if self._state(db)!=after:raise ValueError("POST_STATE_MISMATCH")
                db.commit()
                return {"status":"APPLIED","chain":data}
        except (ValueError,TypeError,KeyError,InvalidSignature,RecursionError):
            return {"status":"UNKNOWN","reason":"VALIDATION_OR_STATE_FAILURE"}
        except Exception:
            return {"status":"UNKNOWN","reason":"STORAGE_FAILURE"}

class CausalRuntime:
    def __init__(self,*,adapter,policy,resource,issuer):
        if type(adapter) is not PinnedAccessTokenAdapter or type(policy) is not LabPolicy or not isinstance(resource,CausalResource) or not isinstance(issuer,Ed25519PrivateKey):raise ValueError("CONFIG")
        if resource.pub!=public_hex(issuer.public_key()) or resource.policy!=sha256(policy.record()):raise ValueError("CONFIG_PIN")
        self.adapter=adapter;self.policy=policy;self.resource=resource;self.issuer=issuer
    def execute(self,credential,*,units):
        try:
            integer(units,1);r=self.resource
            now=integer(r.clock(),0,2**53-31)
            i=self.adapter.verify(credential,now=now).record()
            before=r.snapshot()
            d=decision_record(i,self.policy,r.resource,r.instance,before,units)
            if d["decision"]["route"]!="ALLOW":return {"status":"REJECTED","reason":"DECISION_DENIED"}
            now=integer(r.clock(),0,2**53-31)
            if self.adapter.verify(credential,now=now).record()!=i:return {"status":"REJECTED","reason":"IDENTITY_CHANGED"}
            p=sign(self.issuer,PD,{"schema":"rrca.causal-permit.lab.v2","actor":i["subject"],"resource":r.resource,"instance":r.instance,"policy":r.policy,"version":before["version"],"units":units,"nonce":secrets.token_hex(16),"issued_at":now,"expires_at":min(now+30,i["expires_at"]),"intent_digest":d["ir"]["action_digest"],"decision_digest":sha256(d)})
            return r.apply(permit=p,identity=i,decision=d)
        except Exception:
            return {"status":"UNKNOWN","reason":"INPUT_OR_HOST_FAILURE"}
