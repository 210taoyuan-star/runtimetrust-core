"""PROOF-02: trusted-host orchestration of identity, policy, decision and resource.
Fixed synthetic action only. No public API, live IAM or production authorization.
"""
from dataclasses import dataclass
from .identity import PinnedAccessTokenAdapter,IdentityError
from .ir import TrustIR,sha256,token
from .kernel import evaluate
from .versioned_resource import VersionedResource,issue,intent,integer
from .control_evidence import public_hex
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ACTION="consume_synthetic_units"
SCOPE="synthetic.consume"

@dataclass(frozen=True)
class LabPolicy:
    # Explicit subject/resource/maximum units allowlist, immutable tuple.
    grants:tuple
    max_units:int
    def __post_init__(self):
        integer(self.max_units,1)
        if type(self.grants) is not tuple or not self.grants:raise ValueError("POLICY_INVALID")
        seen=set()
        for g in self.grants:
            if type(g) is not tuple or len(g)!=3:raise ValueError("POLICY_INVALID")
            actor,resource,limit=g
            token(actor);token(resource);integer(limit,1,self.max_units)
            if (actor,resource) in seen:raise ValueError("DUPLICATE_GRANT")
            seen.add((actor,resource))
    def record(self):
        return {"schema":"rrca.synthetic-authority-policy.v1","action":ACTION,"scope":SCOPE,
                "grants":[list(g) for g in sorted(self.grants)],"max_units":self.max_units}
    def allows(self,actor,resource,units):
        return any(a==actor and r==resource and units<=n for a,r,n in self.grants)

class AuthorizedResource:
    def __init__(self,*,adapter,policy,resource,issuer):
        if type(adapter) is not PinnedAccessTokenAdapter or type(policy) is not LabPolicy or type(resource) is not VersionedResource or not isinstance(issuer,Ed25519PrivateKey):
            raise ValueError("TRUSTED_CONFIG_REQUIRED")
        if resource.policy!=sha256(policy.record()) or resource.pub!=public_hex(issuer.public_key()):
            raise ValueError("CONFIG_MISMATCH")
        self._adapter=adapter;self._policy=policy;self._resource=resource;self._issuer=issuer
    def execute(self,credential,*,units):
        # No caller-selected assessments, actor, policy, resource, version or clock.
        result={"status":"REJECTED","reason":"INVALID_REQUEST","decision":None,"permit_digest":None,
                "identity_digest":None,"receipt":None,"production_approved":False}
        try:
            integer(units,1)
            now=integer(self._resource.clock(),0,2**53-61)
            identity=self._adapter.verify(credential,now=now)
            actor=token(identity.subject)
            result["identity_digest"]=sha256(identity.record())
            if SCOPE not in identity.scopes or not self._policy.allows(actor,self._resource.resource,units):
                result["reason"]="AUTHORITY_DENIED";return result
            before=self._resource.snapshot()
            ir=TrustIR(actor,ACTION,self._resource.resource,intent(actor,self._resource.resource,units),
                       self._resource.policy,("TW",),"zh-TW")
            # Deterministic lab policy, no general-purpose safety assessment claim.
            harm="ALLOW" if units<=before["balance"] and units<=self._policy.max_units else "BLOCK"
            decision=evaluate(ir,safety="ALLOW",harm=harm,authority="ALLOW",model="ALLOW",uncertainty="ALLOW")
            result["decision"]=decision
            result["decision_digest"]=sha256({"ir":ir.record(),"decision":decision,"identity_digest":result["identity_digest"],"version":before["version"]})
            if decision["route"]!="ALLOW":
                result["reason"]="DECISION_DENIED";return result
            now2=integer(self._resource.clock(),0,2**53-61)
            identity2=self._adapter.verify(credential,now=now2)
            if identity2!=identity:raise IdentityError("IDENTITY_CHANGED")
            ttl=min(30,identity.expires_at-now2)
            permit=issue(self._issuer,actor=actor,resource=self._resource.resource,instance=self._resource.instance,
                         policy=self._resource.policy,version=before["version"],units=units,now=now2,ttl=ttl)
            result["permit_digest"]=sha256(permit)
            receipt=self._resource.execute(permit,actor=actor)
            result.update(status=receipt["status"],reason=receipt.get("reason","SYNTHETIC_APPLIED"),receipt=receipt)
            return result
        except (IdentityError,ValueError,TypeError):
            result["reason"]="IDENTITY_OR_INPUT_DENIED";return result
        except Exception:
            result.update(status="UNKNOWN",reason="HOST_OR_STORAGE_FAILURE");return result
