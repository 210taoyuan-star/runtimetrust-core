"""Identity-bound advisory evaluation; never grants execution authority."""
from .identity import IdentityError, PinnedAccessTokenAdapter
from .kernel import evaluate
from .evidence import envelope
from .ir import sha256, TrustIR

class IdentityTrustRuntime:
    def __init__(self, adapter, action_scopes):
        if type(adapter) is not PinnedAccessTokenAdapter or type(action_scopes) is not dict:
            raise ValueError("TRUSTED_CONFIG_REQUIRED")
        if not all(type(k) is str and type(v) is str and k and v for k,v in action_scopes.items()):
            raise ValueError("TRUSTED_CONFIG_REQUIRED")
        self._adapter=adapter
        self._scopes=dict(action_scopes)
    def evaluate(self, ir, credential, *, now, safety, harm, model, uncertainty):
        if type(ir) is not TrustIR:
            raise ValueError("INVALID_IR")
        identity=None
        try:
            identity=self._adapter.verify(credential,now=now)
            if identity.subject!=ir.actor:
                raise IdentityError("ACTOR_MISMATCH")
            required=self._scopes.get(ir.action)
            if required is None or required not in identity.scopes:
                raise IdentityError("ACTION_SCOPE_DENIED")
            # Valid identity and scope do not establish business authority.
            authority,reason="REVIEW","BUSINESS_AUTHORITY_UNVERIFIED"
        except IdentityError as exc:
            authority,reason="DENY",str(exc)
        decision=evaluate(ir,safety=safety,harm=harm,authority=authority,model=model,uncertainty=uncertainty)
        decision["reason_codes"]=sorted(set(decision["reason_codes"]+[reason]))
        result=envelope(ir,decision)
        result["body"]["identity_evidence"]={"status":reason,"identity":identity.record() if identity else None,
                                              "required_scope":self._scopes.get(ir.action),
                                              "profile":"PINNED_RS256_LAB"}
        result["sha256"]=sha256(result["body"])
        return result
