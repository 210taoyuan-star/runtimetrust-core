"""SUBSTRATE-01: scoped, signed environment claims, not attestation of truth."""
from dataclasses import dataclass
import json
import secrets
from .ir import canonical,sha256,digest,token
from .causal_resource import sign,checked
from .versioned_resource import integer
from .control_evidence import unique_pairs

DOMAIN=b"RRCA-SUBSTRATE-CLAIM-V1\x00"
CAPABILITIES=frozenset(("process_isolation","memory_protection","filesystem_control",
    "network_mediation","resource_quota","key_isolation","runtime_integrity",
    "lifecycle_control","hardware_attestation","independent_verification"))
KINDS=frozenset(("kernel_observation","behavior_test","hardware_attestation","independent_review"))

@dataclass(frozen=True)
class EnvironmentBinding:
    environment: str
    workload: str
    configuration: str
    policy: str
    action: str
    threat_model: str
    def __post_init__(self):
        token(self.environment)
        for v in (self.workload,self.configuration,self.policy,self.action,self.threat_model):digest(v)
    def record(self):
        return dict(environment=self.environment,workload=self.workload,
            configuration=self.configuration,policy=self.policy,action=self.action,threat_model=self.threat_model)

def challenge():
    return secrets.token_hex(32)

def _evidence(rows):
    if type(rows) is not list or not 1<=len(rows)<=40:raise ValueError("EVIDENCE_ROWS")
    seen=set()
    for row in rows:
        if type(row) is not dict or set(row)!={"capability","kind","digest"}:raise ValueError("EVIDENCE_SCHEMA")
        c=row["capability"];k=row["kind"]
        if c not in CAPABILITIES or k not in KINDS or (c,k) in seen:raise ValueError("EVIDENCE_KIND")
        digest(row["digest"]);seen.add((c,k))
    return seen

def issue_claim(key,*,binding,nonce,evidence,now,ttl=30):
    if type(binding) is not EnvironmentBinding:raise ValueError("BINDING_REQUIRED")
    digest(nonce);integer(now,0,2**53-301);integer(ttl,1,300)
    _evidence(evidence)
    body=dict(schema="rrca.substrate-claim.v1",binding=binding.record(),challenge=nonce,
        evidence=evidence,issued_at=now,expires_at=now+ttl)
    return sign(key,DOMAIN,json.loads(canonical(body)))

def verify_claim(envelope,*,verifier_public,expected_binding,expected_challenge,requirements,now):
    """Check signed claim and pinned context only. Requirements are trusted
    policy pairs (capability, evidence kind). No actual evidence truth check.
    No replay cache, execution authorization, or freshness beyond local clock.
    """
    denied={"status":"REJECTED","claim_authenticated":False,"requirements_claimed":False,
        "environment_safety_verified":False,"execution_authorized":False}
    try:
        if type(expected_binding) is not EnvironmentBinding:raise ValueError("BINDING_REQUIRED")
        digest(expected_challenge);integer(now,0,2**53-1)
        if type(requirements) is not frozenset or not requirements:raise ValueError("REQUIREMENTS_REQUIRED")
        for c,k in requirements:
            if c not in CAPABILITIES or k not in KINDS:raise ValueError("REQUIREMENT_INVALID")
        # Detach untrusted input before verification.
        raw=canonical(envelope)
        if len(raw)>32768:raise ValueError("CLAIM_SIZE")
        envelope=json.loads(raw,object_pairs_hook=unique_pairs)
        body=checked(envelope,DOMAIN,verifier_public)
        if set(body)!={"schema","binding","challenge","evidence","issued_at","expires_at"} or body["schema"]!="rrca.substrate-claim.v1":raise ValueError("CLAIM_SCHEMA")
        if body["binding"]!=expected_binding.record() or body["challenge"]!=expected_challenge:raise ValueError("CONTEXT_MISMATCH")
        i=integer(body["issued_at"],0,2**53-1);e=integer(body["expires_at"],0,2**53-1)
        if not i<=now<e or not 1<=e-i<=300:raise ValueError("CLAIM_TIME")
        present=_evidence(body["evidence"])
        missing=sorted(requirements-present)
        return {"status":"CLAIM_MATCHED" if not missing else "HOLD",
            "claim_authenticated":True,"requirements_claimed":not missing,
            "missing":[list(v) for v in missing],"claim_digest":sha256(envelope),
            "environment_safety_verified":False,"execution_authorized":False}
    except Exception:return denied
