"""Strict v0.1 action representation; canonical encoding is RRCA-specific."""
import hashlib
import json
import re
from dataclasses import dataclass

TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
def token(value):
    if type(value) is not str or not TOKEN.fullmatch(value):
        raise ValueError("INVALID_TOKEN")
    return value

def digest(value):
    if type(value) is not str or not DIGEST.fullmatch(value):
        raise ValueError("INVALID_DIGEST")
    return value

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def sha256(value):
    return hashlib.sha256(canonical(value)).hexdigest()

@dataclass(frozen=True)
class TrustIR:
    actor: str
    action: str
    resource: str
    action_digest: str
    policy_digest: str
    jurisdictions: tuple
    locale: str
    def __post_init__(self):
        for value in (self.actor, self.action, self.resource, self.locale):
            token(value)
        digest(self.action_digest)
        digest(self.policy_digest)
        if type(self.jurisdictions) is not tuple or not self.jurisdictions:
            raise ValueError("JURISDICTION_REQUIRED")
        for j in self.jurisdictions:
            if not re.fullmatch(r"[A-Z]{2}", token(j)):
                raise ValueError("INVALID_JURISDICTION")
        if tuple(sorted(set(self.jurisdictions))) != self.jurisdictions:
            raise ValueError("JURISDICTIONS_NOT_CANONICAL")
    def record(self):
        return {"schema":"rrca.trust-ir.v0.1","actor":self.actor,"action":self.action,
                "resource":self.resource,"action_digest":self.action_digest,
                "policy_digest":self.policy_digest,"jurisdictions":list(self.jurisdictions),
                "locale":self.locale}
