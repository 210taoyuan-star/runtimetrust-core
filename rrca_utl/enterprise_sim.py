"""Deterministic synthetic acceptance models. No physical power, real bank or OpenShell claims."""
from copy import deepcopy
from dataclasses import dataclass, field
from .ir import sha256

CLAIMS={"simulation_only":True,"physical_power_loss_verified":False,
        "live_database_tamper_prevention":False,"external_witness_integrated":False,
        "external_resource_anti_bypass":False,"openshell_integrated":False,
        "bank_production_approved":False}

@dataclass
class PowerModel:
    """Abstract durable/volatile storage model; not a SQLite VFS emulator."""
    durable: dict=field(default_factory=dict)
    pending: dict=field(default_factory=dict)
    def stage(self,key,value):
        self.pending[key]=deepcopy(value)
    def flush_atomic(self):
        self.durable.update(deepcopy(self.pending))
        self.pending.clear()
    def cut(self):
        self.pending.clear()
    def recover(self):
        return deepcopy(self.durable)

class WitnessModel:
    """Independent in-memory latest-head oracle, assumes authenticated writer."""
    def __init__(self):
        self._head=None
        self.available=True
    def append(self,sequence,digest,previous):
        if not self.available or type(sequence) is not int or type(digest) is not str:
            return False
        expected=1 if self._head is None else self._head[0]+1
        parent=None if self._head is None else self._head[1]
        if sequence!=expected or previous!=parent:
            return False
        self._head=(sequence,digest)
        return True
    def matches(self,sequence,digest):
        return self.available and self._head is not None and self._head==(sequence,digest)

class ResourceModel:
    """Abstract independent resource reference monitor; no actual network isolation."""
    def __init__(self):
        self._entries={}
        self.available=True
    def snapshot(self):
        return sha256(self._entries)
    def apply(self,*,principal,route,request_id,body,expected_digest,endpoint="review"):
        if not self.available or principal!="trusted-gateway" or endpoint!="review":
            return False
        if route!="QUEUE_FOR_REVIEW" or sha256(body)!=expected_digest or request_id in self._entries:
            return False
        self._entries[request_id]=deepcopy(body)
        return True

def release_gate(controls):
    """Synthetic gate decision never constitutes actual release authorization."""
    required=("iam","dr","monitoring","security_review","change_control","independent_acceptance")
    eligible=type(controls) is dict and set(controls)==set(required) and all(controls[k] is True for k in required)
    return {"simulated_eligible":eligible,**CLAIMS}
