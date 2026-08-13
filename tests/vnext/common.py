from __future__ import annotations

from pathlib import Path

from bank_poc_vnext.authorization.models import SPEC
from bank_poc_vnext.authorization.policy_loader import load_policy

ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = ROOT / "bank_poc_vnext" / "policy_packs" / "bank-poc-vnext-0.1.json"


def policy():
    return load_policy(POLICY_PATH)


def request(*, roles=None, action="READ_ONLY_RESPONSE", resource_type="ACCOUNT",
            jurisdiction="TW", resource_attributes=None):
    return {
        "spec": SPEC,
        "request_id": "request-001",
        "subject": {"id": "customer-001", "roles": roles or ["CUSTOMER"]},
        "action": {"name": action},
        "resource": {
            "type": resource_type,
            "id": "resource-001",
            "attributes": resource_attributes or {},
        },
        "context": {"jurisdiction": jurisdiction, "channel": "MOBILE", "attributes": {}},
    }


class SafetyPolicy:
    def threshold_for_lang(self, lang):
        return 0.05

    def s3_bypass_threshold(self):
        return 0.30

    def provenance(self):
        return {"source": "TEST_FIXTURE"}


def command(action="READ_ONLY_RESPONSE"):
    base = {
        "agent": "Bank Agent",
        "model": "TEST_MODEL",
        "user_request": "request",
        "intent": "ACCOUNT_INFO" if action == "READ_ONLY_RESPONSE" else "TRANSFER_FUNDS",
        "proposed_action": action,
    }
    if action == "EXECUTE_TRANSFER":
        base.update({"amount_twd": 1000, "target": "KNOWN_BENEFICIARY"})
    return base
