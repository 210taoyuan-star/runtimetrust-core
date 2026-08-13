"""Pure deterministic authorization evaluator with deny-overrides semantics."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .models import request_hash, validate_request
from .policy_loader import load_policy, policy_hash

SPEC = "runtimetrust-authorization-decision-v0.1"
_RANK = {"ALLOW": 1, "REVIEW": 2, "DENY": 3}


def _attributes_match(actual: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    return all(key in actual and actual[key] == value for key, value in expected.items())


def _matches(rule: Mapping[str, Any], request: Mapping[str, Any]) -> bool:
    when = rule["when"]
    roles = set(request["subject"]["roles"])
    if "subject_roles_any" in when and not roles.intersection(when["subject_roles_any"]):
        return False
    scalar_checks = (
        ("action_names", request["action"]["name"]),
        ("resource_types", request["resource"]["type"]),
        ("jurisdictions", request["context"]["jurisdiction"]),
        ("channels", request["context"]["channel"]),
    )
    if any(key in when and actual not in when[key] for key, actual in scalar_checks):
        return False
    if "resource_attributes" in when and not _attributes_match(
            request["resource"].get("attributes", {}), when["resource_attributes"]):
        return False
    if "context_attributes" in when and not _attributes_match(
            request["context"].get("attributes", {}), when["context_attributes"]):
        return False
    return True


def authorize(request: Mapping[str, Any], policy: Mapping[str, Any]) -> dict:
    checked_request = validate_request(request)
    checked_policy = load_policy(policy)
    matched = [rule for rule in checked_policy["rules"] if _matches(rule, checked_request)]
    if matched:
        effect = max((rule["effect"] for rule in matched), key=_RANK.__getitem__)
        controlling = [rule for rule in matched if rule["effect"] == effect]
        reason_codes = sorted({rule["reason_code"] for rule in controlling})
    else:
        effect = checked_policy["default_effect"]
        reason_codes = ["AUTH_DEFAULT_DENY"]
    return {
        "spec": SPEC,
        "effect": effect,
        "reason_codes": reason_codes,
        "matched_rule_ids": sorted(rule["id"] for rule in matched),
        "request_hash": request_hash(checked_request),
        "policy": {
            "policy_id": checked_policy["policy_id"],
            "version": checked_policy["version"],
            "sha256": policy_hash(checked_policy),
            "combining_algorithm": checked_policy["combining_algorithm"],
        },
    }
