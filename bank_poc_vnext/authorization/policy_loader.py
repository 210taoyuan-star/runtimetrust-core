"""Strict loader for immutable bank authorization policy packs."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from .models import canonical

SPEC = "runtimetrust-authorization-policy-v0.1"
EFFECTS = frozenset({"ALLOW", "REVIEW", "DENY"})
COMBINING = "DENY_OVERRIDES"
_POLICY_FIELDS = frozenset({
    "spec", "policy_id", "version", "default_effect", "combining_algorithm", "rules"
})
_RULE_FIELDS = frozenset({"id", "effect", "reason_code", "when"})
_WHEN_FIELDS = frozenset({
    "subject_roles_any", "action_names", "resource_types", "jurisdictions",
    "channels", "resource_attributes", "context_attributes",
})


class AuthorizationPolicyError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationPolicyError("AUTH_POLICY_STRING_INVALID", field)
    return value


def _string_list(value: Any, field: str) -> None:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not item for item in value)):
        raise AuthorizationPolicyError("AUTH_POLICY_LIST_INVALID", field)


def validate_policy(value: Any) -> dict:
    if not isinstance(value, Mapping):
        raise AuthorizationPolicyError("AUTH_POLICY_NOT_OBJECT", type(value).__name__)
    unknown = sorted(set(value) - _POLICY_FIELDS)
    missing = sorted(_POLICY_FIELDS - set(value))
    if unknown:
        raise AuthorizationPolicyError("AUTH_POLICY_FIELD_UNKNOWN", ",".join(unknown))
    if missing:
        raise AuthorizationPolicyError("AUTH_POLICY_FIELD_MISSING", ",".join(missing))
    if value["spec"] != SPEC:
        raise AuthorizationPolicyError("AUTH_POLICY_SPEC_UNKNOWN", repr(value["spec"]))
    _text(value["policy_id"], "policy_id")
    _text(value["version"], "version")
    if value["default_effect"] != "DENY":
        raise AuthorizationPolicyError("AUTH_POLICY_DEFAULT_NOT_DENY")
    if value["combining_algorithm"] != COMBINING:
        raise AuthorizationPolicyError("AUTH_POLICY_COMBINING_UNSUPPORTED")
    rules = value["rules"]
    if not isinstance(rules, list) or not rules:
        raise AuthorizationPolicyError("AUTH_POLICY_RULES_INVALID")

    ids = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            raise AuthorizationPolicyError("AUTH_POLICY_RULE_INVALID", str(index))
        if set(rule) != _RULE_FIELDS:
            raise AuthorizationPolicyError("AUTH_POLICY_RULE_FIELDS_INVALID", str(index))
        rule_id = _text(rule["id"], f"rules[{index}].id")
        if rule_id in ids:
            raise AuthorizationPolicyError("AUTH_POLICY_RULE_ID_DUPLICATE", rule_id)
        ids.add(rule_id)
        if rule["effect"] not in EFFECTS:
            raise AuthorizationPolicyError("AUTH_POLICY_EFFECT_UNKNOWN", rule_id)
        _text(rule["reason_code"], f"rules[{index}].reason_code")
        when = rule["when"]
        if not isinstance(when, Mapping) or set(when) - _WHEN_FIELDS:
            raise AuthorizationPolicyError("AUTH_POLICY_CONDITION_INVALID", rule_id)
        for key in ("subject_roles_any", "action_names", "resource_types",
                    "jurisdictions", "channels"):
            if key in when:
                _string_list(when[key], f"{rule_id}.{key}")
        for key in ("resource_attributes", "context_attributes"):
            if key in when and not isinstance(when[key], Mapping):
                raise AuthorizationPolicyError("AUTH_POLICY_ATTRIBUTES_INVALID", f"{rule_id}.{key}")
    return deepcopy(dict(value))


def policy_hash(policy: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(policy)).hexdigest()


def load_policy(source: str | Path | Mapping[str, Any]) -> dict:
    if isinstance(source, Mapping):
        return validate_policy(source)
    try:
        raw = Path(source).read_text(encoding="utf-8")
        parsed = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthorizationPolicyError("AUTH_POLICY_LOAD_FAILED", type(exc).__name__) from exc
    return validate_policy(parsed)
