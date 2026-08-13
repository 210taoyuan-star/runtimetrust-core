"""Fail-closed request contract for bank-poc-vnext authorization."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

SPEC = "runtimetrust-authorization-request-v0.1"
_TOP_LEVEL = frozenset({"spec", "request_id", "subject", "action", "resource", "context"})
_SUBJECT_FIELDS = frozenset({"id", "roles"})
_ACTION_FIELDS = frozenset({"name"})
_RESOURCE_FIELDS = frozenset({"type", "id", "attributes"})
_CONTEXT_FIELDS = frozenset({"jurisdiction", "channel", "attributes"})


class AuthorizationContractError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def request_hash(request: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(request)).hexdigest()


def _object(value: Any, field: str, allowed: frozenset[str]) -> dict:
    if not isinstance(value, Mapping):
        raise AuthorizationContractError("AUTH_REQUEST_OBJECT_INVALID", field)
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise AuthorizationContractError(
            "AUTH_REQUEST_FIELD_UNKNOWN", f"{field}.{','.join(unknown)}")
    return dict(value)


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AuthorizationContractError("AUTH_REQUEST_STRING_INVALID", field)
    return value


def validate_request(value: Any) -> dict:
    if not isinstance(value, Mapping):
        raise AuthorizationContractError("AUTH_REQUEST_NOT_OBJECT", type(value).__name__)
    unknown = sorted(set(value) - _TOP_LEVEL)
    if unknown:
        raise AuthorizationContractError("AUTH_REQUEST_FIELD_UNKNOWN", ",".join(unknown))
    missing = sorted(_TOP_LEVEL - set(value))
    if missing:
        raise AuthorizationContractError("AUTH_REQUEST_FIELD_MISSING", ",".join(missing))
    if value["spec"] != SPEC:
        raise AuthorizationContractError("AUTH_REQUEST_SPEC_UNKNOWN", repr(value["spec"]))

    subject = _object(value["subject"], "subject", _SUBJECT_FIELDS)
    action = _object(value["action"], "action", _ACTION_FIELDS)
    resource = _object(value["resource"], "resource", _RESOURCE_FIELDS)
    context = _object(value["context"], "context", _CONTEXT_FIELDS)

    _text(value["request_id"], "request_id")
    _text(subject.get("id"), "subject.id")
    roles = subject.get("roles")
    if (not isinstance(roles, list) or not roles
            or any(not isinstance(role, str) or not role.strip() for role in roles)):
        raise AuthorizationContractError("AUTH_REQUEST_ROLES_INVALID", "subject.roles")
    if len(set(roles)) != len(roles):
        raise AuthorizationContractError("AUTH_REQUEST_ROLES_DUPLICATE", "subject.roles")
    _text(action.get("name"), "action.name")
    _text(resource.get("type"), "resource.type")
    _text(resource.get("id"), "resource.id")
    _text(context.get("jurisdiction"), "context.jurisdiction")
    _text(context.get("channel"), "context.channel")

    for obj, field in ((resource, "resource"), (context, "context")):
        attributes = obj.get("attributes", {})
        if not isinstance(attributes, Mapping):
            raise AuthorizationContractError("AUTH_REQUEST_ATTRIBUTES_INVALID", field)

    return deepcopy(dict(value))
