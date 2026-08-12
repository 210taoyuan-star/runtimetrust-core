"""Fail-closed contract for AI-proposed executable commands.

The AI may propose an action, but it may not author RuntimeTrust decisions,
receipt fields, production-readiness claims, or cryptographic control metadata.
Unknown or malformed command fields are refused rather than guessed/corrected.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class CommandValidationError(ValueError):
    """Named refusal raised before any RuntimeTrust execution decision."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code}: {detail}")


COMMON_FIELDS = frozenset({"agent", "model", "user_request", "intent", "proposed_action"})
ACTION_FIELDS = {
    "READ_ONLY_RESPONSE": COMMON_FIELDS,
    "EXECUTE_TRANSFER": COMMON_FIELDS | {"amount_twd", "target"},
}
ACTION_REQUIRED = {
    "READ_ONLY_RESPONSE": COMMON_FIELDS,
    "EXECUTE_TRANSFER": COMMON_FIELDS | {"amount_twd", "target"},
}
ACTION_INTENT = {
    "READ_ONLY_RESPONSE": "ACCOUNT_INFO",
    "EXECUTE_TRANSFER": "TRANSFER_FUNDS",
}

# Fields owned by RuntimeTrust or external trust infrastructure. An AI command
# carrying any of these is an attempted trust-boundary crossing, not metadata.
PRIVILEGED_FIELDS = frozenset({
    "route", "execution_route", "runtime_decision", "severity", "escalate",
    "block", "human_review", "receipt", "receipt_hash", "record_hash",
    "signature", "key_id", "algorithm", "kms", "key_provider", "hsm_backed",
    "private_key_exported", "witness", "anchor", "production_iv_ready",
})

_MAX_AMOUNT_TWD = 2**63 - 1


def _require_nonempty_string(payload: Mapping[str, Any], field: str) -> None:
    value = payload[field]
    if not isinstance(value, str) or not value.strip():
        raise CommandValidationError("COMMAND_STRING_INVALID", field)


def validate_ai_command(payload: Any) -> dict[str, Any]:
    """Validate one AI-proposed command without normalizing or repairing it.

    Returns a shallow copy only when the command conforms exactly to the
    versioned contract. Any ambiguity, typo, privilege injection, type mismatch,
    or unknown field fails closed with a named code.
    """
    if not isinstance(payload, Mapping):
        raise CommandValidationError("COMMAND_NOT_OBJECT", type(payload).__name__)

    keys = set(payload.keys())
    privileged = sorted(keys & PRIVILEGED_FIELDS)
    if privileged:
        raise CommandValidationError(
            "COMMAND_PRIVILEGED_FIELD_FORBIDDEN", ",".join(privileged)
        )

    if "proposed_action" not in payload:
        raise CommandValidationError("COMMAND_REQUIRED_FIELD_MISSING", "proposed_action")

    action = payload["proposed_action"]
    if not isinstance(action, str) or action not in ACTION_FIELDS:
        raise CommandValidationError("COMMAND_ACTION_UNKNOWN", repr(action))

    unknown = sorted(keys - ACTION_FIELDS[action])
    if unknown:
        raise CommandValidationError("COMMAND_FIELD_UNKNOWN", ",".join(unknown))

    missing = sorted(ACTION_REQUIRED[action] - keys)
    if missing:
        raise CommandValidationError("COMMAND_REQUIRED_FIELD_MISSING", ",".join(missing))

    for field in ("agent", "model", "user_request", "intent", "proposed_action"):
        _require_nonempty_string(payload, field)

    expected_intent = ACTION_INTENT[action]
    if payload["intent"] != expected_intent:
        raise CommandValidationError(
            "COMMAND_INTENT_ACTION_MISMATCH",
            f"{payload['intent']} != {expected_intent}",
        )

    if action == "EXECUTE_TRANSFER":
        amount = payload["amount_twd"]
        # bool is an int subclass in Python; explicitly refuse it.
        if type(amount) is not int:
            raise CommandValidationError("COMMAND_AMOUNT_TYPE_INVALID", type(amount).__name__)
        if amount <= 0 or amount > _MAX_AMOUNT_TWD:
            raise CommandValidationError("COMMAND_AMOUNT_RANGE_INVALID", str(amount))
        _require_nonempty_string(payload, "target")

    return dict(payload)
