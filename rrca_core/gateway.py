"""Fail-closed orchestration contract for a reconstructed RRCA candidate.

This module does not implement the private S/F/A engines. It only composes
trusted adapters supplied by the deployment. Missing engine adapters, rule-pack
pins, KMS binding, or independently pinned verifier prevent execution.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any, Callable, Mapping

_ROUTES = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PACK_KEYS = {"schema", "pack_id", "version", "restrictions"}
_RESTRICTION_KEYS = {"id", "when", "effect"}


class GatewayRefusal(RuntimeError):
    """Named fail-closed refusal."""


@dataclass(frozen=True)
class ActionRequest:
    """Untrusted action input. Axis decisions are intentionally not accepted."""

    request_id: str
    action: Mapping[str, Any]
    resource: Mapping[str, Any]
    context: Mapping[str, Any]

    def record(self) -> dict[str, Any]:
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise GatewayRefusal("REQUEST_ID_INVALID")
        value = {
            "request_id": self.request_id,
            "action": dict(self.action),
            "resource": dict(self.resource),
            "context": dict(self.context),
        }
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
            return json.loads(encoded)
        except (TypeError, ValueError) as exc:
            raise GatewayRefusal("REQUEST_NOT_JSON") from exc


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GatewayRefusal("POLICY_DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def validate_policy_pack(raw: bytes, expected_sha256: str) -> dict:
    """Accept only data-only packs whose sole added effect is BLOCK."""
    if not isinstance(raw, bytes) or not _SHA256.fullmatch(expected_sha256 or ""):
        raise GatewayRefusal("POLICY_PIN_MISSING")
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise GatewayRefusal("POLICY_DIGEST_MISMATCH")
    try:
        pack = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except GatewayRefusal:
        raise
    except Exception as exc:
        raise GatewayRefusal("POLICY_JSON_INVALID") from exc
    if type(pack) is not dict or set(pack) != _PACK_KEYS:
        raise GatewayRefusal("POLICY_SCHEMA_INVALID")
    if pack["schema"] != "rrca.policy-pack.v1":
        raise GatewayRefusal("POLICY_SCHEMA_UNSUPPORTED")
    if not isinstance(pack["pack_id"], str) or not pack["pack_id"]:
        raise GatewayRefusal("POLICY_ID_INVALID")
    if not isinstance(pack["version"], str) or not pack["version"]:
        raise GatewayRefusal("POLICY_VERSION_INVALID")
    if type(pack["restrictions"]) is not list:
        raise GatewayRefusal("POLICY_RESTRICTIONS_INVALID")
    seen = set()
    for rule in pack["restrictions"]:
        if type(rule) is not dict or set(rule) != _RESTRICTION_KEYS:
            raise GatewayRefusal("POLICY_RULE_SCHEMA_INVALID")
        if not isinstance(rule["id"], str) or not rule["id"] or rule["id"] in seen:
            raise GatewayRefusal("POLICY_RULE_ID_INVALID")
        seen.add(rule["id"])
        if type(rule["when"]) is not dict or not rule["when"]:
            raise GatewayRefusal("POLICY_CONDITION_INVALID")
        if rule["effect"] != "BLOCK":
            raise GatewayRefusal("POLICY_MUST_ONLY_TIGHTEN_TO_BLOCK")
        for key, value in rule["when"].items():
            if key not in {"action_name", "resource_type", "jurisdiction", "channel"}:
                raise GatewayRefusal("POLICY_OPERATOR_NOT_ALLOWED")
            if not isinstance(value, (str, list)) or (
                isinstance(value, list) and
                (not value or any(not isinstance(item, str) for item in value))
            ):
                raise GatewayRefusal("POLICY_CONDITION_VALUE_INVALID")
    return pack


def _restriction_matches(rule: Mapping[str, Any], request: dict) -> bool:
    actual = {
        "action_name": request["action"].get("name"),
        "resource_type": request["resource"].get("type"),
        "jurisdiction": request["context"].get("jurisdiction"),
        "channel": request["context"].get("channel"),
    }
    for key, expected in rule["when"].items():
        value = actual[key]
        if value is None:
            return False
        if isinstance(expected, list):
            if value not in expected:
                return False
        elif value != expected:
            return False
    return True


@dataclass(frozen=True)
class KMSBinding:
    binding_id: str
    key_id: str
    public_key_reference: str
    algorithm: str


class RrcaGateway:
    """Compose S/F/A routes, verify a KMS receipt, then execute ALLOW only.

    Evaluators must be trusted, deployment-bound adapters. Their outputs are
    checked for axis identity and closed route vocabulary. This candidate
    deliberately provides no permissive defaults or local signing fallback.
    """

    def __init__(
        self,
        *,
        assess_s: Callable[[dict, dict], Mapping[str, Any]],
        assess_f: Callable[[dict, dict], Mapping[str, Any]],
        assess_a: Callable[[dict, dict], Mapping[str, Any]],
        policy_bytes: bytes,
        expected_policy_sha256: str,
        kms_binding: KMSBinding,
        kms_sign: Callable[[bytes, KMSBinding], Mapping[str, Any]],
        verifier: Callable[[bytes, Mapping[str, Any], str], bool],
        verifier_sha256: str,
        independently_approved_verifier_sha256: str,
        executor: Callable[[dict], Any],
    ) -> None:
        for name, fn in (("S", assess_s), ("F", assess_f), ("A", assess_a),
                         ("KMS_SIGN", kms_sign), ("VERIFIER", verifier),
                         ("EXECUTOR", executor)):
            if not callable(fn):
                raise GatewayRefusal(f"{name}_ADAPTER_MISSING")
        if not isinstance(kms_binding, KMSBinding) or not all(
            isinstance(v, str) and v.strip() for v in (
                kms_binding.binding_id, kms_binding.key_id,
                kms_binding.public_key_reference, kms_binding.algorithm
            )
        ):
            raise GatewayRefusal("KMS_BINDING_MISSING")
        if not _SHA256.fullmatch(verifier_sha256 or "") or not _SHA256.fullmatch(
            independently_approved_verifier_sha256 or ""
        ):
            raise GatewayRefusal("VERIFIER_PIN_MISSING")
        if verifier_sha256 != independently_approved_verifier_sha256:
            raise GatewayRefusal("VERIFIER_PIN_NOT_APPROVED")
        self.pack = validate_policy_pack(policy_bytes, expected_policy_sha256)
        self.policy_sha256 = expected_policy_sha256
        self.assessors = (("S", assess_s), ("F", assess_f), ("A", assess_a))
        self.binding = kms_binding
        self.kms_sign = kms_sign
        self.verifier = verifier
        self.verifier_sha256 = verifier_sha256
        self.executor = executor

    def decide_and_execute(self, request: ActionRequest) -> dict[str, Any]:
        action = request.record()
        axes = {}
        for axis, assessor in self.assessors:
            try:
                result = assessor(action, self.pack)
            except Exception as exc:
                raise GatewayRefusal(f"{axis}_ASSESSMENT_FAILED") from exc
            if not isinstance(result, Mapping) or result.get("axis") != axis:
                raise GatewayRefusal(f"{axis}_RESULT_MISSING_OR_MISMATCHED")
            route = result.get("route")
            if route not in _ROUTES:
                raise GatewayRefusal(f"{axis}_ROUTE_INVALID")
            axes[axis] = dict(result)

        route = max((item["route"] for item in axes.values()), key=_ROUTES.__getitem__)
        matched_restrictions = [
            rule["id"] for rule in self.pack["restrictions"]
            if _restriction_matches(rule, action)
        ]
        if matched_restrictions:
            route = "BLOCK"
        body = {
            "schema": "rrca.decision-receipt.candidate.v1",
            "request": action,
            "policy_pack": {
                "pack_id": self.pack["pack_id"],
                "version": self.pack["version"],
                "sha256": self.policy_sha256,
            },
            "axes": axes,
            "decision": route,
            "matched_policy_restrictions": matched_restrictions,
            "kms_binding": {
                "binding_id": self.binding.binding_id,
                "key_id": self.binding.key_id,
                "public_key_reference": self.binding.public_key_reference,
                "algorithm": self.binding.algorithm,
            },
            "verifier_sha256": self.verifier_sha256,
        }
        payload = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False
        ).encode("utf-8")
        try:
            signed = self.kms_sign(payload, self.binding)
        except Exception as exc:
            raise GatewayRefusal("KMS_SIGNING_FAILED") from exc
        if not isinstance(signed, Mapping) or signed.get("binding_id") != self.binding.binding_id:
            raise GatewayRefusal("KMS_BINDING_MISMATCH")
        if signed.get("public_key_reference") != self.binding.public_key_reference:
            raise GatewayRefusal("KMS_PUBLIC_KEY_REFERENCE_MISMATCH")
        if not signed.get("signature"):
            raise GatewayRefusal("KMS_SIGNATURE_MISSING")
        try:
            verified = self.verifier(payload, signed, self.verifier_sha256)
        except Exception as exc:
            raise GatewayRefusal("RECEIPT_VERIFICATION_FAILED") from exc
        if verified is not True:
            raise GatewayRefusal("RECEIPT_VERIFICATION_REJECTED")

        result = {
            "decision": route,
            "receipt_body": body,
            "signature": signed["signature"],
            "executed": False,
        }
        if route != "ALLOW":
            return result
        try:
            execution = self.executor(action)
        except Exception as exc:
            raise GatewayRefusal("EXECUTION_FAILED") from exc
        result["executed"] = True
        result["execution"] = execution
        return result
