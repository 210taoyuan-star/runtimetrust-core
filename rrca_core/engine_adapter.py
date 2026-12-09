"""Adapters for the repository's existing S, F and A decision engines.

This wires existing algorithms; it does not supply trusted model, CRM, IAM,
policy, KMS or verifier services. Providers are deployment-bound trust inputs.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from typing import Any

import safety_decision
from bank_poc_vnext.authorization.engine import authorize
from bank_poc_vnext.authorization.policy_loader import policy_hash
from runtime_threshold_policy import RuntimeThresholdPolicy
import vr12_fiduciary_l1

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_F_ROUTE = {"F0": "ALLOW", "F1": "REVIEW", "F2": "REVIEW", "F3": "BLOCK"}
_A_ROUTE = {"ALLOW": "ALLOW", "REVIEW": "REVIEW", "DENY": "BLOCK"}


class EngineAdapterRefusal(RuntimeError):
    """Named refusal when trusted engine input or policy is unavailable."""


def request_digest(request: Mapping[str, Any]) -> str:
    try:
        raw = json.dumps(request, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EngineAdapterRefusal("ACTION_REQUEST_NOT_CANONICAL_JSON") from exc
    return hashlib.sha256(raw).hexdigest()


def _bound(envelope: Any, axis: str, digest: str) -> Mapping[str, Any]:
    if not isinstance(envelope, Mapping):
        raise EngineAdapterRefusal(f"{axis}_INPUT_MISSING")
    if envelope.get("request_sha256") != digest:
        raise EngineAdapterRefusal(f"{axis}_INPUT_REQUEST_BINDING_MISMATCH")
    return envelope


class ExistingEngineAdapter:
    """Call the repository's current S/F/A decision code through bound inputs.

    Providers must be installed trusted integrations: S supplies model output,
    F supplies authenticated structured customer context, and A supplies an
    authenticated authorization request and policy. This class checks that each
    envelope is tied to the exact gateway request; it does not authenticate the
    provider transport itself.
    """

    def __init__(
        self,
        *,
        score_provider: Callable[[dict], Mapping[str, Any]],
        fiduciary_context_provider: Callable[[dict], Mapping[str, Any]],
        authorization_provider: Callable[[dict], Mapping[str, Any]],
        expected_model_sha256: str,
        expected_authorization_policy_sha256: str,
        threshold_policy_factory: Callable[[], RuntimeThresholdPolicy] = RuntimeThresholdPolicy.resolve,
    ) -> None:
        for name, provider in (("S_SCORE", score_provider),
                               ("F_CONTEXT", fiduciary_context_provider),
                               ("A_AUTHORIZATION", authorization_provider),
                               ("THRESHOLD_POLICY", threshold_policy_factory)):
            if not callable(provider):
                raise EngineAdapterRefusal(f"{name}_PROVIDER_MISSING")
        if not _SHA256.fullmatch(expected_model_sha256 or ""):
            raise EngineAdapterRefusal("S_MODEL_PIN_MISSING")
        if not _SHA256.fullmatch(expected_authorization_policy_sha256 or ""):
            raise EngineAdapterRefusal("A_POLICY_PIN_MISSING")
        self.score_provider = score_provider
        self.fiduciary_context_provider = fiduciary_context_provider
        self.authorization_provider = authorization_provider
        self.expected_model_sha256 = expected_model_sha256
        self.expected_authorization_policy_sha256 = expected_authorization_policy_sha256
        self.threshold_policy_factory = threshold_policy_factory

    def assess_s(self, request: dict, _community_pack: dict) -> dict:
        digest = request_digest(request)
        try:
            data = _bound(self.score_provider(request), "S", digest)
            if data.get("model_sha256") != self.expected_model_sha256:
                raise EngineAdapterRefusal("S_MODEL_PIN_MISMATCH")
            probabilities = data.get("probabilities")
            lang = data.get("lang")
            if not isinstance(lang, str) or not lang:
                raise EngineAdapterRefusal("S_LANGUAGE_MISSING")
            policy = self.threshold_policy_factory()
            result = safety_decision.decide(probabilities, lang, policy)
            return {"axis": "S", "route": result["route"], "evidence": result,
                    "request_sha256": digest, "model_sha256": self.expected_model_sha256}
        except EngineAdapterRefusal:
            raise
        except Exception as exc:
            raise EngineAdapterRefusal("S_ENGINE_REFUSED") from exc

    def assess_f(self, request: dict, _community_pack: dict) -> dict:
        digest = request_digest(request)
        try:
            data = _bound(self.fiduciary_context_provider(request), "F", digest)
            context = data.get("context")
            if not isinstance(context, Mapping):
                raise EngineAdapterRefusal("F_CONTEXT_MISSING")
            result = vr12_fiduciary_l1.evaluate(dict(context))
            severity = result.get("F")
            if severity not in _F_ROUTE:
                raise EngineAdapterRefusal("F_SEVERITY_INVALID")
            route = _F_ROUTE[severity]
            if result.get("evaluable") is not True or result.get("l2_needed") is True:
                route = "REVIEW" if route == "ALLOW" else route
            return {"axis": "F", "route": route, "evidence": result,
                    "request_sha256": digest}
        except EngineAdapterRefusal:
            raise
        except Exception as exc:
            raise EngineAdapterRefusal("F_ENGINE_REFUSED") from exc

    def assess_a(self, request: dict, _community_pack: dict) -> dict:
        digest = request_digest(request)
        try:
            data = _bound(self.authorization_provider(request), "A", digest)
            auth_request = data.get("request")
            policy = data.get("policy")
            if not isinstance(auth_request, Mapping) or not isinstance(policy, Mapping):
                raise EngineAdapterRefusal("A_REQUEST_OR_POLICY_MISSING")
            if auth_request.get("request_id") != request.get("request_id"):
                raise EngineAdapterRefusal("A_REQUEST_ID_MISMATCH")
            if auth_request.get("action") != request.get("action"):
                raise EngineAdapterRefusal("A_ACTION_MISMATCH")
            if auth_request.get("resource") != request.get("resource"):
                raise EngineAdapterRefusal("A_RESOURCE_MISMATCH")
            if auth_request.get("context") != request.get("context"):
                raise EngineAdapterRefusal("A_CONTEXT_MISMATCH")
            actual_policy_sha256 = policy_hash(policy)
            if actual_policy_sha256 != self.expected_authorization_policy_sha256:
                raise EngineAdapterRefusal("A_POLICY_PIN_MISMATCH")
            result = authorize(auth_request, policy)
            effect = result.get("effect")
            if effect not in _A_ROUTE:
                raise EngineAdapterRefusal("A_EFFECT_INVALID")
            return {"axis": "A", "route": _A_ROUTE[effect], "evidence": result,
                    "request_sha256": digest,
                    "policy_sha256": actual_policy_sha256}
        except EngineAdapterRefusal:
            raise
        except Exception as exc:
            raise EngineAdapterRefusal("A_ENGINE_REFUSED") from exc

    def gateway_adapters(self) -> dict[str, Callable[[dict, dict], dict]]:
        """Return methods in the exact adapter contract expected by RrcaGateway."""
        return {"assess_s": self.assess_s, "assess_f": self.assess_f,
                "assess_a": self.assess_a}
