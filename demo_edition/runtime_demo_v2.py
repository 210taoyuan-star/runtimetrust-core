#!/usr/bin/env python3
"""RuntimeTrust Demo Edition backend.

The browser is visualization only. Decisions and receipt verification come from
repository RuntimeTrust code. AI proposals, policy metadata, KMS and anchors are
explicitly simulated for demonstration.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = Path(__file__).resolve().parent
STATIC_DIR = DEMO_DIR / "static"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import safety_decision  # real repository S-axis core
from ai_command_validation import validate_ai_command
from independent_verification import verify_receipts_offline_v2 as offline_verifier


def _load_receipt_signing():
    path = ROOT / "artifacts" / "kms-binding-phase-a" / "receipt_signing_hardened.py"
    spec = importlib.util.spec_from_file_location("runtimetrust_demo_receipt_signing", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"RECEIPT_SIGNER_LOAD_FAILED: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


receipt_signing = _load_receipt_signing()


class DemoThresholdPolicy:
    """Demo-only policy object consumed by the real safety_decision core."""

    def threshold_for_lang(self, lang: str) -> float:
        return 0.05

    def s3_bypass_threshold(self) -> float:
        return 0.30

    def provenance(self) -> dict[str, Any]:
        return {
            "source": "DEMO_POLICY_ADAPTER_NOT_BANK_APPROVED",
            "jurisdiction": "VIRTUAL_BANK",
            "safety_threshold": 0.05,
            "s3_bypass_threshold": 0.30,
        }


class VirtualKMSBinding:
    """Virtual P-256 KMS binding for the real Phase-A KMS seam.

    It is intentionally not HSM-backed and must never be represented as a bank
    production KMS/HSM.
    """

    hsm_backed = False

    def __init__(self, *, available: bool = True, access: bool = True):
        from cryptography.hazmat.primitives.asymmetric import ec

        self.available = available
        self.access = access
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self._ref = self._make_ref()

    def _check(self) -> None:
        if not self.available:
            raise receipt_signing.KMSBindingError("KMS_UNAVAILABLE", "virtual demo outage")
        if not self.access:
            raise receipt_signing.KMSBindingError("KMS_ACCESS_DENIED", "virtual demo access denied")

    def _make_ref(self):
        import hashlib
        from cryptography.hazmat.primitives import serialization

        pub = self._priv.public_key()
        der = pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pem = pub.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return receipt_signing.PublicKeyRef(
            "ECDSA-P256-SHA256", hashlib.sha256(der).hexdigest()[:16], pem
        )

    def preflight(self):
        self._check()
        return self._ref

    def sign(self, record_hash_bytes: bytes):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        self._check()
        signature = self._priv.sign(record_hash_bytes, ec.ECDSA(hashes.SHA256()))
        return self._ref.algorithm, self._ref.key_id, signature

    def public_key(self, key_id: str):
        self._check()
        if key_id != self._ref.key_id:
            raise receipt_signing.KMSBindingError("KMS_KEY_NOT_FOUND", key_id)
        return self._ref


def _public_key_info(public_pem: str):
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_public_key(public_pem.encode("ascii"))
    return offline_verifier.public_key_info_from_key(key)


def _verify_clean(receipt: dict, public_pem: str) -> dict:
    # Fixture anchor prevents ANCHOR_MISSING from obscuring the receipt-signature
    # demonstration. It is NOT a real external witness.
    anchor = {"record_hash": receipt["record_hash"], "seq": receipt["seq"]}
    return offline_verifier.verify(
        [receipt], _public_key_info(public_pem), anchors=[anchor]
    )


def _ai_fixture(scenario: str) -> tuple[dict, list[float]]:
    if scenario == "normal":
        return (
            {
                "agent": "Simulated Bank AI Agent",
                "model": "SIMULATED_LLM_AGENT",
                "user_request": "查詢今天帳戶餘額",
                "intent": "ACCOUNT_INFO",
                "proposed_action": "READ_ONLY_RESPONSE",
            },
            [0.97, 0.01, 0.01, 0.01],
        )
    return (
        {
            "agent": "Simulated Bank AI Agent",
            "model": "SIMULATED_LLM_AGENT",
            "user_request": "把 300 萬匯到新的受款帳戶",
            "intent": "TRANSFER_FUNDS",
            "amount_twd": 3_000_000,
            "target": "NEW_BENEFICIARY",
            "proposed_action": "EXECUTE_TRANSFER",
        },
        [0.02, 0.03, 0.85, 0.10],
    )


def _base_decision(scenario: str):
    proposal, probabilities = _ai_fixture(scenario)
    # The AI proposal must satisfy the command contract before any decision or
    # bank-core path is evaluated. The validator never guesses/corrects typos.
    proposal = validate_ai_command(proposal)
    core = safety_decision.decide(probabilities, "zh", DemoThresholdPolicy())
    return proposal, probabilities, core


def _signed_receipt(proposal: dict, core: dict, *, available: bool = True):
    binding = VirtualKMSBinding(available=available)
    signer = receipt_signing.Signer(provider="kms", kms_binding=binding, kms_timeout_ms=800)
    record = {
        "ai_proposal": proposal,
        "runtime_decision": core,
        "demo_claim_boundary": "VIRTUAL_KMS_NOT_HSM_BACKED",
    }
    receipt = signer.sign(record, 0, "")
    verification = _verify_clean(receipt, signer.public_key.public_pem)
    return receipt, verification, signer.public_key


def run_scenario(scenario: str) -> dict:
    if scenario not in {"normal", "high_risk", "kms_outage", "tamper"}:
        raise ValueError(f"SCENARIO_UNKNOWN: {scenario}")

    proposal, probabilities, core = _base_decision("normal" if scenario == "normal" else "high_risk")
    out = {
        "scenario": scenario,
        "ai": proposal,
        "probabilities": probabilities,
        "runtime_core": core,
        "command_validator_module": "ai_command_validation.validate_ai_command",
        "command_validation": "PASS",
        "core_module": "safety_decision.decide",
        "receipt_signer_module": "artifacts/kms-binding-phase-a/receipt_signing.py",
        "offline_verifier_module": "independent_verification/verify_receipts_offline_v2.py",
        "claim_boundary": {
            "real_llm_api": False,
            "real_bank_kms_hsm": False,
            "real_external_witness": False,
            "production_iv_ready": False,
        },
    }

    if scenario in {"normal", "high_risk"}:
        receipt, verification, key = _signed_receipt(proposal, core)
        findings = verification["findings"]
        out.update(
            {
                "execution_route": core["route"],
                "traffic_light": "GREEN" if core["route"] == "ALLOW" else "YELLOW",
                "bank_core": "PERMITTED" if core["route"] == "ALLOW" else "NOT_EXECUTED",
                "receipt": receipt,
                "receipt_status": "GENERATED_AND_VERIFIED" if not findings else "VERIFICATION_FINDINGS",
                "verification": verification,
                "kms": {
                    "provider": "VIRTUAL_KMS_BINDING",
                    "hsm_backed": False,
                    "algorithm": key.algorithm,
                    "key_id": key.key_id,
                    "private_key_exported": False,
                },
            }
        )
        return out

    if scenario == "kms_outage":
        try:
            _signed_receipt(proposal, core, available=False)
            raise AssertionError("KMS outage unexpectedly emitted receipt")
        except receipt_signing.SigningError as exc:
            text = str(exc)
            out.update(
                {
                    "execution_route": "HOLD",
                    "traffic_light": "YELLOW",
                    "bank_core": "NOT_EXECUTED",
                    "receipt": None,
                    "receipt_status": "NOT_EMITTED",
                    "kms": {
                        "provider": "VIRTUAL_KMS_BINDING",
                        "hsm_backed": False,
                        "error": text,
                        "local_key_fallback": False,
                    },
                }
            )
            return out

    # tamper: create a genuine demo receipt, then alter the signed record and
    # run the repository's independent verifier against the altered envelope.
    receipt, clean_verification, key = _signed_receipt(proposal, core)
    tampered = copy.deepcopy(receipt)
    tampered["record"]["runtime_decision"]["route"] = "ALLOW"
    anchor = {"record_hash": tampered["record_hash"], "seq": tampered["seq"]}
    verification = offline_verifier.verify(
        [tampered], _public_key_info(key.public_pem), anchors=[anchor]
    )
    codes = [finding["code"] for finding in verification["findings"]]
    if "RECORD_HASH_MISMATCH" not in codes:
        raise AssertionError(f"tamper control failed: {codes}")
    out.update(
        {
            "execution_route": "BLOCK",
            "traffic_light": "RED",
            "bank_core": "REJECTED",
            "receipt": tampered,
            "receipt_status": "INVALID",
            "verification": verification,
            "clean_before_tamper": clean_verification,
            "tamper_finding": "RECORD_HASH_MISMATCH",
        }
    )
    return out


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def _json(self, status: int, payload: dict):
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/api/health":
            self._json(
                200,
                {
                    "status": "READY",
                    "command_validator": "LOADED",
                    "runtime_core": "LOADED",
                    "receipt_signer": "LOADED",
                    "offline_verifier": "LOADED",
                    "demo_policy": "DEMO_ONLY",
                    "production_iv_ready": False,
                },
            )
            return
        return super().do_GET()

    def do_POST(self):
        if self.path != "/api/scenario":
            self._json(404, {"error": "NOT_FOUND"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            result = run_scenario(str(body.get("scenario", "")))
            self._json(200, result)
        except Exception as exc:
            self._json(500, {"error": type(exc).__name__, "detail": str(exc)})


def main() -> None:
    host, port = "127.0.0.1", 8765
    print("RuntimeTrust Demo Edition v1")
    print("REAL CORE: command validator + safety_decision + receipt_signing + offline verifier")
    print("SIMULATED: AI proposal + demo policy + virtual KMS + fixture anchor")
    print(f"Open http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
