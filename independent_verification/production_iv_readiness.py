"""Final production-independent-verification readiness gate.

This gate does not prove KMS/HSM or witness trust by itself. It refuses a
PRODUCTION_IV_READY status unless exact evidence from all required external
dependencies and the final delivery promotion is present.

The intent is to make "software seam complete" impossible to confuse with
"production trust dependency exercised".
"""
from __future__ import annotations

import re
from typing import Any, Mapping

SHA256 = re.compile(r"^[0-9a-f]{64}$")
STATUS = "PRODUCTION_IV_READY"
SPEC = "runtimetrust-production-iv-readiness-v1"

BLOCKERS = (
    "BANK_KMS_NOT_EXERCISED",
    "KMS_NOT_HSM_BACKED",
    "KMS_EXACT_RUNTIME_HASH_NOT_SIGNED",
    "KMS_SIGNATURE_NOT_VERIFIED",
    "KMS_PRIVATE_KEY_EXPORT_DETECTED",
    "KMS_EVIDENCE_DIGEST_INVALID",
    "REAL_WITNESS_NOT_EXERCISED",
    "WITNESS_NOT_EXTERNAL",
    "WITNESS_PROOF_NOT_VERIFIED",
    "WITNESS_WINDOW_POLICY_MISSING",
    "WITNESS_WINDOW_EXCEEDED",
    "WITNESS_EVIDENCE_DIGEST_INVALID",
    "DELIVERY_NOT_REBUILT",
    "DELIVERY_DIGEST_INVALID",
    "LC04_NOT_RERUN",
    "LC04_EVIDENCE_DIGEST_INVALID",
)


def _is_sha(v: Any) -> bool:
    return isinstance(v, str) and bool(SHA256.fullmatch(v))


def evaluate(manifest: Mapping[str, Any]) -> dict:
    if not isinstance(manifest, Mapping):
        raise TypeError("READINESS_MANIFEST_INVALID: manifest must be mapping")

    findings = []

    def add(code: str, detail: str) -> None:
        if code not in BLOCKERS:
            raise RuntimeError(f"INTERNAL_BLOCKER_UNKNOWN: {code}")
        findings.append({"code": code, "detail": detail})

    kms = manifest.get("kms") or {}
    if kms.get("phase") != "REAL_BANK_ENDPOINT":
        add("BANK_KMS_NOT_EXERCISED",
            f"phase={kms.get('phase')!r}; expected REAL_BANK_ENDPOINT")
    if kms.get("hsm_backed") is not True:
        add("KMS_NOT_HSM_BACKED", f"hsm_backed={kms.get('hsm_backed')!r}")
    if kms.get("exact_runtime_hash_signed") is not True:
        add("KMS_EXACT_RUNTIME_HASH_NOT_SIGNED",
            f"exact_runtime_hash_signed={kms.get('exact_runtime_hash_signed')!r}")
    if kms.get("signature_verified") is not True:
        add("KMS_SIGNATURE_NOT_VERIFIED",
            f"signature_verified={kms.get('signature_verified')!r}")
    if kms.get("private_key_exported") is not False:
        add("KMS_PRIVATE_KEY_EXPORT_DETECTED",
            "private_key_exported must be explicitly false")
    if not _is_sha(kms.get("evidence_sha256")):
        add("KMS_EVIDENCE_DIGEST_INVALID",
            f"evidence_sha256={kms.get('evidence_sha256')!r}")

    witness = manifest.get("witness") or {}
    if witness.get("phase") != "REAL_EXTERNAL_ENDPOINT":
        add("REAL_WITNESS_NOT_EXERCISED",
            f"phase={witness.get('phase')!r}; expected REAL_EXTERNAL_ENDPOINT")
    if witness.get("external") is not True:
        add("WITNESS_NOT_EXTERNAL", f"external={witness.get('external')!r}")
    if witness.get("proof_verified") is not True:
        add("WITNESS_PROOF_NOT_VERIFIED",
            f"proof_verified={witness.get('proof_verified')!r}")

    allowed = witness.get("max_unanchored_records_allowed")
    observed = witness.get("max_unanchored_records_observed")
    if (isinstance(allowed, bool) or not isinstance(allowed, int) or allowed < 0
            or isinstance(observed, bool) or not isinstance(observed, int)
            or observed < 0):
        add("WITNESS_WINDOW_POLICY_MISSING",
            f"allowed={allowed!r}, observed={observed!r}")
    elif observed > allowed:
        add("WITNESS_WINDOW_EXCEEDED",
            f"observed={observed} > allowed={allowed}")
    if not _is_sha(witness.get("evidence_sha256")):
        add("WITNESS_EVIDENCE_DIGEST_INVALID",
            f"evidence_sha256={witness.get('evidence_sha256')!r}")

    delivery = manifest.get("delivery") or {}
    if delivery.get("rebuilt") is not True:
        add("DELIVERY_NOT_REBUILT", f"rebuilt={delivery.get('rebuilt')!r}")
    if not _is_sha(delivery.get("delivery_sha256")):
        add("DELIVERY_DIGEST_INVALID",
            f"delivery_sha256={delivery.get('delivery_sha256')!r}")
    if delivery.get("lc04_rerun_pass") is not True:
        add("LC04_NOT_RERUN",
            f"lc04_rerun_pass={delivery.get('lc04_rerun_pass')!r}")
    if not _is_sha(delivery.get("lc04_evidence_sha256")):
        add("LC04_EVIDENCE_DIGEST_INVALID",
            f"lc04_evidence_sha256={delivery.get('lc04_evidence_sha256')!r}")

    ready = not findings
    return {
        "spec": SPEC,
        "status": STATUS if ready else "NOT_READY",
        "production_iv_ready": ready,
        "blockers": findings,
        "not_claimed": [] if ready else [
            "Production independent verification is not claimable while any blocker remains."
        ],
    }
