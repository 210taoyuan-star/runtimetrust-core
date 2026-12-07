"""SEC-01 candidate: pinned Ed25519 witness verification, separate from legacy v1.

The caller must provision trusted keys, expected chain identity, trusted event
time and policy outside the evidence package. TSA callback is an operator-owned
verification interface, NOT an RFC3161 implementation. VALID means this
contract passed, not production approval or independent time attestation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import verify_receipts_offline as legacy

SPEC = "runtimetrust-witness-anchor-v1"
FIELDS = frozenset({"spec", "chain_id", "record_hash", "seq", "anchored_at",
                    "witness_id", "key_id", "algorithm"})
HEX = re.compile(r"[0-9a-f]{64}")


def key_fingerprint(key):
    return hashlib.sha256(key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def signed_bytes(payload):
    return b"RUNTIMETRUST-WITNESS-ANCHOR-V1\x00" + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False).encode("utf-8")


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("time must be a string")
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("timezone required")
    return t.astimezone(timezone.utc)


@dataclass(frozen=True)
class WitnessTrust:
    witness_id: str
    public_key: Ed25519PublicKey
    valid_from: datetime
    valid_until: datetime
    revoked: bool = False
    external: bool = False


def verify_chain(entries, runtime_public_key, anchor, *,
                 trusted_witnesses: Mapping[str, WitnessTrust],
                 expected_chain_id: str, trusted_event_time: datetime,
                 trusted_now: datetime, max_delay_seconds: int,
                 require_tsa: bool = False,
                 tsa_verifier: Callable[[bytes, object], bool] | None = None):
    """Verify a complete signed chain and one signed terminal anchor.
    Trusted time inputs are independently supplied; never read them from anchor.
    TSA verifier must independently validate imprint, trust chain and policy.
    """
    def result(status, code):
        return {"status": status, "code": code,
                "production_approved": False, "formal_clean_room": False,
                "tsa_implementation": "EXTERNAL_ADAPTER_ONLY"}

    def fail(code):
        return result("FAIL", code)

    try:
        records = list(entries)
        if not records:
            return result("INCOMPLETE", "CHAIN_MISSING")
        if not isinstance(expected_chain_id, str) or not expected_chain_id:
            return fail("TRUST_POLICY_INVALID")
        if type(max_delay_seconds) is not int or max_delay_seconds < 0:
            return fail("TRUST_POLICY_INVALID")
        if type(require_tsa) is not bool:
            return fail("TRUST_POLICY_INVALID")
        if any(not isinstance(t, datetime) or t.utcoffset() is None
               for t in (trusted_event_time, trusted_now)):
            return fail("TRUST_TIME_INVALID")
        if trusted_event_time > trusted_now:
            return fail("TRUST_TIME_INVALID")
        # Chain ID must be part of every runtime-signed record.
        if any(e["record"].get("chain_id") != expected_chain_id for e in records):
            return fail("CHAIN_ID_MISMATCH")
        last = records[-1]
        # Legacy verifier checks runtime signatures and continuity, not witness trust.
        runtime = legacy.verify(records, runtime_public_key, [
            {"record_hash": last["record_hash"], "seq": last["seq"]}])
        if runtime["findings"]:
            return fail("RUNTIME_CHAIN_INVALID")
        if anchor is None:
            return result("INCOMPLETE", "WITNESS_MISSING")
        if not isinstance(anchor, Mapping):
            return fail("ANCHOR_INVALID")
        p = anchor.get("payload")
        signature = anchor.get("signature")
        if signature is None:
            return result("INCOMPLETE", "WITNESS_SIGNATURE_MISSING")
        if not isinstance(p, Mapping) or set(p) != FIELDS:
            return fail("ANCHOR_SCHEMA_INVALID")
        if (p["spec"] != SPEC or p["algorithm"] != "Ed25519"
                or type(p["seq"]) is not int or p["seq"] < 0
                or not isinstance(p["record_hash"], str)
                or not HEX.fullmatch(p["record_hash"])):
            return fail("ANCHOR_SCHEMA_INVALID")
        if p["chain_id"] != expected_chain_id:
            return fail("CHAIN_ID_MISMATCH")
        key_id = p["key_id"]
        if not isinstance(key_id, str) or not HEX.fullmatch(key_id):
            return fail("WITNESS_KEY_ID_INVALID")
        trust = trusted_witnesses.get(key_id)
        if not isinstance(trust, WitnessTrust):
            return fail("WITNESS_KEY_UNTRUSTED")
        if not isinstance(trust.public_key, Ed25519PublicKey):
            return fail("WITNESS_KEY_INVALID")
        if key_fingerprint(trust.public_key) != key_id:
            return fail("WITNESS_KEY_ID_MISMATCH")
        if trust.witness_id != p["witness_id"]:
            return fail("WITNESS_ID_MISMATCH")
        if trust.revoked is not False:
            return fail("WITNESS_KEY_REVOKED")
        if trust.external is not True:
            return fail("WITNESS_NOT_EXTERNAL")
        if key_fingerprint(runtime_public_key.key) == key_id:
            return fail("KEY_ISOLATION_VIOLATION")
        message = signed_bytes(dict(p))
        try:
            if not isinstance(signature, str):
                return fail("WITNESS_SIGNATURE_INVALID")
            trust.public_key.verify(base64.b64decode(signature, validate=True), message)
        except Exception:
            return fail("WITNESS_SIGNATURE_INVALID")
        if p["record_hash"] != last["record_hash"] or p["seq"] != last["seq"]:
            return fail("ANCHOR_TERMINAL_MISMATCH")
        at = timestamp(p["anchored_at"])
        if not trust.valid_from <= at <= trust.valid_until:
            return fail("WITNESS_KEY_OUTSIDE_VALIDITY")
        if not trusted_event_time <= at <= trusted_now:
            return fail("WITNESS_TIME_OUTSIDE_WINDOW")
        if at - trusted_event_time > timedelta(seconds=max_delay_seconds):
            return fail("WITNESS_DELAY_EXCEEDED")
        proof = anchor.get("tsa_proof")
        if require_tsa and proof is None:
            return result("INCOMPLETE", "TSA_PROOF_MISSING")
        if require_tsa or proof is not None:
            if tsa_verifier is None:
                return result("INCOMPLETE", "TSA_VERIFIER_NOT_CONFIGURED")
            # Bind token to exact witness-signed payload AND signature.
            imprint = hashlib.sha256(message + b"\x00" +
                                     base64.b64decode(signature, validate=True)).digest()
            try:
                if tsa_verifier(imprint, proof) is not True:
                    return fail("TSA_PROOF_INVALID")
            except Exception:
                return fail("TSA_PROOF_INVALID")
        return result("VALID", "WITNESS_CONTRACT_VERIFIED")
    except Exception:
        return fail("MALFORMED_EVIDENCE_OR_TRUST_POLICY")
