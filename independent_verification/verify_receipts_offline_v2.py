"""Versioned hardened offline verifier for runtimetrust-receipt-v1.

NEW spec-derived reference implementation. This is not represented as a byte
reconstruction of the historical verifier. It imports no producing-runtime code.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

SPEC_VERSION = "runtimetrust-receipt-v1"
ALGORITHMS = ("Ed25519", "ECDSA-P256-SHA256")
SIGNED_OVER = "record_hash"
FINDING_CODES = (
    "SPEC_UNKNOWN", "RECEIPT_SHAPE_INVALID", "ALGORITHM_UNKNOWN", "SIGNED_OVER_UNSUPPORTED",
    "KEY_ID_MISMATCH", "SIGNATURE_INVALID", "RECORD_HASH_MISMATCH",
    "CHAIN_BROKEN", "SEQUENCE_GAP", "SEQUENCE_REORDERED", "ANCHOR_MISSING",
    "ANCHOR_MISMATCH", "ANCHOR_WINDOW_UNBOUNDED",
)


def canonical(obj: Any) -> bytes:
    """Serialize the supported JSON subset using RFC 8785-compatible rules.

    This candidate implementation emits compact UTF-8 JSON, sorts object keys
    by UTF-16 code units, rejects invalid scalar values and non-finite numbers,
    and formats binary64 numbers with ECMAScript exponent thresholds.
    """
    def quote(value: str) -> str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError("JCS_INVALID_UNICODE_SURROGATE")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    def number(value: float) -> str:
        import math
        if not math.isfinite(value):
            raise ValueError("JCS_NONFINITE_NUMBER")
        if value == 0:
            return "0"
        negative = value < 0
        src = repr(abs(value)).lower()
        if "e" in src:
            mantissa, exponent_text = src.split("e", 1)
            exponent = int(exponent_text)
        else:
            mantissa, exponent = src, 0
        if "." in mantissa:
            whole, fraction = mantissa.split(".", 1)
        else:
            whole, fraction = mantissa, ""
        digits = whole + fraction
        decimal_position = len(whole) + exponent
        while len(digits) > 1 and digits.startswith("0"):
            digits = digits[1:]
            decimal_position -= 1
        digits = digits.rstrip("0") or "0"
        if -6 < decimal_position <= 21:
            if decimal_position <= 0:
                rendered = "0." + "0" * (-decimal_position) + digits
            elif decimal_position >= len(digits):
                rendered = digits + "0" * (decimal_position - len(digits))
            else:
                rendered = digits[:decimal_position] + "." + digits[decimal_position:]
        else:
            rendered = digits[0]
            if len(digits) > 1:
                rendered += "." + digits[1:]
            scientific_exponent = decimal_position - 1
            rendered += "e" + ("+" if scientific_exponent >= 0 else "")
            rendered += str(scientific_exponent)
        return ("-" if negative else "") + rendered

    def emit(value: Any) -> str:
        if value is None:
            return "null"
        if value is True:
            return "true"
        if value is False:
            return "false"
        if isinstance(value, str):
            return quote(value)
        if isinstance(value, int):
            if abs(value) <= 9007199254740991:
                return str(value)
            try:
                binary64 = float(value)
            except OverflowError as exc:
                raise ValueError("JCS_NUMBER_OUT_OF_RANGE") from exc
            return number(binary64)
        if isinstance(value, float):
            return number(value)
        if isinstance(value, list):
            return "[" + ",".join(emit(item) for item in value) + "]"
        if isinstance(value, Mapping):
            if any(not isinstance(key, str) for key in value):
                raise ValueError("JCS_OBJECT_KEY_NOT_STRING")
            keys = sorted(value, key=lambda key: key.encode("utf-16be"))
            return "{" + ",".join(
                quote(key) + ":" + emit(value[key]) for key in keys) + "}"
        raise ValueError("JCS_UNSUPPORTED_TYPE:" + type(value).__name__)

    return emit(obj).encode("utf-8")

def record_hash(record: Mapping[str, Any], seq: int, prev_hash: str) -> str:
    return hashlib.sha256(canonical(
        {"record": record, "seq": seq, "prev_hash": prev_hash})).hexdigest()


@dataclass(frozen=True)
class PublicKeyInfo:
    algorithm: str
    key_id: str
    key: Any


def _public_key_info(key: Any) -> PublicKeyInfo:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    if isinstance(key, ed25519.Ed25519PublicKey):
        algorithm = "Ed25519"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError(
                f"UNSUPPORTED_PUBLIC_KEY_CURVE: {key.curve.name}; expected secp256r1")
        algorithm = "ECDSA-P256-SHA256"
    else:
        raise ValueError(f"UNSUPPORTED_PUBLIC_KEY_TYPE: {type(key).__name__}")
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return PublicKeyInfo(algorithm, hashlib.sha256(der).hexdigest()[:16], key)


def load_public_key(path: str | Path) -> PublicKeyInfo:
    from cryptography.hazmat.primitives import serialization
    return _public_key_info(
        serialization.load_pem_public_key(Path(path).read_bytes()))


def public_key_info_from_key(key: Any) -> PublicKeyInfo:
    return _public_key_info(key)


def _f(code: str, seq: Any = None, detail: str = "") -> dict:
    if code not in FINDING_CODES:
        raise ValueError(f"INTERNAL_FINDING_CODE_UNKNOWN: {code}")
    out = {"code": code}
    if seq is not None:
        out["seq"] = seq
    if detail:
        out["detail"] = detail
    return out


def _verify_signature(entry, pub, findings):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    seq = entry.get("seq")
    sig = entry.get("signature")
    if not isinstance(sig, Mapping):
        findings.append(_f("RECEIPT_SHAPE_INVALID", seq, "signature object missing"))
        return
    if set(sig) != {"algorithm", "key_id", "signed_over", "value"}:
        findings.append(_f("RECEIPT_SHAPE_INVALID", seq, "signature fields differ from v1 schema"))
        return
    alg = sig.get("algorithm")
    if alg not in ALGORITHMS:
        findings.append(_f("ALGORITHM_UNKNOWN", seq, f"algorithm={alg!r}"))
        return
    if sig.get("signed_over") != SIGNED_OVER:
        findings.append(_f(
            "SIGNED_OVER_UNSUPPORTED", seq,
            f"signed_over={sig.get('signed_over')!r}; expected {SIGNED_OVER!r}"))
        return
    if sig.get("key_id") != pub.key_id:
        findings.append(_f(
            "KEY_ID_MISMATCH", seq,
            f"record={sig.get('key_id')!r} supplied={pub.key_id!r}"))
        return
    if alg != pub.algorithm:
        findings.append(_f(
            "SIGNATURE_INVALID", seq,
            f"signature algorithm {alg} != public key {pub.algorithm}"))
        return
    try:
        encoded = sig.get("value")
        if not isinstance(encoded, str):
            raise ValueError("SIGNATURE_VALUE_NOT_STRING")
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
        if base64.b64encode(raw).decode("ascii") != encoded:
            raise ValueError("SIGNATURE_BASE64_NOT_CANONICAL")
        msg = str(entry.get("record_hash")).encode("ascii")
        if alg == "Ed25519":
            if not isinstance(pub.key, ed25519.Ed25519PublicKey):
                raise ValueError("PUBLIC_KEY_TYPE_MISMATCH")
            pub.key.verify(raw, msg)
        else:
            if not isinstance(pub.key, ec.EllipticCurvePublicKey) or not isinstance(pub.key.curve, ec.SECP256R1):
                raise ValueError("PUBLIC_KEY_TYPE_OR_CURVE_MISMATCH")
            pub.key.verify(raw, msg, ec.ECDSA(hashes.SHA256()))
    except Exception as exc:
        findings.append(_f("SIGNATURE_INVALID", seq, type(exc).__name__))


def _anchor_hash(anchor):
    value = anchor.get("record_hash")
    return value if isinstance(value, str) else None


def _anchor_seq(anchor):
    value = anchor.get("seq")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def verify(entries: Iterable[Mapping[str, Any]], public_key: PublicKeyInfo,
           anchors: Optional[Iterable[Mapping[str, Any]]] = None) -> dict:
    records = list(entries)
    findings = []
    unchecked = set()
    previous_seq = None
    previous_hash = ""

    for index, entry in enumerate(records):
        if not isinstance(entry, Mapping):
            findings.append(_f(
                "RECORD_HASH_MISMATCH", index, "entry is not a mapping"))
            continue
        if set(entry) != {"spec", "seq", "prev_hash", "record", "record_hash", "signature"}:
            findings.append(_f(
                "RECEIPT_SHAPE_INVALID", index,
                "entry fields differ from the runtimetrust-receipt-v1 schema"))
            continue
        seq = entry.get("seq")
        spec_ok = entry.get("spec") == SPEC_VERSION
        if not spec_ok:
            findings.append(_f(
                "SPEC_UNKNOWN", seq, f"spec={entry.get('spec')!r}"))

        if (isinstance(seq, bool) or not isinstance(seq, int)
                or seq < 0 or seq > 9007199254740991):
            findings.append(_f("SEQUENCE_GAP", seq, "seq is outside the safe non-negative integer range"))
        elif previous_seq is None:
            if seq != 0:
                findings.append(_f(
                    "SEQUENCE_GAP", seq, f"first seq={seq}, expected 0"))
        else:
            if seq <= previous_seq:
                findings.append(_f(
                    "SEQUENCE_REORDERED", seq, f"previous seq={previous_seq}"))
            if seq != previous_seq + 1:
                findings.append(_f(
                    "SEQUENCE_GAP", seq, f"previous seq={previous_seq}"))

        prev_hash = entry.get("prev_hash")
        if index == 0:
            if prev_hash not in ("", None):
                findings.append(_f(
                    "CHAIN_BROKEN", seq, "first prev_hash must be empty"))
        elif prev_hash != previous_hash:
            findings.append(_f(
                "CHAIN_BROKEN", seq,
                f"prev_hash={prev_hash!r}, expected={previous_hash!r}"))

        record = entry.get("record")
        if not isinstance(record, Mapping) or not isinstance(seq, int):
            findings.append(_f(
                "RECORD_HASH_MISMATCH", seq,
                "record/seq cannot be reconstructed"))
        else:
            expected = record_hash(record, seq, str(prev_hash or ""))
            if entry.get("record_hash") != expected:
                findings.append(_f(
                    "RECORD_HASH_MISMATCH", seq,
                    f"stored={str(entry.get('record_hash'))[:16]} "
                    f"computed={expected[:16]}"))

        if spec_ok:
            _verify_signature(entry, public_key, findings)
        if isinstance(record, Mapping) and "chain_mac" in record:
            unchecked.add("record.chain_mac")
        if isinstance(seq, int):
            previous_seq = seq
        if isinstance(entry.get("record_hash"), str):
            previous_hash = entry["record_hash"]

    anchor_list = list(anchors or [])
    max_unanchored_records = None
    if not anchor_list:
        findings.append(_f(
            "ANCHOR_MISSING", detail="no external anchor supplied"))
    else:
        by_hash = {
            e.get("record_hash"): e.get("seq") for e in records
            if isinstance(e, Mapping)
            and isinstance(e.get("record_hash"), str)
            and isinstance(e.get("seq"), int)
        }
        anchored = []
        for a in anchor_list:
            if not isinstance(a, Mapping):
                findings.append(_f(
                    "ANCHOR_MISMATCH", detail="anchor is not a mapping"))
                continue
            ah, aseq = _anchor_hash(a), _anchor_seq(a)
            actual_seq = by_hash.get(ah)
            valid_hash = (
                isinstance(ah, str) and len(ah) == 64
                and all(ch in "0123456789abcdef" for ch in ah)
            )
            if (set(a) != {"seq", "record_hash"} or not valid_hash
                    or aseq is None or aseq < 0 or actual_seq is None
                    or aseq != actual_seq):
                findings.append(_f(
                    "ANCHOR_MISMATCH", aseq,
                    f"anchor hash={str(ah)[:16]} not at declared chain position"))
            else:
                anchored.append(actual_seq)
        if anchored and records:
            final_seq = max(
                (e.get("seq") for e in records
                 if isinstance(e.get("seq"), int)), default=-1)
            last = max(anchored)
            max_unanchored_records = max(0, final_seq - last)
            if last < final_seq:
                findings.append(_f(
                    "ANCHOR_WINDOW_UNBOUNDED", last,
                    f"{final_seq-last} record(s) after last anchor"))

    return {
        "spec": SPEC_VERSION,
        "records": len(records),
        "public_key": {
            "algorithm": public_key.algorithm, "key_id": public_key.key_id},
        "findings": findings,
        "unchecked_fields": sorted(unchecked),
        "anchor": {
            "supplied": len(anchor_list),
            "max_unanchored_records": max_unanchored_records,
        },
    }
