"""Stable public entry for the version-2 offline receipt verifier.

This entry intentionally routes only to the hardened v2 reference verifier.
The frozen compatibility module verify_receipts_offline remains available
for historical consumers and is not selected as a fallback.
"""
from __future__ import annotations

from . import verify_receipts_offline_v2 as _v2

ENTRYPOINT_VERSION = "v2"
SPEC_VERSION = _v2.SPEC_VERSION
ALGORITHMS = _v2.ALGORITHMS
FINDING_CODES = _v2.FINDING_CODES
PublicKeyInfo = _v2.PublicKeyInfo
canonical = _v2.canonical
record_hash = _v2.record_hash
load_public_key = _v2.load_public_key
public_key_info_from_key = _v2.public_key_info_from_key
verify = _v2.verify

__all__ = [
    "ENTRYPOINT_VERSION",
    "SPEC_VERSION",
    "ALGORITHMS",
    "FINDING_CODES",
    "PublicKeyInfo",
    "canonical",
    "record_hash",
    "load_public_key",
    "public_key_info_from_key",
    "verify",
]
