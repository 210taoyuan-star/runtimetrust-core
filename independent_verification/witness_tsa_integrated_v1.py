"""Strict Witness + RFC3161 composition; no optional TSA or caller callback."""
from datetime import timedelta
from collections.abc import Mapping
from . import witness_crypto_v1 as witness
from . import tsa_rfc3161_v1 as tsa

def verify_integrated(entries, runtime_public_key, anchor, *,
                      trusted_witnesses, expected_chain_id,
                      trusted_event_time, trusted_now, max_delay_seconds,
                      ca_file, crl_file, policy_oid, max_tsa_delay_seconds):
    def result(status, code, **extra):
        return dict(status=status, code=code, production_approved=False,
                    formal_clean_room=False, **extra)
    if type(max_tsa_delay_seconds) is not int or max_tsa_delay_seconds < 0:
        return result("FAIL", "TSA_POLICY_INVALID")
    if not isinstance(anchor, Mapping):
        return result("INCOMPLETE" if anchor is None else "FAIL", "ANCHOR_MISSING_OR_INVALID")
    tsa_result = None
    def verify_tsa(imprint, proof):
        nonlocal tsa_result
        # Timestamp must cover the actual signed witness payload + signature.
        # Allow one second of RFC3161 whole-second encoding precision.
        at = witness.timestamp(anchor["payload"]["anchored_at"])
        earliest = max(trusted_event_time, at - timedelta(seconds=1))
        latest = min(trusted_now, at + timedelta(seconds=max_tsa_delay_seconds),
                     trusted_event_time + timedelta(seconds=max_delay_seconds))
        tsa_result = tsa.verify_response(proof, imprint, ca_file=ca_file,
                      crl_file=crl_file, policy_oid=policy_oid,
                      earliest=earliest, latest=latest,
                      verification_time=trusted_now)
        return tsa_result["status"] == "VALID"
    w = witness.verify_chain(entries, runtime_public_key, anchor,
          trusted_witnesses=trusted_witnesses, expected_chain_id=expected_chain_id,
          trusted_event_time=trusted_event_time, trusted_now=trusted_now,
          max_delay_seconds=max_delay_seconds, require_tsa=True,
          tsa_verifier=verify_tsa)
    if tsa_result is not None and tsa_result["status"] != "VALID":
        return result(tsa_result["status"], tsa_result["code"], witness_result=w, tsa_result=tsa_result)
    if w["status"] != "VALID":
        return result(w["status"], w["code"], witness_result=w)
    if tsa_result is None:
        return result("INCOMPLETE", "TSA_NOT_EXECUTED")
    return result("VALID","WITNESS_AND_TSA_VERIFIED", witness_result=w, tsa_result=tsa_result)
