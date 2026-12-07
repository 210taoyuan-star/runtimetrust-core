"""Offline RFC3161 binding to exact signed witness checkpoint, with separate latest pin."""
import hashlib
from datetime import datetime
from independent_verification.tsa_rfc3161_v1 import verify_response
from .control_witness import verify_signature,verify_archive
from .ir import canonical,digest,sha256

DOMAIN=b"RRCA-WITNESS-TSA-V1\x00"

def checkpoint_imprint(checkpoint,*,expected_key,archive_id):
    if not verify_signature(checkpoint,expected_key=expected_key,archive_id=archive_id):
        raise ValueError("INVALID_WITNESS_SIGNATURE")
    return hashlib.sha256(DOMAIN+canonical(checkpoint)).digest()

def verify_timestamped_archive(vault,checkpoint,response,*,expected_key,archive_id,
        expected_checkpoint_digest,ca_file,crl_file,policy_oid,earliest,latest,verification_time):
    """Trust configuration and latest checkpoint digest must be supplied independently."""
    result={"status":"INCOMPLETE","code":"NOT_VERIFIED","witness_signature_valid":False,
            "archive_matches":False,"latest_anchor_matches":False,
            "rfc3161_crypto_verified":False,"combined_verified":False,
            "external_tsa_exercised":False,"external_latest_anchor_deployed":False,
            "production_approved":False}
    try:
        digest(expected_checkpoint_digest)
        imprint=checkpoint_imprint(checkpoint,expected_key=expected_key,archive_id=archive_id)
        result["witness_signature_valid"]=True
        checked=verify_archive(vault,checkpoint,expected_key=expected_key,archive_id=archive_id,
                               expected_checkpoint_digest=expected_checkpoint_digest)
        result["archive_matches"]=checked["archive_matches"]
        result["latest_anchor_matches"]=checked["latest_anchor_matches"]
        if not isinstance(verification_time,datetime) or verification_time.utcoffset() is None:
            result.update(status="FAIL",code="TRUSTED_REFERENCE_REQUIRED")
            return result
        tsa=verify_response(response,imprint,ca_file=ca_file,crl_file=crl_file,
               policy_oid=policy_oid,earliest=earliest,latest=latest,verification_time=verification_time)
        result["rfc3161_crypto_verified"]=tsa["status"]=="VALID"
        if not checked["verified"]:
            result.update(status="FAIL",code="ARCHIVE_OR_LATEST_ANCHOR_MISMATCH")
        elif tsa["status"]!="VALID":
            result.update(status=tsa["status"],code=tsa["code"])
        else:
            result.update(status="VALID",code="CHECKPOINT_AND_TIMESTAMP_VERIFIED",combined_verified=True)
    except Exception:
        result.update(status="FAIL",code="INVALID_INPUT_OR_VERIFICATION_ERROR")
    return result
