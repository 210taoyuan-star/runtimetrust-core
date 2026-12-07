"""Local lab report signatures. Pinned public key required; no external attestation."""
import argparse
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.exceptions import InvalidSignature
from .ir import canonical,sha256

SCHEMA="rrca.control-signed-envelope.v0.1"
DOMAIN=b"RRCA-CONTROL-REPORT-V1\x00"
def public_hex(key):
    return key.public_bytes(Encoding.Raw,PublicFormat.Raw).hex()

def sign_report(result,key):
    report=result["report"]
    if result["sha256"]!=sha256(report):
        raise ValueError("REPORT_DIGEST_MISMATCH")
    body={"schema":SCHEMA,"algorithm":"Ed25519","report":report,
          "sha256":result["sha256"],"signer_public_key":public_hex(key.public_key()),
          "trust_scope":"EPHEMERAL_LOCAL_LAB"}
    return {**body,"signature":key.sign(DOMAIN+canonical(body)).hex()}

def verify_report(envelope,*,expected_public_key,expected_digest=None):
    """Authenticates bytes relative to independently trusted key, not test truth."""
    try:
        if type(envelope) is not dict or set(envelope)!={"schema","algorithm","report","sha256","signer_public_key","trust_scope","signature"}:
            return False
        if envelope["schema"]!=SCHEMA or envelope["algorithm"]!="Ed25519" or envelope["trust_scope"]!="EPHEMERAL_LOCAL_LAB":
            return False
        if type(expected_public_key) is not str or len(expected_public_key)!=64 or expected_public_key!=envelope["signer_public_key"]:
            return False
        report=envelope["report"]
        if envelope["sha256"]!=sha256(report) or (expected_digest is not None and expected_digest!=envelope["sha256"]):
            return False
        if report["log_sha256"]!=hashlib.sha256(report["raw_log"].encode("utf-8")).hexdigest():
            return False
        sig=envelope["signature"]
        if type(sig) is not str or len(sig)!=128 or bytes.fromhex(sig).hex()!=sig:
            return False
        body={k:v for k,v in envelope.items() if k!="signature"}
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_public_key)).verify(bytes.fromhex(sig),DOMAIN+canonical(body))
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,AttributeError,OverflowError,RecursionError):
        return False

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("DUPLICATE_JSON_KEY")
        out[k]=v
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("report",type=Path)
    p.add_argument("--public-key",required=True,help="Independently trusted 64-character raw Ed25519 public key hex")
    p.add_argument("--expected-digest")
    args=p.parse_args()
    try:
        with args.report.open("rb") as f:raw=f.read(1048577)
        if len(raw)>1048576:raise ValueError("REPORT_TOO_LARGE")
        obj=json.loads(raw,object_pairs_hook=unique_pairs)
        ok=verify_report(obj,expected_public_key=args.public_key,expected_digest=args.expected_digest)
    except (OSError,ValueError,RecursionError):ok=False
    print(json.dumps({"signature_and_integrity_verified":ok,"test_truth_independently_verified":False,
                      "bank_production_approved":False}))
    raise SystemExit(0 if ok else 1)

if __name__=="__main__":main()
