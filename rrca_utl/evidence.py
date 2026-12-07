"""Unsigned digest envelope. NOT a signature, SCITT receipt, or authenticity proof."""
from .ir import sha256

def envelope(ir, decision):
    body = {"schema":"rrca.evaluation-evidence.v0.1","ir":ir.record(),"decision":decision,
            "claim_boundary":{"signed":False,"scitt_registered":False,"external_tsa":False,
                              "execution_verified":False,"production_approved":False}}
    return {"body":body,"sha256":sha256(body)}

def matches_expected_digest(record, expected_digest):
    """Only equality to an independently obtained digest; no trust in embedded digest."""
    try:
        return record["sha256"] == expected_digest == sha256(record["body"])
    except (KeyError,TypeError,ValueError):
        return False
