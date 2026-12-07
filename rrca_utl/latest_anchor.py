"""Operator-pinned checkpoint floor. Local verification lab, not external custody."""
from .control_witness import verify_signature
from .ir import sha256,digest

def check_floor(head,anchor,*,expected_key,archive_id,expected_anchor_digest):
    """Exact checkpoint floor or append-only inventory extension.
    A newer signed head is only a prefix extension, not a verified chain proof.
    """
    try:
        digest(expected_anchor_digest)
        if not verify_signature(anchor,expected_key=expected_key,archive_id=archive_id):
            return "ANCHOR_INVALID"
        if sha256(anchor)!=expected_anchor_digest:return "ANCHOR_INVALID"
        if head is None:return "ROLLBACK"
        if not verify_signature(head,expected_key=expected_key,archive_id=archive_id):
            return "HEAD_INVALID"
        a=anchor["body"]["items"];b=head["body"]["items"]
        if len(b)<len(a):return "ROLLBACK"
        if b[:len(a)]!=a:return "HISTORY_MISMATCH"
        if len(b)==len(a):
            return "MATCHED" if sha256(head)==expected_anchor_digest else "HISTORY_MISMATCH"
        return "UNPINNED_EXTENSION"
    except Exception:
        return "ANCHOR_INVALID"

class AnchoredBridge:
    """Strict read-only verification of exact separately supplied latest checkpoint.
    Newer heads require operator review and new pin; never auto-promote.
    """
    def __init__(self,bridge,*,anchor,expected_anchor_digest):
        self.bridge=bridge;self.anchor=anchor;self.expected_anchor_digest=expected_anchor_digest
    def verify(self):
        result={"status":"UNAVAILABLE","verified":False,"external_anchor_deployed":False,
                "trusted_timestamp":False,"production_approved":False}
        try:
            head=self.bridge._head()
            state=check_floor(head,self.anchor,expected_key=self.bridge.client.expected_key,
                              archive_id=self.bridge.client.archive_id,
                              expected_anchor_digest=self.expected_anchor_digest)
            result["status"]=state
            if state!="MATCHED":return result
            items,_=self.bridge._local()
            if items!=head["body"]["items"]:
                result["status"]="ARCHIVE_MISMATCH";return result
            # Reject a change during the observation interval.
            if self.bridge._head()!=head:
                result["status"]="HEAD_CHANGED";return result
            result["verified"]=True
        except Exception:
            result["status"]="UNAVAILABLE"
        return result
