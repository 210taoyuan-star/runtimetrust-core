"""Local single-writer reconciliation. No distributed atomicity or external attestation."""
import os
import stat
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from .control_evidence import public_hex,verify_report
from .control_witness import inventory,verify_signature
from .ir import sha256

def create_writer_key(path):
    key=Ed25519PrivateKey.generate()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()))
        f.flush();os.fsync(f.fileno())
    return public_hex(key.public_key())

def load_writer_key(path):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or (hasattr(os,"getuid") and st.st_uid!=os.getuid()):
            raise ValueError("KEY_FILE_PERMISSION")
        raw=f.read(33)
    return Ed25519PrivateKey.from_private_bytes(raw)

class WitnessBridge:
    def __init__(self,vault,client,*,writer_key):
        self.vault=vault;self.client=client;self.writer_key=writer_key
        self.pub=public_hex(writer_key.public_key())
    def _local(self):
        # One snapshot of complete, verified envelopes; only pinned writer allowed.
        from .control_vault import LIMIT
        with closing(self.vault.connect()) as db:
            db.execute("BEGIN")
            rows=db.execute("SELECT seq,run_id,pinned_key,digest,payload FROM reports ORDER BY seq LIMIT ?",(LIMIT+1,)).fetchall()
            if len(rows)>LIMIT:raise ValueError("CAPACITY")
            items=[];envelopes=[]
            for seq,*row in rows:
                e=self.vault.decode(row)
                if seq!=len(items)+1 or not verify_report(e,expected_public_key=self.pub):
                    raise ValueError("ARCHIVE_OR_WRITER_MISMATCH")
                items.append({"seq":seq,"run_id":e["report"]["run_id"],"envelope_digest":sha256(e)})
                envelopes.append(e)
            return items,envelopes
    def _head(self):
        head=self.client.latest()
        if head is not None and not verify_signature(head,expected_key=self.client.expected_key,archive_id=self.client.archive_id):
            raise ValueError("WITNESS_SIGNATURE")
        return head
    def reconcile(self,*,advance=False):
        result={"status":"UNAVAILABLE_OR_INCONSISTENT","local_count":None,"witness_count":None,
                "pending_count":None,"checkpoint":None,"external_witness":False,
                "trusted_timestamp":False,"production_approved":False}
        try:
            items,envelopes=self._local()
            result["local_count"]=len(items)
            head=self._head();remote=head["body"]["items"] if head else []
            result["witness_count"]=len(remote)
            if len(remote)>len(items) or items[:len(remote)]!=remote:
                result["status"]="HISTORY_MISMATCH";return result
            result["pending_count"]=len(items)-len(remote)
            if advance:
                for i in range(len(remote),len(items)):
                    prior=sha256(head) if head else None
                    new=self.client.append(envelopes[i],prior)
                    if not verify_signature(new,expected_key=self.client.expected_key,archive_id=self.client.archive_id) or new["body"]["items"]!=items[:i+1] or new["body"]["parent_checkpoint"]!=prior:
                        raise ValueError("RECEIPT_MISMATCH")
                    head=new
            # Re-read both sources, including after a successful append.
            current,_=self._local()
            head=self._head();remote=head["body"]["items"] if head else []
            result.update(local_count=len(current),witness_count=len(remote),checkpoint=head)
            if len(remote)>len(current) or current[:len(remote)]!=remote:
                result.update(status="HISTORY_MISMATCH",pending_count=None)
            else:
                result.update(status="MATCHED" if current==remote else "PENDING",pending_count=len(current)-len(remote))
            return result
        except Exception:
            return result
