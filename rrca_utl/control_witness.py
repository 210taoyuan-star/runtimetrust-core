"""Local independent-key archive checkpoint lab; not remote witness or TSA."""
import re
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .control_evidence import public_hex
from .control_vault import LIMIT
from .ir import canonical,sha256,token,digest

DOMAIN=b"RRCA-CONTROL-WITNESS-V1\x00"
SCHEMA="rrca.control-witness.lab.v0.1"

def inventory(vault):
    """Read and validate full envelopes in one SQLite snapshot."""
    with closing(vault.connect()) as db:
        db.execute("BEGIN")
        rows=db.execute("SELECT seq,run_id,pinned_key,digest,payload FROM reports ORDER BY seq LIMIT ?",(LIMIT+1,)).fetchall()
        if len(rows)>LIMIT:raise ValueError("CAPACITY")
        result=[]
        for seq,*row in rows:
            obj=vault.decode(row)
            if seq!=len(result)+1:raise ValueError("SEQUENCE_GAP")
            result.append({"seq":seq,"run_id":obj["report"]["run_id"],"envelope_digest":sha256(obj)})
        return result

def sign_checkpoint(vault,*,key,archive_id,previous=None):
    """Caller must independently authorize the initial inventory and each new report."""
    token(archive_id)
    if not isinstance(key,Ed25519PrivateKey):raise ValueError("KEY_INVALID")
    items=inventory(vault)
    pub=public_hex(key.public_key())
    parent=None
    if previous is not None:
        if not verify_signature(previous,expected_key=pub,archive_id=archive_id):
            raise ValueError("PREVIOUS_INVALID")
        old=previous["body"]["items"]
        if len(items)<=len(old) or items[:len(old)]!=old:
            raise ValueError("NON_APPEND_CHANGE")
        parent=sha256(previous)
    body={"schema":SCHEMA,"archive_id":archive_id,"items":items,"count":len(items),
          "parent_checkpoint":parent,"witness_key":pub}
    return {"body":body,"signature":key.sign(DOMAIN+canonical(body)).hex()}

def verify_signature(checkpoint,*,expected_key,archive_id):
    try:
        if type(checkpoint) is not dict or set(checkpoint)!={"body","signature"}:return False
        b=checkpoint["body"]
        if type(b) is not dict or set(b)!={"schema","archive_id","items","count","parent_checkpoint","witness_key"}:return False
        if b["schema"]!=SCHEMA or b["archive_id"]!=token(archive_id) or b["witness_key"]!=expected_key:return False
        digest(expected_key)
        if b["parent_checkpoint"] is not None:digest(b["parent_checkpoint"])
        if type(b["items"]) is not list or len(b["items"])>LIMIT or type(b["count"]) is not int or b["count"]!=len(b["items"]):return False
        seen=set()
        for i,item in enumerate(b["items"],1):
            if type(item) is not dict or set(item)!={"seq","run_id","envelope_digest"} or type(item["seq"]) is not int or item["seq"]!=i:return False
            rid=item["run_id"]
            if type(rid) is not str or not re.fullmatch(r"[0-9a-f]{32}",rid) or rid in seen:return False
            seen.add(rid);digest(item["envelope_digest"])
        sig=checkpoint["signature"]
        if type(sig) is not str or not re.fullmatch(r"[0-9a-f]{128}",sig):return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_key)).verify(bytes.fromhex(sig),DOMAIN+canonical(b))
        return True
    except (ValueError,TypeError,KeyError,InvalidSignature,AttributeError,OverflowError,RecursionError):
        return False

def verify_archive(vault,checkpoint,*,expected_key,archive_id,expected_checkpoint_digest):
    """A separately retained latest checkpoint digest is mandatory."""
    result={"signature_valid":False,"latest_anchor_matches":False,"archive_matches":False,
            "verified":False,"external_witness_integrated":False,"trusted_timestamp":False,
            "production_approved":False,"verification_error":None}
    try:
        if not verify_signature(checkpoint,expected_key=expected_key,archive_id=archive_id):return result
        result["signature_valid"]=True
        result["latest_anchor_matches"]=digest(expected_checkpoint_digest)==sha256(checkpoint)
        result["archive_matches"]=inventory(vault)==checkpoint["body"]["items"]
        result["verified"]=result["latest_anchor_matches"] and result["archive_matches"]
    except Exception as exc:
        result["verified"]=False
        result["verification_error"]=type(exc).__name__
    return result
