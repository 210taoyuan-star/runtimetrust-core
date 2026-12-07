"""Restricted OATI detached-JWS mathematical signature experiment.

NOT a full JCS implementation or trust verifier. Accepts only ASCII strings,
lists, dictionaries, bool and null; no numbers or Unicode. No authority.
"""
import base64
import json
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, utils
from cryptography.hazmat.primitives import hashes

def require(ok):
    if not ok:
        raise ValueError("UNSUPPORTED_OR_INVALID")

def unique_pairs(pairs):
    result={}
    for key,value in pairs:
        require(key not in result)
        result[key]=value
    return result

def parse(raw):
    require(type(raw) is bytes and len(raw)<=65536)
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique_pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError("NONFINITE")))

def restricted_canonical(value,depth=0):
    require(depth<=64)
    if type(value) is str:
        require(value.isascii())
    elif type(value) is list:
        for item in value:
            restricted_canonical(item,depth+1)
    elif type(value) is dict:
        for key,item in value.items():
            require(type(key) is str and key.isascii())
            restricted_canonical(item,depth+1)
    else:
        require(value is None or type(value) is bool)
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")

def decode(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]+",value) is not None)
    result=base64.urlsafe_b64decode(value+"="*(-len(value)%4))
    require(base64.urlsafe_b64encode(result).decode().rstrip("=")==value)
    return result

def verify_math(raw,*,public_jwk,key_id):
    """Verify signature bytes against a separately supplied public key only."""
    result={"signature_math_valid":False,"trust_verified":False,"revocation_verified":False,
            "replay_verified":False,"execution_authorized":False,"conformance_verified":False}
    try:
        doc=parse(raw)
        require(type(doc) is dict and doc.get("oati_version")=="1.0")
        proof=doc["proof"]
        require(type(proof) is dict and set(proof)==set("type cryptosuite algorithm created expires verification_method proof_purpose audience nonce signature".split()))
        require(proof["type"]=="OatiJwsProof2026" and proof["proof_purpose"]=="assertionMethod")
        require(proof["verification_method"]==key_id)
        alg=proof["algorithm"]
        require(alg in ("EdDSA","ES256"))
        require(proof["cryptosuite"]==("eddsa-jcs-2022" if alg=="EdDSA" else "ecdsa-jcs-2019"))
        protected,empty,sig=proof["signature"].split(".")
        require(empty=="")
        header=parse(decode(protected))
        require(header=={"alg":alg,"b64":False,"crit":["b64"],"kid":key_id,"typ":"oati+jws"})
        unsigned=dict(doc)
        unsigned["proof"]={k:v for k,v in proof.items() if k!="signature"}
        data=protected.encode("ascii")+b"."+restricted_canonical(unsigned)
        signature=decode(sig)
        require(len(signature)==64)
        if alg=="EdDSA":
            require(public_jwk["kty"]=="OKP" and public_jwk["crv"]=="Ed25519")
            ed25519.Ed25519PublicKey.from_public_bytes(decode(public_jwk["x"])).verify(signature,data)
        else:
            require(public_jwk["kty"]=="EC" and public_jwk["crv"]=="P-256")
            x,y=decode(public_jwk["x"]),decode(public_jwk["y"])
            require(len(x)==len(y)==32)
            key=ec.EllipticCurvePublicNumbers(int.from_bytes(x,"big"),int.from_bytes(y,"big"),ec.SECP256R1()).public_key()
            der=utils.encode_dss_signature(int.from_bytes(signature[:32],"big"),int.from_bytes(signature[32:],"big"))
            key.verify(der,data,ec.ECDSA(hashes.SHA256()))
        result["signature_math_valid"]=True
    except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,OverflowError,RecursionError,InvalidSignature):
        pass
    return result
