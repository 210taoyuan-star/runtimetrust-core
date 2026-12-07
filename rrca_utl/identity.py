"""Pinned-key RS256 access-token adapter, offline laboratory profile.

Not OIDC discovery, live Entra integration, revocation or execution authorization.
Configuration and clock must be supplied by the trusted host, never the agent.
"""
import base64
import hashlib
import json
import re
from dataclasses import dataclass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

class IdentityError(ValueError):
    pass

def require(condition, code):
    if not condition:
        raise IdentityError(code)

def decode(part):
    require(type(part) is str and re.fullmatch(r"[A-Za-z0-9_-]+",part) is not None,"TOKEN_ENCODING")
    try:
        raw=base64.urlsafe_b64decode(part+"="*(-len(part)%4))
        require(base64.urlsafe_b64encode(raw).decode().rstrip("=")==part,"TOKEN_ENCODING")
        return raw
    except (ValueError,TypeError) as exc:
        raise IdentityError("TOKEN_ENCODING") from exc

def pairs(items):
    result={}
    for key,value in items:
        require(key not in result,"DUPLICATE_JSON_KEY")
        result[key]=value
    return result

def obj(part):
    try:
        value=json.loads(decode(part).decode("utf-8"),object_pairs_hook=pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise IdentityError("TOKEN_JSON") from exc
    require(type(value) is dict,"TOKEN_JSON")
    return value

def nonempty(value):
    return type(value) is str and 0<len(value)<=512 and value.strip()==value

@dataclass(frozen=True)
class IdentityIR:
    issuer: str
    tenant: str
    subject: str
    client_id: str
    audience: str
    scopes: tuple
    issued_at: int
    expires_at: int
    credential_digest: str
    def record(self):
        return {"schema":"rrca.identity-ir.v0.1","issuer":self.issuer,"tenant":self.tenant,
                "subject":self.subject,"client_id":self.client_id,"audience":self.audience,
                "scopes":list(self.scopes),"issued_at":self.issued_at,"expires_at":self.expires_at,
                "credential_digest":self.credential_digest,
                "profile":"PINNED_RS256_LAB","delegation_verified":False,
                "revocation_verified":False,"conditional_access_verified":False}

class PinnedAccessTokenAdapter:
    def __init__(self, *, issuer, tenant, audience, keys, allowed_clients, max_age=300):
        require(all(nonempty(x) for x in (issuer,tenant,audience)),"CONFIG_INVALID")
        require(type(max_age) is int and 0<max_age<=3600,"CONFIG_INVALID")
        require(type(keys) is dict and bool(keys),"CONFIG_KEYS")
        for kid,key in keys.items():
            require(nonempty(kid) and isinstance(key,rsa.RSAPublicKey) and key.key_size>=2048,"CONFIG_KEYS")
        require(type(allowed_clients) in (tuple,list) and bool(allowed_clients) and all(nonempty(x) for x in allowed_clients),"CONFIG_CLIENTS")
        self._issuer,self._tenant,self._audience=issuer,tenant,audience
        self._keys=dict(keys)
        self._clients=frozenset(allowed_clients)
        self._max_age=max_age
    def verify(self, credential, *, now):
        require(type(now) is int and now>=0,"CLOCK_INVALID")
        require(type(credential) is str and 0<len(credential)<=16384,"TOKEN_INVALID")
        parts=credential.split(".")
        require(len(parts)==3,"TOKEN_INVALID")
        header=obj(parts[0])
        require(set(header)=={"alg","kid","typ"} and header["alg"]=="RS256" and header["typ"]=="at+jwt","TOKEN_HEADER")
        kid=header["kid"]
        require(nonempty(kid) and kid in self._keys,"KEY_UNTRUSTED")
        try:
            self._keys[kid].verify(decode(parts[2]),(".".join(parts[:2])).encode("ascii"),padding.PKCS1v15(),hashes.SHA256())
        except InvalidSignature as exc:
            raise IdentityError("SIGNATURE_INVALID") from exc
        claims=obj(parts[1])
        require(claims.get("iss")==self._issuer,"ISSUER_INVALID")
        require(claims.get("tid")==self._tenant,"TENANT_INVALID")
        require(claims.get("aud")==self._audience,"AUDIENCE_INVALID")
        require(nonempty(claims.get("sub")),"SUBJECT_INVALID")
        client=claims.get("client_id")
        require(nonempty(client) and client in self._clients,"CLIENT_INVALID")
        iat,nbf,exp=(claims.get(k) for k in ("iat","nbf","exp"))
        require(all(type(x) is int for x in (iat,nbf,exp)),"TIME_INVALID")
        require(0<=iat<=now and 0<=nbf<=now<exp and iat<exp and nbf<exp and now-iat<=self._max_age and exp-iat<=self._max_age,"TIME_INVALID")
        scope=claims.get("scope")
        require(nonempty(scope),"SCOPE_INVALID")
        scopes=scope.split(" ")
        require(all(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",s) for s in scopes) and len(set(scopes))==len(scopes),"SCOPE_INVALID")
        # This lab profile does not support delegation or token exchange.
        require(not any(k in claims for k in ("act","may_act","delegated_subject","obo")),"DELEGATION_UNSUPPORTED")
        return IdentityIR(self._issuer,self._tenant,claims["sub"],client,self._audience,
                          tuple(sorted(scopes)),iat,exp,hashlib.sha256(credential.encode("ascii")).hexdigest())
