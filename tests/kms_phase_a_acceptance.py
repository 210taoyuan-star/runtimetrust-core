from __future__ import annotations
import base64, contextlib, hashlib, importlib.machinery, importlib.util, os, tempfile, time, sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PATCHED = ROOT / "artifacts" / "kms-binding-phase-a" / "receipt_signing.py"
CANONICAL = ROOT / "evidence" / "recovered_runtime" / "receipt_signing.py.fixture"

def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m

old = load(CANONICAL, "receipt_signing_old")
new = load(PATCHED, "receipt_signing_phase_a")

@contextlib.contextmanager
def envset(**kw):
    prior = {k: os.environ.get(k) for k in kw}
    try:
        for k, v in kw.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = str(v)
        yield
    finally:
        for k, v in prior.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v

def pubref(priv):
    pub = priv.public_key()
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    pem = pub.public_bytes(serialization.Encoding.PEM,
                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    alg = "Ed25519" if isinstance(priv, ed25519.Ed25519PrivateKey) else "ECDSA-P256-SHA256"
    return new.PublicKeyRef(alg, hashlib.sha256(der).hexdigest()[:16], pem)

def verify_env(envelope, ref):
    pub = serialization.load_pem_public_key(ref.public_pem.encode())
    sig = base64.b64decode(envelope["signature"]["value"])
    msg = envelope["record_hash"].encode("ascii")
    if ref.algorithm == "Ed25519":
        pub.verify(sig, msg)
    else:
        pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
    return True

class MockKMS:
    hsm_backed = False
    def __init__(self, priv, *, preflight_error=None, sign_error=None,
                 sign_delay=0.0, public_delay=0.0, bad_sig=False,
                 bad_key_id=False, algorithm_override=None):
        self.current = priv
        self.keys = {}
        self.preflight_error = preflight_error
        self.sign_error = sign_error
        self.sign_delay = sign_delay
        self.public_delay = public_delay
        self.bad_sig = bad_sig
        self.bad_key_id = bad_key_id
        self.algorithm_override = algorithm_override
        self._remember(priv)
    def _remember(self, priv):
        r = pubref(priv); self.keys[r.key_id] = (priv, r); return r
    def rotate(self, priv):
        self.current = priv; self._remember(priv)
    def preflight(self):
        if self.preflight_error: raise self.preflight_error
        return self._remember(self.current)
    def sign(self, msg):
        if self.sign_delay: time.sleep(self.sign_delay)
        if self.sign_error: raise self.sign_error
        r = self._remember(self.current)
        alg = self.algorithm_override or r.algorithm
        if isinstance(self.current, ed25519.Ed25519PrivateKey):
            sig = self.current.sign(msg)
        else:
            sig = self.current.sign(msg, ec.ECDSA(hashes.SHA256()))
        if self.bad_sig: sig = b"\x00" * max(1, len(sig))
        kid = "0" * 16 if self.bad_key_id else r.key_id
        return alg, kid, sig
    def public_key(self, key_id):
        if self.public_delay: time.sleep(self.public_delay)
        if key_id not in self.keys:
            raise new.KMSBindingError("KMS_KEY_NOT_FOUND", key_id)
        return self.keys[key_id][1]

RESULTS=[]
def check(name, cond, note=""):
    RESULTS.append({"case": name, "pass": bool(cond), "note": note})
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f" — {note}" if note else ""))

def err(fn):
    try: fn()
    except Exception as e: return str(e)
    return ""

fixture_bytes=CANONICAL.read_bytes()
fixture_blob=hashlib.sha1(f"blob {len(fixture_bytes)}".encode("ascii")+bytes([0])+fixture_bytes, usedforsecurity=False).hexdigest()
check("recovered source fixture Git blob unchanged",
      fixture_blob=="d92ff7260689552c4e0957051cc9a5a98b281f83",fixture_blob)

record={"decision":"ALLOW","x":1}; prev="0"*64
ed=ed25519.Ed25519PrivateKey.generate()
pem=ed.private_bytes(serialization.Encoding.PEM,
                     serialization.PrivateFormat.PKCS8,
                     serialization.NoEncryption())

with tempfile.TemporaryDirectory() as d:
    kp=Path(d)/"k.pem"; kp.write_bytes(pem)
    with envset(RRCA_RECEIPT_PRIVATE_KEY_FILE=str(kp),RRCA_RECEIPT_REQUIRE_HSM=None):
        check("legacy file-provider Ed25519 envelope byte-equivalent",
              old.Signer("file").sign(record,1,prev)==new.Signer("file").sign(record,1,prev))
with envset(RRCA_RECEIPT_PRIVATE_KEY_PEM=pem.decode(),RRCA_RECEIPT_REQUIRE_HSM=None):
    check("legacy env-provider Ed25519 envelope byte-equivalent",
          old.Signer("env").sign(record,1,prev)==new.Signer("env").sign(record,1,prev))
with tempfile.TemporaryDirectory() as d:
    kp=Path(d)/"k.pem"; kp.write_bytes(pem)
    with envset(RRCA_RECEIPT_PRIVATE_KEY_FILE=str(kp),RRCA_RECEIPT_REQUIRE_HSM="1"):
        check("REQUIRE_HSM=1 refuses file","PROVIDER_NOT_HSM_BACKED" in err(lambda:new.Signer("file")))
with envset(RRCA_RECEIPT_PRIVATE_KEY_PEM=pem.decode(),RRCA_RECEIPT_REQUIRE_HSM="1"):
    check("REQUIRE_HSM=1 refuses env","PROVIDER_NOT_HSM_BACKED" in err(lambda:new.Signer("env")))
with envset(RRCA_RECEIPT_PRIVATE_KEY_PEM=pem.decode(),RRCA_RECEIPT_REQUIRE_HSM=None):
    check("kms without binding never falls back","KMS_BINDING_NOT_CONFIGURED" in err(lambda:new.Signer("kms")))

k1=ed25519.Ed25519PrivateKey.generate(); m=MockKMS(k1)
with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
    s=new.Signer("kms",kms_binding=m,kms_timeout_ms=100)
    e1=s.sign(record,1,prev); r1=m.public_key(e1["signature"]["key_id"])
    check("mock KMS Ed25519 sign verifies",verify_env(e1,r1))
    check("kms Signer holds no private key",s._priv is None)
    s._kms = None
    check("missing KMS binding at sign time named-refuses",
          "KMS_BINDING_NOT_CONFIGURED" in err(lambda:s.sign(record,1,prev)))
    s._kms = m
    check("canonical DER key_id",e1["signature"]["key_id"]==r1.key_id)

k2=ed25519.Ed25519PrivateKey.generate(); m.rotate(k2)
e2=s.sign({"decision":"REVIEW"},2,e1["record_hash"]); r2=m.public_key(e2["signature"]["key_id"])
check("rotation changes immutable key_id",r1.key_id!=r2.key_id)
check("new key verifies",verify_env(e2,r2))
check("old key retained for historical verification",verify_env(e1,r1))
check("Signer public ref updates after self-verify",s.public_key.key_id==r2.key_id)
s._pub_ref = None
check("missing public key ref named-refuses",
      "PUBLIC_KEY_NOT_INITIALIZED" in err(lambda:s.public_key))
s._pub_ref = r2

for code in ("KMS_KEY_NOT_FOUND","KMS_ACCESS_DENIED","KMS_UNAVAILABLE"):
    mm=MockKMS(k1,preflight_error=new.KMSBindingError(code,"fixture"))
    with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
        check(f"preflight {code} named-refuses",
              code in err(lambda:new.Signer("kms",kms_binding=mm,kms_timeout_ms=50)))

with envset(RRCA_RECEIPT_REQUIRE_HSM="1"):
    check("mock binding cannot masquerade as HSM",
          "KMS_BINDING_NOT_HSM_BACKED" in err(
              lambda:new.Signer("kms",kms_binding=MockKMS(k1),kms_timeout_ms=50)))

mm=MockKMS(k1,sign_error=new.KMSBindingError("KMS_UNAVAILABLE","down"))
with envset(RRCA_RECEIPT_PRIVATE_KEY_PEM=pem.decode(),RRCA_RECEIPT_REQUIRE_HSM=None):
    ss=new.Signer("kms",kms_binding=mm,kms_timeout_ms=50)
    check("sign outage does not fallback local key",
          "KMS_UNAVAILABLE" in err(lambda:ss.sign(record,1,prev)))

mm=MockKMS(k1,sign_delay=0.15)
with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
    ss=new.Signer("kms",kms_binding=mm,kms_timeout_ms=30)
    t=time.monotonic(); e=err(lambda:ss.sign(record,1,prev)); dt=(time.monotonic()-t)*1000
    check("sign timeout named and bounded","KMS_SIGN_TIMEOUT" in e and dt<120,f"{dt:.1f}ms")

for name,mm,want in (
    ("invalid KMS signature self-refuses",MockKMS(k1,bad_sig=True),"KMS_SIGNATURE_INVALID"),
    ("wrong key_id named-refuses",MockKMS(k1,bad_key_id=True),"KMS_KEY_NOT_FOUND"),
    ("unknown KMS algorithm named-refuses",MockKMS(k1,algorithm_override="RSA-PSS"),"KMS_ALGORITHM_UNSUPPORTED"),
):
    with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
        ss=new.Signer("kms",kms_binding=mm,kms_timeout_ms=50)
        check(name,want in err(lambda:ss.sign(record,1,prev)))

mm=MockKMS(k1,public_delay=0.12)
with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
    ss=new.Signer("kms",kms_binding=mm,kms_timeout_ms=30)
    check("public-key fetch timeout named-refuses",
          "KMS_PUBLIC_KEY_TIMEOUT" in err(lambda:ss.sign(record,1,prev)))

ec1=ec.generate_private_key(ec.SECP256R1()); mm=MockKMS(ec1)
with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
    ss=new.Signer("kms",kms_binding=mm,kms_timeout_ms=100)
    ee=ss.sign(record,1,prev); rr=mm.public_key(ee["signature"]["key_id"])
    check("mock KMS ECDSA-P256 happy path",
          ee["signature"]["algorithm"]=="ECDSA-P256-SHA256" and verify_env(ee,rr))

with envset(RRCA_RECEIPT_REQUIRE_HSM=None):
    check("invalid timeout config fail-closed",
          "KMS_TIMEOUT_INVALID" in err(lambda:new.Signer("kms",kms_binding=MockKMS(k1),kms_timeout_ms=0)))

passed=sum(r["pass"] for r in RESULTS)
print(f"RESULT {passed}/{len(RESULTS)} PASS")
raise SystemExit(0 if passed==len(RESULTS) else 1)
