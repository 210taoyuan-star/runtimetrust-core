from __future__ import annotations

import importlib.util
from importlib.machinery import SourceFileLoader
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def load(path, name):
    loader = SourceFileLoader(name, str(path)) if path.suffix == ".fixture" else None
    spec = importlib.util.spec_from_file_location(name, str(path), loader=loader)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


wa = load(ROOT / "independent_verification" / "external_witness.py", "external_witness_phase_a")
rs = load(ROOT / "evidence" / "recovered_runtime" / "receipt_signing.py.fixture", "receipt_signing_for_anchor")
ov = load(ROOT / "independent_verification" / "verify_receipts_offline.py", "offline_verifier_for_anchor")


class MockWitness:
    def __init__(self, *, external=False, preflight_error=None, anchor_error=None,
                 delay=0.0, verify_delay=0.0, verify_result=True,
                 wrong_hash=False, wrong_seq=False, bad_time=False,
                 empty_evidence=False):
        self.external = external
        self.preflight_error = preflight_error
        self.anchor_error = anchor_error
        self.delay = delay
        self.verify_delay = verify_delay
        self.verify_result = verify_result
        self.wrong_hash = wrong_hash
        self.wrong_seq = wrong_seq
        self.bad_time = bad_time
        self.empty_evidence = empty_evidence

    def preflight(self):
        if self.preflight_error:
            raise self.preflight_error
        return wa.WitnessRef("mock-witness", "FIXTURE", self.external)

    def anchor(self, h, seq):
        if self.delay:
            time.sleep(self.delay)
        if self.anchor_error:
            raise self.anchor_error
        return wa.AnchorReceipt(
            "mock-witness", "FIXTURE", "A-1",
            "0" * 64 if self.wrong_hash else h,
            seq + 1 if self.wrong_seq else seq,
            "not-time" if self.bad_time else datetime.now(timezone.utc).isoformat(),
            {} if self.empty_evidence else {"fixture_proof": "ok"},
        )

    def verify(self, receipt):
        if self.verify_delay:
            time.sleep(self.verify_delay)
        return self.verify_result


RESULTS = []


def check(name, cond, note=""):
    RESULTS.append({"case": name, "pass": bool(cond), "note": note})
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f" — {note}" if note else ""))


def err(fn):
    try:
        fn()
    except Exception as e:
        return str(e)
    return ""


h = "a" * 64
check("no binding has no local fallback",
      "WITNESS_BINDING_NOT_CONFIGURED" in err(lambda: wa.AnchorClient(None)))
check("mock cannot masquerade as external",
      "WITNESS_NOT_EXTERNAL" in err(lambda: wa.AnchorClient(MockWitness(), require_external=True)))
client = wa.AnchorClient(MockWitness(), require_external=False, timeout_ms=50)
receipt = client.anchor(h, 7)
check("mock contract returns exact hash/seq", receipt.record_hash == h and receipt.seq == 7)
mapping = receipt.verifier_mapping()
check("mapping carries offline-verifier anchor keys", mapping["record_hash"] == h and mapping["seq"] == 7)
check("receipt carries non-empty evidence", bool(mapping["evidence"]))
check("bad input hash refuses", "WITNESS_INPUT_INVALID" in err(lambda: client.anchor("xyz", 1)))
check("bad input seq refuses", "WITNESS_INPUT_INVALID" in err(lambda: client.anchor(h, -1)))
check("wrong returned hash refuses",
      "WITNESS_MISMATCH" in err(lambda: wa.AnchorClient(MockWitness(wrong_hash=True), require_external=False).anchor(h, 1)))
check("wrong returned seq refuses",
      "WITNESS_MISMATCH" in err(lambda: wa.AnchorClient(MockWitness(wrong_seq=True), require_external=False).anchor(h, 1)))
check("bad anchored_at refuses",
      "WITNESS_RECEIPT_INVALID" in err(lambda: wa.AnchorClient(MockWitness(bad_time=True), require_external=False).anchor(h, 1)))
check("empty evidence refuses",
      "WITNESS_RECEIPT_INVALID" in err(lambda: wa.AnchorClient(MockWitness(empty_evidence=True), require_external=False).anchor(h, 1)))
check("invalid proof refuses",
      "WITNESS_PROOF_INVALID" in err(lambda: wa.AnchorClient(MockWitness(verify_result=False), require_external=False).anchor(h, 1)))
check("preflight unavailable named-refuses",
      "WITNESS_UNAVAILABLE" in err(lambda: wa.AnchorClient(
          MockWitness(preflight_error=wa.WitnessBindingError("WITNESS_UNAVAILABLE", "down")),
          require_external=False)))
check("anchor access denied named-refuses",
      "WITNESS_ACCESS_DENIED" in err(lambda: wa.AnchorClient(
          MockWitness(anchor_error=wa.WitnessBindingError("WITNESS_ACCESS_DENIED", "no")),
          require_external=False).anchor(h, 1)))
slow = wa.AnchorClient(MockWitness(delay=.12), require_external=False, timeout_ms=30)
t0 = time.monotonic(); e = err(lambda: slow.anchor(h, 1)); dt = (time.monotonic() - t0) * 1000
check("anchor timeout bounded", "WITNESS_ANCHOR_TIMEOUT" in e and dt < 120, f"{dt:.1f}ms")
slowv = wa.AnchorClient(MockWitness(verify_delay=.12), require_external=False, timeout_ms=30)
check("verify timeout named-refuses", "WITNESS_VERIFY_TIMEOUT" in err(lambda: slowv.anchor(h, 1)))
check("invalid timeout fail-closed",
      "WITNESS_TIMEOUT_INVALID" in err(lambda: wa.AnchorClient(MockWitness(), timeout_ms=0, require_external=False)))

priv = ed25519.Ed25519PrivateKey.generate()
with tempfile.TemporaryDirectory() as d:
    key_path = Path(d) / "k.pem"
    key_path.write_bytes(priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    prior = os.environ.get("RRCA_RECEIPT_PRIVATE_KEY_FILE")
    os.environ["RRCA_RECEIPT_PRIVATE_KEY_FILE"] = str(key_path)
    try:
        signer = rs.Signer("file")
        e0 = signer.sign({"d": 0}, 0, "")
        e1 = signer.sign({"d": 1}, 1, e0["record_hash"])
    finally:
        if prior is None:
            os.environ.pop("RRCA_RECEIPT_PRIVATE_KEY_FILE", None)
        else:
            os.environ["RRCA_RECEIPT_PRIVATE_KEY_FILE"] = prior

    final_anchor = wa.AnchorClient(MockWitness(), require_external=False).anchor(
        e1["record_hash"], e1["seq"])
    check("anchors exact real receipt chain head",
          final_anchor.record_hash == e1["record_hash"] and final_anchor.seq == e1["seq"])

    pub = serialization.load_pem_public_key(signer.public_key.public_pem.encode())
    pub_info = ov.public_key_info_from_key(pub)
    report = ov.verify([e0, e1], pub_info, [final_anchor.verifier_mapping()])
    check("final anchor is accepted by offline verifier with no findings",
          report["findings"] == [] and report["anchor"]["max_unanchored_records"] == 0,
          str(report["findings"]))

    stale_anchor = wa.AnchorClient(MockWitness(), require_external=False).anchor(
        e0["record_hash"], e0["seq"])
    stale_report = ov.verify([e0, e1], pub_info, [stale_anchor.verifier_mapping()])
    codes = [f["code"] for f in stale_report["findings"]]
    check("offline verifier detects records after stale anchor",
          "ANCHOR_WINDOW_UNBOUNDED" in codes, str(codes))

passed = sum(r["pass"] for r in RESULTS)
print(f"RESULT {passed}/{len(RESULTS)} PASS")
raise SystemExit(0 if passed == len(RESULTS) else 1)
