"""Offline RFC3161 response verification candidate using OpenSSL 3.
Trust roots, CRLs, policy OID and time bounds must come from the operator,
not the submitted evidence. No network fetching. Local test CA is not a
production trust authority. Only SHA256 message imprints are supported.
"""
from __future__ import annotations
import os
import re
import subprocess  # nosec B404 -- the RFC3161 verifier requires the fixed system OpenSSL binary
import tempfile
from datetime import datetime, timezone
from pathlib import Path

TRUSTED_OPENSSL = "/usr/bin/openssl"

def verify_response(response, imprint, *, ca_file, crl_file, policy_oid,
                    earliest, latest, openssl=TRUSTED_OPENSSL, verification_time=None):
    def out(status, code):
        return {"status": status, "code": code, "production_approved": False}
    if openssl != TRUSTED_OPENSSL:
        return out("FAIL", "TSA_OPENSSL_PATH_UNTRUSTED")
    if response is None:
        return out("INCOMPLETE", "TSA_PROOF_MISSING")
    if crl_file is None:
        return out("INCOMPLETE", "TSA_REVOCATION_EVIDENCE_MISSING")
    try:
        # Legacy callers retain their explicit latest-based trust reference.
        # Integrated callers supply an independent, operator-trusted time.
        reference = latest if verification_time is None else verification_time
        if (not isinstance(response, bytes) or not 0 < len(response) <= 1048576
                or not isinstance(imprint, bytes) or len(imprint) != 32
                or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", policy_oid)
                or earliest.utcoffset() is None or latest.utcoffset() is None
                or earliest > latest
                or not isinstance(reference, datetime) or reference.utcoffset() is None):
            return out("FAIL", "TSA_INPUT_INVALID")
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p/"reply.der").write_bytes(response)
            (p/"empty-ca").mkdir()
            # Explicit operator trust store, no system trust paths or AIA retrieval.
            (p/"trust.pem").write_bytes(Path(ca_file).read_bytes() + b"\n" + Path(crl_file).read_bytes())
            def run(*args):
                return subprocess.run([TRUSTED_OPENSSL, *args], capture_output=True, timeout=10,  # nosec B603 -- fixed executable and argv-only verifier
                                      env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TZ":"UTC","SSL_CERT_DIR":str(p/"empty-ca"),"SSL_CERT_FILE":str(p/"trust.pem"),"OPENSSL_CONF":"/dev/null"},
                                      cwd=directory, check=False)  # nosec B603 -- fixed executable, argv-only constants, isolated cwd/env
            r = run("ts","-verify","-in","reply.der","-digest",imprint.hex(),
                    "-CAfile","trust.pem","-CApath","empty-ca",
                    "-crl_check_all","-attime",str(int(reference.timestamp())))
            if r.returncode != 0:
                return {**out("FAIL","TSA_CRYPTO_OR_TRUST_INVALID"), "diagnostic": r.stderr.decode("utf-8", errors="replace")[-2000:]}
            r = run("ts","-reply","-in","reply.der","-text")
            if r.returncode != 0:
                return out("FAIL","TSA_PARSE_INVALID")
            text = r.stdout.decode("ascii", errors="strict")
            def field(name):
                values = re.findall(r"^"+re.escape(name)+r":\s*(.*?)\s*$", text, re.M)
                if len(values) != 1:
                    raise ValueError("ambiguous field")
                return values[0]
            if field("Hash Algorithm") != "sha256":
                return out("FAIL","TSA_HASH_ALGORITHM_UNSUPPORTED")
            if field("Policy OID") != policy_oid:
                return out("FAIL","TSA_POLICY_MISMATCH")
            t = datetime.strptime(field("Time stamp"), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
            if not earliest <= t <= min(latest, reference):
                return out("FAIL","TSA_TIME_OUTSIDE_WINDOW")
            return out("VALID","TSA_RFC3161_VERIFIED")
    except Exception:
        return out("FAIL","TSA_VERIFICATION_ERROR")
