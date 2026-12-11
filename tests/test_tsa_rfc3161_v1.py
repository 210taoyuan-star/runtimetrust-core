import hashlib
import os
import subprocess  # nosec B404 -- fixture generation uses fixed local OpenSSL commands
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from independent_verification.tsa_rfc3161_v1 import verify_response

OID = "1.3.6.1.4.1.55555.1.1"

class TSAContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.p = Path(cls.tmp.name)
        def run(*args):
            return subprocess.run(["/usr/bin/openssl", *args], cwd=cls.p,  # nosec B603 -- fixed binary and fixture arguments, no shell
                                  check=True, capture_output=True, timeout=60, shell=False)
        cls.run_ssl = staticmethod(run)
        for f, s in {"index.txt":"", "serial":"1000\n", "crlnumber":"1000\n", "tsserial":"01\n"}.items():
            (cls.p/f).write_text(s)
        (cls.p/"newcerts").mkdir()
        (cls.p/"ca.cnf").write_text("""[ca]
default_ca = CA
[CA]
database = index.txt
new_certs_dir = newcerts
certificate = root.pem
private_key = root.key
serial = serial
crlnumber = crlnumber
default_md = sha256
default_days = 2
default_crl_days = 2
policy = policy
x509_extensions = tsa
[policy]
commonName = supplied
[tsa]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
[wrong]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
""")
        run("req","-x509","-newkey","rsa:2048","-nodes","-keyout","root.key","-out","root.pem",
            "-days","3","-subj","/CN=SEC01B TEST ROOT","-addext","basicConstraints=critical,CA:true",
            "-addext","keyUsage=critical,keyCertSign,cRLSign")
        run("req","-new","-newkey","rsa:2048","-nodes","-keyout","tsa.key","-out","tsa.csr","-subj","/CN=SEC01B TEST TSA")
        run("ca","-batch","-config","ca.cnf","-in","tsa.csr","-out","tsa.pem","-notext")
        run("ca","-gencrl","-config","ca.cnf","-out","good.crl")
        (cls.p/"tsa.cnf").write_text("""[tsa]
default_tsa = signer
[signer]
serial = tsserial
crypto_device = builtin
signer_cert = tsa.pem
signer_key = tsa.key
signer_digest = sha256
default_policy = """+OID+"""
digests = sha256,sha384
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")
        cls.imprint = hashlib.sha256(b"synthetic SEC01B witness evidence").digest()
        cls.earliest = datetime.now(timezone.utc)-timedelta(seconds=10)
        run("ts","-query","-digest",cls.imprint.hex(),"-sha256","-cert","-out","request.der")
        run("ts","-reply","-config","tsa.cnf","-queryfile","request.der","-out","response.der")
        cls.response = (cls.p/"response.der").read_bytes()
        cls.latest = datetime.now(timezone.utc)+timedelta(seconds=30)
        run("ca","-config","ca.cnf","-revoke","tsa.pem")
        run("ca","-gencrl","-config","ca.cnf","-out","revoked.crl")
        run("req","-x509","-newkey","rsa:2048","-nodes","-keyout","other.key","-out","other.pem","-days","3","-subj","/CN=OTHER ROOT")
        run("ts","-query","-digest",hashlib.sha384(b"other").hexdigest(),"-sha384","-cert","-out","sha384.der")
        run("ts","-reply","-config","tsa.cnf","-queryfile","sha384.der","-out","sha384-response.der")

    def check(self, expected, **kw):
        args = dict(response=self.response, imprint=self.imprint, ca_file=self.p/"root.pem",
                    crl_file=self.p/"good.crl", policy_oid=OID, earliest=self.earliest, latest=self.latest)
        args.update(kw)
        r = verify_response(**args)
        self.assertEqual(r["status"], expected, r)
        self.assertFalse(r["production_approved"])

    def test_T01_valid(self): self.check("VALID")
    def test_T02_missing(self): self.check("INCOMPLETE", response=None)
    def test_T03_corrupt_der(self): self.check("FAIL", response=self.response[:-20])
    def test_T04_imprint(self): self.check("FAIL", imprint=b"X"*32)
    def test_T05_untrusted(self): self.check("FAIL", ca_file=self.p/"other.pem")
    def test_T06_missing_root(self): self.check("FAIL", ca_file=self.p/"missing.pem")
    def test_T07_expired(self):
        self.check("FAIL", latest=self.latest+timedelta(days=5))
    def test_T08_revoked(self): self.check("FAIL", crl_file=self.p/"revoked.crl")
    def test_T09_signed_time_tamper(self):
        import re
        m = re.search(rb"20[0-9]{12}Z",self.response)
        self.assertIsNotNone(m)
        raw = bytearray(self.response); raw[m.start()+13] = ord("1") if raw[m.start()+13] != ord("1") else ord("2")
        self.check("FAIL", response=bytes(raw))
    def test_T10_replay(self): self.check("FAIL", imprint=hashlib.sha256(b"other witness").digest())
    def test_T11_sha384(self): self.check("FAIL", response=(self.p/"sha384-response.der").read_bytes())
    def test_T12_window(self): self.check("FAIL", earliest=self.latest-timedelta(seconds=1))
    def test_crl_not_yet_valid_at_trusted_reference(self):
        from cryptography import x509
        crl = x509.load_pem_x509_crl((self.p/"good.crl").read_bytes())
        reference = crl.last_update_utc - timedelta(seconds=1)
        r = verify_response(self.response, self.imprint, ca_file=self.p/"root.pem",
                            crl_file=self.p/"good.crl", policy_oid=OID,
                            earliest=self.earliest, latest=self.latest,
                            verification_time=reference)
        self.assertEqual((r["status"], r["code"]),
                         ("FAIL", "TSA_CRYPTO_OR_TRUST_INVALID"), r)
        self.assertFalse(r["production_approved"])

    def test_crl_expired_at_trusted_reference(self):
        from cryptography import x509
        crl = x509.load_pem_x509_crl((self.p/"good.crl").read_bytes())
        reference = crl.next_update_utc + timedelta(seconds=1)
        r = verify_response(self.response, self.imprint, ca_file=self.p/"root.pem",
                            crl_file=self.p/"good.crl", policy_oid=OID,
                            earliest=self.earliest, latest=self.latest,
                            verification_time=reference)
        self.assertEqual((r["status"], r["code"]),
                         ("FAIL", "TSA_CRYPTO_OR_TRUST_INVALID"), r)
        self.assertFalse(r["production_approved"])

    def test_policy_window_independent_of_trusted_reference(self):
        r = verify_response(self.response, self.imprint, ca_file=self.p/"root.pem",
                            crl_file=self.p/"good.crl", policy_oid=OID,
                            earliest=self.latest-timedelta(seconds=1), latest=self.latest,
                            verification_time=self.latest)
        self.assertEqual((r["status"], r["code"]),
                         ("FAIL", "TSA_TIME_OUTSIDE_WINDOW"), r)
        self.assertFalse(r["production_approved"])

    def test_naive_trusted_reference_rejected(self):
        r = verify_response(self.response, self.imprint, ca_file=self.p/"root.pem",
                            crl_file=self.p/"good.crl", policy_oid=OID,
                            earliest=self.earliest, latest=self.latest,
                            verification_time=self.latest.replace(tzinfo=None))
        self.assertEqual((r["status"], r["code"]),
                         ("FAIL", "TSA_INPUT_INVALID"), r)
        self.assertFalse(r["production_approved"])

    def test_T14_policy(self): self.check("FAIL", policy_oid="1.3.6.1.4.1.55555.1.2")
    def test_T15_missing_crl(self): self.check("INCOMPLETE", crl_file=None)
    def test_T16_untrusted_openssl_path_refused(self):
        result = verify_response(
            self.response, self.imprint, ca_file=self.p/"root.pem",
            crl_file=self.p/"good.crl", policy_oid=OID,
            earliest=self.earliest, latest=self.latest,
            openssl=str(self.p/"untrusted-openssl"))
        self.assertEqual(
            (result["status"], result["code"]),
            ("FAIL", "TSA_OPENSSL_PATH_UNTRUSTED"), result)
        self.assertFalse(result["production_approved"])

if __name__ == "__main__":
    unittest.main()
