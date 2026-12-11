from rrca_utl.sqlite_lifecycle import managed_db
"""Actual OpenSSL DER tokens generated with disposable local CA, never external TSA."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from datetime import datetime,timedelta,timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import sign_report,public_hex
from rrca_utl.control_vault import EvidenceVault
from rrca_utl.control_witness import sign_checkpoint
from rrca_utl.witness_timestamp import checkpoint_imprint,verify_timestamped_archive
from rrca_utl.ir import sha256
import subprocess  # nosec B404 -- fixture generation uses fixed local OpenSSL only

OID="1.3.6.1.4.1.55555.1.1"
class WitnessTimestampTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup);cls.p=Path(tmp.name)
        for name,content in {"index.txt":"","serial":"1000\n","crlnumber":"1000\n","tsserial":"01\n"}.items():
            (cls.p/name).write_text(content)
        (cls.p/"newcerts").mkdir()
        (cls.p/"ca.cnf").write_text("""[ca]
default_ca=CA
[CA]
database=index.txt
new_certs_dir=newcerts
certificate=root.pem
private_key=root.key
serial=serial
crlnumber=crlnumber
default_md=sha256
default_days=2
default_crl_days=2
policy=policy
x509_extensions=tsa
[policy]
commonName=supplied
[tsa]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
""")
        (cls.p/"tsa.cnf").write_text("""[tsa]
default_tsa=signer
[signer]
serial=tsserial
crypto_device=builtin
signer_cert=tsa.pem
signer_key=tsa.key
signer_digest=sha256
default_policy="""+OID+"""
digests=sha256
accuracy=secs:1
ordering=yes
tsa_name=yes
ess_cert_id_chain=no
ess_cert_id_alg=sha256
""")
        cls.ssl("req","-x509","-newkey","rsa:2048","-nodes","-keyout","root.key","-out","root.pem","-days","3","-subj","/CN=RRCA LOCAL TEST ROOT","-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign")
        cls.ssl("req","-new","-newkey","rsa:2048","-nodes","-keyout","tsa.key","-out","tsa.csr","-subj","/CN=RRCA LOCAL TEST TSA")
        cls.ssl("ca","-batch","-config","ca.cnf","-in","tsa.csr","-out","tsa.pem","-notext")
        cls.ssl("ca","-gencrl","-config","ca.cnf","-out","good.crl")
    @classmethod
    def ssl(cls,*args):
        subprocess.run(["/usr/bin/openssl",*args],cwd=cls.p,check=True,capture_output=True,timeout=60,shell=False)  # nosec B603 -- fixed binary and fixture arguments, no shell
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.v=EvidenceVault(Path(tmp.name)/"v.db",create=True)
        self.writer=Ed25519PrivateKey.generate();self.key=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.key.public_key())
        self.add("a"*32)
        self.c=sign_checkpoint(self.v,key=self.key,archive_id="lab")
        self.earliest=datetime.now(timezone.utc)-timedelta(seconds=10)
        imprint=checkpoint_imprint(self.c,expected_key=self.pub,archive_id="lab")
        self.ssl("ts","-query","-digest",imprint.hex(),"-sha256","-cert","-out","q.der")
        self.ssl("ts","-reply","-config","tsa.cnf","-queryfile","q.der","-out","r.der")
        self.response=(self.p/"r.der").read_bytes()
        self.now=datetime.now(timezone.utc)
    def add(self,rid):
        r={"run_id":rid,"raw_log":"lab","log_sha256":hashlib.sha256(b"lab").hexdigest()}
        e=sign_report({"report":r,"sha256":sha256(r)},self.writer)
        self.v.append(e,trusted_key=public_hex(self.writer.public_key()))
    def check(self,**kw):
        args=dict(expected_key=self.pub,archive_id="lab",expected_checkpoint_digest=sha256(self.c),
                  ca_file=self.p/"root.pem",crl_file=self.p/"good.crl",policy_oid=OID,
                  earliest=self.earliest,latest=self.now+timedelta(seconds=30),verification_time=self.now)
        c=kw.pop("checkpoint",self.c);response=kw.pop("response",self.response)
        args.update(kw)
        return verify_timestamped_archive(self.v,c,response,**args)
    def test_valid(self):
        r=self.check();self.assertTrue(r["combined_verified"],r)
        self.assertFalse(r["external_tsa_exercised"]);self.assertFalse(r["production_approved"])
    def test_missing_token(self):
        self.assertEqual(self.check(response=None)["status"],"INCOMPLETE")
    def test_corrupt_token(self):
        self.assertFalse(self.check(response=self.response[:-20])["combined_verified"])
    def test_wrong_policy(self):
        self.assertFalse(self.check(policy_oid=OID+".2")["combined_verified"])
    def test_missing_crl(self):
        self.assertEqual(self.check(crl_file=None)["status"],"INCOMPLETE")
    def test_wrong_checkpoint(self):
        self.add("b"*32)
        c=sign_checkpoint(self.v,key=self.key,archive_id="lab",previous=self.c)
        r=self.check(checkpoint=c,expected_checkpoint_digest=sha256(c))
        self.assertTrue(r["archive_matches"]);self.assertFalse(r["rfc3161_crypto_verified"])
    def test_old_anchor_even_valid_token(self):
        r=self.check(expected_checkpoint_digest="0"*64)
        self.assertTrue(r["rfc3161_crypto_verified"]);self.assertFalse(r["combined_verified"])
    def test_deleted_archive(self):
        with managed_db(self.v.path) as db:db.execute("DELETE FROM reports")
        r=self.check();self.assertTrue(r["rfc3161_crypto_verified"]);self.assertFalse(r["combined_verified"])
    def test_reference_required(self):
        self.assertFalse(self.check(verification_time=None)["combined_verified"])
    def test_wrong_key(self):
        self.assertFalse(self.check(expected_key="0"*64)["combined_verified"])
    def test_time_window(self):
        self.assertFalse(self.check(earliest=self.now+timedelta(seconds=5))["combined_verified"])
