"""End-to-end synthetic Witness -> real RFC3161 response tests.
No external authority or production acceptance is claimed.
"""
import base64
import copy
import hashlib
import unittest
from datetime import datetime, timedelta, timezone
from test_tsa_rfc3161_v1 import TSAContract, OID
from test_witness_crypto_v1 import WitnessClosure
from independent_verification import witness_crypto_v1 as W
from independent_verification.witness_tsa_integrated_v1 import verify_integrated

class IntegratedTSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        TSAContract.setUpClass()
        cls.addClassCleanup(TSAContract.doClassCleanups)

    def setUp(self):
        w = WitnessClosure()
        w.setUp()
        w.event = datetime.now(timezone.utc).replace(microsecond=0)-timedelta(seconds=2)
        w.now = w.event+timedelta(seconds=60)
        from dataclasses import replace
        w.trust = replace(w.trust, valid_from=w.event-timedelta(days=1), valid_until=w.now+timedelta(days=1))
        w.keys = {w.kid:w.trust}
        w.anchor = w.make_anchor(w.chain, "chain-A", seconds=1)
        self.w = w
        self.anchor = w.anchor
        msg = W.signed_bytes(self.anchor["payload"])
        imprint = hashlib.sha256(msg+b"\x00"+base64.b64decode(self.anchor["signature"])).hexdigest()
        TSAContract.run_ssl("ts","-query","-digest",imprint,"-sha256","-cert","-out","integrated-query.der")
        TSAContract.run_ssl("ts","-reply","-config","tsa.cnf","-queryfile","integrated-query.der","-out","integrated-reply.der")
        self.anchor["tsa_proof"] = (TSAContract.p/"integrated-reply.der").read_bytes()

    def check(self, status, code, anchor=None, **kw):
        w=self.w
        args=dict(trusted_witnesses=w.keys,expected_chain_id="chain-A",
                  trusted_event_time=w.event,trusted_now=w.now,max_delay_seconds=60,
                  ca_file=TSAContract.p/"root.pem",crl_file=TSAContract.p/"good.crl",
                  policy_oid=OID,max_tsa_delay_seconds=30)
        args.update(kw)
        r=verify_integrated(w.chain,w.pub,self.anchor if anchor is None else anchor,**args)
        self.assertEqual((r["status"],r["code"]),(status,code),r)
        self.assertFalse(r["production_approved"])

    def test_I01_signed_witness_and_tsa(self):
        self.check("VALID","WITNESS_AND_TSA_VERIFIED")

    def test_I02_missing_tsa(self):
        a=copy.deepcopy(self.anchor); del a["tsa_proof"]
        self.check("INCOMPLETE","TSA_PROOF_MISSING",a)

    def test_I03_wrong_imprint(self):
        a=copy.deepcopy(self.anchor); a["tsa_proof"]=TSAContract.response
        self.check("FAIL","TSA_CRYPTO_OR_TRUST_INVALID",a)

    def test_I04_witness_tamper(self):
        a=copy.deepcopy(self.anchor); a["payload"]["seq"]+=1
        self.check("FAIL","WITNESS_SIGNATURE_INVALID",a)

    def test_I05_revocation(self):
        self.check("FAIL","TSA_CRYPTO_OR_TRUST_INVALID",crl_file=TSAContract.p/"revoked.crl")

    def test_I06_missing_revocation(self):
        self.check("INCOMPLETE","TSA_REVOCATION_EVIDENCE_MISSING",crl_file=None)

    def test_I07_tsa_window(self):
        self.check("FAIL","TSA_TIME_OUTSIDE_WINDOW",max_tsa_delay_seconds=0)

if __name__=="__main__": unittest.main()
