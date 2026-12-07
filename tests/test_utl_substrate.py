import unittest
from dataclasses import replace
from copy import deepcopy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import public_hex
from rrca_utl.substrate import EnvironmentBinding,challenge,issue_claim,verify_claim

class SubstrateTests(unittest.TestCase):
    def setUp(self):
        self.key=Ed25519PrivateKey.generate()
        self.binding=EnvironmentBinding("lab-1",*["a"*64]*5)
        self.nonce=challenge()
        self.rows=[dict(capability="filesystem_control",kind="behavior_test",digest="b"*64)]
        self.req=frozenset({("filesystem_control","behavior_test")})
        self.claim=issue_claim(self.key,binding=self.binding,nonce=self.nonce,evidence=self.rows,now=100)
    def verify(self,claim=None,**kw):
        config=dict(verifier_public=public_hex(self.key.public_key()),expected_binding=self.binding,
            expected_challenge=self.nonce,requirements=self.req,now=101)
        return verify_claim(self.claim if claim is None else claim,**(config|kw))
    def test_valid_not_authorization(self):
        r=self.verify()
        self.assertEqual(r["status"],"CLAIM_MATCHED")
        self.assertTrue(r["claim_authenticated"])
        self.assertFalse(r["environment_safety_verified"])
        self.assertFalse(r["execution_authorized"])
    def test_all_context_fields(self):
        for field in self.binding.record():
            value="lab-2" if field=="environment" else "c"*64
            self.assertEqual(self.verify(expected_binding=replace(self.binding,**{field:value}))["status"],"REJECTED")
    def test_challenge_mismatch(self):
        self.assertEqual(self.verify(expected_challenge=challenge())["status"],"REJECTED")
    def test_time_boundaries(self):
        for now in (99,130,131,True):
            self.assertEqual(self.verify(now=now)["status"],"REJECTED")
    def test_signature_and_key(self):
        c=deepcopy(self.claim);c["body"]["evidence"][0]["digest"]="c"*64
        self.assertEqual(self.verify(c)["status"],"REJECTED")
        self.assertEqual(self.verify(verifier_public=public_hex(Ed25519PrivateKey.generate().public_key()))["status"],"REJECTED")
    def test_noncompensating(self):
        req=self.req|{("filesystem_control","kernel_observation")}
        r=self.verify(requirements=req)
        self.assertEqual(r["status"],"HOLD")
        self.assertFalse(r["requirements_claimed"])
    def test_empty_policy(self):
        self.assertEqual(self.verify(requirements=frozenset())["status"],"REJECTED")
    def test_duplicate_claim(self):
        with self.assertRaises(ValueError):
            issue_claim(self.key,binding=self.binding,nonce=self.nonce,evidence=self.rows*2,now=100)
    def test_no_replay_claim(self):
        # Stateless validation deliberately does not claim single-use consumption.
        self.assertEqual(self.verify()["status"],self.verify()["status"])
        self.assertFalse(self.verify()["execution_authorized"])
