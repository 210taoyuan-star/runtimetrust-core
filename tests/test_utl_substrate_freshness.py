import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from rrca_utl.control_evidence import public_hex
from rrca_utl.substrate import EnvironmentBinding,issue_claim
from rrca_utl.substrate_freshness import ChallengeStore

class FreshnessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"fresh.db"
        self.store=ChallengeStore(self.path,create=True)
        self.binding=EnvironmentBinding("env",*["a"*64]*5)
        self.store.activate("env")
        self.key=Ed25519PrivateKey.generate()
        self.config=dict(binding=self.binding,verifier_public=public_hex(self.key.public_key()),requirements=frozenset({("filesystem_control","behavior_test")}))
        self.nonce=self.store.issue(**self.config,now=100)
        self.claim=self.make(self.nonce)
    def make(self,nonce,now=100,ttl=30):
        return issue_claim(self.key,binding=self.binding,nonce=nonce,evidence=[dict(capability="filesystem_control",kind="behavior_test",digest="b"*64)],now=now,ttl=ttl)
    def consume(self,store=None,**kw):
        args=dict(self.config,nonce=self.nonce,now=101)
        return (store or self.store).consume(self.claim,**(args|kw))
    def test_persistent_replay(self):
        self.assertTrue(self.consume()["challenge_consumed"])
        self.assertEqual(self.consume(ChallengeStore(self.path))["status"],"REJECTED")
    def test_concurrent_single_consumption(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _:self.consume(),range(4)))
        self.assertEqual(sum(x.get("challenge_consumed",False) for x in results),1)
        self.assertTrue(all(not x["execution_authorized"] for x in results))
    def test_revocation_and_revalidation(self):
        self.store.revoke("env")
        reopened=ChallengeStore(self.path)
        self.assertEqual(self.consume(reopened)["status"],"REJECTED")
        with self.assertRaises(ValueError):reopened.issue(**self.config,now=100)
        reopened.reopen_for_revalidation("env")
        self.assertEqual(self.consume(reopened)["status"],"REJECTED")
        n=reopened.issue(**self.config,now=100)
        self.assertTrue(reopened.consume(self.make(n),**self.config,nonce=n,now=101)["challenge_consumed"])
    def test_expiry(self):
        self.assertEqual(self.consume(now=130)["status"],"REJECTED")
    def test_context_pin(self):
        self.assertEqual(self.consume(requirements=self.config["requirements"]|{("memory_protection","behavior_test")})["status"],"REJECTED")
        self.assertTrue(self.consume()["challenge_consumed"])
    def test_claim_window(self):
        self.claim=self.make(self.nonce,now=99)
        self.assertEqual(self.consume()["status"],"REJECTED")
    def test_missing_store(self):
        with self.assertRaises(Exception):ChallengeStore(self.path.parent/"missing.db")
    def test_no_duplicate_activation(self):
        self.store.revoke("env")
        with self.assertRaises(Exception):self.store.activate("env")
        self.assertEqual(self.consume()["status"],"REJECTED")
