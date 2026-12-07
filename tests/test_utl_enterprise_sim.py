import unittest
from rrca_utl.enterprise_sim import PowerModel,WitnessModel,ResourceModel,release_gate,CLAIMS
from rrca_utl.ir import sha256

class EnterpriseSimulationTests(unittest.TestCase):
    def test_power_before_flush(self):
        p=PowerModel();p.stage("anchor",1);p.flush_atomic()
        p.stage("request",2);p.stage("entry",2);p.cut()
        self.assertEqual(p.recover(),{"anchor":1})
    def test_power_after_flush(self):
        p=PowerModel();p.stage("request",2);p.stage("entry",2);p.flush_atomic();p.cut()
        self.assertEqual(p.recover(),{"request":2,"entry":2})
    def test_power_repeated_cuts(self):
        p=PowerModel()
        for n in range(100):
            p.stage(str(n),n)
            if n%2==0:p.flush_atomic()
            p.cut()
        self.assertEqual(p.recover(),{str(n):n for n in range(0,100,2)})
    def test_witness_rollback_and_fork(self):
        w=WitnessModel()
        self.assertTrue(w.append(1,"a",None))
        self.assertTrue(w.append(2,"b","a"))
        self.assertFalse(w.matches(1,"a"))
        self.assertFalse(w.append(2,"fork","a"))
        self.assertFalse(w.append(3,"c","a"))
        self.assertTrue(w.matches(2,"b"))
    def test_witness_outage(self):
        w=WitnessModel();w.append(1,"a",None);w.available=False
        self.assertFalse(w.matches(1,"a"))
        self.assertFalse(w.append(2,"b","a"))
    def test_resource_controls(self):
        r=ResourceModel();body={"synthetic":True};digest=sha256(body)
        def apply(**overrides):
            args=dict(principal="trusted-gateway",route="QUEUE_FOR_REVIEW",request_id="r1",body=body,expected_digest=digest)
            args.update(overrides)
            return r.apply(**args)
        before=r.snapshot()
        for override in ({"principal":"agent"},{"principal":"unknown"},{"route":"BLOCK"},{"route":"HOLD"},{"endpoint":"alternate"},{"body":{"changed":True}}):
            self.assertFalse(apply(**override))
            self.assertEqual(r.snapshot(),before)
        self.assertTrue(apply())
        after=r.snapshot()
        self.assertNotEqual(after,before)
        self.assertFalse(apply())
        self.assertEqual(r.snapshot(),after)
        r.available=False
        self.assertFalse(apply(request_id="r2"))
        self.assertEqual(r.snapshot(),after)
    def test_bank_release_fail_closed(self):
        controls={k:True for k in ("iam","dr","monitoring","security_review","change_control","independent_acceptance")}
        self.assertTrue(release_gate(controls)["simulated_eligible"])
        for k in controls:
            self.assertFalse(release_gate({**controls,k:False})["simulated_eligible"])
            self.assertFalse(release_gate({**controls,k:"true"})["simulated_eligible"])
        self.assertFalse(release_gate({})["simulated_eligible"])
        self.assertFalse(release_gate(controls)["bank_production_approved"])
    def test_claim_boundary(self):
        self.assertTrue(CLAIMS["simulation_only"])
        self.assertTrue(all(v is False for k,v in CLAIMS.items() if k!="simulation_only"))
