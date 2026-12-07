import itertools
import unittest
from rrca_utl.trust_calculus import ORDER,join,reference_route,effective_authority,risk_interval,verify_kernel
from rrca_utl.formal_state_model import State,transitions,check_model

class TrustCalculusTests(unittest.TestCase):
    def test_lattice_laws(self):
        for a,b,c in itertools.product(ORDER,repeat=3):
            self.assertEqual(join(a,b),join(b,a))
            self.assertEqual(join(a,a),a)
            self.assertEqual(join(join(a,b),c),join(a,join(b,c)))
            self.assertEqual(join(a,"BLOCK"),"BLOCK")
    def test_kernel_exhaustive(self):
        r=verify_kernel()
        self.assertEqual(r["cases"],576)
        self.assertEqual(r["monotonic_edges"],2064)
        self.assertTrue(r["finite_model_pass"],r)
        self.assertFalse(r["execution_enforcement_proven"])
    def test_authority_intersection(self):
        universe=("read","write","approve")
        sets=[frozenset(x for i,x in enumerate(universe) if n&(1<<i)) for n in range(8)]
        for a,b,c in itertools.product(sets,repeat=3):
            r=effective_authority(a,b,c)
            self.assertTrue(r<=a and r<=b and r<=c)
            self.assertEqual(effective_authority(r,a),r)
        with self.assertRaises(ValueError):effective_authority({"read"})
    def test_uncertainty_bounds(self):
        for threshold in (0,40,70,100):
            for lower in range(101):
                for upper in range(lower,101):
                    route=risk_interval(lower,upper,threshold)
                    if upper>=threshold:self.assertNotEqual(route,"ALLOW")
                    if upper<100:self.assertGreaterEqual(ORDER.index(risk_interval(lower,upper+1,threshold)),ORDER.index(route))
        self.assertEqual(risk_interval(True,100,70),"BLOCK")
        self.assertEqual(reference_route(),"BLOCK")
    def test_finite_state_model(self):
        r=check_model()
        self.assertTrue(r["finite_model_pass"],r)
        self.assertGreater(r["states"],10)
        self.assertFalse(r["actual_resource_enforcement_proven"])
    def test_stale_permit_and_replay(self):
        s=State(2,0,((0,2),(0,2)))
        t=next(t for label,t in transitions(s) if label==("execute",0))
        self.assertEqual(t.balance,0)
        self.assertFalse(any(label[0]=="execute" for label,_ in transitions(t)))
