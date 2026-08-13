from __future__ import annotations

import copy
import unittest

from bank_poc_vnext.authorization.engine import authorize
from bank_poc_vnext.authorization.verifier import verify_authorization_decision
from vnext.common import policy, request


class AuthorizationVerifierTests(unittest.TestCase):
    def test_clean_decision_replays(self):
        req, pack = request(), policy()
        report = verify_authorization_decision(req, authorize(req, pack), pack)
        self.assertTrue(report["valid"])
        self.assertEqual(report["findings"], [])

    def test_tampered_effect_is_found(self):
        req, pack = request(), policy()
        recorded = authorize(req, pack)
        recorded["effect"] = "DENY"
        report = verify_authorization_decision(req, recorded, pack)
        self.assertFalse(report["valid"])
        self.assertIn({"code": "AUTH_DECISION_MISMATCH", "field": "effect"}, report["findings"])

    def test_policy_change_is_found(self):
        req, pack = request(), policy()
        recorded = authorize(req, pack)
        changed = copy.deepcopy(pack)
        changed["version"] = "0.1-reissued"
        report = verify_authorization_decision(req, recorded, changed)
        self.assertFalse(report["valid"])
        self.assertIn({"code": "AUTH_DECISION_MISMATCH", "field": "policy"}, report["findings"])


if __name__ == "__main__":
    unittest.main()
