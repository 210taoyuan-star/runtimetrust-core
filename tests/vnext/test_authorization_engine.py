from __future__ import annotations

import unittest

from bank_poc_vnext.authorization.engine import authorize
from vnext.common import policy, request


class AuthorizationEngineTests(unittest.TestCase):
    def test_account_read_is_allowed(self):
        result = authorize(request(), policy())
        self.assertEqual(result["effect"], "ALLOW")
        self.assertEqual(result["matched_rule_ids"], ["allow-customer-account-read"])

    def test_transfer_requires_review(self):
        result = authorize(
            request(action="EXECUTE_TRANSFER", resource_type="PAYMENT"), policy())
        self.assertEqual(result["effect"], "REVIEW")

    def test_unknown_action_defaults_to_deny(self):
        result = authorize(request(action="DELETE_ACCOUNT"), policy())
        self.assertEqual(result["effect"], "DENY")
        self.assertEqual(result["reason_codes"], ["AUTH_DEFAULT_DENY"])

    def test_deny_overrides_allow(self):
        result = authorize(request(roles=["CUSTOMER", "SUSPENDED"]), policy())
        self.assertEqual(result["effect"], "DENY")
        self.assertIn("allow-customer-account-read", result["matched_rule_ids"])
        self.assertIn("deny-suspended-subject", result["matched_rule_ids"])
        self.assertEqual(result["reason_codes"], ["AUTH_SUBJECT_SUSPENDED"])

    def test_decision_carries_policy_and_request_identity(self):
        result = authorize(request(), policy())
        self.assertEqual(len(result["request_hash"]), 64)
        self.assertEqual(len(result["policy"]["sha256"]), 64)
        self.assertEqual(result["policy"]["policy_id"], "bank-poc-vnext")


if __name__ == "__main__":
    unittest.main()
