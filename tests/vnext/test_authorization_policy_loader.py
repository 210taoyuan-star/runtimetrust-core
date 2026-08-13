from __future__ import annotations

import unittest

from bank_poc_vnext.authorization.policy_loader import AuthorizationPolicyError, load_policy
from vnext.common import policy


class AuthorizationPolicyLoaderTests(unittest.TestCase):
    def test_committed_policy_loads(self):
        loaded = policy()
        self.assertEqual(loaded["default_effect"], "DENY")
        self.assertEqual(loaded["combining_algorithm"], "DENY_OVERRIDES")

    def test_non_deny_default_is_refused(self):
        value = policy()
        value["default_effect"] = "ALLOW"
        with self.assertRaisesRegex(AuthorizationPolicyError, "AUTH_POLICY_DEFAULT_NOT_DENY"):
            load_policy(value)

    def test_duplicate_rule_ids_are_refused(self):
        value = policy()
        value["rules"][1]["id"] = value["rules"][0]["id"]
        with self.assertRaisesRegex(AuthorizationPolicyError, "AUTH_POLICY_RULE_ID_DUPLICATE"):
            load_policy(value)


if __name__ == "__main__":
    unittest.main()
