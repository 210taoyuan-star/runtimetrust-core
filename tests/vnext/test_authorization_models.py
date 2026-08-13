from __future__ import annotations

import unittest

from bank_poc_vnext.authorization.models import AuthorizationContractError, validate_request
from vnext.common import request


class AuthorizationModelTests(unittest.TestCase):
    def test_valid_request_is_copied(self):
        original = request()
        checked = validate_request(original)
        self.assertEqual(checked, original)
        self.assertIsNot(checked, original)

    def test_unknown_field_fails_closed(self):
        value = request()
        value["route"] = "ALLOW"
        with self.assertRaisesRegex(AuthorizationContractError, "AUTH_REQUEST_FIELD_UNKNOWN"):
            validate_request(value)

    def test_empty_roles_fail_closed(self):
        value = request()
        value["subject"]["roles"] = []
        with self.assertRaisesRegex(AuthorizationContractError, "AUTH_REQUEST_ROLES_INVALID"):
            validate_request(value)

    def test_unknown_spec_fails_closed(self):
        value = request()
        value["spec"] = "future"
        with self.assertRaisesRegex(AuthorizationContractError, "AUTH_REQUEST_SPEC_UNKNOWN"):
            validate_request(value)


if __name__ == "__main__":
    unittest.main()
