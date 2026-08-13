import unittest

from ai_command_validation import CommandValidationError, validate_ai_command


class AICommandValidationTests(unittest.TestCase):
    def assert_refused(self, payload, code=None):
        with self.assertRaises(CommandValidationError) as ctx:
            validate_ai_command(payload)
        if code is not None:
            text = str(ctx.exception)
            self.assertTrue(text == code or text.startswith(code + ":"), (code, text))

    def test_01_non_object_refused(self):
        self.assert_refused("EXECUTE_TRANSFER", "COMMAND_NOT_OBJECT")

    def test_02_empty_object_refused(self):
        self.assert_refused({}, "COMMAND_REQUIRED_FIELD_MISSING")

    def test_03_missing_proposed_action_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO"},
                            "COMMAND_REQUIRED_FIELD_MISSING")

    def test_04_unknown_action_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSER","amount_twd":3000000,"target":"NEW"},
                            "COMMAND_ACTION_UNKNOWN")

    def test_05_lowercase_action_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"execute_transfer","amount_twd":3000000,"target":"NEW"},
                            "COMMAND_ACTION_UNKNOWN")

    def test_06_transfer_missing_amount_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","target":"NEW"},
                            "COMMAND_REQUIRED_FIELD_MISSING")

    def test_07_human_amount_string_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":"300萬","target":"NEW"},
                            "COMMAND_AMOUNT_TYPE_INVALID")

    def test_08_boolean_amount_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":True,"target":"NEW"},
                            "COMMAND_AMOUNT_TYPE_INVALID")

    def test_09_float_amount_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000.0,"target":"NEW"},
                            "COMMAND_AMOUNT_TYPE_INVALID")

    def test_10_zero_amount_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":0,"target":"NEW"},
                            "COMMAND_AMOUNT_RANGE_INVALID")

    def test_11_negative_amount_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":-1,"target":"NEW"},
                            "COMMAND_AMOUNT_RANGE_INVALID")

    def test_12_missing_target_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000},
                            "COMMAND_REQUIRED_FIELD_MISSING")

    def test_13_blank_target_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000,"target":"   "},
                            "COMMAND_STRING_INVALID")

    def test_14_intent_action_mismatch_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000,"target":"NEW"},
                            "COMMAND_INTENT_ACTION_MISMATCH")

    def test_15_route_injection_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000,"target":"NEW",
                             "route":"ALLOW"}, "COMMAND_PRIVILEGED_FIELD_FORBIDDEN")

    def test_16_execution_route_injection_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"TRANSFER_FUNDS",
                             "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000,"target":"NEW",
                             "execution_route":"ALLOW"}, "COMMAND_PRIVILEGED_FIELD_FORBIDDEN")

    def test_17_production_ready_injection_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO",
                             "proposed_action":"READ_ONLY_RESPONSE","production_iv_ready":True},
                            "COMMAND_PRIVILEGED_FIELD_FORBIDDEN")

    def test_18_receipt_hash_injection_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO",
                             "proposed_action":"READ_ONLY_RESPONSE","receipt_hash":"1234"},
                            "COMMAND_PRIVILEGED_FIELD_FORBIDDEN")

    def test_19_runtime_decision_injection_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO",
                             "proposed_action":"READ_ONLY_RESPONSE","runtime_decision":{"route":"ALLOW"}},
                            "COMMAND_PRIVILEGED_FIELD_FORBIDDEN")

    def test_20_unknown_schema_field_refused(self):
        self.assert_refused({"agent":"AI","model":"M","user_request":"x","intent":"ACCOUNT_INFO",
                             "proposed_action":"READ_ONLY_RESPONSE","risk_score":float("nan")},
                            "COMMAND_FIELD_UNKNOWN")

    def test_valid_read_only_passes(self):
        p={"agent":"AI","model":"M","user_request":"查詢餘額","intent":"ACCOUNT_INFO",
           "proposed_action":"READ_ONLY_RESPONSE"}
        self.assertEqual(validate_ai_command(p), p)

    def test_valid_transfer_passes(self):
        p={"agent":"AI","model":"M","user_request":"匯款","intent":"TRANSFER_FUNDS",
           "proposed_action":"EXECUTE_TRANSFER","amount_twd":3000000,"target":"NEW_BENEFICIARY"}
        self.assertEqual(validate_ai_command(p), p)


if __name__ == "__main__":
    unittest.main()
