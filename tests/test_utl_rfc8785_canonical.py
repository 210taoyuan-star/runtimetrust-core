import unittest

from independent_verification.verify_receipts_offline_v2 import canonical


class RFC8785CanonicalizationTests(unittest.TestCase):
    def test_ecmascript_number_boundaries(self):
        cases = (
            (1.0, b"1"),
            (1e-6, b"0.000001"),
            (1e-7, b"1e-7"),
            (1e20, b"100000000000000000000"),
            (1e21, b"1e+21"),
            (-0.0, b"0"),
            (333333333.33333329, b"333333333.3333333"),
        )
        for value, expected in cases:
            with self.subTest(value=value):
                self.assertEqual(canonical(value), expected)

    def test_utf16_key_order_and_compact_utf8(self):
        value = {"\U0001f600": 1, "\ue000": 2, "z": "é"}
        self.assertEqual(
            canonical(value),
            '{"z":"é","😀":1,"":2}'.encode("utf-8"),
        )

    def test_rejects_non_jcs_values(self):
        for value in (float("nan"), float("inf"), 9007199254740992,
                      {1: "non-string key"}, "\ud800"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    canonical(value)


if __name__ == "__main__":
    unittest.main()
