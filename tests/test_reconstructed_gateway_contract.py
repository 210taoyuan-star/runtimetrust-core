"""Contract tests using test doubles only; these are not S/F/A engine evidence."""
from __future__ import annotations

import hashlib
import json
import unittest

from rrca_core.gateway import ActionRequest, GatewayRefusal, KMSBinding, RrcaGateway


PACK = json.dumps({
    "schema": "rrca.policy-pack.v1",
    "pack_id": "synthetic-test",
    "version": "0",
    "restrictions": [],
}, sort_keys=True, separators=(",", ":")).encode()
PIN = hashlib.sha256(b"test-only-verifier").hexdigest()
BINDING = KMSBinding("test-binding", "test-key-1", "test://public-key/1", "test-only")


def assessor(axis, route):
    return lambda request, pack: {"axis": axis, "route": route, "test_double": True}


def gateway(*, routes=("ALLOW", "ALLOW", "ALLOW"), signer=None, verifier=None,
            result_override=None, executor=None):
    called = []
    def sign(payload, binding):
        if signer:
            return signer(payload, binding)
        return {
            "binding_id": binding.binding_id,
            "public_key_reference": binding.public_key_reference,
            "signature": "TEST_ONLY",
        }
    def verify(payload, signed, verifier_pin):
        return True if verifier is None else verifier(payload, signed, verifier_pin)
    return RrcaGateway(
        assess_s=assessor("S", routes[0]),
        assess_f=assessor("F", routes[1]),
        assess_a=(lambda _r, _p: result_override) if result_override else assessor("A", routes[2]),
        policy_bytes=PACK,
        expected_policy_sha256=hashlib.sha256(PACK).hexdigest(),
        kms_binding=BINDING,
        kms_sign=sign,
        verifier=verify,
        verifier_sha256=PIN,
        independently_approved_verifier_sha256=PIN,
        executor=executor or (lambda request: called.append(request["request_id"]) or "ran"),
    ), called


class GatewayContractTests(unittest.TestCase):
    def setUp(self):
        self.request = ActionRequest("synthetic-1", {"name": "transfer"},
                                     {"type": "synthetic-ledger"},
                                     {"jurisdiction": "ZZ", "channel": "test"})

    def test_allow_executes_only_after_sign_and_verify(self):
        order = []
        def sign(payload, binding):
            order.append("sign")
            return {"binding_id": binding.binding_id,
                    "public_key_reference": binding.public_key_reference,
                    "signature": "TEST_ONLY"}
        def verify(payload, signed, pin):
            order.append("verify")
            return True
        g, _ = gateway(signer=sign, verifier=verify,
                       executor=lambda request: order.append("execute") or "ok")
        result = g.decide_and_execute(self.request)
        self.assertEqual(result["decision"], "ALLOW")
        self.assertTrue(result["executed"])
        self.assertEqual(order, ["sign", "verify", "execute"])

    def test_review_and_block_never_execute(self):
        for route in ("REVIEW", "BLOCK"):
            with self.subTest(route=route):
                g, called = gateway(routes=(route, "ALLOW", "ALLOW"))
                result = g.decide_and_execute(self.request)
                self.assertEqual(result["decision"], route)
                self.assertFalse(result["executed"])
                self.assertEqual(called, [])

    def test_missing_axis_result_refuses(self):
        g, called = gateway(result_override={"axis": "F", "route": "ALLOW"})
        with self.assertRaisesRegex(GatewayRefusal, "A_RESULT_MISSING"):
            g.decide_and_execute(self.request)
        self.assertEqual(called, [])

    def test_verifier_rejection_refuses_before_execution(self):
        g, called = gateway(verifier=lambda *_: False)
        with self.assertRaisesRegex(GatewayRefusal, "RECEIPT_VERIFICATION_REJECTED"):
            g.decide_and_execute(self.request)
        self.assertEqual(called, [])

    def test_kms_binding_mismatch_refuses_before_execution(self):
        g, called = gateway(signer=lambda *_: {
            "binding_id": "different",
            "public_key_reference": BINDING.public_key_reference,
            "signature": "TEST_ONLY",
        })
        with self.assertRaisesRegex(GatewayRefusal, "KMS_BINDING_MISMATCH"):
            g.decide_and_execute(self.request)
        self.assertEqual(called, [])

    def test_policy_cannot_add_allow_or_executable_content(self):
        for mutation in (
            {"effect": "ALLOW"},
            {"effect": "REVIEW"},
        ):
            pack = {
                "schema": "rrca.policy-pack.v1", "pack_id": "bad", "version": "1",
                "restrictions": [{"id": "x", "when": {"action_name": "x"},
                                  "effect": mutation["effect"]}],
            }
            raw = json.dumps(pack, sort_keys=True, separators=(",", ":")).encode()
            with self.subTest(effect=mutation["effect"]):
                with self.assertRaisesRegex(GatewayRefusal, "POLICY_MUST_ONLY_TIGHTEN_TO_BLOCK"):
                    RrcaGateway(
                        assess_s=assessor("S", "ALLOW"), assess_f=assessor("F", "ALLOW"),
                        assess_a=assessor("A", "ALLOW"), policy_bytes=raw,
                        expected_policy_sha256=hashlib.sha256(raw).hexdigest(),
                        kms_binding=BINDING, kms_sign=lambda *_: {}, verifier=lambda *_: True,
                        verifier_sha256=PIN, independently_approved_verifier_sha256=PIN,
                        executor=lambda _: None,
                    )

    def test_matching_community_restriction_forces_block(self):
        pack = {
            "schema": "rrca.policy-pack.v1", "pack_id": "synthetic-block", "version": "1",
            "restrictions": [{"id": "block-transfer", "when": {"action_name": "transfer"},
                              "effect": "BLOCK"}],
        }
        raw = json.dumps(pack, sort_keys=True, separators=(",", ":")).encode()
        called = []
        g = RrcaGateway(
            assess_s=assessor("S", "ALLOW"), assess_f=assessor("F", "ALLOW"),
            assess_a=assessor("A", "ALLOW"), policy_bytes=raw,
            expected_policy_sha256=hashlib.sha256(raw).hexdigest(),
            kms_binding=BINDING,
            kms_sign=lambda _payload, binding: {
                "binding_id": binding.binding_id,
                "public_key_reference": binding.public_key_reference,
                "signature": "TEST_ONLY",
            },
            verifier=lambda *_: True, verifier_sha256=PIN,
            independently_approved_verifier_sha256=PIN,
            executor=lambda request: called.append(request),
        )
        result = g.decide_and_execute(self.request)
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(result["receipt_body"]["matched_policy_restrictions"],
                         ["block-transfer"])
        self.assertFalse(result["executed"])
        self.assertEqual(called, [])

    def test_unpinned_verifier_refuses_at_construction(self):
        with self.assertRaisesRegex(GatewayRefusal, "VERIFIER_PIN_NOT_APPROVED"):
            RrcaGateway(
                assess_s=assessor("S", "ALLOW"), assess_f=assessor("F", "ALLOW"),
                assess_a=assessor("A", "ALLOW"), policy_bytes=PACK,
                expected_policy_sha256=hashlib.sha256(PACK).hexdigest(),
                kms_binding=BINDING, kms_sign=lambda *_: {}, verifier=lambda *_: True,
                verifier_sha256=PIN,
                independently_approved_verifier_sha256="0" * 64,
                executor=lambda _: None,
            )


if __name__ == "__main__":
    unittest.main()
