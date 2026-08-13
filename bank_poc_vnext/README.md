# RuntimeTrust bank-poc-vnext-0.1

This package adds a deterministic authorization control layer around the frozen
`demo-edition-v1` RuntimeTrust core. It does not replace or modify the S-axis
decision engine, receipt signer, or offline receipt verifier.

## Control flow

```text
validate_ai_command
  -> authorization.authorize
  -> safety_decision.decide
  -> decision_controller.combine
  -> existing receipt Signer.sign
  -> existing integrity verifier + authorization semantic verifier
```

Authorization is fail-closed: policy packs must use `DENY` as the default and
`DENY_OVERRIDES` as their combining algorithm. A final `ALLOW` is possible only
when both authorization and the existing safety core return `ALLOW`.

Decision Schema v2 deterministically binds the authorization result, unchanged
S-axis result and their composed final route. Its `decision_id` is SHA-256 over
canonical schema bytes excluding only the ID itself. The complete v2 object is
embedded inside the existing receipt record, whose hash and signature bind every
nested field without changing the receipt specification.
