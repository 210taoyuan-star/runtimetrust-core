# RuntimeTrust bank-poc-vnext-0.1

This package adds deterministic authorization and model-change assurance around
the frozen `demo-edition-v1` RuntimeTrust core. It does not replace or modify
the S-axis decision engine, receipt signer, or offline receipt verifier.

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

## v0.2 model-change assurance

The v0.2 entry is `runtime.evaluate_with_model_assurance`. Model identity enters
through a strict, self-hashed manifest supplied independently of the AI command.
The command's model name is only an untrusted claim and must match the manifest.

```text
authorization
  -> model manifest validation and registered-baseline comparison
  -> existing safety_decision.decide
  -> BLOCK > HOLD > REVIEW > ALLOW composition
  -> Decision Schema v2.1
  -> existing receipt signer
```

Prompt-only or version-only changes require review. Model-weight or runtime
configuration changes hold execution for revalidation. Unknown models, missing
or tampered manifests, identity mismatch, and version downgrade block. This
phase does not perform uncertainty estimation, conformal prediction, calibration,
or model-performance scoring.

The committed registry under `model_assurance/approved_models` is explicitly a
`POC_BASELINE` with authority `RUNTIMETRUST_POC_NOT_BANK_APPROVED`. Its canonical
registry hash provides integrity and provenance for demonstrations but is not a
substitute for a bank approval signature. Production promotion requires a
bank-owned signed registry and trusted distribution path.

## v0.3 descriptive uncertainty governance

The v0.3 entry is `runtime.evaluate_with_uncertainty_governance`. It computes
normalized entropy, top-1 probability, and the top-1/top-2 margin from the exact
same probability vector consumed by the existing S-axis engine. It never accepts
a model-authored confidence score.

The hash-bound PoC policy maps descriptive distribution shapes to `ALLOW`,
`REVIEW`, or `HOLD`; malformed distributions or policies produce `BLOCK` at the
uncertainty boundary. Decision Schema v2.2 and the existing signed receipt bind
the distribution hash, metrics, policy provenance, and final route.

These metrics are not calibrated probabilities of correctness and provide no
coverage or error-rate guarantee. Calibration, ground truth, exchangeability,
and conformal risk bounds remain outside v0.3.

Decision Schema v2 deterministically binds the authorization result, unchanged
S-axis result and their composed final route. Its `decision_id` is SHA-256 over
canonical schema bytes excluding only the ID itself. The complete v2 object is
embedded inside the existing receipt record, whose hash and signature bind every
nested field without changing the receipt specification.
