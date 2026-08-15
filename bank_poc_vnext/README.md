# RuntimeTrust bank-poc-vnext — v0.1 through v0.3

**Status snapshot:** 2026-08-15  
**Baseline:** isolated from the original Demo Edition behavior; vNext adds deterministic controls without treating the demo fixtures as bank production approval.

## Architecture invariant

The final decision route is severity-monotonic. A later layer may add evidence or a stricter route, but must not upgrade a stricter earlier outcome.

`BLOCK > HOLD > REVIEW > ALLOW`

The runtime may still execute downstream diagnostic/evidence logic after a stricter result when needed for observability or receipt completeness; that does not grant execution authority.

## v0.1 — Authorization Policy Engine + Decision Schema v2

Authorization is deterministic and fail-closed:

- policy packs require a deny-safe default;
- deny-overrides combining semantics are enforced;
- missing/invalid policy inputs cannot silently become `ALLOW`;
- authorization result and provenance are committed into Decision Schema v2;
- semantic verification can replay the authorization evidence.

Conceptual flow:

```text
AI action proposal
  -> authorization.authorize
  -> existing S-axis decision
  -> severity-monotonic composition
  -> Decision Schema v2
  -> existing receipt signer
```

## v0.2 — Model Change Assurance + Decision Schema v2.1

Entry point: `runtime.evaluate_with_model_assurance`.

Model identity enters through a strict, self-hashed manifest supplied independently of the AI command. The command's model name is an untrusted claim and must match the manifest.

Implemented controls include:

- model manifest validation;
- approved PoC registry lookup;
- baseline comparison;
- model/config/prompt/version change classification;
- downgrade/mismatch/tamper detection;
- fail-closed routing for unknown/missing/invalid identity;
- Decision Schema v2.1 evidence binding.

Prompt-only or version-only changes may require review. Model-weight or runtime-configuration changes can hold execution for revalidation. Unknown models, malformed/tampered manifests, identity mismatch and version downgrade block.

The committed registry under `model_assurance/approved_models` is explicitly a **PoC baseline**, not a bank-signed production model registry. Production promotion requires bank-owned approval/signature and trusted distribution.

## v0.3 — Verifiable Uncertainty Governance + Decision Schema v2.2

Entry point: `runtime.evaluate_with_uncertainty_governance`.

The uncertainty layer consumes the **same probability distribution** used by the S-axis path. It does not accept a model-authored confidence statement as an authority source.

It deterministically derives and binds:

- normalized entropy;
- top-1 probability;
- top-1/top-2 margin;
- canonical distribution hash;
- uncertainty-policy identity/hash;
- reason code and final route.

Malformed distributions, unknown/malformed policy or integrity failure fail closed. High descriptive uncertainty can produce `HOLD`; boundary cases can produce `REVIEW`.

Decision Schema v2.2 binds the uncertainty evidence together with the earlier authorization/model-assurance/S-axis evidence and final route. Semantic verification recomputes the uncertainty metrics rather than trusting recorded values.

### v0.3 claim boundary

These descriptive metrics are **not**:

- calibrated probabilities of correctness;
- model-accuracy estimates;
- conformal prediction coverage;
- statistical risk guarantees.

Calibration, ground truth, exchangeability assumptions and conformal risk bounds belong in a separate future phase.

## Decision schema progression

```text
v0.1 -> Decision Schema v2
v0.2 -> Decision Schema v2.1
v0.3 -> Decision Schema v2.2
```

The schema's deterministic decision identity is derived from canonical schema bytes excluding only the ID itself. The complete decision object is embedded in the existing receipt record, so the receipt hash/signature binds every nested field without silently redefining the receipt specification.

## Independent-verification relationship

vNext decision evidence feeds the existing asymmetric receipt/offline-verification stack. Software verification can independently check receipt hash, signature, sequence/chain integrity and supplied anchors.

Production independent verification remains gated on external facts that vNext does not manufacture:

- real bank KMS/HSM custody and signing;
- real independent witness/anchor;
- final bank delivery acceptance.

See:

- `../docs/PROJECT_PROGRESS_2026-08-15.md`
- `../evidence/PHASE2_INTEGRATION_READINESS.md`
- `../evidence/KMS_PHASE_B_BANK_HANDOFF.md`
- `../evidence/EXTERNAL_WITNESS_PHASE_B_HANDOFF.md`

## Next phase boundary

A future v0.4 may address calibrated/conformal risk bounds only after calibration data, ground truth, assumptions, coverage target and calibration-artifact identity are explicitly defined and evidence-bound.
