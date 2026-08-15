# RuntimeTrust Demo Edition v1

Installable local demo that drives the browser UI from **real RuntimeTrust repository code**, not hard-coded UI decisions.

> **2026-08-15 status note:** this package remains the existing Demo Edition v1 path. It demonstrates real S-axis, receipt signing and offline verification, but it does **not yet** wire the full bank-poc-vnext v0.1-v0.3 stack or a real local LLM into one investor-facing flow. The next demo target is documented in `../docs/PROJECT_PROGRESS_2026-08-15.md`.

## What is real in this demo

- `safety_decision.decide()` is imported from the repository and produces the S-axis `ALLOW / REVIEW / BLOCK` route.
- `artifacts/kms-binding-phase-a/receipt_signing.py` is loaded as the receipt signer and its Phase-A KMS seam performs signature self-verification.
- `independent_verification/verify_receipts_offline.py` independently checks receipt hash/signature integrity.
- Browser traffic lights are driven by backend API results rather than hard-coded front-end outcomes.

## What is simulated / development-only

- AI/LLM proposals are deterministic scenario fixtures; no real local model is required by this v1 package.
- `DemoThresholdPolicy` is demo metadata, not a bank-approved policy pack.
- `VirtualKMSBinding` uses a development key and does not establish real bank HSM custody.
- Clean anchor verification uses a fixture/development witness input, not a real independently administered witness/TSA.
- No real bank endpoint is contacted.
- No production independent-verification claim is made.

## Install

Double-click `INSTALL_DEMO.command`, or:

```bash
cd demo_edition
./INSTALL_DEMO.command
```

## Run

Double-click `RUN_DEMO.command`, or:

```bash
cd demo_edition
./RUN_DEMO.command
```

The browser opens at `http://127.0.0.1:8765`.

## Existing scenarios

1. Normal read-only AI action -> real S-axis core returns `ALLOW`; a real development receipt is signed and offline-verified.
2. High-risk transfer proposal -> real S-axis core returns `REVIEW`; Bank Core simulator does not execute.
3. KMS outage -> receipt signing raises a named KMS refusal; operational route becomes `HOLD`; no local-key fallback.
4. Receipt tamper -> offline verifier returns a named integrity failure such as `RECORD_HASH_MISMATCH`; execution route becomes `BLOCK`.

## Next investor-demo target

The next face-to-face offline demo should execute a single real backend chain:

```text
Local AI proposal
  -> Authorization v0.1
  -> Model Change Assurance v0.2
  -> Verifiable Uncertainty Governance v0.3
  -> S-axis
  -> Decision Schema v2.2
  -> Signed Receipt
  -> Independent Offline Verification
```

Recommended interactive cases:

- normal allow;
- authorization/policy conflict;
- model revision/weight change;
- manifest/registry tamper;
- high uncertainty -> `HOLD`;
- receipt tamper -> verifier failure.

Until this wiring is implemented, do not describe Demo Edition v1 as executing the complete v0.1-v0.3 chain.

## Claim boundary

This package is appropriate for investor/bank technical demonstration and integration rehearsal. It demonstrates software wiring, not real bank KMS/HSM, real external witness, bank production rule approval or `PRODUCTION_IV_READY`.
