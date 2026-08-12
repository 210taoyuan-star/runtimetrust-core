# RuntimeTrust Demo Edition v1

Installable local demo that drives the browser UI from **real RuntimeTrust repository code**, not hard-coded UI decisions.

## What is real in this demo

- `safety_decision.decide()` is imported from the repository and produces the S-axis ALLOW / REVIEW / BLOCK route.
- `artifacts/kms-binding-phase-a/receipt_signing.py` is loaded as the receipt signer and its KMS seam performs signature self-verification.
- `independent_verification/verify_receipts_offline.py` independently checks receipt hash/signature integrity.
- Browser traffic lights are driven by API results returned by the backend.

## What is simulated

- AI/LLM proposals are deterministic scenario fixtures. No external LLM API is contacted.
- `DemoThresholdPolicy` is explicitly demo policy metadata, not a bank-approved policy pack.
- `VirtualKMSBinding` uses a process-local P-256 development key and declares `hsm_backed=False`.
- The supplied anchor in clean receipt verification is a fixture anchor, not a real external witness/TSA.
- No real bank endpoint is contacted and no production independent-verification claim is made.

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

## Scenarios

1. Normal read-only AI action -> real S-axis core returns `ALLOW`; real receipt is signed and offline-verified.
2. High-risk transfer proposal -> real S-axis core returns `REVIEW`; Bank Core simulator does not execute.
3. KMS outage -> receipt signing raises a named KMS refusal; operational execution route becomes `HOLD`; no local-key fallback.
4. Receipt tamper -> offline verifier returns `RECORD_HASH_MISMATCH`; execution route becomes `BLOCK`.

## Claim boundary

This package is for AppWorks / bank technical demonstrations and integration rehearsal. It demonstrates software wiring, not real bank KMS/HSM, real external witness, bank rule approval, or `PRODUCTION_IV_READY`.