# Phase 2 Production-IV Readiness Gate

Status: **SOFTWARE GATE IMPLEMENTED · EXTERNAL PRODUCTION EVIDENCE PENDING**

This gate exists to prevent three different statements from being conflated:

1. software seam implemented;
2. external dependency exercised;
3. production independent verification ready.

`PRODUCTION_IV_READY` is emitted only when all required external/operational pillars are bound by exact evidence:

- **real bank-controlled KMS/HSM endpoint** — HSM-backed, exact runtime record-hash bytes signed, returned signature independently verified, no private-key export;
- **real external witness** — independently external to the producing runtime, proof verified, and observed unanchored window within the bank-approved limit;
- **final bank delivery** — rebuilt exact delivery artifact and full LC-04 rerun in that delivery environment.

Phase-A mock evidence is valuable engineering evidence but intentionally cannot satisfy this gate.

## Named blocker families

KMS/HSM:
- `BANK_KMS_NOT_EXERCISED`
- `KMS_NOT_HSM_BACKED`
- `KMS_EXACT_RUNTIME_HASH_NOT_SIGNED`
- `KMS_SIGNATURE_NOT_VERIFIED`
- `KMS_PRIVATE_KEY_EXPORT_DETECTED`
- `KMS_EVIDENCE_DIGEST_INVALID`

External witness:
- `REAL_WITNESS_NOT_EXERCISED`
- `WITNESS_NOT_EXTERNAL`
- `WITNESS_PROOF_NOT_VERIFIED`
- `WITNESS_WINDOW_POLICY_MISSING`
- `WITNESS_WINDOW_EXCEEDED`
- `WITNESS_EVIDENCE_DIGEST_INVALID`

Final delivery:
- `DELIVERY_NOT_REBUILT`
- `DELIVERY_DIGEST_INVALID`
- `LC04_NOT_RERUN`
- `LC04_EVIDENCE_DIGEST_INVALID`

## Absolute key-custody boundary

`private_key_exported` must be explicitly `false`. A value of `true`, missing, or otherwise non-false prevents production readiness. The readiness record therefore cannot certify a deployment that copied/exported the bank signing private key into RUNTIMETRUST.

## Witness-window boundary

Both the bank-approved maximum unanchored window and the actually observed window must be explicit non-negative integers. `observed > allowed` produces `WITNESS_WINDOW_EXCEEDED`.

This converts anchor cadence from a slide/SOP statement into a machine-checkable production-readiness condition.

## Final delivery boundary

Passing KMS and witness Phase B is still insufficient if the final bank package has not been rebuilt. `delivery_sha256` and `lc04_evidence_sha256` must identify exact evidence artifacts, and `lc04_rerun_pass` must be true for that delivery environment.

The input template is `PHASE2_INTEGRATION_READINESS_TEMPLATE.json`. It intentionally begins in a non-ready state.

## NOT_CLAIMED

The gate does not independently establish that a KMS is HSM-backed, that a witness is legally or operationally independent, or that a delivery test really ran. Those facts must come from Phase-B evidence packets whose SHA-256 identities are supplied to the gate. The gate's role is fail-closed aggregation and claim control.
