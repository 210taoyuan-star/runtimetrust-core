# RUNTIME TRUST Core

Private repository for Runtime Trust runtime decision control, bank PoC vNext layers, rule/policy integrity, decision evidence and independent-verification work.

## Current status — 2026-08-15

RUNTIME TRUST is an **AI execution control + verifiable decision-evidence layer**. The current bank PoC vNext line has progressed through:

- **v0.1** — Authorization Policy Engine + Decision Schema v2
- **v0.2** — Model Change Assurance + Decision Schema v2.1
- **v0.3** — Verifiable Uncertainty Governance + Decision Schema v2.2

The final route is severity-monotonic: later controls cannot upgrade a stricter earlier result. Intended route severity is:

`BLOCK > HOLD > REVIEW > ALLOW`

## Evidence stack

Software already present in the repository includes:

- asymmetric Decision Receipt support (`Ed25519`, `ECDSA-P256-SHA256`);
- hash/sequence/previous-hash binding;
- independent offline receipt verification;
- KMS/HSM Phase-A software seam;
- external-witness Phase-A software seam;
- production-IV readiness gate that refuses to treat Phase-A fixtures as production trust.

## Claim boundary

Current repository work demonstrates **software wiring and independently verifiable receipt mechanics with development/Phase-A trust inputs**.

It does **not** yet prove:

- real bank HSM/KMS key custody;
- real independent external witness/TSA;
- final bank delivery acceptance / production independent verification;
- calibrated/conformal risk guarantees for v0.3;
- real-bank three-axis accuracy before F-axis customer/context data is connected.

## Documentation

- [Current project progress](docs/PROJECT_PROGRESS_2026-08-15.md)
- [All Markdown documentation index](docs/MD_INDEX.md)
- [Bank PoC vNext technical overview](bank_poc_vnext/README.md)
- [Evidence Markdown guide](evidence/README.md)
- [Demo Edition v1](demo_edition/README.md)
- [Offline / air-gapped demo](offline_demo/README.md)

## Evidence-document policy

Files under `evidence/` are treated as historical technical evidence. Do not rewrite old evidence to make it appear to prove work completed later. New progress should be recorded in a new closure/status artifact and linked from the living documentation above.
