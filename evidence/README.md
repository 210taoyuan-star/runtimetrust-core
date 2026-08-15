# RUNTIME TRUST — Evidence Markdown Guide

**Updated:** 2026-08-15  
**Rule:** evidence Markdown is treated as historical/technical evidence. Preserve the original claim boundary; add new evidence rather than rewriting old conclusions to match later progress.

## 1. Independent-verification trust boundary

### `PHASE2_INTEGRATION_READINESS.md`
Production-IV readiness gate. It prevents Phase-A software seams from being described as real production trust.

Current boundary: **software gate implemented; real KMS/HSM, real external witness and final delivery acceptance remain pending.**

### `KMS_PHASE_B_BANK_HANDOFF.md`
Defines bank-side KMS/HSM integration requirements:

- exact runtime hash bytes must be signed;
- private-key export is not allowed;
- canonical key identity must match the returned public key;
- rotation/outage/failure behavior must be evidenced;
- `hsm_backed=True` is a bank/external fact, not something a Phase-A mock can prove.

Current boundary: **ready for bank adapter input; not production-proven.**

### `EXTERNAL_WITNESS_PHASE_B_HANDOFF.md`
Defines the production witness handoff and acceptable integration shapes such as a bank-approved TSA, append-only log or independently administered witness service.

Current boundary: **ready for real witness input; not production-proven.**

## 2. Approval/public-key trust

### `APPROVAL_PUBLIC_KEY_TRUST_MODEL.md`
Documents pinned public-key trust, Ed25519 / ECDSA-P256 verification, rotation/revocation semantics and the separation from legacy shared-secret HMAC.

Current boundary: **candidate hardening contract; not a bank PKI/HSM deployment claim.**

## 3. Rule-tree / packaging evidence identity

### `DELIVERY_RULE_TREE_ACCEPTANCE_BINDING.md`
Documents the stale-evidence failure mode where historical SPLIT acceptance can be combined with different delivered rule-tree bytes.

### `DELIVERY_SPLIT_TREE_BINDING_NOTE.md`
Documents the candidate tree-identity binding and named fail-closed refusal semantics.

These records are packaging/evidence-identity work; they do not themselves prove a rebuilt production bank delivery.

## 4. F-axis / jurisdiction migration

### `F_AXIS_PACK_MIGRATION_CANDIDATE.md`
Documents movement of F-axis policy semantics into jurisdiction-owned modules and the one-composition-per-jurisdiction invariant.

Current boundary:

- migration/provenance engineering exists;
- synthetic second-jurisdiction fixtures are falsification tools only;
- real bank CRM/context integration and true three-axis bank measurement remain pending.

## 5. Threshold and severity evidence

### `THRESHOLD_PACK_CLOSURE_CANONICAL_V25.md`
Canonical threshold-pack closure record for the v2.5 line.

### `TW_THRESHOLD_ARTIFACT_VERSION_BREAK.md`
Records the threshold artifact/source identity break and why evidence must bind exact bytes/versions.

These are historical closure/diagnostic records and should not be retroactively edited merely because vNext adds new control layers.

## 6. TW v3 migration / approval

### `TW_V3_MIGRATION_DECISION_TABLE.md`
Decision table controlling TW v3 migration/promotion choices.

### `TW_V3_POLICY_APPROVAL_TEMPLATE.md`
Human-readable approval template for TW v3 policy promotion. The template is not itself an approval.

## 7. Newer progress that is intentionally not written into old evidence files

As of 2026-08-15, newer work is tracked in `../docs/PROJECT_PROGRESS_2026-08-15.md`, including:

- bank-poc-vnext v0.1 Authorization;
- v0.2 Model Change Assurance;
- v0.3 Verifiable Uncertainty Governance;
- Decision Schema v2.2;
- recovered local risk-driven anchoring logic;
- recovered Qwen2.5-1.5B offline Shadow-PoC model evidence;
- current investor-demo integration target.

This separation keeps historical evidence trustworthy while still giving reviewers one current status page.

## 8. Claim boundary to preserve across all evidence documents

Safe current statement:

> Runtime wiring and software independent-verification mechanisms are implemented and testable with development/Phase-A trust inputs. Real bank KMS/HSM custody, real external witness, and final production delivery acceptance are not yet proven.

Do **not** replace this with claims of production independent verification until the Phase-B evidence and final delivery gate are satisfied.
