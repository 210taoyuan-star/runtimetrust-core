# RUNTIME TRUST — Markdown Documentation Index

**Updated:** 2026-08-15  
**Purpose:** organize all Markdown files without rewriting historical evidence records.

## Documentation policy

Markdown files fall into two classes:

- **Living documentation** — may be updated as implementation/progress changes.
- **Evidence / historical records** — preserve the conclusion and evidence boundary that applied when written. Newer progress should be documented in a new closure/status file instead of retroactively changing the old record.

This avoids breaking audit history or making a past evidence packet appear to prove work that happened later.

## Living documentation

| File | Role | Current use |
|---|---|---|
| `README.md` | Repository entry point | Product definition, current vNext milestone, claim boundary, navigation |
| `bank_poc_vnext/README.md` | vNext technical overview | v0.1 Authorization, v0.2 Model Change Assurance, v0.3 Uncertainty, schema progression |
| `demo_edition/README.md` | Existing connected/local demo | Documents what the Demo Edition v1 actually executes and what remains simulated |
| `offline_demo/README.md` | Air-gapped package | Documents no-network packaging/runtime and its trust boundary |
| `docs/PROJECT_PROGRESS_2026-08-15.md` | Current consolidated progress | Canonical human-readable status snapshot as of 2026-08-15 |
| `docs/MD_INDEX.md` | Documentation map | This file |
| `evidence/README.md` | Evidence navigation | Groups evidence MDs by trust boundary / migration topic |

## Evidence / historical Markdown

These files are indexed and preserved rather than rewritten as living status pages.

### Approval trust

- `evidence/APPROVAL_PUBLIC_KEY_TRUST_MODEL.md`  
  Candidate public-key trust contract; distinguishes asymmetric approval trust from legacy HMAC and states bank-PKI/HSM boundaries.

### Rule-tree / delivery binding

- `evidence/DELIVERY_RULE_TREE_ACCEPTANCE_BINDING.md`  
  Describes stale-evidence risk when SPLIT acceptance is not bound to exact delivered rule-tree bytes.

- `evidence/DELIVERY_SPLIT_TREE_BINDING_NOTE.md`  
  Candidate fail-closed rule-tree identity binding and focused falsification result.

### External witness

- `evidence/EXTERNAL_WITNESS_PHASE_B_HANDOFF.md`  
  Production handoff requirements for replacing Phase-A witness fixtures with a real independent witness/TSA/log.

### F-axis / jurisdiction pack

- `evidence/F_AXIS_PACK_MIGRATION_CANDIDATE.md`  
  Candidate migration of F-axis L1 policy semantics into jurisdiction-owned rule modules; synthetic second-jurisdiction falsification boundary.

### KMS / HSM

- `evidence/KMS_PHASE_B_BANK_HANDOFF.md`  
  Bank integration contract for real KMS/HSM signing, key custody, rotation, outage and evidence packet requirements.

### Production independent verification

- `evidence/PHASE2_INTEGRATION_READINESS.md`  
  Fail-closed production-IV readiness gate separating software seam, real external dependency exercise and final production readiness.

### Threshold / severity closure

- `evidence/THRESHOLD_PACK_CLOSURE_CANONICAL_V25.md`  
  Canonical threshold-pack closure record for the v2.5 line.

- `evidence/TW_THRESHOLD_ARTIFACT_VERSION_BREAK.md`  
  Records threshold artifact/version identity break analysis and the required source-of-truth correction.

### TW v3 migration / approval

- `evidence/TW_V3_MIGRATION_DECISION_TABLE.md`  
  Decision table used to control TW v3 migration/promotion choices.

- `evidence/TW_V3_POLICY_APPROVAL_TEMPLATE.md`  
  Human-readable approval template paired with the machine-readable policy-approval artifacts.

## Current implementation sequence

```text
v0.1 Authorization
   ↓
v0.2 Model Change Assurance
   ↓
v0.3 Verifiable Uncertainty Governance
   ↓
S-axis safety decision/evidence
   ↓
Decision Schema v2.2
   ↓
Asymmetric Decision Receipt
   ↓
Independent Offline Verification
```

The exact internal evaluation order may include evidence/diagnostic execution even after a more severe earlier route; the invariant is that a later layer cannot upgrade the final route above a stricter earlier result.

## Current external-trust boundary

```text
Software implemented
  ├─ signed receipt
  ├─ offline verifier
  ├─ KMS Phase-A seam
  ├─ witness Phase-A seam
  └─ production readiness gate

External proof still required
  ├─ real bank KMS/HSM
  ├─ real independent witness / TSA / append-only proof
  ├─ bank-approved anchor cadence / window
  └─ rebuilt final bank delivery + acceptance rerun
```

## Recovered local work not yet normalized into this repo line

The current progress snapshot also records local recovered engineering artifacts that are not all committed into this branch, including:

- risk-driven anchoring scheduler / rewrite-window measurement;
- Qwen2.5-1.5B offline Shadow-PoC model package evidence;
- additional local adapter/model caches and older Runtimebank evidence trees.

These should be migrated into the repository only through an explicit evidence-import step with source identity/hashes, rather than copied into historical evidence records silently.

## Next documentation update trigger

Create a new dated progress snapshot when one of these occurs:

1. investor demo is rewired to execute v0.1-v0.3 end-to-end with a local model;
2. recovered risk-driven anchoring is imported and tested in the current repository;
3. real bank KMS/HSM Phase B is exercised;
4. real external witness Phase B is exercised;
5. v0.4 calibrated/conformal risk work begins with a defined calibration dataset and ground truth.
