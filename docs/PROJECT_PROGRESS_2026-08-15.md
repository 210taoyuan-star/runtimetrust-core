# RUNTIME TRUST — Project Progress

**Snapshot date:** 2026-08-15  
**Documentation branch:** `docs-progress-2026-08-15`  
**Code baseline reviewed:** `demo-edition-v1` at `9fe9c70`  
**Product boundary:** Working Prototype / Bank Shadow-PoC candidate; **not production-IV ready**.

## 1. Current product definition

RUNTIME TRUST is an **AI execution control and verifiable decision-evidence layer** deployed between an AI/Agent proposal and a high-consequence business action.

The runtime objective is to decide whether an action may proceed and to bind that decision to reproducible evidence. The current route vocabulary is:

`ALLOW / REVIEW / HOLD / BLOCK`

Composition is severity-monotonic: a less severe subsystem result must never upgrade a more severe result. Operationally the intended precedence is:

`BLOCK > HOLD > REVIEW > ALLOW`

The long-term moat is not model output moderation by itself. It is **runtime decision control + independently verifiable decision evidence + versioned policy/provenance**.

## 2. Bank PoC vNext status

### v0.1 — Authorization Policy Engine + Decision Schema v2

Status: **implemented and sealed in the vNext line**.

Implemented capabilities:

- deterministic action authorization;
- fail-closed policy loading;
- explicit `DENY` default and deny-overrides semantics;
- authorization evidence committed into Decision Schema v2;
- composed result cannot override a stricter safety result;
- semantic verifier can replay authorization evidence.

### v0.2 — Model Change Assurance + Decision Schema v2.1

Status: **implemented and sealed in the vNext line**.

Implemented capabilities:

- strict model manifest validation;
- model identity hash binding;
- approved-model registry for PoC baseline use;
- prompt/version/runtime/weight-change classification;
- revalidation routing for meaningful model changes;
- unknown, missing, tampered, mismatched or downgraded model identity fails closed;
- model-assurance evidence committed into Decision Schema v2.1.

Boundary: the committed registry is a PoC baseline and is **not a bank-signed production approval registry**.

### v0.3 — Verifiable Uncertainty Governance + Decision Schema v2.2

Status: **implemented and sealed in the vNext line**.

Implemented capabilities:

- consumes the exact probability distribution used by the S-axis path;
- rejects model self-reported confidence as an authority source;
- deterministic normalized entropy, top-1 probability and top-1/top-2 margin;
- canonical distribution hash and uncertainty-policy hash;
- malformed distribution/policy fails closed;
- high uncertainty can route to `HOLD`, boundary cases to `REVIEW`;
- semantic replay verifier recomputes the uncertainty evidence;
- Decision Schema v2.2 binds metrics, distribution identity, policy provenance and final route.

Explicitly **not claimed in v0.3**:

- calibrated probability of correctness;
- model accuracy estimation;
- conformal prediction coverage;
- formal risk guarantee.

### v0.4 — next research/build boundary

Not yet implemented. Conformal or statistically calibrated risk bounds require a separate phase with at least:

- calibration dataset identity;
- ground truth;
- calibration assumptions;
- target coverage/error definition;
- calibration artifact hash/version;
- replayable validation evidence.

Do not retrofit these claims into v0.3.

## 3. Decision evidence status

### Asymmetric Decision Receipt

Implemented software evidence supports:

- `Ed25519`;
- `ECDSA-P256-SHA256`;
- canonical JSON;
- `record_hash = SHA256(record + seq + prev_hash)` under the receipt canonicalization contract;
- signature over the ASCII hex `record_hash` bytes;
- public-key-derived `key_id`;
- sequence and predecessor hash binding.

The receipt envelope commits the decision record and its chain position.

### Independent offline verifier

Implemented software verifier independently recomputes and checks:

- receipt spec version;
- known signature algorithm;
- `signed_over=record_hash`;
- public-key fingerprint / key-id match;
- record hash;
- cryptographic signature;
- sequence continuity;
- predecessor chain integrity;
- supplied anchor correspondence and coverage.

Named failures include record-hash mismatch, invalid signature, chain break, sequence issues and anchor failures.

### HMAC boundary

Legacy/current audit-integrity code also contains `HMAC-SHA256` internal sealing. This remains useful for **internal integrity/authentication**, but it is **not load-bearing independent verification evidence**, because a verifier holding the shared secret can also forge a valid HMAC.

Do not present HMAC as equivalent to the asymmetric receipt trust model.

## 4. KMS/HSM status

### Completed

- KMS software seam / binding contract exists;
- fail-closed provider semantics are tested in the Phase-A line;
- no local-key fallback is allowed when production policy requires KMS/HSM;
- production contract is designed so RUNTIME TRUST need not receive private-key bytes.

### Pending external proof

- real bank KMS/HSM endpoint;
- bank-controlled key generation/custody;
- real HSM-backed assertion;
- production rotation drill;
- outage/permission/key-not-found drill against the bank endpoint;
- final bank acceptance packet.

Therefore: **KMS/HSM architecture is ready for bank adapter input, but real bank HSM custody is not yet proven.**

## 5. External witness / anchoring status

### Repository Phase-A seam

The repository contains an external-witness software seam and a production-readiness gate. Phase-A evidence proves software wiring and fail-closed boundaries only.

### Local recovered risk-driven anchoring work

Local recovered source includes a `Risk-Driven Anchoring` scheduler with:

- severity-dependent immediate vs batch anchoring;
- fail-safe immediate anchoring for unknown severity;
- explicit flush handling for pending tail records;
- measurement of each record's realized rewrite-exposure window;
- `ANCHOR_NOT_IN_CHAIN`, `RECORD_NEVER_ANCHORED` and `WINDOW_EXCEEDS_POLICY` findings.

Important repository boundary: this recovered risk-driven anchoring source/evidence has **not yet been normalized and committed into the current vNext repository line** in this snapshot.

### Still pending

- real external witness / TSA / independently administered append-only proof service;
- real anchor receipt generated by that external dependency;
- selected bank SLA / maximum unanchored window;
- outage semantics approved by the bank;
- provider-specific independent proof verification.

Therefore it is safe to say **risk-adaptive anchoring logic exists in recovered engineering work**, but not that production external anchoring is complete.

## 6. Production independent-verification gate

The software readiness gate deliberately separates:

1. software seam implemented;
2. external dependency exercised;
3. production independent verification ready.

`PRODUCTION_IV_READY` must remain false until all of the following are evidenced together:

- real bank-controlled HSM/KMS signs the exact runtime hash bytes;
- returned signature independently verifies;
- private-key export is explicitly false;
- real external witness is operationally independent and its proof verifies;
- observed unanchored window satisfies the bank-approved limit;
- final bank delivery artifact is rebuilt;
- final acceptance/LC-04 is rerun against that exact delivery environment.

Current status: **software gate implemented; external production evidence pending**.

## 7. S-axis / F-axis / authorization status

- **S-axis:** real decision core exists and is used by current demo/bank-vNext work.
- **F-axis:** jurisdiction-pack migration/provenance engineering exists, but real bank CRM/customer-context integration and true three-axis production measurement remain pending.
- **Authorization:** v0.1 action authorization is implemented and independently evidenced in the vNext line.

Do not publish three-axis bank accuracy or production false-positive claims until the real bank data path is connected and measured.

## 8. Local model evidence

Evidence currently recovered outside the current GitHub vNext source line shows:

- **Qwen2.5-1.5B-Instruct** with pinned revision used for an offline Shadow-PoC integration package; this is the strongest specific-model integration evidence recovered so far;
- **TinyLlama-1.1B-Chat-v1.0** appears in a local Hugging Face cache/backup, which proves local availability, not RuntimeTrust governance validation;
- a `llama_cpp_integration.py` example exists in local materials, but an exact Meta-Llama model checkpoint + RuntimeTrust acceptance packet has not yet been evidence-bound;
- Ollama and OpenAI-compatible adapter evidence exists, but endpoint adapter validation must not be confused with a specific model identity unless the model manifest is captured.

Recommended public wording: **Qwen2.5-1.5B has offline Shadow-PoC integration evidence; other model families remain adapter/development evidence unless exact model identity and acceptance artifacts are bound.**

## 9. Demo status

### Existing Demo Edition v1

The existing installable demo executes real repository S-axis code, receipt signing and offline verification, but uses deterministic AI scenario fixtures and virtual development trust dependencies. It predates the fully integrated investor-facing vNext demonstration goal.

### Required next investor demo

The next local/offline investor demo should wire, in one real backend path:

`Local AI proposal -> Authorization v0.1 -> Model Change Assurance v0.2 -> Uncertainty v0.3 -> S-axis -> Decision Schema v2.2 -> Signed Receipt -> Independent Verification`

Suggested interactive cases:

- normal allowed action;
- authorization/policy conflict;
- model revision or weight change;
- registry/manifest tamper;
- high uncertainty -> HOLD;
- receipt tamper -> independent verification failure.

The UI may visualize this flow, but decisions/evidence must be produced by the real backend modules, not hard-coded animation.

## 10. Claim-control matrix

| Claim | Current status |
|---|---|
| Runtime decision control | Implemented |
| Authorization v0.1 | Implemented |
| Model Change Assurance v0.2 | Implemented |
| Uncertainty Governance v0.3 | Implemented |
| Decision Schema v2.2 | Implemented |
| Asymmetric signed receipt | Implemented in software |
| Independent offline verification | Implemented in software |
| KMS/HSM software seam | Implemented |
| Real bank HSM custody | **Not yet proven** |
| External witness software seam | Implemented |
| Risk-driven anchor scheduling | Recovered local engineering evidence; not yet normalized into current repo line |
| Real external witness / TSA | **Not yet proven** |
| Production independent verification | **Not ready** |
| F-axis real bank CRM validation | **Pending bank integration** |
| Calibrated/conformal risk guarantee | **Not implemented in v0.3** |
| Bank production approval | **Not obtained** |

## 11. Documentation rule from this snapshot forward

Historical evidence Markdown under `evidence/` should be treated as **evidence records**, not living marketing copy. Do not rewrite their historical conclusions merely to reflect newer progress; instead add new closure/evidence files or update the live status index.

Living documents are:

- root `README.md`;
- `bank_poc_vnext/README.md`;
- `demo_edition/README.md`;
- `offline_demo/README.md`;
- `docs/PROJECT_PROGRESS_2026-08-15.md`;
- `docs/MD_INDEX.md`;
- `evidence/README.md`.
