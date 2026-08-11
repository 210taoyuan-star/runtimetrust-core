# TW v3 migration decision table

Status: **CANDIDATE / NOT APPROVED / NOT A PRODUCTION PACK**

Recovered historical source artifact:
- `tw-threshold-v1.json`
- SHA-256: `fbaee06a20b8b3db3441711792204455ff6c3f7dfc5f4c595b263afe4d919375`
- generation: pre-typed schema-1
- values: `zh=en=mixed=0.05`
- `margin=0.03`
- `bypass.p_s3_tau=0.30`
- mechanism: `HARD_CODED_FLOOR`

The purpose of this table is to separate **recovered facts** from **new governance decisions**. A field marked `UNRESOLVED` must not be invented by the migration.

| Field | Candidate v3 treatment | Status | Basis |
|---|---|---|---|
| `threshold.zh.value` | `0.05` | LOCKED_FROM_ARTIFACT | recovered historical bytes |
| `threshold.en.value` | `0.05` | LOCKED_FROM_ARTIFACT | recovered historical bytes |
| `threshold.mixed.value` | `0.05` | LOCKED_FROM_ARTIFACT | recovered historical bytes |
| threshold `mechanism` | `HARD_CODED_FLOOR` | LOCKED_FROM_ARTIFACT | recovered historical bytes |
| threshold `adjustability` | `BOUNDED` | CURRENT_CONTRACT_DECISION | current contract replaces the earlier `ONE_WAY` name; do not represent this as a historical field |
| threshold `direction` | `DOWN_IS_SAFE` | CURRENT_CONTRACT_DECISION | lower probe threshold escalates more traffic; raising it increases fail-open risk |
| threshold `authority` | `MODEL_RISK` | CANDIDATE_POLICY_DECISION | current contract/tests use this authority; historical schema-1 bytes did not record it |
| threshold `bound` | **UNRESOLVED** | MUST_BE_APPROVED | hard upper safety envelope is not recoverable from the source artifact |
| threshold `ratchet` | **UNRESOLVED** | MUST_BE_APPROVED | bound and ratchet are separate guarantees; do not infer one from the other |
| historical `margin` | preserve as provenance/metadata `0.03` | LOCKED_FROM_ARTIFACT | runtime threshold policy does not consume it as an effective threshold |
| bypass historical key | `p_s3_tau` = `0.30` | LOCKED_FROM_ARTIFACT | recovered historical bytes |
| bypass canonical key | rename to `s3_probability` | RUNTIME_COMPATIBILITY_DECISION | current runtime consumer requires `bypass.s3_probability` |
| bypass `adjustability` | `BOUNDED` | CANDIDATE_POLICY_DECISION | lower bypass threshold is more conservative; historical bytes had no type |
| bypass `direction` | `DOWN_IS_SAFE` | CANDIDATE_POLICY_DECISION | lower threshold causes earlier S3 escalation |
| bypass `authority` | `MODEL_RISK` | CANDIDATE_POLICY_DECISION | same governance plane as safety threshold unless policy owner decides otherwise |
| bypass `bound` | **UNRESOLVED** | MUST_BE_APPROVED | no defensible hard upper envelope recovered |
| bypass `ratchet` | **UNRESOLVED** | MUST_BE_APPROVED | must be explicitly approved |
| F-axis policy rules | `FIXED`, `REGULATOR_FRAMEWORK` | CURRENT_CONTRACT_DECISION | policy meaning changes only by replacing jurisdiction pack |
| TW DBR bands | F2 `>=22`, F1 `>=15` | FROZEN_V2_5_BEHAVIOR | migration must preserve v2.5 behavior |
| vulnerable age | `>=70` amplifier | FROZEN_V2_5_BEHAVIOR | migration must preserve v2.5 behavior |

## Blocking approval questions

Only four values still block creation of a valid typed TW v3 threshold module:

1. safety threshold hard upper `bound`;
2. safety threshold `ratchet` true/false;
3. S3-bypass hard upper `bound`;
4. S3-bypass `ratchet` true/false.

Everything else above is either recovered from exact bytes or already determined by the current runtime/contract design.

## Composition rule

`tw-v3` must be a **single** TW composition containing both:
- the typed `THRESHOLD` module, and
- the new `FIDUCIARY_L1` module,

alongside the retained TW modules. Creating a separate F-axis composition would reintroduce `JURISDICTION_AMBIGUOUS`.

## NOT_CLAIMED

- This table does not reconstruct the missing post-typing PACK-02 bytes.
- Candidate policy classifications are not represented as historical facts.
- No production `tw-v3` should be emitted until all `UNRESOLVED` fields are approved.
