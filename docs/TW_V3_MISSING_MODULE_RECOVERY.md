# Taiwan v3 Candidate Missing-Module Recovery Ledger

Date: 2026-12-09
Status: **BLOCKED — six referenced rule modules have no recoverable source in the checked locations**

This is an inventory of missing, private jurisdiction-profile artifacts. It does
not reconstruct policy values and does not approve the Taiwan profile.

## Frozen references and availability checks

The source composition and build manifest remain unchanged. Their hashes are
retained only as provenance references; a hash cannot recover a file's policy
content.

| Module type | Referenced path | Expected SHA-256 | Candidate branch check | Drive exact-name check |
|---|---|---|---|---|
| LEXICON | `modules/tw-lexicon-v2.json` | `7b63df142564a2d8c3cf5ce3302286178bec2257f302d3722bee8fcbc2e81080` | NOT FOUND (404) | No result |
| ENTITY_SCOPE | `modules/tw-entity-scope-v1.json` | `404eb2453e041b1132c8e6eec6529f38b42f1dd2c523f301013034d268293a5d` | NOT FOUND (404) | No result |
| ROLE_PERMISSION | `modules/tw-role-permission-v1.json` | `fcd403c4c53f3556fe92a9630013a65ba296bebaa6bbdd89c3b467564d642c76` | NOT FOUND (404) | No result |
| REASON_CODE | `modules/tw-reason-code-v1.json` | `45293db023eb80fa6e5bd77545f0043fec4f2ce975d1d99f03e00794ed6b6a0c` | NOT FOUND (404) | No result |
| REGULATOR_FRAMEWORK | `modules/tw-framework-moda-v4.json` | `8fb2e000e4d917f1591dab539dc895305e4acb282f78f38a3245b6688e1e3613` | NOT FOUND (404) | No result |
| SCOPE_DECLARATION | `modules/tw-scope-v5.json` | `c2f3b1038dbaf4aa397e5869f24787ee54f4fb7cd38dc34113bc38c71e951452` | NOT FOUND (404) | No result |

The current branch does contain the referenced threshold and fiduciary module
files and the candidate composition/manifest. Their presence does not make the
composition complete. The builder manifest remains
`CANDIDATE_NOT_RELEASED`.

## Safe recovery path

1. Preserve the current v3 composition, manifest, approval reference, and
   evidence byte-for-byte as frozen candidate provenance.
2. If an original module is recovered, verify its SHA-256 against the recorded
   reference before using it. Record source commit/location and custody.
3. If the source cannot be recovered, do not create a replacement under the
   old filename/hash. Build a separately versioned candidate profile from
   traceable source material, record each interpretation and effective date,
   and add positive, negative, boundary, and missing-evidence tests.
4. Keep the replacement in the private policy workspace. Enterprise and
   jurisdiction-specific rules are outside the public protocol export.
5. Keep the profile `CANDIDATE_NOT_RELEASED` until its module inventory,
   source mapping, test evidence, and independent review are complete.

No candidate module has been fabricated to fill these references. This ledger
does not claim that every GitHub history or external archive has been searched.
