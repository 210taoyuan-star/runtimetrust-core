# Core rebuild candidate status

Date: 2026-12-09

This branch contains a reconstructed gateway boundary and qualification-candidate tooling only. It is not a recovery
of the missing private RRCA core and does not claim production readiness.

## Implemented

- `rrca_core.gateway.ActionRequest` accepts action, resource and context only;
  callers cannot pass precomputed S/F/A outcomes.
- `ExistingEngineAdapter` now invokes the repository's existing S decision
  function, F fiduciary evaluator, and A authorization engine. The adapter
  requires request-bound provider results and model/policy digests; it does not
  supply or authenticate the provider services.
- `RrcaGateway` requires three separate S/F/A adapters, a hash-pinned JSON
  Policy Pack, an explicit KMS binding and signer, and a verifier whose supplied
  SHA-256 equals a separately supplied approval pin.
- Policy Packs are JSON data with a fixed set of condition fields. Their added
  rules can only force `BLOCK`; the gateway applies matching restrictions
  itself. There is no evaluator, dynamic import, script, or external command
  language in the pack format.
- Every axis must return its own axis name and one route from `ALLOW`,
  `REVIEW`, `BLOCK`. Routes combine by a non-compensating maximum. Only
  `ALLOW` reaches the executor, and only after signing and verifier acceptance.
- Missing adapters, invalid pack pin, incomplete KMS binding, signer failure,
  mismatched signer binding, missing signature, verifier pin mismatch, verifier
  exception, or verifier rejection fail closed.


## Adoption requirements: CUDA reach and OpenClaw ease

- The public receipt format and verifier must be producer-agnostic: a third
  party must be able to implement the format without adopting the private
  decision engine. Versioned vectors and a compatibility CLI are the
  toolchain; verifier behavior must be independently testable.
- The intended first-run path is one install command and a visible under-60-
  second demo: safe action proceeds, high-risk action is stopped, a receipt is
  produced, and tampering is rejected by the real verifier. Do not show this
  flow as implemented until it runs from a clean checkout with an approved
  verifier.
- OpenClaw/MCP support must be a thin, optional adapter. Agent traffic is
  mediated at the execution boundary; the agent itself receives no ambient
  executor or signing-key authority. Missing assessment, KMS, verifier, or
  policy pins stop the action.
- Community packs remain constrained data. Matching community restrictions
  can force BLOCK; a pack cannot grant ALLOW, run code, import modules, or
  invoke tools. Core and framework adapters stay separately versioned.

## Taiwan starting profile

- An isolated CI flow now loads the candidate TW v3 threshold and fiduciary modules
  by their recorded hashes and calls the repository's actual S, F, and A decision
  functions through `ExistingEngineAdapter` and `RrcaGateway`.
- Positive control: synthetic low-risk inputs produce ALLOW and call only the
  synthetic executor after test signing and verification. Negative control:
  candidate Taiwan suitability inputs producing F3 result in BLOCK with no
  executor call.
- Recorded module hashes are threshold
  `202622de72225a9309b2f66f0471391d401487aeb45c7dd0b9736e4c039f3643`,
  fiduciary `d2c563245d6a0e989ef5e4f9cfd94fb5884583d3b9b6faa9605783a452adc6d9`,
  and composition `aa92da7ea639b6398f8d0cf6892f70c0725de8f63f6c51486f7a9fdd06db383b`.
- This is candidate-profile integration evidence only. The builder manifest is
  still `CANDIDATE_NOT_RELEASED`; the composition retains six module references
  whose files are absent. The approval record itself states it is not bank or
  regulatory approval. CI uses synthetic S probabilities, A identity/policy,
  KMS, verifier, and executor; no bank system or ledger is touched.
- The repository contains no production model weights/service. Its model
  registry marks the only entry `POC_BASELINE` with a test hash. Therefore the
  Taiwan candidate flow does not complete production S/F/A acceptance.

## Not implemented or verified

- The private S/F/A engine and production provider integrations do not exist in
  this reconstruction. The missing `rule_ladder` import is restored using
  recovered ladder evidence with its recorded SHA-256 pinned. This removes the
  import-time failure only; the data remains candidate evidence, not independent
  approval.
- The S adapter calls the real decision function but cannot evaluate without a
  configured jurisdiction threshold pack. The F adapter calls the real
  fiduciary evaluator but refuses when the live jurisdiction rule tree is
  absent. The A adapter calls the real authorization engine against an
  explicitly digest-pinned policy. Current CI uses synthetic providers and
  policy inputs; this does not count as bank integration or production
  acceptance.
- The candidate TW v3 pack manifest says `CANDIDATE_NOT_RELEASED`; it is not
  activated as approved policy.
- A candidate `bin/rrca-verify` CLI is now present and has real Ed25519
  positive/tamper-negative self-tests plus source-integrity rejection. Its
  embedded digest is a candidate integrity constant only; no independently
  approved executable digest, detached signature, or approver attestation is
  available. The CLI and verifier remain unapproved for release.
- KMS signing is an interface contract. No bank KMS/HSM is connected or tested.
  No receipt interoperability claim is made with the previously conflicting
  `rrca.receipt.v1.7` and `runtimetrust-receipt-v1` formats.
- Container isolation, read-only root filesystem, source integrity manifest,
  code-owner enforcement, branch protection and release non-bypassability have
  not been implemented or accepted.
- The tests in this branch use synthetic test doubles to check gateway contract
  behavior only. They are not engine, KMS, verifier, Linux isolation, or bank
  acceptance evidence.

Therefore this branch is an engineering candidate. Static security and global
security acceptance remain FAIL CLOSED; production release remains BLOCKED.

## Qualification lab update (2026-12-09)

- Added a government public-data registry and a snapshot importer restricted to three code-level allowlisted HTTPS hosts. The importer fetches CSV in memory, persists only aggregate metadata/column names/counts and source digests, and labels the output AGGREGATED. Raw row values are not stored.
- Successfully fetched and aggregated FSC dataset 6041 (5,293 rows, 9 columns) and Taoyuan procurement dataset 170202 (8,166 rows, 18 columns). NHI facility roster fetch returned HTTP 503; the NHI service-items endpoint was not attempted. These are public reference data only.
- The public-data importer tests pass 3/3. Existing Taiwan candidate S/F/A flow tests pass 4/4 using synthetic providers. Direct real-Ed25519 verifier-library tests pass 5/5.
- Verifier pin investigation: the local CLI expected offline-verifier source SHA-256 8d59c6bf1b3824fc750b225d9edadb613636b6c397deafdca14a10a5ad08b008. The workspace copy was 7aaeeb703359cb76951ee23e534c4d953b2c06b3488e2daceb1eb76d5c1908d8 and correctly refused startup. The GitHub branch copy hashes to the expected 8d59... value, so the observed mismatch was caused by a non-identical local inspection snapshot, not a reason to rewrite the pin.
- The GitHub branch itself currently has no bin/rrca-verify, dist/verify-release/bin/rrca-verify, or dist/check/bin/rrca-verify path. The verifier CLI self-test is therefore still NOT RUN against the branch, and verifier distribution remains open.
- No CI run was produced by the local tests. These results do not establish production S/F/A, independent verifier approval, bank KMS/HSM, or release acceptance.


## Verifier CLI candidate update (2026-12-09)

- Added `bin/rrca-verify` at commit `be4f6adabf0a574ba5b4d92d23db85550cf6634`; the exact candidate CLI SHA-256 is `3a1bf4eee4483fe5b5dda7d0c21f2cd8a7694764c2f49f10898a4f44908d29fe`. This is not an approved release pin.
- Tested files fetched from that exact GitHub commit in a clean temporary directory. The bundled offline verifier source SHA-256 matched the CLI's expected source value `8d59c6bf1b3824fc750b225d9edadb613636b6c397deafdca14a10a5ad08b008`.
- `--version` passed. `--self-test-tamper` passed with a real Ed25519 test key: valid receipt accepted, altered record detected by recomputing its record hash, and altered signature rejected. A one-byte source mutation caused startup to fail closed with exit 70.
- The previous workspace-only CLI failure remains valid historical evidence: that inspection copy differed from the branch source. It was not fixed by changing a pin; the tested candidate CLI and source were fetched from one GitHub commit.
- These results prove candidate CLI execution only. They do not close the conflicting receipt-format definitions, RFC 8785/JCS number serialization, independent verifier approval, production integrations, static security findings, or release non-bypassability. No GitHub Actions run was triggered.
- Evidence: `evidence/qualification_lab/VERIFY_CLI_CANDIDATE_RUN_2026-12-09.json`.

## Receipt specification and privacy update (2026-12-09)

- Added `docs/RECEIPT_SPEC.md` selecting `runtimetrust-receipt-v1` as the candidate format for new receipts. Legacy `rrca.receipt.v1.7` remains frozen, separate, and rejected by the v1 verifier; no fallback or relabeling is permitted.
- Updated the verifier to use a JCS candidate canonicalizer, require exact entry/signature/anchor schemas, recompute record hashes, enforce canonical Base64, and use the precise `{seq, record_hash}` anchor shape. The candidate specification expressly says unsigned anchors do not prove their provenance or external custody.
- Six tests passed from files fetched from the same GitHub candidate commit: RFC 8785 Appendix B binary64 cases, UTF-16 key ordering, UTF-8 output, invalid values, strict schema/anchor checks, and noncanonical signature rejection. The real CLI accepted a valid Ed25519 receipt (exit 0) and rejected a modified record (exit 1); a one-byte verifier-source mutation failed closed (exit 70).
- Tested code commit: `a0a099a2a1eb177ee45ec7a17142a63b8b879a10`. Candidate verifier source SHA-256: `e7b312cdbb38c7da174a05224fba69d1f20981bdff8deb092304bcf3cc754414`. Candidate CLI SHA-256: `f6d5b5bfceb863602a161cc83e667fe8b93b0ba2d8779c6255b007a392599f1a`. These values are not independent approval pins. No cross-language independent verifier has been tested.
- Added `docs/PRIVACY_DATA_MINIMIZATION.md`: the qualification lab is limited to synthetic/public institutional-level data, purpose-and-necessity records, aggregate-only persistence, and no customer, patient, credential, or direct personal data. Public availability is not treated as blanket permission for arbitrary use. This engineering note is not a legal opinion.
- Evidence: `evidence/qualification_lab/RECEIPT_V1_CANDIDATE_RUN_2026-12-09.json`. Privacy basis: Taiwan Personal Data Protection Act Articles 5–6, linked in the data-minimization note.
- These candidate results do not close independent verifier approval, exhaustive JCS/cross-language conformance, production S/F/A, CRM/IAM, KMS/HSM, Edge OTA/TPM/remote attestation, static security findings, or release non-bypassability. Overall status remains FAIL CLOSED and release BLOCKED.

## Product boundary correction (2026-12-09)

- The product decision is explicit: the RRCA decision core, enterprise rule
  libraries, and customer-specific integrations remain private.
- Replaced the former open-core framing with
  `docs/TRUST_PRODUCT_ARCHITECTURE.md`. Public release candidates are limited
  to the receipt specification, offline verifier, shared vectors, generic
  SDK/adapter contracts, and synthetic examples, after clean-room export and
  independent review.
- Updated `README.md` and `docs/PLATFORM_SCOPE_CROSS_SECTOR.md` to match.
  `docs/OPEN_CORE_PRODUCT_ARCHITECTURE.md` is now a superseded-note pointer;
  its former open-source runtime-gate tier must not guide publication.
- Generic OpenClaw/MCP examples may be public after review; customer-specific
  connectors, tenant mappings, policy logic, credentials, and deployment
  playbooks remain private.
- This is a documentation and boundary correction only. No public export,
  repository visibility change, release, security rescan, or new CI run occurred.
  Static/global acceptance stays FAIL CLOSED and release stays BLOCKED.

## Cross-language verifier candidate update (2026-12-09)

- Added a Node.js verifier implementation that uses the Node standard cryptographic
  API and does not import the Python verifier. Both implementations consume the
  same fixed, test-only Ed25519 receipt vector.
- From the exact GitHub candidate commit, Python tests passed 8/8 and Node tests
  passed 5/5. Both matched the fixture's JCS canonical UTF-8 bytes, SHA-256
  `record_hash`, public-key identifier, and Ed25519 verification. Both rejected
  the changed-record control; the Node suite also rejected a changed signature.
- The Python CLI self-test passed. End-to-end CLI positive receipt returned
  `VALID` (exit 0); the modified record returned `FAIL` with
  `RECORD_HASH_MISMATCH` (exit 1).
- Tested code commit: `1b9636ae1dae610f7aebafb8c7bc9cbf23168d74`. Evidence:
  `evidence/qualification_lab/CROSS_LANGUAGE_VERIFIER_RUN_2026-12-09.json`.
- This is a second implementation authored in the same engineering effort, not
  third-party independent verification or approval. ECDSA cross-language
  controls, multi-entry-chain parity, broad malformed-input parity,
  fuzz/property tests, CI execution, and independent digest approval remain
  open. No GitHub Actions run was produced.
- No production engine, model, CRM/IAM, KMS/HSM, Edge OTA, TPM, or remote
  attestation was used. Static security has not been rescanned; global security
  remains FAIL CLOSED and production release remains BLOCKED.

## Taiwan candidate module recovery check (2026-12-09)

- The v3 composition references six absent private rule modules: lexicon,
  entity scope, role permission, reason code, regulator framework, and scope
  declaration. Each expected SHA-256 and exact path is recorded in
  `docs/TW_V3_MISSING_MODULE_RECOVERY.md`.
- All six paths returned 404 on the current candidate branch. Exact-name
  searches of the connected Drive returned no results. These checks do not
  establish that every GitHub history or external archive has been searched.
- The recorded hashes do not contain enough information to recreate the rule
  content. The v3 composition and manifest remain frozen and
  `CANDIDATE_NOT_RELEASED`; no substitute module was invented.
- If originals remain unavailable, the safe path is a separately versioned
  candidate profile with traceable source mapping and new tests. Jurisdiction
  rules remain private and are not part of the public protocol export.
- The Taiwan candidate profile remains incomplete. This does not change the
  static/global FAIL CLOSED or production BLOCKED verdicts.

## Private core extraction discovery (2026-12-09)

- Read-only recursive tree inventory covered all 32 branches in
  `runtimetrust-core`. The default `main` contains only `README.md`.
- The only branch tree containing `rrca_core/` is
  `audit/core-rebuild-candidate-v01`; its gateway/adapter is the reconstructed
  candidate, not an original private core package.
- The `codex/bank-poc-vnext-0.1` through `0.3` branches contain
  `bank_poc_vnext` extensions. Their README says they wrap the frozen demo
  safety core and do not replace the S-axis core, signer, or verifier.
- `runtimetrust-core-test` is private and empty (size 0; no branches). No files
  were copied or committed there because the requested real core was not found.
- Discovery evidence:
  `evidence/qualification_lab/CORE_EXTRACTION_DISCOVERY_2026-12-09.json`.
  The missing input remains an actual private core location/package plus an
  independently controlled approval pin. No L1 completion is claimed.
