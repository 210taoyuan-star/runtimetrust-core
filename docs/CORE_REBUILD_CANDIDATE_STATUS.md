# Core rebuild candidate status

Date: 2026-12-09

This branch contains a reconstructed gateway boundary only. It is not a recovery
of the missing private RRCA core and does not claim production readiness.

## Implemented

- `rrca_core.gateway.ActionRequest` accepts action, resource and context only;
  callers cannot pass precomputed S/F/A outcomes.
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

## Not implemented or verified

- The private S/F/A engine and a production `RrcaGateway` adapter do not exist
  in this reconstruction. The missing `rule_ladder` import is now restored in
  this branch using the recovered ladder data with its recorded SHA-256 pinned.
  This removes the import-time failure only; the data remains candidate
  evidence, not independent approval. Actual F-axis evaluation still refuses
  because no live jurisdiction rule tree is present. The candidate TW v3 pack
  manifest says `CANDIDATE_NOT_RELEASED`; it is not activated as policy.
- No independently approved `rrca-verify` binary or pin is available. The
  constructor's equality check enforces a caller-supplied pin but does not create
  independent approval. Production wiring must source that pin through an
  independently controlled approval process.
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
