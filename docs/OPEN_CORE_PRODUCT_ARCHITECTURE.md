# Open-Core Product Architecture

Date: 2026-12-09
Status: Product architecture target; implementation status remains candidate

## Product story

One sector-neutral Trust foundation should protect three recognizable workloads through scoped Policy Packs:

1. A local OpenClaw/MCP agent whose risky tool call must be intercepted before execution.
2. A high-control financial workflow whose model, policy, and authority decisions must all pass.
3. An offline Edge device that can use only a bounded, signed, unexpired policy snapshot and must stop when trust evidence expires or fails.

The common value is one enforcement and evidence contract across those environments. A policy pack changes domain restrictions and evidence requirements; it must not replace or weaken the shared trust core. The story is an architecture target, not a statement that these three integrations are already complete.

## Two product tiers

| Tier | Intended package | Intended users | Acceptance targets | Status |
|---|---|---|---|---|
| Open-source foundation | Single-machine lightweight gate for Linux x86_64 and ARM64; constrained community Policy Packs; offline receipt verifier; SDK/CLI, vectors, conformance tests, and framework adapters | Agent developers, open-source maintainers, hardware vendors evaluating pre-installation | Clean install; non-ALLOW never reaches executor; receipt tampering rejected; same conformance vectors pass on both CPU architectures | Target. Current repository remains private; architecture builds, verifier CLI, stable public receipt format, and clean-install demo are not complete |
| Commercial trust modules | TPM/HSM binding; signed OTA Policy Distribution for large edge fleets; hardware remote attestation; advanced physical/geometric separation defense engine; fleet lifecycle and enterprise integrations | Industrial, healthcare, robotics, and other OEMs/operators | Device identity binding; signed update and anti-rollback; staged rollout and revocation; remote attestation measured against policy; fault-injection tests; support and update lifecycle | Planned commercial capabilities; not implemented or verified in the current candidate branch |

The commercial tier extends deployment, hardware binding, policy distribution, and specialized defense. It must not weaken the open foundation's fail-closed decision and evidence invariants.

## Shared trust contract

- S, F, and A remain independent necessary axes. No compensating weighted score.
- Missing, stale, invalid, or untrusted required evidence means BLOCK/UNKNOWN.
- Only complete ALLOW may call an executor, and only after signing and verification.
- A policy pack is constrained data. It may tighten restrictions and force BLOCK; it cannot grant permission, run code, import modules, or bypass the gateway.
- A receipt must bind the action, decision, evidence provenance, model/policy identity, and any operator-visible warning covered by the selected specification.
- The independent verifier must recompute covered hashes and reject modified records. Signature validity alone is not enough.
- Offline operation must not create new authority. It may honor only a previously authorized, integrity-checked, unexpired local policy within a bounded scope.
- A skipped, missing, or invalid required acceptance check keeps global assurance FAIL CLOSED.

## Differentiation and resilience

The foundation is differentiated by the combination of non-compensatory S/F/A, policy-as-data with monotonic tightening, action-bound evidence, independent verification, and meta-assurance of the decision path. It is designed to fail safely under provider outage, network partition, stale/revoked policy, invalid identity, signing failure, verifier failure, replay, and tampering.

These claims are acceptance obligations. For every scenario, capture the raw test log and demonstrate that execution was not reached. The current candidate branch does not yet pass the full resilience matrix.

## Launch sequence

1. Select and freeze one interoperable receipt specification; publish versioned positive and negative vectors.
2. Restore a single source tree for the actual verifier CLI and source files; establish an independently controlled verifier digest pin. The current branch has verifier source but no bin/rrca-verify or packaged CLI, so verifier distribution is an open blocker.
3. Complete the local OpenClaw/MCP adapter demonstration with a clean install and actual verifier.
4. Qualify the Taiwan financial candidate profile and its official-source mapping; keep synthetic inputs labelled as test-only.
5. Implement the Edge offline profile: signed policy snapshots, device binding, expiry, revocation, replay handling, key rotation, and x86_64/ARM64 conformance.
6. Build commercial TPM/HSM, OTA fleet distribution, remote-attestation, and physical/geometric defense modules behind explicit product boundaries.
7. Run security review and non-bypassability acceptance before any release.

## Current evidence boundary

The current branch is a private engineering candidate. It has a privacy-safe public-data ingestion path for two government CSV datasets, with aggregates and source digests only. Candidate Taiwan S/F/A tests use synthetic providers. The verifier library's real Ed25519 tests pass, but the local verifier CLI refuses to run against a workspace source copy whose digest differs from its pin, while the GitHub branch lacks a verifier CLI path. This discrepancy is documented in the qualification-lab evidence. No production model, CRM/IAM, KMS/HSM, TPM, device fleet, or cross-sector production integration is connected.

Repository static security and global security acceptance remain FAIL CLOSED. Production release remains BLOCKED.
