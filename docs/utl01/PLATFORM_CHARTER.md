# RRCA cumulative platform charter v0.1
Date: 2026-12-07. Status: architecture decision, candidate not released.
## Decision
One kernel, one versioned evidence protocol family, multiple libraries and adapters. Inspired by CUDA's cumulative developer platform model, not dependent on CUDA or equivalent to its maturity.
Keep the kernel small and industry-neutral. New industries, jurisdictions, languages, models and IAM providers must extend through stable interfaces, not fork the kernel. Existing SEC-01B baseline c4a39b5d6dc8468ffae1d740660d8ffe9a98df10 remains unchanged; existing UTL/AUTH APIs remain advisory.
## Layers and dependency direction
- L1 substrate: CPU/GPU/OS/cloud/PKI adapters, portable CPU reference mandatory.
- L2 identity and crypto: AUTH-02, SEC-01B, INT-01; pinned trust and independent verification.
- L3 Trust IR/kernel: typed action, policy and assessment bindings; deny precedence, HOLD preserved.
- L4 runtime enforcement: complete mediation at resource boundary; revalidation, action binding, replay protection, fail closed. Not implemented yet.
- L5 libraries: Finance, Medical, Insurance, Legal, Language, Neural, Security, Evidence. Versioned packages; no ambient authority.
- L6 developer tooling: SDK, API, CLI, diagnostics, conformance, profiler.
- L7 applications and partner ecosystem. Applications depend on stable interfaces, not private internals.
No upward dependencies from the kernel into industry libraries. Language does not infer jurisdiction. Unknown/unreviewed policy or assessment cannot grant execution. Existing advisory API returns no execution authority.
## Compatibility and package contract
Each package declares package ID, version, API/IR version range, supported capability, provenance, digest, trust requirements, dependency versions, tests, review status and limitations. Signed publisher manifests, dependency lock, rollback policy and sandboxed plugin runtime are future gates, not current features. No automatic import/execution of arbitrary third-party code.
Semantic versioning after public API freeze: incompatible change requires new major version, old vectors remain testable; additive minor features must preserve behavior for old valid inputs. Security fixes can intentionally deny unsafe formerly accepted input, documented with migration evidence. Unknown versions fail closed. Evidence canonicalization and algorithm profiles versioned independently; old signed bytes are never rewritten.
## Cumulative acceptance
Every new capability must add versioned test vectors and demonstrate at least one reuse case outside its originating application before claiming cross-industry reuse. Run full legacy regression, compatibility vectors, negative tests, isolation and applicable independent evidence checks. Pin commit, dependency versions and artifact hashes. Record limitations and comparison conditions. Do not count subcases as distinct tests. No production, legal certification or SCITT conformance claims from unit tests.
Measure: API compatibility, reused modules, integration effort, false accept/reject, latency p50/p95/p99, throughput, evidence verification, rollback success. Targets require approved workload and threat model.
## Roadmap
P0: trusted assessment provenance; business authority; enforcement and replay tests; signed evidence/COSE profile; two reference adapters; stable IR/API contract.
P1: signed library registry; Finance and Medical reference reuse using synthetic fixtures; REG/I18N versioned overlays; SCITT registration and independent proof checks; Python CLI, TypeScript bindings; benchmark harness.
P2: Rust/C ABI/WASM only after API stabilization and profiling; SDK packaging, documentation, partner conformance and developer ecosystem.
## Release gates
G0 advisory foundation: existing lab CI only. G1 enforceable sandbox: trusted inputs and real resource mediation. G2 signed interoperable evidence: cross-implementation verification. G3 reusable platform: independent integration of two distinct industry references without kernel fork. G4 enterprise release: approved security, performance, external assurance and deployment controls. All G1-G4 open.
Open protocol and reference verifier are proposed licensing directions only; no public release or license change authorized. No main/SEC-01B modification.
