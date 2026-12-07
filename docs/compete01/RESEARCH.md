# COMPETE-01 — 2026-12-07
Status: pinned documentation review; no competitor code imported or executed.
Baseline: fff7a259fb9e1a97c7af41e714f61bb1c34eec58; SEC-01B c4a39b5d6dc8468ffae1d740660d8ffe9a98df10 unchanged.
- OpenShell: REUSE. Sandbox, egress, credential isolation; resource-side gateway required. Apache-2.0 repository metadata; [pinned README](https://github.com/ai-openshell/openshell/blob/fd7ab6aa4ed72a3077ca2acc33fdec4162b41dd2/README.md).
- Microsoft AGT: INTEGRATE_AND_COMPARE. Plugin and policy providers; compare kernel and interception. MIT repository metadata; [pinned README](https://github.com/microsoft/agent-governance-toolkit/blob/3483c7f18b4dba867557657dd2198da5bfda048b/README.md).
- OATI: INTEROPERATE_AND_COMPARE. Passport, Mandate, transaction envelope, receipts; developer preview, independent review pending. Apache-2.0 repository metadata; [pinned README](https://github.com/Intelliger-ai/oati/blob/d8499baba24cd5aaa05aa07dc0113a7023e85972/README.md).
- AgentAction: COMPARE. Action gate, JIT, idempotency, provider middleware; compare synthetic workflows. Apache-2.0 repository metadata; [pinned README](https://github.com/dinpd/AgentAction/blob/9f9aadf5dbda2bbceecedf03d4832a8fb205aa47/README.md).
- Agent Custody: INTEROPERATE_AND_COMPARE. Cedar/Rego gateway, signed receipts, offline verifier; SCITT mapping not conformance. Apache-2.0 repository metadata; [pinned README](https://github.com/svayatta/agent-custody/blob/fcb31268b94ff86cd58c5c8067e7c245353ec742/README.md).
## Reuse / compare / own
Reuse isolation, credential brokering, IAM, policy languages and crypto standards via adapters. Compare gates, delegation, signed evidence, developer tooling and reusable industry profiles; no claim of exclusive capability. Own versioned Trust IR semantics, deny-precedence composition, trusted assessment provenance, validated domain-harm models, policy/approval/action/outcome binding, independent conformance vectors. NCS is research until cross-model validity is established. Own means control roadmap and implementation, not patent novelty or exclusive ownership.
## Benchmark plan
Synthetic fixtures only. Pin exact commits and dependencies, review licenses and SBOM before install, isolated test environment with no real credentials. Same hardware, tool, policy, workload and attacker model. Evaluate legitimate permitted actions, valid identity but harmful action, missing context, altered approval, delegation widening, replay/concurrency, revoked identity, direct resource bypass, outage, modified/missing receipts, offline validation, two-domain reuse. Measure actual protected-resource state, false accepts/rejects, p50/p95/p99 latency, throughput, integration effort, evidence coverage. Unsupported = NOT_SUPPORTED; untested = NOT_TESTED; no fabricated comparisons. Separate security oracle from RRCA decisions. No public disclosure or upstream contribution approved.
## Sources
https://www.cncf.io/blog/2026/11/10/welcoming-openshell-to-the-cncf-open-governance-to-secure-agentic-ai/
https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/
https://intelliger.ai/oati/
https://github.com/dinpd/AgentAction/blob/main/docs/action-gate-roadmap.md
https://docs.agent-custody.dev/receipts/scitt
https://www.rfc-editor.org/info/rfc9943/
## Next gates
C1 license and dependency review; C2 source-level interface audit; C3 isolated runnable baseline; C4 common fixtures and measured comparison; C5 reviewed integration decision. All open. No changes to runtime, main or SEC branch.
