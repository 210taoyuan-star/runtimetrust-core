# Cross-Sector Trust Layer Scope

Date: 2026-12-09
Status: Architecture direction; candidate, not production acceptance

## Position

Runtime Trust is intended as a sector-neutral trust and assurance foundation beneath applications and agent frameworks. It is not a banking product. A vertical profile supplies sector-specific policy and evidence inputs; it does not redefine the shared trust invariants.

The first Taiwan financial profile is one candidate integration path. It does not limit the platform to financial institutions and does not establish production readiness in any sector.

## Core philosophy: non-overridable invariants

> 智慧可以運算。  
> 信任必須驗證。  
> 局部安全不可替代全域安全。  
> 安全控制不可旁路，安全驗收亦不可旁路。

These statements are platform invariants, not sector-specific policy. No financial, enterprise, edge, healthcare, or government profile may override them. If a required control or acceptance gate is missing, skipped, invalid, or unverified, the result remains BLOCK/FAIL CLOSED and release stays blocked.

## Shared foundation

All profiles use the same core contract:

1. Assess S, F, and A as separate necessary axes. Do not combine them into a compensating weighted score.
2. Missing, stale, invalid, or untrusted required evidence yields BLOCK/UNKNOWN and cannot reach an executor.
3. Only complete ALLOW can proceed, after required signing and verifier checks.
4. Receipts bind the action, decision, policy/model identity, evidence provenance, and displayed operator messages to the selected receipt specification.
5. Policy Packs are versioned, integrity-pinned data with a constrained schema. They may tighten restrictions and force BLOCK; they cannot execute code, import modules, grant authority, or turn BLOCK into ALLOW.
6. Every external data source declares issuer, purpose, scope, timestamp/freshness, integrity method, and permitted use. Do not substitute synthetic, public, or stale data for a live identity or authorization source.
7. Keep implementation status, candidate evidence, independent verification, and production acceptance distinct.

These are platform-level properties. Domain-specific rules must be attached through versioned profiles with their own traceable sources and tests.

## Publication boundary

The shared trust contract is an interoperable interface, not a decision to
open-source the RRCA runtime. The RRCA decision core, enterprise rule
libraries, and customer-specific integrations remain private. Public
dissemination is limited to reviewed protocol and tooling artifacts such as the
receipt specification, offline verifier, shared vectors, generic SDK/adapter
contracts, and synthetic examples. Public community packs, if released, are
data-only and cannot contain enterprise or customer rules. Publication requires
a clean-room export to a separate public repository; this private repository
and its history must remain private.

## Candidate vertical profiles

| Profile | Typical governed actions | Required profile evidence | Current status |
|---|---|---|---|
| Financial services | Payments, credit, investment recommendations, insurance decisions | Applicable product/jurisdiction rules; customer and product suitability evidence; delegated authority; model and KMS/verifier provenance | Taiwan candidate profile is partial; six retained rule module files are absent from the candidate artifact tree; real customer, model, KMS, and verifier sources are not connected |
| Enterprise | Internal copilots and agents acting on company data or business systems | Tenant and data classification; employee/service identity; resource-level permissions; approval limits; source-system provenance | Not implemented or verified |
| Edge AI | Local or intermittently connected agents and devices | Device/firmware identity; local model and policy digests; offline freshness and replay protection; bounded local authority; later receipt synchronization | Not implemented or verified |
| Healthcare | Clinical support, patient communication, scheduling, and care workflow actions | Intended use; clinician/service identity and role; patient-data purpose and provenance; escalation and human-review rules; clinical workflow boundaries | Not implemented or verified |
| Government | Public-service agents and administrative workflows | Statutory/administrative authority; agency and operator identity; data classification and handling purpose; delegation and record-retention requirements | Not implemented or verified |

The table describes candidate integration requirements, not a claim that one policy can be reused across all sectors. Each profile must specify its own legal scope, authority sources, data contracts, decision cases, and versioned acceptance evidence.

## Adoption requirements: foundation and easy entry

The CUDA lesson is a durable, low-level interface and useful toolchain that many higher-level frameworks can target. For Runtime Trust, that means a producer-agnostic receipt specification, independently implementable offline verifier, cross-language test vectors, conformance tests, stable SDK interfaces, and complete documentation. Adoption should not require adopting a private decision engine.

The OpenClaw lesson is a low-friction local start and useful integrations. The target first-run experience is one install command and a visible under-60-second demonstration: a safe action proceeds; a high-risk action is stopped; a receipt is produced; changing one field is rejected by the real verifier. Agent-framework and MCP adapters should be optional, thin, and attached at the execution boundary. Missing assessment, identity/authority, signing, verifier, or policy evidence stops the action.

These are acceptance targets, not claims that the first-run path or adapters are implemented. Do not mark them complete until a clean checkout runs the flow with the actual approved verifier and captures logs.

## Candidate qualification path

A profile may be described as a candidate when its scope, schemas, source references, explicit assumptions, and synthetic positive/negative controls are reviewable and reproducible. Candidate status does not mean a production integration, legal compliance determination, customer deployment, or approval by a bank, hospital, company, agency, or regulator.

For public regulatory crosswalks, record the official source, provision, jurisdiction, effective/current version checked, applicability conditions, and a mapping classification:
- aligned principle;
- candidate internal control stricter than an identified legal minimum;
- no general numeric rule identified in the reviewed source;
- product-, service-, or entity-specific requirement; or
- unresolved pending authoritative source or scope.

Do not infer that an internal threshold is legally prescribed. Do not use an unavailable external service as a passing production dependency.

## Promotion and adoption

The portable foundation is the receipt specification, independent verifier, interoperability vectors, conformance tests, and stable integration contracts. Framework adapters and sector profiles can be added without requiring every adopter to use a private decision engine. Open-source release and repository visibility are separate publication decisions; this document does not change repository visibility.

## Acceptance boundary

Current evidence in this repository is an engineering candidate only. The Taiwan profile uses synthetic providers and test signing/verification in CI. The repository status file remains authoritative for implemented items and blockers. No cross-sector production acceptance is claimed.
