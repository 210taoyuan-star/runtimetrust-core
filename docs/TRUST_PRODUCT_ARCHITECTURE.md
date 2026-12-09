# Runtime Trust Product Architecture and Publication Boundary

Date: 2026-12-09
Status: Strategic architecture target; implementation and release remain candidate

## Product direction

Runtime Trust is a sector-neutral trust and assurance layer for AI agents,
enterprise applications, healthcare workflows, financial processes, government
systems, and Edge AI. Its differentiating contract is:

> 智慧可以運算。  
> 信任必須驗證。  
> 局部安全不可替代全域安全。  
> 安全控制不可旁路，安全驗收亦不可旁路。

The contract requires independent S/F/A decisions, non-compensating fail-closed
gates, evidence bound to the governed action, and verification that recomputes
covered hashes. A vertical policy may tighten the shared contract; it may never
weaken it.

## Explicit source and publication boundary

**The RRCA decision core remains private.** Enterprise rule libraries and
customer-specific integrations also remain private. The public adoption strategy
is to publish an interoperable trust protocol and independent audit toolchain,
not the proprietary decision engine or customer delivery environment.

| Public protocol/tooling candidates | Private product assets |
|---|---|
| Versioned receipt specification and schemas | RRCA S/F/A decision engine and runtime enforcement core |
| Offline receipt verifier source/CLI and conformance vectors | Enterprise and jurisdiction-specific rule libraries and approved policy packs |
| Generic verifier SDK/API contracts and test fixtures | Customer-specific rules, connectors, deployment configuration, and operational playbooks |
| Generic, non-customer OpenClaw/MCP adapter interface or reference adapter, if separately reviewed | Customer/bank/hospital/government integrations, credentials, data mappings, and private adapters |
| Synthetic demos, public-source aggregate fixtures, and reproducible test harnesses | Production model services, CRM/IAM connectors, KMS/HSM drivers and profiles |
| Public data-only community policy examples constrained to the published schema | Signed commercial policy distribution, TPM/HSM binding, fleet OTA, remote attestation, and physical/geometric defense modules |

A generic adapter or SDK must not embed or reconstruct private S/F/A logic. It
can carry a request to an authorized private runtime or produce/verify protocol
artifacts. Customer-specific adaptation remains private.

## Release and clean-room rules

- Keep the private core repository and its Git history private. Never make it
  public by changing repository visibility or pushing its history to a public
  remote.
- Publish selected protocol/tooling files through a clean-room export into a
  separate public repository with a new initial commit. Export only files listed
  in a reviewed allowlist; exclude private source, enterprise packs, customer
  material, credentials, internal paths, and historical artifacts.
- Record the public export manifest, source commit, per-file hashes, license,
  dependency inventory, and reviewer approval. Run secret scanning and content
  review on the exported tree before publication.
- Keep the public repository's required checks, protected default branch,
  ownership review, and release signing configured before accepting community
  changes or publishing a binary.
- A published verifier digest is not an approval pin until an independent
  reviewer verifies the source/build relationship and signs or otherwise
  records approval through a separately controlled channel.
- Public examples use synthetic or properly scoped public data only. No customer
  records, patient data, production identities, secrets, or internal policy
  details enter the public tree.

## Adoption path

The public protocol should be useful without requiring adopters to use the
private decision engine:

1. An implementer can generate a receipt from their own application.
2. An offline verifier can validate the receipt and report tampering without
   contacting Runtime Trust services.
3. Shared vectors let independent implementations test canonical bytes,
   hashes, signatures, chain links, and negative cases.
4. Generic SDK and adapter examples lower integration effort without granting
   ambient execution, policy, or signing authority.
5. Private enterprise services add the proprietary S/F/A engine, governed
   policy libraries, identity/KMS connectors, and customer-specific delivery.

The target onboarding experience is a concise install and a 60-second demo:
verify a valid synthetic receipt, alter a field, and observe rejection. An
agent-interception demo may be claimed only when the real enforcement path and
actual verifier both run; a verifier-only demo must be labelled as such.

## Sector and deployment scope

The same protocol can support three launch stories without claiming one
sector's rules apply to another:

- **Local agents:** optional generic OpenClaw/MCP interception interfaces; the
  enforcement core remains private unless a separate release decision changes
  this boundary.
- **Regulated and enterprise workflows:** private S/F/A runtime, rule
  libraries, identity and KMS integrations; public receipt verification is
  producer-agnostic.
- **Offline Edge:** public receipt format and test vectors; commercial signed
  policy OTA, hardware binding, anti-rollback, lifecycle, and attestation
  modules remain private.

Each profile needs its own purpose, authority, data-source, freshness, and
acceptance evidence. A public dataset or synthetic identity cannot replace a
production identity, authorization source, customer record, or hardware
attestation.

## Current evidence and status

This is a publication boundary and architecture target, not evidence of a
released product. The current repository remains private. The branch contains
candidate gateway and verifier work, a selected candidate receipt format, and
qualification-lab evidence; it does not contain a production private-core
integration, independently approved verifier pin, complete cross-language
conformance, or accepted public export.

Repository static security remains unresolved and global security acceptance
remains FAIL CLOSED. Production release remains BLOCKED. No document in this
repository changes those verdicts.
