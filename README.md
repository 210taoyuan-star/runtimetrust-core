# Runtime Trust Core

Runtime Trust is being developed as a sector-neutral trust foundation beneath AI agents, enterprise applications, healthcare workflows, financial processes, government systems, and Edge AI devices.

## Core philosophy

> 智慧可以運算。  
> 信任必須驗證。  
> 局部安全不可替代全域安全。  
> 安全控制不可旁路，安全驗收亦不可旁路。

These are non-overridable platform invariants. Missing, skipped, invalid, or unverified required evidence keeps the decision fail-closed.

## One foundation, three launch stories

The same trust contract is intended to mediate a local OpenClaw/MCP agent, a high-control financial workflow, and an offline Edge device by using scoped Policy Packs. The pack can add domain restrictions; it cannot weaken the core gate.

**Publication boundary:** the RRCA decision core, enterprise rule libraries, and customer-specific integrations remain private. The public adoption target is a producer-agnostic receipt specification, offline verifier, interoperability vectors, and generic SDK/adapter contracts, published only after clean-room export and independent review. Commercial TPM/HSM binding, signed fleet Policy OTA, hardware remote attestation, and advanced physical/geometric defenses remain private product modules.

These are release targets, not current public releases. This repository is private. The explicit boundary and release rules are documented in [Runtime Trust Product Architecture](docs/TRUST_PRODUCT_ARCHITECTURE.md).

## Current status

This repository branch is an engineering candidate and remains private. It is not a production release and does not claim bank, hospital, enterprise, government, or regulatory approval. The Taiwan financial profile remains partial; the candidate status document records missing modules and external integration blockers.

- [Cross-sector scope and adoption requirements](docs/PLATFORM_SCOPE_CROSS_SECTOR.md)
- [Private-core and public-protocol boundary](docs/TRUST_PRODUCT_ARCHITECTURE.md)
- [Candidate receipt specification](docs/RECEIPT_SPEC.md)
- [Data minimization baseline](docs/PRIVACY_DATA_MINIMIZATION.md)
- [Receipt candidate verifier evidence](evidence/qualification_lab/RECEIPT_V1_CANDIDATE_RUN_2026-12-09.json)
- [Node.js candidate verifier](independent_verification/node/rrca_verify.mjs)
- [Shared cross-language test vector](tests/vectors/receipt-v1/cross-language.json)
- [Python/Node cross-language run evidence](evidence/qualification_lab/CROSS_LANGUAGE_VERIFIER_RUN_2026-12-09.json)
- [Public-data and privacy-safe qualification lab](docs/QUALIFICATION_LAB_DATA_PLAN.md)
- [Qualification lab evidence, including verifier source mismatch](evidence/qualification_lab/QUALIFICATION_LAB_RUN_2026-12-09.json)
- [Taiwan candidate missing-module recovery ledger](docs/TW_V3_MISSING_MODULE_RECOVERY.md)
- [Private core extraction discovery](evidence/qualification_lab/CORE_EXTRACTION_DISCOVERY_2026-12-09.json)
- [Core rebuild candidate status and evidence boundaries](docs/CORE_REBUILD_CANDIDATE_STATUS.md)

Static security and global security acceptance remain **FAIL CLOSED**. Production release remains **BLOCKED**.
