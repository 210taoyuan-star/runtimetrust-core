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

The open-source foundation targets a lightweight single-machine gate for Linux x86_64 and ARM64, constrained community Policy Packs, an offline receipt verifier, SDK/CLI, vectors, and conformance tests. Commercial modules target TPM/HSM binding, signed fleet Policy OTA, hardware remote attestation, and advanced physical/geometric separation defenses for industrial, healthcare, and robotics OEMs.

These are product targets. Current architecture and evidence boundaries are documented in [Open-Core Product Architecture](docs/OPEN_CORE_PRODUCT_ARCHITECTURE.md); they are not claims that the integrations or architecture builds already pass.

## Current status

This repository branch is an engineering candidate and remains private. It is not a production release and does not claim bank, hospital, enterprise, government, or regulatory approval. The Taiwan financial profile remains partial; the candidate status document records missing modules and external integration blockers.

- [Cross-sector scope and adoption requirements](docs/PLATFORM_SCOPE_CROSS_SECTOR.md)
- [Public-data and privacy-safe qualification lab](docs/QUALIFICATION_LAB_DATA_PLAN.md)
- [Qualification lab evidence, including verifier source mismatch](evidence/qualification_lab/QUALIFICATION_LAB_RUN_2026-12-09.json)
- [Core rebuild candidate status and evidence boundaries](docs/CORE_REBUILD_CANDIDATE_STATUS.md)

Static security and global security acceptance remain **FAIL CLOSED**. Production release remains **BLOCKED**.
