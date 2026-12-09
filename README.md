# Runtime Trust Core

Runtime Trust is being developed as a sector-neutral trust and assurance foundation for high-impact AI and automated actions. Banking is one candidate vertical, alongside enterprise, edge AI, healthcare, and government workflows.

## Core philosophy

> 智慧可以運算。  
> 信任必須驗證。  
> 局部安全不可替代全域安全。  
> 安全控制不可旁路，安全驗收亦不可旁路。

These are non-overridable platform invariants. Missing, skipped, invalid, or unverified required evidence keeps the decision fail-closed.

## Foundation

The intended foundation is a stable receipt specification, independently implementable offline verifier, cross-language interoperability vectors, conformance tests, and framework adapters. Sector profiles provide their own rules and evidence contracts without redefining the shared trust core.

The adoption target combines a durable low-level interface and toolchain with an easy local first run: install, mediate an agent action, emit a receipt, then verify that tampering is rejected. These are goals; they are not claimed as complete until demonstrated from a clean checkout with the actual verifier.

## Current status

This repository branch is an engineering candidate. It is not a production release and does not claim bank, hospital, enterprise, government, or regulatory approval. The Taiwan financial profile remains partial; the candidate status document records missing modules and external integration blockers.

- [Cross-sector scope and adoption requirements](docs/PLATFORM_SCOPE_CROSS_SECTOR.md)
- [Core rebuild candidate status and evidence boundaries](docs/CORE_REBUILD_CANDIDATE_STATUS.md)

Static security and global security acceptance remain **FAIL CLOSED**. Production release remains **BLOCKED**.
