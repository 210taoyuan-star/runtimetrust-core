# AX-E03 mandatory verifier gate

Acceptance requires the independently provisioned `rrca-verify` executable. The SHA-256 pin must come from an operator-controlled source and must not be derived from the executable under test. `scripts/required_verifier_gate.sh` checks the pin, resolves the real executable from `PATH`, verifies its bytes, and invokes `rrca-verify --self-test-tamper`.

The gate tests do not create or substitute a shell-script verifier. They exercise missing-executable, missing-pin, wrong-pin, and real self-test paths. The real-executable test requires both `rrca-verify` on `PATH` and an independently supplied `RRCA_VERIFIER_SHA256`. Missing either is a test failure, never a skip or a pass.

## Current state

The repository snapshot, available GitHub artifacts/releases, related RuntimeTrust repositories, and current execution `PATH` do not contain the original `rrca-verify` executable or its independently approved digest. Therefore the real self-test has not been run and AX-E03 remains OPEN. The spec-derived Python verifier is not claimed as the historical executable or a substitute.

Before closure, the provisioned executable must run valid and tampered receipt controls, wrong-key, missing-anchor, and broken-chain controls, with raw logs and its independently approved SHA-256 sealed against the run. The pinned executable alone does not bind its interpreter, dependencies, or runtime state; immutable deployment and egress controls remain separate requirements. No air-gap or production approval is claimed.
