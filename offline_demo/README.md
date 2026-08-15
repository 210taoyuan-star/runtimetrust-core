# RuntimeTrust Offline / Air-Gapped Demo Edition

This package is the offline twin of `demo_edition/`.

> **2026-08-15 status note:** the existing offline package demonstrates the Demo Edition v1 path. It is network-independent, but it does **not yet** mean the full bank-poc-vnext v0.1-v0.3 chain and a real local LLM have been wired into one investor-facing flow.

## Goal

Prepare the complete demo on a connected staging machine, transfer the resulting ZIP into an offline or air-gapped environment, install dependencies with **no package-index access**, and run the same live RuntimeTrust scenarios locally.

Existing runtime path:

`User -> Simulated AI Agent -> real RuntimeTrust S-axis core -> traffic light -> Bank Core simulator -> real Decision Receipt / offline verifier`

## No external calls during offline operation

The offline package makes no calls to:

- OpenAI / Gemini / Claude or any external LLM API;
- bank KMS/HSM;
- external TSA / witness;
- PyPI during offline install;
- CDN-hosted JavaScript/CSS/fonts;
- remote telemetry endpoints.

The browser talks only to `127.0.0.1`.

## Build the transferable package

From the repository root on a connected staging machine:

```bash
./offline_demo/BUILD_OFFLINE_BUNDLE.command
```

The builder:

1. copies the minimum RuntimeTrust source set used by the live demo;
2. downloads Python wheels into a local `wheelhouse/` for the **current OS / CPU / Python**;
3. writes platform metadata;
4. writes SHA-256 hashes for transferred files;
5. creates a ZIP under `offline_demo/dist/`.

Build one bundle per target platform. A macOS arm64 wheelhouse is not interchangeable with Windows/Linux or a different Python ABI.

## Install inside the offline environment

Unzip the generated archive, then double-click or run:

```bash
./INSTALL_OFFLINE.command
```

The installer uses:

```bash
pip install --no-index --find-links wheelhouse ...
```

It does not contact PyPI.

## Run

```bash
./RUN_OFFLINE.command
```

The browser opens `http://127.0.0.1:8765`.

## Existing demonstration scenarios

- green: real S-axis `ALLOW` + development receipt signature + independent offline verification;
- yellow: real S-axis `REVIEW` for the high-risk fixture;
- yellow: virtual KMS outage -> named refusal, no local fallback, operational `HOLD`;
- red: altered receipt -> real offline verifier detects a named integrity failure.

## Next offline investor-demo target

The next package should remain network-independent while replacing the deterministic AI fixture with an approved **local model adapter** and wiring:

```text
Local AI
  -> Authorization v0.1
  -> Model Change Assurance v0.2
  -> Uncertainty v0.3
  -> S-axis
  -> Decision Schema v2.2
  -> Signed Receipt
  -> Independent Offline Verification
```

Recovered local evidence currently supports Qwen2.5-1.5B-Instruct as the strongest specific offline Shadow-PoC model candidate. That local evidence still needs to be normalized into the current repository/demo packaging before this README may claim that the bundle itself ships or runs that model.

## Claim boundary

`Offline` means network-independent operation of this demonstration package. It does **not** prove:

- real bank KMS/HSM exercise or custody;
- real external witness/TSA exercise;
- production independent verification;
- calibrated/conformal risk guarantees;
- complete v0.1-v0.3 investor-demo wiring until that integration is implemented and acceptance-tested.
