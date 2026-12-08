# RuntimeTrust Offline / Air-Gapped Demo Edition

This package is the offline twin of `demo_edition/`.

## Goal

Prepare the complete demo on a connected staging machine, transfer the resulting ZIP into an offline or air-gapped environment, install dependencies with **no package-index access**, and run the same live RuntimeTrust scenarios locally.

Runtime path remains:

`User -> Simulated AI Agent -> real RuntimeTrust core -> traffic light -> Bank Core simulator -> real Decision Receipt / hardened v2 offline verifier`

## No external calls during offline operation

The offline package makes no calls to:

- OpenAI / Gemini / Claude or any external LLM API;
- bank KMS/HSM;
- external TSA / witness;
- PyPI during offline install;
- CDN-hosted JavaScript/CSS/fonts;
- any remote telemetry endpoint.

The browser talks only to `127.0.0.1`.

## Build the transferable package (connected staging machine)

From the repository root:

```bash
./offline_demo/BUILD_OFFLINE_BUNDLE.command
```

The builder:

1. copies the minimum RuntimeTrust source set used by the live demo;
2. downloads Python wheels into a local `wheelhouse/` for the **current OS / CPU / Python**;
3. writes platform metadata;
4. writes SHA-256 hashes for every transferred file;
5. creates a ZIP under `offline_demo/dist/`.

Build one bundle per target platform. A macOS arm64 wheelhouse is not a Windows or Linux wheelhouse.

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

## Demonstration scenarios

- green: real S-axis `ALLOW` + real demo receipt signature + independent verification;
- yellow: real S-axis `REVIEW` for the high-risk fixture;
- yellow: virtual KMS outage -> named refusal, no local fallback, operational `HOLD`;
- red: altered receipt -> hardened v2 offline verifier finds `RECORD_HASH_MISMATCH`.

## Claim boundary

`Offline` means network-independent operation of this demonstration package. It does **not** mean a real bank KMS/HSM has been exercised, a real external witness has been exercised, or that production IV is ready.