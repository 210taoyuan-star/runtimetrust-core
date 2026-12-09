# Verify a receipt in 60 seconds

This quick start exercises the **format and offline verifier** with synthetic fixtures. It does not connect an Agent to the private RRCA decision core and is not production evidence.

From a clean repository checkout, run this one-liner at the repository root:

```sh
npm install --global . && rrca-verify --vectors vectors/receipt-v1.json
```

The candidate package has no npm dependencies. Node.js 24 or later is required by this candidate; only Node.js v24.22.3 has been exercised so far. Expected result: `14/14 vectors passed`.

The package is marked private and has not been published to npm. This install command uses the checked-out repository; it does not download an unreviewed verifier. Do not remove the private publication guard until release approval and the independent verifier pin are complete.

## Verify a receipt your service produced

Give the verifier the receipt JSON and an operator-trusted keyset JSON:

```sh
rrca-verify path/to/receipt.json path/to/trusted-keyset.json
```

Exit code `0` means the whole supplied receipt chain passed the v1 format, hash, link, and signature checks against that keyset. Exit code `1` means verification failed. Exit code `2` means the command or required files could not be used. A valid signature does not prove that the signer was authorized, the decision was correct, or the receipt is fresh; those claims need separate trusted policy and evidence.

## Implement the producer at the action boundary

A framework adapter should do only these format operations after the authorized decision core returns its native decision:

1. Preserve the core's decision and evidence fields in the application-defined `record` object; do not recalculate S/F/A or turn them into a score.
2. Append the next `seq` and previous `record_hash`; serialize the hash input exactly as required by [`RECEIPT_SPEC.md`](RECEIPT_SPEC.md).
3. Ask the configured signer/KMS to sign the 64 ASCII bytes of the lowercase `record_hash`, then write the v1 entry and signature metadata.

The verifier consumes the receipt separately and needs no model, framework, network access, private signing key, or private decision-core source. Obtain the trusted public-key set from the operator's approved trust channel. Never use the conformance fixture keyset for real data.

## Adoption boundary

The format and offline verifier are framework-neutral. A one-line OpenClaw/MCP guard that blocks a real high-risk action and produces a receipt is not included: it requires the real, authorized `RrcaGateway` integration and fail-closed execution tests. Until those exist, describe this package as an offline receipt-format verifier, not as an Agent safety shell.
