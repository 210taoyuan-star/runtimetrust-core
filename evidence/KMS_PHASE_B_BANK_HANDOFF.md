# KMS/HSM Phase B — Bank Integration Handoff

Status: **READY FOR BANK ADAPTER INPUT · NOT PRODUCTION-PROVEN**

This handoff is the boundary between RUNTIMETRUST's Phase-A KMS contract and a bank-controlled KMS/HSM service. It deliberately does **not** request, copy, export, log, or persist any private key.

## 1. RUNTIMETRUST contract already fixed

The bank adapter must implement:

```python
preflight() -> PublicKeyRef
sign(record_hash_bytes: bytes) -> (algorithm, canonical_key_id, signature_bytes)
public_key(canonical_key_id: str) -> PublicKeyRef
hsm_backed: bool
```

`PublicKeyRef` contains only:

- `algorithm`: `Ed25519` or `ECDSA-P256-SHA256`
- `key_id`: first 16 hex of SHA-256 over SubjectPublicKeyInfo DER
- `public_pem`: verification-only public key

`record_hash_bytes` is the ASCII 64-hex runtime decision-record hash already committed by the receipt specification. The adapter must sign exactly those bytes; it must not re-serialize the decision record.

## 2. Bank inputs required — no private key material

The bank provides or confirms:

1. **Service type / adapter target** — e.g. internal signing service, KMS API, HSM gateway, PKCS#11-backed service.
2. **Stable key alias/reference** — the operator-facing name used to locate the currently active signing key.
3. **Allowed algorithm** — `Ed25519` or `ECDSA-P256-SHA256`.
4. **Public-key retrieval method** — endpoint/API/method that returns the current or historical public key for a signed receipt's immutable key id.
5. **Authentication mechanism** — service account / workload identity / mTLS / IAM role reference. Secrets remain in bank-controlled secret stores; only references/config names enter RUNTIMETRUST configuration.
6. **Network endpoint / route** — hostname/service name, port if required, and network policy. Credentials are not embedded in the config artifact.
7. **Timeout/SLA** — maximum signing latency and availability objective. RUNTIMETRUST has a wall-clock refusal guard; the bank adapter should also configure transport-level connect/read/request timeouts.
8. **Rotation procedure** — how the stable alias moves to a new key and how historical public keys remain retrievable.
9. **HSM assurance statement** — sufficient evidence for the bank to assert the adapter is actually backed by its approved KMS/HSM. Phase A mocks are hard-coded `hsm_backed=False` and cannot satisfy this.

## 3. Preflight gate before Active

Before any Active deployment can enable `RRCA_RECEIPT_KEY_PROVIDER=kms`, all of the following must PASS against the bank endpoint:

- endpoint reachable;
- caller authenticated and authorized;
- stable alias resolves;
- algorithm is approved and supported;
- public key is parseable and matches algorithm/curve;
- derived canonical key id matches the adapter's declared key id;
- a test decision hash can be signed;
- returned signature self-verifies against the returned public key;
- public-key lookup by immutable key id works;
- timeout/refusal behavior is bounded and named;
- no local file/env fallback is reachable while provider=`kms`;
- if `RRCA_RECEIPT_REQUIRE_HSM=1`, adapter reports `hsm_backed=True` and bank evidence supports that assertion.

A failed preflight is **DEPLOYMENT BLOCKED** for the production-independent-verification capability. It must not be converted into a local-key fallback.

## 4. Rotation acceptance

Rotation is accepted only if:

1. receipt N is signed by old immutable key id K1 and verifies with public key K1;
2. bank moves the stable alias to K2;
3. receipt N+1 is signed by K2 and verifies with public key K2;
4. K1 public key remains retrievable for historical verification;
5. RUNTIMETRUST never rewrites an old receipt's `key_id`;
6. a bad signature / wrong returned key id during rotation is refused before receipt emission.

RUNTIMETRUST does not require the provider-specific ARN/version to be the receipt key id. A bank adapter may retain that provider identifier internally and map it to the canonical public-key-derived id used by the receipt spec.

## 5. Outage / fail-closed policy

The adapter must map bank-side failures into named categories such as:

- `KMS_KEY_NOT_FOUND`
- `KMS_ACCESS_DENIED`
- `KMS_UNAVAILABLE`
- `KMS_RATE_LIMITED`
- `KMS_BINDING_ERROR`

The core adds named timeout/refusal conditions including:

- `KMS_PREFLIGHT_TIMEOUT`
- `KMS_SIGN_TIMEOUT`
- `KMS_PUBLIC_KEY_TIMEOUT`
- `KMS_SIGNATURE_INVALID`
- `KMS_KEY_ID_MISMATCH`
- `KMS_ALGORITHM_UNSUPPORTED`

No KMS failure is allowed to fall through to `file` or `env` signing. Operational routing for a signing failure (Shadow log vs Active REVIEW/HOLD/BLOCK) remains a bank-approved deployment-policy decision; cryptographic fallback is not one of the options.

## 6. Go-live evidence packet

Phase B closes only when the exact bank adapter and endpoint produce a captured acceptance packet containing at least:

- adapter source/version digest;
- deployed runtime/receipt-signing source digest;
- bank endpoint/alias identifier with secrets redacted;
- algorithm;
- preflight result;
- canonical public key id and public key fingerprint;
- signed test record-hash fixtures and offline verification results;
- rotation test result (K1 -> K2 if bank permits a controlled test, otherwise a bank-approved equivalent procedure);
- outage/permission/key-not-found negative controls;
- observed signing latency distribution / timeout configuration;
- evidence that `RRCA_RECEIPT_REQUIRE_HSM=1` was active when claiming HSM-backed operation;
- explicit statement that no private-key bytes entered RUNTIMETRUST.

## 7. NOT_CLAIMED until Phase B passes

- no real bank/operator KMS/HSM integration;
- no production HSM key custody claim;
- no production independent-verification claim;
- no real external witness/anchor claim.

Phase A proves the software seam and refusal behavior. Phase B proves the bank-controlled trust dependency.
