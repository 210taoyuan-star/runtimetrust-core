# RuntimeTrust Receipt Format v1

**Specification ID:** `runtimetrust-receipt-v1`  
**Status:** Candidate conformance specification (not yet independently approved)  
**Encoding:** UTF-8 JSON, RFC 8785 JCS for signed hash inputs

This document defines the receipt wire format and the minimum independent verifier behavior. A conforming implementation MUST follow the normative rules below and pass the published positive and negative vectors. This specification does not define RRCA's private decision engine, S/F/A policy semantics, freshness, external custody, or the trustworthiness of the keyset supplied by an operator.

The legacy `rrca.receipt.v1.7` format is a distinct format. Its artifacts MUST remain byte-for-byte unchanged and MUST be processed only by an explicitly selected v1.7 verifier. A v1 verifier MUST reject other version identifiers and MUST NOT guess or fall back to another signing rule.

## 1. Data model and JSON parsing

A receipt is one UTF-8 JSON object with exactly these members:

```json
{"spec":"runtimetrust-receipt-v1","entries":[ENTRY, ...]}
```

`spec` MUST equal the exact string shown. `entries` MUST be a non-empty array. Unknown or missing members at the receipt, entry, or signature level MUST be rejected. JSON member order and insignificant JSON whitespace have no meaning.

Input MUST be strict UTF-8 without a byte-order mark. Parsers MUST reject duplicate member names at every object depth, invalid JSON grammar, unpaired UTF-16 surrogate escapes, non-finite numbers, and non-JSON values. A parser MUST NOT silently replace invalid UTF-8 or invalid Unicode. The `record` value MUST be a JSON object. Its members are application-defined and are included in the hash in full.

Number handling MUST follow RFC 8785 / ECMAScript binary64 serialization. `seq` MUST be an integer in `[0, 2^53-1]`. To keep application values interoperable, an integral number within `record` MUST be within `[-(2^53-1), 2^53-1]`; non-integral numbers MUST be finite IEEE-754 binary64 values. Negative zero serializes as `0`. Implementations MUST NOT use arbitrary-precision or language-specific number formatting in place of JCS.

## 2. Receipt entries and chain

Each entry MUST have exactly these members:

```json
{"spec":"runtimetrust-receipt-v1","seq":0,"prev_hash":"","record":{},"record_hash":"64 lowercase hex characters","signature":SIGNATURE}
```

The first entry MUST have `seq: 0` and `prev_hash: ""`. Each following entry MUST increment `seq` by exactly one and set `prev_hash` to the immediately preceding entry's `record_hash`. A verifier MUST check the entire supplied array in order. Gaps, duplicate sequence numbers, reordering, truncated interior entries, or broken links MUST be rejected. A single-entry receipt is a valid one-entry chain. This chain rule does not prove that a receipt is the latest or complete history.

The `record_hash` input object is exactly the following three-member object; the displayed order is illustrative and JCS determines property ordering:

```json
{"record": RECORD, "seq": SEQUENCE, "prev_hash": PREVIOUS_HASH}
```

The verifier MUST canonicalize that object with RFC 8785 JCS, encode the resulting Unicode text as UTF-8 without a BOM, compute SHA-256, then encode the digest as 64 lowercase hexadecimal characters. The verifier MUST recompute and compare every entry's `record_hash` before accepting any signature. A mismatch MUST reject the receipt.

## 3. Signature object and algorithms

`signature` MUST contain exactly these members:

```json
{"algorithm":"Ed25519","key_id":"fixture-ed25519-1","signed_over":"record_hash","value":"<base64>"}
```

`key_id` MUST be a non-empty UTF-8 string of at most 128 bytes. `signed_over` MUST equal the exact string `record_hash`, identifying the signed field. The message to be verified is exactly the 64 lowercase ASCII bytes of the entry's `record_hash`; no prefix, suffix, whitespace, or newline is included.

The following algorithm identifiers and signature encodings are defined:

| `algorithm` | Operation | `value` after strict base64 decoding |
|---|---|---|
| `Ed25519` | Pure Ed25519 signature over the 64 message bytes; no pre-hash by the caller | Exactly 64 signature bytes |
| `ECDSA-P256-SHA256` | ECDSA over the message, with SHA-256 applied once by the signature operation | ASN.1 DER encoding of the ECDSA signature value (`SEQUENCE` of two minimally encoded positive `INTEGER` values); no P1363 encoding |

`value` MUST use canonical RFC 4648 standard base64 with required padding and no whitespace. Decoding and re-encoding MUST reproduce the exact input text. Algorithms MUST NOT be inferred from key type or tried as fallbacks. A key algorithm mismatch, unknown algorithm, unknown key ID, malformed public key, malformed signature, or failed signature MUST reject the receipt.

## 4. Keyset input and trust boundary

Verification takes a receipt and a separate operator-supplied keyset. A v1 keyset is a strict UTF-8 JSON object with exactly:

```json
{"spec":"runtimetrust-keyset-v1","keys":[{"key_id":"fixture-ed25519-1","algorithm":"Ed25519","public_key":"<base64 SPKI DER>"}]}
```

The keyset and each key object MUST have exactly the shown members. `keys` MUST be non-empty; `key_id` values MUST be unique. `public_key` is canonical padded RFC 4648 base64 of a DER SubjectPublicKeyInfo structure. Ed25519 keys MUST be Ed25519 SPKI keys. `ECDSA-P256-SHA256` keys MUST be EC SPKI keys on the NIST P-256/secp256r1 curve. `key_id` MUST equal the first 16 lowercase hexadecimal characters of SHA-256 over the exact SPKI DER bytes. Private key material MUST NOT appear in a keyset. Duplicate JSON members and duplicate key IDs MUST be rejected.

The verifier MUST use only the supplied keyset and MUST NOT fetch a key, accept a self-supplied key from the receipt, or infer trust from a valid signature. Authenticity, authorization, rotation, and revocation of the keyset are determined by the caller's trust policy outside this format. A verifier MUST report which keyset input was used; it MUST NOT claim that cryptographic validity alone proves signer identity or authorization.

Key rotation is represented by a new operator-approved keyset containing the new key ID. To reproduce historical verification, the caller MUST retain and select the historical trusted keyset. This v1 format does not encode key validity periods or revocation status.

## 5. External anchors and claims

External timestamps, transparency-log inclusion proofs, and custody anchors are outside the v1 receipt object and are not implied by a valid receipt signature. An implementation that verifies only a v1 receipt MUST report freshness and external custody as `NOT_CHECKED`, not PASS. Any future anchor format MUST have its own versioned schema, signed-byte definition, trust inputs, and conformance vectors; implementations MUST NOT accept an undocumented anchor extension as part of v1.

Receipt verification proves only that the supplied bytes parse under this format, their hashes and chain links recompute, and the selected trusted public key verifies each signature. It does not prove the decision was correct, that the runtime control was enforced, or that the receipt is complete.

## 6. Verification order and outcomes

A verifier MUST perform these checks in order and MUST fail closed on any missing, invalid, skipped, or indeterminate required check:

1. Strictly parse the receipt and keyset; reject duplicate keys and invalid Unicode/numbers.
2. Validate exact schemas and version identifiers.
3. Validate sequence and chain links for all entries.
4. Recompute every `record_hash` from the complete `record`, `seq`, and `prev_hash` using JCS and SHA-256.
5. Validate signature metadata and canonical base64.
6. Resolve each `key_id` only in the supplied trusted keyset and verify the specified signature algorithm over the exact message bytes.
7. Return `VALID` only if every entry passes all checks. Otherwise return `INVALID` with a stable failure code. Never emit a partial success as whole-receipt success.

Recommended stable failure codes are `JSON_INVALID`, `JSON_DUPLICATE_MEMBER`, `JSON_INVALID_UNICODE`, `SCHEMA_INVALID`, `SPEC_UNKNOWN`, `CHAIN_INVALID`, `HASH_MISMATCH`, `KEYSET_INVALID`, `KEY_UNKNOWN`, `ALGORITHM_UNSUPPORTED`, `SIGNATURE_ENCODING_INVALID`, and `SIGNATURE_INVALID`. Implementations MAY provide more detail but MUST preserve the distinction between `VALID` and every failure. CLI exit status is `0` for whole-receipt `VALID`, `1` for invalid input or failed verification, and `2` for invocation/environment errors; a warning MUST NOT produce exit status 0 when a required check failed or was skipped.

## 7. Conformance suite

The machine-readable vectors in `vectors/receipt-v1.json` are normative examples. A conforming implementation MUST accept every vector marked `accept` and reject every vector marked `reject`. The suite includes signed positive controls and negative controls for record tampering, signature tampering, chain breaks, unknown keys, version fallback, duplicate JSON members, malformed base64, unsupported algorithms, and invalid Unicode/numbers. The positive receipt and public key are fixed test fixtures; fixture keys MUST NOT be used outside conformance testing.

The reference implementation in `tools/verify_receipt_v1.mjs` is a second-language interoperability check against the Python implementation. Passing both proves cross-implementation agreement on this vector set only; it is not independent security approval, production approval, or proof of private core behavior. Independent implementers SHOULD publish language/runtime version, exact source revision, vector results, and artifact hashes.

## 8. Compatibility and release status

New receipts MUST use `runtimetrust-receipt-v1`. Legacy `rrca.receipt.v1.7` receipts MUST remain frozen and MUST NOT be relabeled, rewritten, or verified via v1 fallback. Migration creates a new receipt that identifies the legacy artifact by SHA-256 and records the migration tool/version; it never changes the legacy artifact.

This specification is a candidate until the vectors are independently implemented and reviewed. No repository, verifier binary, private core, bank integration, or production release is declared conformant by this document alone. Static security remains FAIL and global security acceptance remains FAIL CLOSED until their separate required gates pass.
