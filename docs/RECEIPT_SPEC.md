# RuntimeTrust Receipt Specification

Status: candidate normative specification for `runtimetrust-receipt-v1`.
This file selects one wire format for new receipts. It does not claim that the
repository, verifier binary, or release process has passed independent approval.

## 1. Version selection

New receipts MUST use the exact version string `runtimetrust-receipt-v1`.
The historical `rrca.receipt.v1.7` format is a separate legacy format whose
signature covers an RFC 8785 canonical receipt body. It is not an alias, input
variant, or fallback for `runtimetrust-receipt-v1`. A v1 verifier MUST reject
the legacy version as `SPEC_UNKNOWN` and MUST NOT try another signing rule.

For `runtimetrust-receipt-v1`, the signature covers the lowercase hexadecimal
ASCII representation of `record_hash`. A verifier MUST first recompute
`record_hash` from the receipt fields defined below, compare it to the stored
value, and only then accept the signature. This binds the record to the
signature without allowing a verifier to skip content reconstruction.

## 2. Record hash

Each entry contains `spec`, `seq`, `prev_hash`, `record`, `record_hash`, and
`signature`. `seq` MUST be a non-negative safe integer. For the first entry,
`prev_hash` MUST be the empty string. For each subsequent entry, it MUST equal
the prior entry's lowercase 64-character `record_hash`.

The bytes hashed are RFC 8785 JSON Canonicalization Scheme (JCS), encoded as
UTF-8 with no BOM, of exactly this object:

```json
{"record": RECORD, "seq": SEQUENCE, "prev_hash": PREVIOUS_HASH}
```

The textual order above is illustrative only; JCS determines object key order.
`record_hash` is the lowercase hexadecimal SHA-256 digest of those bytes.
Implementations MUST reject duplicate object keys, non-finite numbers, unsafe
integers, invalid Unicode scalar values, and values outside JSON's data model.
Numbers MUST use RFC 8785 / ECMAScript-compatible serialization; Python's
default `repr` or `json.dumps` output is not a substitute.

## 3. Signature

`signature` MUST include `algorithm`, `key_id`, `signed_over`, and base64
`value`. `signed_over` MUST equal `record_hash`. The exact message passed to
the signature algorithm is the 64 lowercase ASCII bytes of `record_hash`, with
no prefix, suffix, whitespace, or newline. Supported algorithms are Ed25519
and ECDSA P-256 with SHA-256. Unknown algorithms, key IDs, versions, or signing
targets MUST be rejected.

## 4. Verification requirements

A conforming verifier MUST, in order:

1. Parse strict UTF-8 JSON and reject duplicate keys and invalid values.
2. Require the exact `runtimetrust-receipt-v1` version.
3. Validate sequence and chain links.
4. Recompute every `record_hash` using JCS and SHA-256.
5. Reject any mismatch before reporting the signature as valid.
6. Verify the signature over the exact ASCII `record_hash` bytes.
7. Verify external anchors independently; a valid signature alone does not
   establish freshness, external custody, or policy correctness.

No verifier may infer approval from missing fields, skipped checks, warnings,
or a result produced under another version's signing rule.

## 5. Migration and compatibility

Legacy `rrca.receipt.v1.7` artifacts MUST remain byte-for-byte preserved and
MUST be verified only by an explicitly versioned v1.7 verifier. They MUST NOT
be relabeled as `runtimetrust-receipt-v1`. Migration, if required, creates a new
receipt that references the legacy artifact's digest and records the migration
tool/version; it never rewrites the frozen source artifact.

## 6. Conformance status

This candidate decision resolves the repository's specification choice only.
The verifier's JCS implementation, duplicate-key parsing, cross-language
vectors, real CLI, independent binary pin, and end-to-end red-team controls
must all pass before the format can be declared conformant or publicly
released. A local candidate test result is not independent approval.
