# RuntimeTrust Receipt Specification

Status: **candidate normative specification** for `runtimetrust-receipt-v1`.
It selects one format for new receipts. It does not claim independent
conformance, verifier approval, trusted anchor provenance, or release approval.

## 1. Version and compatibility

New receipts MUST use the exact string `runtimetrust-receipt-v1`. The historic
`rrca.receipt.v1.7` is a different format: its signature covers an RFC 8785
canonical body. It is not an alias or fallback. A v1 verifier MUST reject it
and MUST NOT try another signing rule. Frozen v1.7 artifacts remain unchanged
and require an explicitly versioned v1.7 verifier.

## 2. Bundle and entry schema

A receipt bundle is a UTF-8 JSON object with exactly one property, `entries`,
whose value is an array. Every entry MUST have exactly these properties:

```json
{
  "spec": "runtimetrust-receipt-v1",
  "seq": 0,
  "prev_hash": "",
  "record": {},
  "record_hash": "<64 lowercase hexadecimal characters>",
  "signature": {
    "algorithm": "Ed25519",
    "key_id": "<16 lowercase hexadecimal characters>",
    "signed_over": "record_hash",
    "value": "<padded standard Base64>"
  }
}
```

The `record` MUST be a JSON object. Duplicate property names, invalid UTF-8,
unpaired Unicode surrogates, non-finite numbers, values outside finite IEEE 754
binary64 range, and unsupported JSON values MUST be rejected. Record numbers
MUST follow JCS binary64 parsing and serialization semantics. Applications
SHOULD encode integers outside the interoperable safe-integer range as JSON
strings to avoid precision loss. The sequence and anchor `seq` fields MUST be
safe non-negative integers. Unknown
properties at the bundle, entry, signature, or anchor level MUST be rejected
in v1. Unknown properties inside `record` are allowed and are covered by the
record hash.

## 3. Canonical record hash and chain

For each entry, the verifier MUST form exactly this object:

```json
{"record": RECORD, "seq": SEQUENCE, "prev_hash": PREVIOUS_HASH}
```

It MUST serialize that object with RFC 8785 JSON Canonicalization Scheme (JCS)
to UTF-8 bytes without a BOM, then compute SHA-256. The lowercase 64-character
hex digest is `record_hash`. Property order in the example is illustrative;
JCS determines the actual bytes. Number serialization MUST follow
ECMAScript-compatible binary64 serialization, including exponent thresholds;
Python `repr` and default `json.dumps` output are not substitutes.

`seq` MUST be a safe non-negative integer. The first entry MUST have
`seq = 0` and `prev_hash = ""`. Every later entry MUST have a sequence exactly
one greater than the previous entry and `prev_hash` equal to the immediately
preceding entry's `record_hash`. A verifier MUST recompute every hash from
`record`, `seq`, and `prev_hash`; a stored hash or signature alone MUST NOT
suffice.

## 4. Signature profile

Only `Ed25519` and `ECDSA-P256-SHA256` are defined in v1. The `key_id` is the
first 16 lowercase hexadecimal characters of SHA-256 over the public key's
DER SubjectPublicKeyInfo encoding. The verifier MUST match the supplied public
key's algorithm and key ID.

ECDSA-P256 signatures MUST use the ASN.1 DER encoding produced by the standard\nECDSA signature format. The `signed_over` value MUST equal `record_hash`. The signature message is
exactly the 64 lowercase ASCII bytes of the hexadecimal `record_hash`, with no
prefix, suffix, whitespace, or newline. `value` MUST be canonical padded
standard Base64. Unknown algorithms, malformed signatures, mismatched key IDs,
and any signature failure MUST be rejected.

## 5. External anchor input

The verifier receives anchors separately from the receipt bundle. An anchor
list MUST contain one or more objects, each with exactly:

```json
{"seq": 0, "record_hash": "<64 lowercase hexadecimal characters>"}
```

Each anchor MUST match the hash at the declared sequence in the verified
chain. Acceptance requires the last supplied anchor to match the final entry;
otherwise the result is invalid with an unbounded-anchor-window finding. An
empty anchor list is invalid. Anchors are operator-supplied evidence: this
format does not authenticate who issued or stored them. A deployment MUST
establish anchor provenance out of band and MUST NOT treat a matching,
unsigned JSON anchor as proof of external custody or freshness.

## 6. Verification result

A verifier MUST reject malformed input, unsupported versions, schema
deviations, sequence/chain errors, record-hash mismatches, missing/mismatched
anchors, unsupported signing targets, and invalid signatures. It MUST report
`VALID` only when all required checks complete and produce no findings.
Errors, skipped checks, absent dependencies, and partial results MUST never be
reported as valid.

A verifier MUST be offline by default: it MUST NOT fetch keys, anchors, policy,
or network resources implicitly. The operator supplies a trusted public key and
anchor file explicitly.

## 7. Conformance vectors and implementation status

The candidate suite covers RFC 8785 Appendix B binary64 samples, UTF-16
property sorting, UTF-8 output, prohibited values, exact entry shape, anchor
shape, and canonical Base64. A Node.js verifier at
`independent_verification/node/rrca_verify.mjs` and the Python verifier consume
the same fixed test vector at
`tests/vectors/receipt-v1/cross-language.json`; both currently agree on its
canonical bytes, record hash, and Ed25519 result. The implementations were
built in the same engineering effort, so this is cross-language candidate
evidence, not third-party independent verification or approval. Broader
multi-entry, ECDSA, malformed-input parity, fuzz, and architecture testing plus
an independently controlled release digest remain required before claiming
full conformance or approval.

The historical `rrca.receipt.v1.7` vectors MUST stay frozen and MUST be run
only by their versioned verifier. No migration may relabel or rewrite them.
