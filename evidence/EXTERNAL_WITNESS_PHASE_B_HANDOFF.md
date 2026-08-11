# External Witness Phase B — Production Handoff

Status: **READY FOR REAL WITNESS INPUT · NOT PRODUCTION-PROVEN**

This handoff defines what is required to replace Phase-A fixtures with a real external witness. The purpose is not merely to store another copy of the chain head; the witness must provide evidence that can be checked independently of the producing RUNTIMETRUST process.

## 1. Supported integration shape

The operator supplies a `WitnessBinding` implementing:

```python
preflight() -> WitnessRef
anchor(record_hash: str, seq: int) -> AnchorReceipt
verify(receipt: AnchorReceipt) -> bool
```

`AnchorReceipt.verifier_mapping()` emits the anchor fields consumed by the spec-derived offline verifier, including exact `record_hash` and `seq`.

Production uses `require_external=true`. A fixture/local binding with `external=false` is refused and cannot satisfy the production-independent-verification capability.

## 2. Candidate witness types

The concrete Phase-B adapter may target, subject to bank/legal approval:

- RFC 3161 timestamp authority;
- transparency / append-only log with independently verifiable inclusion proof;
- bank-operated witness service that is operationally and administratively separated from the RUNTIMETRUST producing runtime;
- approved third-party audit / evidence service;
- another mechanism that returns a durable proof tied to the exact chain-head hash and position.

The software contract does not claim these mechanisms are legally equivalent. The bank must choose the trust model appropriate to its policy and regulatory context.

## 3. Inputs required from the bank / witness owner

1. service type and endpoint;
2. witness identifier and method name;
3. authentication method (mTLS, workload identity, API credential reference, etc.); credentials stay in operator-controlled secret stores;
4. proof format and independent verification procedure;
5. trust roots / public keys / log metadata required to verify the witness proof;
6. timestamp semantics and clock source if the witness asserts time;
7. retention and historical-proof retrieval guarantees;
8. anchor cadence / maximum tolerated unanchored window;
9. availability / timeout objective and outage procedure;
10. operational-separation statement sufficient for the bank to call the service "external" to the producing runtime;
11. legal/compliance interpretation, if any, of the witness proof.

## 4. Preflight before Active

All of the following must PASS against the real endpoint:

- endpoint reachable;
- caller authenticated / authorized;
- witness identity and method match configured expectations;
- binding reports `external=true` and bank evidence supports that assertion;
- a test 64-hex chain-head hash and sequence can be submitted;
- returned receipt binds the exact requested hash and sequence;
- `anchor_id` and timezone-aware `anchored_at` are present;
- provider evidence is non-empty;
- the provider-specific proof verifies independently;
- timeout/refusal behavior is bounded and named;
- the resulting anchor mapping is accepted by the offline verifier;
- stale anchors produce `ANCHOR_WINDOW_UNBOUNDED` when records exist after the last anchor;
- no fixture/local fallback is reachable in production mode.

A failed preflight blocks the production-independent-verification capability. It must not be converted into a local fixture anchor.

## 5. Anchor cadence and outage policy

The bank must explicitly choose the allowed anchoring window. The verifier already distinguishes:

- `ANCHOR_MISSING` — no anchor supplied;
- `ANCHOR_MISMATCH` — supplied anchor does not correspond to the declared chain position;
- `ANCHOR_WINDOW_UNBOUNDED` — valid anchor exists but later records remain unanchored.

The production policy should specify whether an anchor outage causes REVIEW/HOLD/BLOCK, and how many records or how much wall-clock time may remain unanchored. That is an operator policy decision, not a cryptographic fallback decision.

## 6. Phase-B evidence packet

Closure requires a captured packet containing at least:

- exact witness adapter source/version digest;
- deployed offline-verifier digest;
- witness endpoint/identity with secrets redacted;
- proof method / trust-root identity;
- preflight result;
- submitted chain-head hash + sequence;
- returned anchor receipt and independently verified proof result;
- negative controls for mismatch, unavailable/access-denied, malformed proof and timeout;
- observed latency / configured timeout;
- chosen maximum unanchored window / cadence;
- evidence supporting `external=true` for the chosen deployment topology;
- explicit statement that no local fixture was used for the production result.

## 7. NOT_CLAIMED until Phase B passes

- no real external witness / TSA / transparency-log integration;
- no legal timestamp claim;
- no production witness availability or retention claim;
- no production independent-verification claim.

Phase A proves the seam and fail-closed behavior. Phase B proves the actual external trust dependency.
