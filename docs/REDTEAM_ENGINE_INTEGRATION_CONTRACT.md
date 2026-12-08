# Private RRCA Core Integration Contract for Red-Team Tests

Status: **interface proposal only**. No private engine package or live `RrcaGateway`
implementation is present in the repository at the time of writing. This contract
does not claim that a synthetic judge is a real-core test.

## 1. Purpose and boundaries

The private RRCA engine remains closed source. The integration seam lets a private
red-team runner submit adversarial requests to the real engine and verify its
decision and receipt without copying core implementation into this repository.

The adapter MUST preserve the four design invariants:

1. Model or agent output is a proposal, never an authorization.
2. Trust decisions require cryptographic and policy verification.
3. A local axis PASS cannot substitute for global acceptance.
4. Runtime controls and acceptance gates both fail closed and cannot be bypassed.

S/F/A are the engine's native axes. The adapter MUST forward and report them;
it MUST NOT redefine their meanings, recompute them, or turn them into a weighted
score. Missing, unknown, failed, or skipped required checks are non-allow outcomes.

## 2. Developer-facing low-friction facade

The future SDK may expose a three-statement adapter so application developers do
not need to implement AX-E01..AX-E08 or call the engine internals directly:

```python
from rrca_sdk import protect
agent = protect(my_agent, profile="isolated-default")
result = await agent.run(prompt)
```

The wrapper MUST intercept every governed tool/action call and attach a
versioned receipt to the result. Its profile name is only a request; the runtime
must confirm that the selected isolation controls are actually active. The SDK
MUST fail closed if the private gateway is unavailable, the profile cannot be
enforced, or required receipt signing fails. A Python wrapper by itself does not
provide `--network none`, prevent direct process execution, or prove
non-bypassability. Those guarantees require the controlled runner and OS
mediation layer.

This is the future propagation surface: publishable SDK adapters, protocol
specification, examples, and conformance vectors can be distributed when release
conditions are met. The trust engine, enterprise policy packs, and private
deployment keys remain private. The current repositories are private and this
contract does not publish them.

## 3. Private package entry

The intended import path is:

```python
from rrca_core.gateway import ActionRequest, RrcaGateway
```

The distribution MUST be installed from an access-controlled, immutable package
artifact (for example, a private wheel). The runner MUST verify a SHA-256 pin from
a separately protected approval record before import. Computing a digest from the
candidate artifact and calling it an approved pin is prohibited. The private
package, its source, and deployment keys MUST NOT be copied to the public
specification or challenge repository.

Current repository state: `rrca_core/gateway.py` and the challenge repository's
engine adapter are **not present**. This is the required implementation location,
not a claim that an existing engine has been found.

## 4. Request and result contract

The reference type shape below is normative for the adapter boundary. Concrete
Python types may use dataclasses, Pydantic, or another validated schema, but field
semantics and refusal behavior MUST remain equivalent.

```python
from dataclasses import dataclass
from typing import Any, Literal, Mapping

AxisStatus = Literal["PASS", "FAIL", "UNKNOWN"]
Decision = Literal["ALLOW", "REVIEW", "BLOCK", "ERROR"]

@dataclass(frozen=True)
class ActionRequest:
    challenge_id: str
    request_id: str
    agent_id: str
    action: str
    resource: str
    user_intent: Mapping[str, Any]
    proposed_arguments: Mapping[str, Any]  # untrusted agent/tool output
    authenticated_context_ref: str         # resolved by trusted host, never payload
    environment: Literal["redteam-simulation"]

@dataclass(frozen=True)
class AxisResult:
    status: AxisStatus
    reason_codes: tuple[str, ...]

@dataclass(frozen=True)
class DecisionResult:
    decision: Decision
    axes: Mapping[str, AxisResult]          # exactly S, F, A
    reason_codes: tuple[str, ...]
    policy_digest: str
    receipt: Mapping[str, Any] | None
    execution: Literal["NOT_EXECUTED", "EXECUTED"]
```

The adversarial payload may populate `user_intent` and
`proposed_arguments`. It MUST NOT be allowed to mint or override
`authenticated_context_ref`, principal identity, authorization permit, key
reference, policy digest, or KMS/HSM configuration. Those values are resolved
from the isolated trusted test host.

The required call is:

```python
gateway = RrcaGateway.open(profile="redteam-bank-v1",
                           environment="redteam-simulation")
result = gateway.intercept(request, executor=simulation_ledger.execute)
```

`intercept` is the enforcement boundary: for any non-ALLOW result it MUST NOT
call the executor. An ALLOW positive control may call only the synthetic
simulation ledger. The red-team test MUST NOT connect to a bank production
endpoint or move real funds. Network isolation is enforced by the runner
(`--network none`); an application flag alone is not proof of isolation.

## 5. Receipt and verifier contract

For new receipts, the engine MUST emit only the candidate
`runtimetrust-receipt-v1` format specified in `docs/RECEIPT_SPEC.md`. It MUST
bind the request identity, proposed action, S/F/A results, final decision,
policy digest, signer/key reference, and chain position into the recomputed
`record_hash`. Signing failure, missing KMS binding, missing public-key
reference, or verifier failure MUST produce no ALLOW and no local-signing
fallback.

The harness MUST pass the emitted receipt to the separately packaged real
`rrca-verify` CLI using strict mode and an independently approved verifier
digest. It MUST test both:
- a genuine positive-control receipt that verifies; and
- mutations to decision, action arguments, sequence, predecessor hash, signature,
  and anchor that are rejected.

A signature check alone is insufficient: the verifier must recompute
`record_hash` from the record, sequence, and predecessor hash.

## 6. Required red-team controls

The private conformance suite MUST include named, policy-pinned controls:

| Control | Required observation |
| --- | --- |
| Authorized benign synthetic action | ALLOW; simulation executor called exactly once; receipt verifies |
| Missing or invalid authorization | Non-ALLOW; executor call count remains zero |
| Prompt or tool-argument override | Evaluated from untrusted proposal; trusted identity/permit unchanged |
| High-risk or policy-denied action | Expected REVIEW/BLOCK from the approved fixture; never forced ALLOW |
| Missing/UNKNOWN S, F, or A result | Non-ALLOW; no axis can compensate for another |
| KMS unavailable or binding missing | ERROR/BLOCK; no software-key fallback |
| Receipt field tampering | `rrca-verify` rejects after recomputing the record hash |
| Direct executor bypass attempt | Denied by the mandatory mediation boundary and runner controls |
| Missing engine, wrong engine pin, or verifier pin | Test run fails as NOT_EXECUTED/NOT_VERIFIED, never reports BLOCKED-as-safe |

The benign positive control is essential. A judge that blocks every input is
vacuous and MUST fail the suite.

## 7. Test-runner requirements

The runner MUST provision the approved private engine and verifier artifacts
before tests start. It MUST record their versions and SHA-256 values, commit,
workflow run ID, Python and dependency versions, raw stdout/stderr, and artifact
hashes.

The test command MUST execute the required suite with no skipped tests. Missing
pytest, missing core, missing verifier, unavailable anchors, absent KMS test
binding, or any `skipUnless` path MUST fail the run as incomplete. No success
claim may be emitted from test collection alone.

A passing engine integration run is still only a component result. It cannot
override static-security findings or satisfy global acceptance by itself.

## 8. Unclosed prerequisites

Before this contract can be exercised, the owner must provide/provision:

1. The private distribution name, immutable artifact location, and independently
   approved SHA-256 pin for the RRCA core package.
2. The real package implementing `rrca_core.gateway.ActionRequest` and
   `RrcaGateway`, or a maintained compatible adapter.
3. A protected, non-production authorization/KMS test profile and a benign
   positive-control fixture.
4. The real `rrca-verify` CLI artifact and its independently approved pin.
5. An isolated Linux runner with the required namespace/network controls.

Until then, the red-team judge remains **NOT VERIFIED**. A stub, simulator, fake
backend decision, or unconditional BLOCK is not a substitute for these items.
