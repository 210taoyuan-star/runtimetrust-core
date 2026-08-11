# Approval Public-Key Trust Model v1

Status: **candidate hardening contract — not a bank deployment claim**

Canonical recovered `approval_verifier.py` SHA-256:
`ca69877f288fbac77721a4ed22aac24c246b57f6c557efba5ffefa27b299258c`

Candidate hardened verifier SHA-256:
`f2d4cd1cb6ff671bb3e09491fd7ca469cf3e35174f2c21012f405305f95c9ef7`

## Trust surfaces are separate

`ApprovalVerifier` distinguishes:

1. `trusted_hmac_keys` — legacy shared-secret approval compatibility.
2. `trusted_public_keys` — operator-provisioned public-key trust records.

The historical constructor name `trusted_keys` remains an alias for the HMAC registry only. Public keys never enter the symmetric registry.

## Public-key provisioning

v1 uses **PINNED_PUBLIC_KEY** trust. The operator provisions out of band: `key_id`, exact algorithm (`Ed25519` or `ECDSA-P256-SHA256`), PEM public key, status, optional `valid_from` / `valid_until`, and provisioning-source metadata. The verifier never downloads a key or trusts key material declared by the approval package itself.

## Rotation

Rotation is key-id based: provision a new public key under a new `key_id`; allow intentional overlap while both are `ACTIVE`; retire the old key by `REVOKED`, disable/remove, or `valid_until` expiry. Reusing one key id for unrelated key material is not the rotation model.

## Revocation

Two distinct revocation objects remain explicit:

- signing-key revocation: `PublicKeyTrust.status != ACTIVE` fails closed;
- approval-id revocation: the existing revocation list may itself be signed by HMAC-SHA256, Ed25519, or ECDSA-P256-SHA256 through the same algorithm-dispatched trust surface.

This avoids hardening approval signatures while leaving revocation evidence on a hidden symmetric-only path.

## Certificate-chain semantics

v1 deliberately does **not** implement implicit X.509 chain trust. If `certificate_chain_pem` is supplied, verification refuses with `APPROVAL_CERTIFICATE_CHAIN_UNSUPPORTED`. A future X.509 mode must define root policy, path building, name constraints, revocation and time semantics as a new trust mode rather than silently extending pinned-key trust.

## Algorithms

- legacy: `HMAC-SHA256`
- asymmetric: `Ed25519`
- FIPS-oriented asymmetric approval path: `ECDSA-P256-SHA256`

Algorithm/key mismatch is a named refusal. Unknown algorithms never fall through to HMAC.

## Backward compatibility

The frozen HMAC path was replayed side by side: HMAC signature bytes, VerifiedApproval payload, `steps_passed`, provenance, and the historical `trusted_keys={key_id: secret}` constructor remain compatible.

## Evidence

`APPROVAL_ASYMMETRIC_TRUST_CLOSURE_01.json`: **16/16 PASS**.

## NOT_CLAIMED

This contract does not prove a bank KMS/HSM, a bank PKI, or a real external witness. Those remain separate production-trust boundaries.
