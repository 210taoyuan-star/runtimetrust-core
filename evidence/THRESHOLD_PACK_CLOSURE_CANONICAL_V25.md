# Threshold Pack Closure — canonical v2.5 evidence

Date: 2026-08-11
Status: **16/16 PASS**

This record closes the last end-to-end item in Issue #2: the effective threshold provenance is committed into both the production ledger record and the asymmetric receipt envelope.

## Canonical source identity

- Original canonical v2.5 `vr12_orchestrator.py` SHA-256: `4e1b3787c3f5e1635b0785291b7eb34a091ccafca27aff013d268ecf9ab9ef59`
- Patched canonical v2.5 `vr12_orchestrator.py` SHA-256: `b727083cb94d0fe49fe5f712d98d5d9b02036e026a85141bd5e1a0ae7aaf3c86`
- Exact source delta: `evidence/vr12_orchestrator_threshold_evidence_closed.patch`

## Real components exercised

The integration run used the current real implementations supplied from the v2.5 working set:

- `backend/audit_integrity.py`
- `backend/receipt_envelope.py`
- `receipt_signing.py`
- patched canonical `vr12_orchestrator.py`
- PR #1 `decision_evidence_contract.py`
- PR #1 `ledger_evidence_consumer.py`

The S/F/A business-axis modules were isolated with test stubs so the proof tests the evidence-consumer boundary rather than model inference.

## 16 controls

1. Real `receipt_signing.Signer(file)` loads Ed25519 — PASS
2. `RRCA_RECEIPT_REQUIRE_HSM=1` refuses development file provider — PASS
3. Canonical `Orchestrator.evaluate()` emits a decision — PASS
4. Canonical decision carries `threshold_provenance` — PASS
5. Real `audit_integrity` ledger commits identical provenance — PASS
6. Real ledger `record_hash` is full 64-hex SHA-256 — PASS
7. Response `receipt` remains backward-compatible 16-hex display value — PASS
8. Real `receipt_envelope` emits an envelope — PASS
9. Envelope provenance equals ledger provenance — PASS
10. Envelope cross-binds the **full** ledger `record_hash` — PASS
11. Real `receipt_signing` Ed25519 verification passes — PASS
12. Envelope algorithm/key_id match the real signer public key — PASS
13. Real `audit_integrity.verify_ledger()` passes — PASS
14. Provenance mutation is falsified with `RECORD_HASH_MISMATCH` — PASS
15. Ledger cross-binding mutation is falsified with `RECORD_HASH_MISMATCH` — PASS
16. No signer leaves the decision intact and records named `SIGNER_NOT_CONFIGURED` — PASS

## Closure statement

The producer, ledger consumer, and asymmetric envelope consumer now share one provenance-bearing canonical decision record. The ledger cryptographically commits that provenance, and the envelope commits the same provenance plus the full ledger record hash. Mutation of either provenance or the cross-binding is detected.

Therefore the primary Threshold Pack Closure checklist is **12/12 complete**.

## NOT_CLAIMED

- No bank KMS/HSM was used. The real signer was exercised with the development `file` provider; the HSM-required refusal path was also exercised.
- No real TSA/external anchor was used.
- This closes source/runtime evidence wiring. It does **not** rebuild, promote, or declare the v2.5 bank delivery package released.
- F-axis jurisdiction-pack migration remains a separate work item.
