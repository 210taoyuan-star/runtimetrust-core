# Delivery rule-tree acceptance binding gap

## Finding

The recovered bank delivery assembler validates that a historical `SPLIT_ACCEPTANCE.json` exists and has `verdict=PASS`, then separately copies the current `RUNTIMETRUST_regrule_v1/modules` and `compositions` into the bank package.

There is no byte-identity check tying the SPLIT acceptance to the exact rule tree being copied into the package.

This creates a stale-evidence path:

1. rule tree A passes SPLIT acceptance;
2. modules/compositions are later changed to rule tree B;
3. assembler still accepts the old SPLIT PASS;
4. package manifest reports SPLIT PASS while shipping B.

This is the same source-of-truth failure class as the earlier threshold/probe-meta split: evidence exists, but the consumer does not prove it refers to the bytes actually used.

## Why this blocks F-axis artifact closure

Adding `FIDUCIARY_L1` to the real TW composition necessarily changes the regulation-rule tree. Under the recovered assembler, that changed tree could silently inherit the prior SPLIT-A..M PASS. Therefore the F-axis artifact cannot be called closed merely because a typed TW module/composition is recovered or generated.

The acceptance must be re-run against the exact post-migration tree, and the result must bind to that tree identity.

## Candidate fail-closed contract

Compute a deterministic SHA-256 over the canonical inventory of:

- `modules/**`
- `compositions/**`
- `rule_composition.py`

The SPLIT acceptance producer must emit:

```json
{
  "regulation_rule_tree_sha256": "<digest>"
}
```

The delivery assembler must refuse:

- `SPLIT_ACCEPTANCE_UNBOUND` — acceptance has no rule-tree digest
- `SPLIT_ACCEPTANCE_STALE` — accepted digest differs from the current source tree

The package manifest should record both the accepted and delivered rule-tree digest.

## Recovered assembler identity

SHA-256 of the inspected assembler source:

`3ef4fe53175d830d46b134f40567ad0e9bb6e476d7341ddcbb762f70977eee08`

A local candidate patch was produced that implements the above refusal semantics. It intentionally does **not** grandfather old unbound SPLIT evidence.

## NOT_CLAIMED

- The exact historical `SPLIT_ACCEPTANCE.json` bytes have not been recovered in this repository.
- The candidate patch is not represented as the canonical delivery assembler until applied to the actual delivery source tree.
- This finding does not alter the already-closed Threshold Pack runtime/evidence 12/12 result; it is a packaging/evidence-identity requirement for future rule-tree changes.
