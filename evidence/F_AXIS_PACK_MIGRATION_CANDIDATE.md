# F-axis jurisdiction pack migration — candidate evidence

## Goal

Move F-axis L1 policy semantics out of `vr12_fiduciary_l1.py` and into a jurisdiction-owned `FIDUCIARY_L1` module.

The runtime owns evaluation mechanics and data-shape validation. The jurisdiction pack owns every policy constant that can change F1/F2/F3 behavior.

## Composition invariant

There must be **one composition per jurisdiction**. The same composition references both:

- `THRESHOLD`
- `FIDUCIARY_L1`

Creating a separate fiduciary-only composition would recreate the already-closed `JURISDICTION_AMBIGUOUS` failure mode.

## What this branch falsifies

The tests construct real temporary composition/module files and exercise the real branch loaders.

- TW composition and SG-DEMO composition each contain both module types.
- The same runtime with `dbr=13` yields TW `F0` and SG-DEMO `F1`; only the composition changes.
- TW rule bands reproduce the frozen v2.5 F-axis policy boundaries.
- Missing jurisdiction fails closed.
- FIDUCIARY_L1 module byte tamper -> `MODULE_HASH_MISMATCH`.
- Missing FIDUCIARY_L1 module hash -> `MODULE_HASH_MISSING`.
- FIXED policy mutated to FREE -> `RULE_ADJUSTABILITY_NOT_FIXED`.
- Missing `authority_note` -> named `RULE_AUTHORITY_NOTE_MISSING`, not a later bare `KeyError`.
- Boolean `age_gte` is refused rather than silently treated as integer 1.
- Invalid-input fail-safe severity is derived from the same policy module; it is not a second handwritten source of truth.

## SG-DEMO boundary

SG-DEMO is a **synthetic falsification fixture only**. Its DBR values are deliberately different to prove jurisdiction swap behavior and **must not be represented as Singapore law or regulation**.

## NOT_CLAIMED

- No production/delivered TW or Singapore regulation-pack bytes are created by this PR.
- F-axis `rule_provenance` is returned by L1 but is not yet committed into the canonical decision receipt / ledger / asymmetric envelope.
- Rule-change proposals are not yet committed into the evidence chain.
- The v2.5 bank delivery package is not rebuilt, promoted, or released by this PR.
