# TW threshold artifact version break

Date: 2026-08-11

This note prevents different generations of the TW threshold artifact from being mistaken for one canonical snapshot.

## Recovered historical pack identity

The historical pre-typed TW pack is now internally closed at the byte-identity level.

Recovered `tw-threshold-v1.json` SHA-256:

`fbaee06a20b8b3db3441711792204455ff6c3f7dfc5f4c595b263afe4d919375`

Its shape is pre-typed / schema-1 style:

- `module_type = THRESHOLD`
- `module_id = tw-threshold-v1`
- `jurisdiction = TW`
- `schema_version = 1`
- `thresholds.zh = 0.05`
- `thresholds.en = 0.05`
- `thresholds.mixed = 0.05`
- `margin = 0.03`
- `bypass.p_s3_tau = 0.3`
- `mechanism = HARD_CODED_FLOOR`

The threshold values are bare numbers; there is no per-value `adjustability`, `authority`, `direction`, `bound`, or `ratchet` object.

Two exact historical compositions are also recovered:

- `tw-v1.json` SHA-256 `6c44f3f521af41bc2459418267baaaf6a1754a5eb352a6ad6f36d5f7ee7311ec`
- `tw-v2.json` SHA-256 `75996ef12cf72418461299fb20eff4d9f404971bf5151ec8fb005e27b9d1379f`

Both compositions reference `../modules/tw-threshold-v1.json` and both carry the exact SHA-256 `fbaee06a...9375`. This proves that the recovered module and the two recovered compositions belong to one coherent historical rule-tree generation.

The recovered delivery assembler, SHA-256 `3ef4fe53175d830d46b134f40567ad0e9bb6e476d7341ddcbb762f70977eee08`, copies `RUNTIMETRUST_regrule_v1/modules` and `RUNTIMETRUST_regrule_v1/compositions` directly into the bank delivery tree. Therefore these historical composition/module identities are relevant to the actual delivery source tree, not merely isolated development files.

See also `evidence/HISTORICAL_TW_PACK_IDENTITY_01.json`.

## Recovered PACK-02 acceptance source

The recovered PACK-02 script has SHA-256:

`084b45be2ed61dd5f6ba857b228e393a32a9d59cd3ab8de1490803cc552c807c`

It proves that a later pack snapshot existed because its tamper control executes:

```python
doc["payload"]["thresholds"]["zh"]["value"] = 0.99
```

That operation is only valid after `thresholds.zh` became a typed object. The same acceptance source explicitly references `tw-v1` and `tw-v2` coexisting and requiring explicit `RRCA_COMPOSITION_ID` selection.

## Conclusion

The historical schema-1 pack identity is now recovered, but it is **not** the later typed PACK-02 snapshot.

Therefore:

1. The recovered schema-1 module plus `tw-v1` / `tw-v2` compositions form a valid historical migration source and identity anchor.
2. They must **not** be presented as the typed canonical pack used by PACK-02.
3. The exact post-typing TW threshold-module bytes and the corresponding post-typing composition bytes remain unrecovered.
4. A future canonical TW pack may be created as a new explicitly versioned migration target, but missing typed classifications/hard bounds must not be guessed.
5. Any new rule tree must receive a fresh SPLIT acceptance bound to the exact rule-tree digest; the recovered assembler otherwise allows stale SPLIT evidence to be paired with changed rule bytes. See `evidence/DELIVERY_RULE_TREE_ACCEPTANCE_BINDING.md`.

## NOT_CLAIMED

- This note does not reconstruct the missing post-typing `tw-threshold-v1` or post-typing `tw-v1` / `tw-v2` bytes.
- This note does not assign missing hard bounds or adjustability classifications absent from the recovered historical artifact.
- This note does not close the two artifact-level items in Issue #4.
