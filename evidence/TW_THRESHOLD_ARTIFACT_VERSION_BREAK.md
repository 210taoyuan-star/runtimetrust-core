# TW threshold artifact version break

Date: 2026-08-11

This note prevents two different generations of the TW threshold artifact from being mistaken for one canonical snapshot.

## Recovered source artifact

A recovered `tw-threshold-v1` artifact has SHA-256:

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

## Recovered PACK-02 acceptance source

The recovered PACK-02 script has SHA-256:

`084b45be2ed61dd5f6ba857b228e393a32a9d59cd3ab8de1490803cc552c807c`

It proves that a later pack snapshot existed because its tamper control executes:

```python
doc["payload"]["thresholds"]["zh"]["value"] = 0.99
```

That operation is only valid after `thresholds.zh` became a typed object. The same acceptance source also explicitly references `tw-v1` and `tw-v2` coexisting and requiring explicit `RRCA_COMPOSITION_ID` selection.

## Conclusion

The recovered schema-1 `tw-threshold-v1` bytes and the PACK-02 acceptance script are **not the same post-migration pack snapshot**.

Therefore:

1. The schema-1 artifact is a valid migration source / historical identity anchor.
2. It must **not** be presented as the typed schema-2 canonical TW pack used by PACK-02.
3. The exact post-typing TW threshold-module bytes and exact TW composition bytes are still unrecovered.
4. A future canonical TW pack should be created as a new versioned migration target (not by silently rewriting the historical artifact), and should carry an explicit source-artifact digest linking back to the schema-1 bytes.

## NOT_CLAIMED

- This note does not reconstruct or guess the missing `tw-v1.json` / `tw-v2.json` contents.
- This note does not assign missing hard bounds or adjustability classifications that are absent from the recovered schema-1 artifact.
- This note does not close the two artifact-level items in Issue #4.
