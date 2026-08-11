# TW v3 policy approval template

Use this only to approve the four values that cannot be recovered from historical bytes.

- Safety threshold hard upper bound: `__________`
- Safety threshold ratchet: `true / false`
- S3 bypass hard upper bound: `__________`
- S3 bypass ratchet: `true / false`

Candidate authority for both adjustable safety controls: `MODEL_RISK`.

If the policy owner chooses a different authority, record it explicitly here before generating `tw-v3`.

No pack generation should interpret a blank field as a default.
