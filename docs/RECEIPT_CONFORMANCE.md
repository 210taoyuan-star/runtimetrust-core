# Receipt v1 conformance kit

Developer quick start: [`RECEIPT_60_SECOND_START.md`](RECEIPT_60_SECOND_START.md).

`RECEIPT_SPEC.md` is the normative candidate format. The fixed test fixture in `vectors/receipt-v1.json` contains a synthetic Ed25519 and P-256 keypair's public keys, signed positive receipts, and negative controls. Fixture private keys are discarded and MUST NOT be used in production.

Run the second-language Node.js verifier against every normative vector:

```sh
node tools/verify_receipt_v1.mjs --vectors vectors/receipt-v1.json
```

Expected result: `14/14 vectors passed`. The CLI accepts a receipt and a separately supplied keyset:

```sh
node tools/verify_receipt_v1.mjs receipt.json keyset.json
```

The existing Python verifier can independently cross-check the positive signatures and content-tamper negative control:

```sh
python tools/check_receipt_vectors.py
```

Expected result: `4/4 Python cross-checks passed`. Its current anchor input is supplied only because that implementation requires an anchor; v1 receipt validity itself does not imply freshness or external custody.

The Node.js verifier and the existing Python verifier are distinct code paths and languages. This is cross-implementation evidence for the published vector set, not third-party review, independent security approval, production validation, private-core verification, or global security acceptance. An external implementer should run the vectors without importing either verifier and publish the implementation commit, runtime version, vector output, and SHA-256 hashes.
