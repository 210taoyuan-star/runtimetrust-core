#!/usr/bin/env python3
"""Cross-check fixed v1 vectors with the repository's separate Python verifier."""
from __future__ import annotations
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from independent_verification.verify_receipts_offline_v2 import public_key_info_from_key, verify

ROOT = Path(__file__).resolve().parents[1]
SUITE = json.loads((ROOT / 'vectors/receipt-v1.json').read_text(encoding='utf-8'))
KEYSET = json.loads(SUITE['keyset_json'])
PUBLIC_KEYS = {
    row['algorithm']: public_key_info_from_key(
        serialization.load_der_public_key(base64.b64decode(row['public_key'])))
    for row in KEYSET['keys']
}
CASES = {row['id']: row for row in SUITE['cases']}

def check(case_id: str, expected_code: str | None) -> None:
    case = CASES[case_id]
    receipt = json.loads(case['receipt_json'])
    entry = receipt['entries'][0]
    last = receipt['entries'][-1]
    pub = PUBLIC_KEYS[entry['signature']['algorithm']]
    result = verify(receipt['entries'], pub, anchors=[{
        'seq': last['seq'], 'record_hash': last['record_hash']
    }])
    codes = {finding['code'] for finding in result['findings']}
    passed = (not codes) if expected_code is None else expected_code in codes
    print(('PASS' if passed else 'FAIL') + ' ' + case_id + ' ' + repr(sorted(codes)))
    if not passed:
        raise SystemExit(1)

check('positive-ed25519-single-entry', None)
check('positive-ecdsa-p256-der-single-entry', None)
check('positive-two-entry-chain', None)
check('negative-record-tamper', 'RECORD_HASH_MISMATCH')
print('4/4 Python cross-checks passed')
