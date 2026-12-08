#!/usr/bin/env bash
# Mandatory verifier presence, pinned executable digest, and successful self-test.
set -euo pipefail
fail() { echo "FAIL: $2" >&2; exit "$1"; }
[[ ${RRCA_VERIFIER_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || fail 30 VERIFIER_PIN_REQUIRED
p=$(type -P rrca-verify) || fail 31 REQUIRED_VERIFIER_MISSING
[[ -f "$p" && -x "$p" ]] || fail 31 REQUIRED_VERIFIER_MISSING
actual=$(sha256sum -- "$p") || fail 33 VERIFIER_HASH_FAILED
[[ "${actual%% *}" == "$RRCA_VERIFIER_SHA256" ]] || fail 33 VERIFIER_HASH_MISMATCH
"$p" --self-test-tamper || fail 32 VERIFIER_TAMPER_TEST_FAILED
echo "PASS: REQUIRED_VERIFIER_TEST"
