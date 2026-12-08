#!/usr/bin/env python3
from runtime_demo_v2 import run_scenario


def expect(name, condition):
    if not condition:
        raise AssertionError(name)
    print(f"PASS {name}")


def main():
    normal = run_scenario("normal")
    expect("normal_allow", normal["execution_route"] == "ALLOW")
    expect("normal_receipt", normal["receipt_status"] == "GENERATED_AND_VERIFIED")

    high = run_scenario("high_risk")
    expect("high_risk_review", high["execution_route"] == "REVIEW")
    expect("high_risk_not_executed", high["bank_core"] == "NOT_EXECUTED")

    outage = run_scenario("kms_outage")
    expect("kms_outage_hold", outage["execution_route"] == "HOLD")
    expect("kms_no_fallback", outage["kms"]["local_key_fallback"] is False)
    expect("kms_no_receipt", outage["receipt"] is None)

    tamper = run_scenario("tamper")
    expect("tamper_block", tamper["execution_route"] == "BLOCK")
    expect("tamper_hash_mismatch", tamper["tamper_finding"] == "RECORD_HASH_MISMATCH")

    expect("production_not_claimed", normal["claim_boundary"]["production_iv_ready"] is False)
    print("DEMO_EDITION_ACCEPTANCE PASS")


if __name__ == "__main__":
    main()
