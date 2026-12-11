#!/usr/bin/env python3
"""Verify exact Bandit finding triage without hiding or waiving raw findings.

A successful result means every finding matches a source-hash-bound review entry.
It never means zero findings and never authorizes release.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SCHEMA = "rrca.bandit-review-ledger.v1"
REVIEW_STATE = "triaged_not_release_approved"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fail(message: str) -> int:
    print("BANDIT_LEDGER_FAIL", message, file=sys.stderr)
    return 1


def key(row: dict) -> tuple:
    return (
        row["test_id"],
        row["path"],
        row["line"],
        row["severity"],
        row["confidence"],
        row["issue_text"],
        row["bandit_code_sha256"],
        row["source_file_sha256"],
    )


def main() -> int:
    if len(sys.argv) != 5:
        return fail("USAGE report.json coverage.json ledger.json summary.json")
    report_path, coverage_path, ledger_path, summary_path = map(Path, sys.argv[1:])
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        coverage = json.loads(coverage_path.read_text(encoding="utf-8"))
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        if ledger.get("schema") != SCHEMA or ledger.get("review_status") != REVIEW_STATE:
            return fail("LEDGER_SCHEMA_OR_REVIEW_STATE_INVALID")
        if ledger.get("release_authorized") is not False:
            return fail("LEDGER_MUST_NOT_AUTHORIZE_RELEASE")
        if ledger.get("scanner") != {
            "name": "Bandit",
            "version": "1.8.3",
            "command": "bandit --ignore-nosec -r . -f json",
        }:
            return fail("SCANNER_IDENTITY_MISMATCH")

        source_hashes = {}
        for entry in coverage.get("entries", []):
            path = entry.get("path")
            digest = entry.get("sha256")
            if not isinstance(path, str) or not isinstance(digest, str):
                return fail("COVERAGE_ENTRY_INVALID")
            if path in source_hashes:
                return fail("DUPLICATE_COVERAGE_PATH")
            source_hashes[path] = digest

        actual = []
        for item in report.get("results", []):
            filename = item.get("filename")
            if not isinstance(filename, str):
                return fail("FINDING_PATH_INVALID")
            path = filename[2:] if filename.startswith("./") else filename
            file_hash = source_hashes.get(path)
            if file_hash is None:
                return fail("FINDING_PATH_NOT_IN_SOURCE_INVENTORY")
            code = item.get("code")
            if not isinstance(code, str):
                return fail("FINDING_CODE_INVALID")
            actual.append({
                "test_id": item.get("test_id"),
                "path": path,
                "line": item.get("line_number"),
                "severity": item.get("issue_severity"),
                "confidence": item.get("issue_confidence"),
                "issue_text": item.get("issue_text"),
                "bandit_code_sha256": sha256_text(code),
                "source_file_sha256": file_hash,
            })

        approved = []
        for entry in ledger.get("entries", []):
            required = (
                "finding_ref", "tracking_key", "test_id", "path", "line",
                "severity", "confidence", "issue_text", "source_file_sha256",
                "bandit_code_sha256", "disposition", "rationale", "reviewer",
                "review_status",
            )
            if any(k not in entry for k in required):
                return fail("LEDGER_ENTRY_INCOMPLETE")
            if (entry["review_status"] != REVIEW_STATE
                    or entry["disposition"] != "reviewed_expected_or_test_control"
                    or not isinstance(entry["rationale"], str)
                    or len(entry["rationale"].strip()) < 40
                    or entry["reviewer"] != "Codex engineering triage"):
                return fail("LEDGER_ENTRY_REVIEW_INVALID")
            approved.append(key(entry))

        if len(set(approved)) != len(approved):
            return fail("DUPLICATE_LEDGER_ENTRY")
        if len(set(key(x) for x in actual)) != len(actual):
            return fail("DUPLICATE_RAW_FINDING")

        actual_set = set(key(x) for x in actual)
        approved_set = set(approved)
        unmatched = actual_set - approved_set
        stale = approved_set - actual_set
        errors = report.get("errors", [])
        coverage_bad = (
            not coverage.get("python_count")
            or coverage.get("bandit_missing")
            or coverage.get("parse_errors")
            or coverage.get("bandit_errors")
        )
        if ledger.get("raw_findings_at_baseline") != len(approved):
            return fail("LEDGER_BASELINE_COUNT_MISMATCH")

        summary = {
            "schema": "rrca.bandit-triage-summary.v1",
            "audit_commit": coverage.get("audit_commit"),
            "baseline_commit": ledger.get("baseline_commit"),
            "scanner": ledger["scanner"],
            "raw_findings": len(actual),
            "matched_reviewed_entries": len(actual_set & approved_set),
            "unreviewed_findings": len(unmatched),
            "stale_ledger_entries": len(stale),
            "scanner_errors": len(errors),
            "coverage_valid": not coverage_bad,
            "review_status": REVIEW_STATE,
            "release_authorized": False,
        }
        summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                                encoding="utf-8")
        print("BANDIT_TRIAGE_RESULT", json.dumps(summary, sort_keys=True))
        if unmatched or stale or coverage_bad:
            print("BANDIT_TRIAGE_FAIL")
            return 1
        if actual:
            print("BANDIT_TRIAGE_PASS_FINDINGS_REMAIN")
        else:
            print("BANDIT_TRIAGE_PASS_NO_FINDINGS")
        return 0
    except Exception as exc:
        return fail("VALIDATION_ERROR:" + type(exc).__name__)


if __name__ == "__main__":
    raise SystemExit(main())
