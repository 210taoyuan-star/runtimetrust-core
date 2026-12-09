#!/usr/bin/env python3
"""Fetch allowlisted public-government datasets into provenance-tagged lab snapshots.

This is for candidate qualification only. A fetched file is not an authenticated
identity, policy approval, or independent source signature. No user/customer data
or secret is accepted by this command.
"""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "data_sources" / "tw-public-data-sources.json"
DEFAULT_OUTPUT = ROOT / "artifacts" / "qualification-lab" / "public-data"
MAX_BYTES = 64 * 1024 * 1024
TIMEOUT_SECONDS = 20
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
TRUSTED_SOURCE_HOSTS = {
    "stat.fsc.gov.tw",
    "info.nhi.gov.tw",
    "opendata.tycg.gov.tw",
}


class SourceFetchError(RuntimeError):
    pass


def load_sources(path: Path = REGISTRY) -> dict[str, dict]:
    raw = path.read_bytes()
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SourceFetchError("SOURCE_REGISTRY_INVALID") from exc
    if doc.get("spec") != "rrca-public-data-source-registry-v1":
        raise SourceFetchError("SOURCE_REGISTRY_SPEC_INVALID")
    sources = doc.get("sources")
    if not isinstance(sources, list) or not sources:
        raise SourceFetchError("SOURCE_REGISTRY_EMPTY")
    result = {}
    for item in sources:
        if not isinstance(item, dict):
            raise SourceFetchError("SOURCE_REGISTRY_ITEM_INVALID")
        source_id = item.get("source_id")
        if not isinstance(source_id, str) or not ID_RE.fullmatch(source_id) or source_id in result:
            raise SourceFetchError("SOURCE_ID_INVALID_OR_DUPLICATE")
        validate_url(item.get("url"), item.get("allowed_hosts"))
        if item.get("data_class") != "PUBLIC_REFERENCE":
            raise SourceFetchError("SOURCE_DATA_CLASS_NOT_ALLOWED")
        result[source_id] = item
    return result


def validate_url(url: object, allowed_hosts: object) -> str:
    if not isinstance(url, str) or not isinstance(allowed_hosts, list) or not allowed_hosts:
        raise SourceFetchError("SOURCE_URL_OR_HOST_POLICY_MISSING")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise SourceFetchError("SOURCE_URL_MUST_BE_HTTPS")
    if parsed.hostname.lower() not in {h.lower() for h in allowed_hosts if isinstance(h, str)}:
        raise SourceFetchError("SOURCE_HOST_NOT_ALLOWLISTED")
    if parsed.hostname.lower() not in TRUSTED_SOURCE_HOSTS:
        raise SourceFetchError("SOURCE_HOST_NOT_APPROVED_BY_CODE")
    if parsed.port not in (None, 443):
        raise SourceFetchError("SOURCE_PORT_NOT_ALLOWED")
    return parsed.hostname.lower()


class AllowlistedRedirectHandler(HTTPRedirectHandler):
    def __init__(self, allowed_hosts: list[str]):
        super().__init__()
        self.allowed_hosts = {host.lower() for host in allowed_hosts}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = validate_url(newurl, list(self.allowed_hosts))
        if host not in self.allowed_hosts:
            raise SourceFetchError("REDIRECT_HOST_NOT_ALLOWLISTED")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_bytes(source: dict) -> tuple[bytes, dict]:
    allowed_hosts = source["allowed_hosts"]
    validate_url(source["url"], allowed_hosts)
    request = Request(
        source["url"],
        headers={"Accept": ", ".join(source.get("expected_content_types", [])) or "*/*",
                 "User-Agent": "RuntimeTrust-Qualification-Lab/1.0"},
        method="GET",
    )
    opener = build_opener(AllowlistedRedirectHandler(allowed_hosts))
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            final_host = validate_url(response.geturl(), allowed_hosts)
            if final_host not in {h.lower() for h in allowed_hosts}:
                raise SourceFetchError("FINAL_HOST_NOT_ALLOWLISTED")
            payload = response.read(MAX_BYTES + 1)
            if len(payload) > MAX_BYTES:
                raise SourceFetchError("SOURCE_EXCEEDS_MAX_BYTES")
            if not payload:
                raise SourceFetchError("SOURCE_EMPTY")
            metadata = {
                "http_status": response.status,
                "final_url": response.geturl(),
                "content_type": response.headers.get("Content-Type", ""),
                "etag": response.headers.get("ETag"),
                "last_modified": response.headers.get("Last-Modified"),
            }
            media_type = metadata["content_type"].split(";", 1)[0].strip().lower()
            expected_types = {item.lower() for item in source.get("expected_content_types", [])}
            if expected_types and media_type not in expected_types:
                raise SourceFetchError("SOURCE_CONTENT_TYPE_INVALID")
            return payload, metadata
    except SourceFetchError:
        raise
    except HTTPError as exc:
        raise SourceFetchError(f"SOURCE_HTTP_ERROR:{exc.code}") from exc
    except URLError as exc:
        raise SourceFetchError(f"SOURCE_NETWORK_ERROR:{type(exc.reason).__name__}") from exc
    except TimeoutError as exc:
        raise SourceFetchError("SOURCE_TIMEOUT") from exc


def atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".snapshot-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def summarize_csv(source: dict, payload: bytes, raw_sha256: str) -> bytes:
    decoded = None
    encoding = None
    for candidate in ("utf-8-sig", "big5"):
        try:
            decoded = payload.decode(candidate)
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    if decoded is None:
        raise SourceFetchError("SOURCE_ENCODING_UNSUPPORTED")
    rows = csv.reader(io.StringIO(decoded, newline=""))
    header = next(rows, None)
    if not header or any(not isinstance(name, str) for name in header):
        raise SourceFetchError("SOURCE_CSV_HEADER_INVALID")
    row_count = 0
    for row in rows:
        if row and any(cell.strip() for cell in row):
            row_count += 1
    # Raw rows are deliberately discarded. Government data can contain names,
    # addresses, phone numbers, or supplier/person fields even when published.
    summary = {
        "spec": "rrca-public-data-aggregate-v1",
        "source_id": source["source_id"],
        "data_class": "AGGREGATED",
        "raw_source_sha256": raw_sha256,
        "raw_source_byte_length": len(payload),
        "text_encoding": encoding,
        "row_count": row_count,
        "column_count": len(header),
        "column_names": header,
        "row_values_retained": False,
        "not_claimed": [
            "No row-level values are retained in this aggregate.",
            "This aggregate does not validate an individual, account, patient, employee, or authorization.",
            "A source-byte hash is provenance metadata, not an agency signature."
        ],
    }
    return (json.dumps(summary, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def snapshot(source: dict, output_dir: Path) -> dict:
    payload, response = fetch_bytes(source)
    raw_digest = hashlib.sha256(payload).hexdigest()
    aggregate_bytes = summarize_csv(source, payload, raw_digest)
    aggregate_digest = hashlib.sha256(aggregate_bytes).hexdigest()
    fetched_at = datetime.now(timezone.utc).isoformat()
    source_id = source["source_id"]
    data_path = output_dir / f"{source_id}.aggregate.json"
    manifest_path = output_dir / f"{source_id}.provenance.json"
    atomic_write(data_path, aggregate_bytes)
    manifest = {
        "spec": "rrca-public-data-snapshot-provenance-v1",
        "status": "FETCHED_AND_AGGREGATED_PUBLIC_REFERENCE",
        "source_id": source_id,
        "agency": source["agency"],
        "dataset_id": source.get("dataset_id"),
        "resource_id": source.get("resource_id"),
        "source_url": source["url"],
        "final_url": response["final_url"],
        "license": source["license"],
        "source_data_class": source["data_class"],
        "stored_data_class": "AGGREGATED",
        "raw_payload_persisted": False,
        "fetched_at_utc": fetched_at,
        "source_last_modified": response["last_modified"],
        "etag": response["etag"],
        "content_type": response["content_type"],
        "raw_source_byte_length": len(payload),
        "raw_source_sha256": raw_digest,
        "aggregate_byte_length": len(aggregate_bytes),
        "aggregate_sha256": aggregate_digest,
        "use_limits": source.get("use_limits", []),
        "not_claimed": [
            "A SHA-256 digest records the downloaded bytes; it is not an agency signature.",
            "This snapshot is public reference data, not customer identity or authorization evidence.",
            "This fetch does not establish legal approval or production suitability."
        ],
    }
    atomic_write(manifest_path, (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return {"source_id": source_id, "path": str(data_path), "raw_source_sha256": raw_digest,
            "aggregate_sha256": aggregate_digest, "aggregate_byte_length": len(aggregate_bytes),
            "raw_payload_persisted": False, "fetched_at_utc": fetched_at,
            "manifest": str(manifest_path)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_id", nargs="+", help="one or more registered source IDs")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    try:
        sources = load_sources()
        for source_id in args.source_id:
            source = sources.get(source_id)
            if source is None:
                raise SourceFetchError("SOURCE_ID_NOT_REGISTERED:" + source_id)
            print(json.dumps(snapshot(source, args.output_dir), ensure_ascii=False, sort_keys=True))
        return 0
    except SourceFetchError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except Exception as exc:
        print("SNAPSHOT_FAILED:" + type(exc).__name__, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
