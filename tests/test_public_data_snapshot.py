from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fetch_public_data_snapshot as fetcher


class PublicDataSnapshotTests(unittest.TestCase):
    def test_registry_has_only_https_allowlisted_public_sources(self):
        sources = fetcher.load_sources()
        self.assertGreaterEqual(len(sources), 4)
        for source in sources.values():
            self.assertEqual(source["data_class"], "PUBLIC_REFERENCE")
            self.assertEqual(fetcher.validate_url(source["url"], source["allowed_hosts"]),
                             source["allowed_hosts"][0])

    def test_untrusted_hosts_and_non_https_schemes_refuse(self):
        with self.assertRaisesRegex(fetcher.SourceFetchError, "SOURCE_HOST_NOT_ALLOWLISTED"):
            fetcher.validate_url("https://attacker.example/data", ["stat.fsc.gov.tw"])
        with self.assertRaisesRegex(fetcher.SourceFetchError, "SOURCE_URL_MUST_BE_HTTPS"):
            fetcher.validate_url("http://stat.fsc.gov.tw/data", ["stat.fsc.gov.tw"])
        with self.assertRaisesRegex(fetcher.SourceFetchError, "SOURCE_URL_MUST_BE_HTTPS"):
            fetcher.validate_url("https://user:password@stat.fsc.gov.tw/data",
                                 ["stat.fsc.gov.tw"])

    def test_snapshot_records_content_hash_and_data_class(self):
        payload = "agency,code\nExample,001\n".encode("utf-8")
        source = {
            "source_id": "test-public-source", "agency": "Test Agency",
            "dataset_id": "test", "resource_id": "test-r1",
            "url": "https://stat.fsc.gov.tw/test", "license": "TEST_ONLY",
            "data_class": "PUBLIC_REFERENCE", "use_limits": ["TEST_ONLY"],
        }
        response = {"http_status": 200, "final_url": source["url"],
                    "content_type": "text/csv", "etag": "test-etag",
                    "last_modified": None}
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            with patch.object(fetcher, "fetch_bytes", return_value=(payload, response)):
                result = fetcher.snapshot(source, out)
            aggregate_path = Path(result["path"])
            aggregate = json.loads(aggregate_path.read_text(encoding="utf-8"))
            manifest = json.loads(Path(result["manifest"]).read_text(encoding="utf-8"))
            self.assertEqual(aggregate["row_count"], 1)
            self.assertFalse(aggregate["row_values_retained"])
            self.assertEqual(manifest["raw_source_sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(manifest["stored_data_class"], "AGGREGATED")
            self.assertFalse(manifest["raw_payload_persisted"])
            self.assertEqual(manifest["status"], "FETCHED_AND_AGGREGATED_PUBLIC_REFERENCE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
