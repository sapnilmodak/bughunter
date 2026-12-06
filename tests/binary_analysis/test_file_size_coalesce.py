"""Tests for binary analysis results file_size coalescing (UI vs content_hash consistency)."""

import unittest
import tempfile
from pathlib import Path

from siorf.api.services.binary_analysis_service import BinaryAnalysisService


class TestBinaryAnalysisFileSize(unittest.TestCase):
    def test_effective_size_from_metadata_when_top_is_zero(self):
        r = {
            "file_size": 0,
            "binary_info": {"metadata": {"size": 12345}, "file_size": 0},
        }
        self.assertEqual(BinaryAnalysisService._effective_file_size_from_results(r), 12345)

    def test_effective_size_max_of_sources(self):
        r = {
            "file_size": 100,
            "binary_info": {"file_size": 200, "metadata": {"size": 50}},
        }
        self.assertEqual(BinaryAnalysisService._effective_file_size_from_results(r), 200)

    def test_normalize_persists_best_size_in_binary_info(self):
        svc = BinaryAnalysisService.__new__(BinaryAnalysisService)
        out = svc._normalize_results_file_size(
            {
                "file_size": 0,
                "binary_info": {"format": "pe", "metadata": {"size": 999}},
            }
        )
        self.assertEqual(out["file_size"], 999)
        self.assertEqual(out["binary_info"]["file_size"], 999)

    def test_coalesce_from_disk_fills_zero_results(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"hello world")  # 11 bytes
            p = f.name
        try:
            results: dict = {"file_size": 0, "binary_info": {"architecture": "x64"}}
            BinaryAnalysisService.coalesce_file_size_from_disk(results, p)
            self.assertEqual(results["file_size"], 11)
            self.assertEqual(results["binary_info"]["file_size"], 11)
        finally:
            Path(p).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
