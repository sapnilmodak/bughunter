"""Unit tests for optional external binary adapters."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from siorf.binary_analysis.adapters.external_tools import (
    adapter_status,
    resolve_tool,
    run_adapter,
    run_objdump,
    run_rizin,
)


class TestExternalToolAdapters(unittest.TestCase):
    def test_status_reports_unavailable_when_tools_missing(self):
        with patch("siorf.binary_analysis.adapters.external_tools.shutil.which", return_value=None), patch(
            "siorf.binary_analysis.adapters.external_tools.os.environ",
            {},
        ), patch.dict("sys.modules", {"yara": None}):          # the yara-python library is a YARA engine too: hide it as well
            status = adapter_status()
        self.assertFalse(status["tools"]["ghidra"]["available"])
        self.assertFalse(status["tools"]["rizin"]["available"])
        self.assertFalse(status["tools"]["objdump"]["available"])
        self.assertFalse(status["available"])

    def test_run_objdump_unavailable_without_path(self):
        with patch("siorf.binary_analysis.adapters.external_tools.shutil.which", return_value=None):
            result = run_objdump("/tmp/does-not-matter.bin")
        self.assertFalse(result["available"])
        self.assertFalse(result["success"])
        self.assertEqual(result["tool"], "objdump")

    def test_run_rizin_unavailable_without_path(self):
        with patch("siorf.binary_analysis.adapters.external_tools.shutil.which", return_value=None):
            result = run_rizin("/tmp/x.bin")
        self.assertFalse(result["available"])
        self.assertIn("not found", result["message"].lower())

    def test_unknown_adapter(self):
        result = run_adapter("not-a-tool", "/tmp/x.bin")
        self.assertFalse(result["available"])
        self.assertIn("Unknown", result["message"])

    def test_resolve_objdump_when_present(self):
        with patch("siorf.binary_analysis.adapters.external_tools.shutil.which", return_value="/usr/bin/objdump"):
            resolved = resolve_tool("objdump")
        self.assertTrue(resolved["available"])
        self.assertEqual(resolved["executable"], "/usr/bin/objdump")


if __name__ == "__main__":
    unittest.main()
