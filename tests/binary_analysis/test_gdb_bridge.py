"""Unit tests for gdb/lldb debugger bridge."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from siorf.binary_analysis.debug.gdb_bridge import bridge_status, inspect_binary, probe_debugger


class TestGdbBridge(unittest.TestCase):
    def test_unavailable_when_no_debugger(self):
        with patch("siorf.binary_analysis.debug.gdb_bridge.shutil.which", return_value=None):
            status = bridge_status()
        self.assertFalse(status["available"])
        self.assertFalse(status["success"])
        self.assertIn("unavailable", status["message"].lower())

    def test_probe_does_not_fake_success(self):
        with patch("siorf.binary_analysis.debug.gdb_bridge.shutil.which", return_value=None):
            result = probe_debugger()
        self.assertFalse(result["available"])
        self.assertFalse(result.get("success", True))

    def test_inspect_unavailable_without_debugger(self):
        with patch("siorf.binary_analysis.debug.gdb_bridge.shutil.which", return_value=None):
            result = inspect_binary("/tmp/binary")
        self.assertFalse(result["available"])
        self.assertEqual(result["binary"], "/tmp/binary")

    def test_available_prefers_gdb(self):
        def fake_which(name):
            return "/usr/bin/gdb" if name == "gdb" else None

        with patch("siorf.binary_analysis.debug.gdb_bridge.shutil.which", side_effect=fake_which):
            status = bridge_status()
        self.assertTrue(status["available"])
        self.assertEqual(status["debugger"], "gdb")


if __name__ == "__main__":
    unittest.main()
