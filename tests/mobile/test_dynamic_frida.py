"""Unit tests for optional Frida mobile dynamic module."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from siorf.mobile.dynamic_frida import ENV_FLAG, attach, dynamic_status, list_devices


class TestDynamicFrida(unittest.TestCase):
    def test_disabled_by_default(self):
        with patch.dict("os.environ", {ENV_FLAG: ""}, clear=False), patch(
            "siorf.mobile.dynamic_frida._import_frida", return_value=None
        ):
            status = dynamic_status()
        self.assertFalse(status["available"])
        self.assertFalse(status["enabled"])
        self.assertIn(ENV_FLAG, status["message"])

    def test_enabled_but_frida_missing(self):
        with patch.dict("os.environ", {ENV_FLAG: "true"}, clear=False), patch(
            "siorf.mobile.dynamic_frida._import_frida", return_value=None
        ):
            status = dynamic_status()
        self.assertFalse(status["available"])
        self.assertTrue(status["enabled"])
        self.assertFalse(status["frida_installed"])

    def test_list_devices_unavailable_when_gated_off(self):
        with patch.dict("os.environ", {ENV_FLAG: "false"}, clear=False):
            result = list_devices()
        self.assertFalse(result["available"])
        self.assertEqual(result["devices"], [])

    def test_attach_unavailable_when_gated_off(self):
        with patch.dict("os.environ", {ENV_FLAG: "0"}, clear=False):
            result = attach("com.example.app")
        self.assertFalse(result["available"])
        self.assertFalse(result["attached"])
        self.assertFalse(result["success"])


if __name__ == "__main__":
    unittest.main()
