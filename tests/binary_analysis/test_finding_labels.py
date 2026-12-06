"""Tests for finding_labels helpers."""

import unittest

from siorf.binary_analysis.finding_labels import (
    emulation_crash_class,
    infer_vulnerability_verification,
)


class TestEmulationCrashClass(unittest.TestCase):
    def test_internal_error(self):
        self.assertEqual(emulation_crash_class("INTERNAL_ERROR"), "emulator_failure")

    def test_target(self):
        self.assertEqual(emulation_crash_class("SEGFAULT_READ"), "emulated_target")


class TestInferVerification(unittest.TestCase):
    def test_static_default(self):
        self.assertEqual(
            infer_vulnerability_verification({"type": "buffer_overflow", "address": 1}),
            "static_pattern_match",
        )

    def test_explicit(self):
        self.assertEqual(
            infer_vulnerability_verification({"verification": "custom"}),
            "custom",
        )

    def test_emulation_engine_error_type(self):
        self.assertEqual(
            infer_vulnerability_verification({"type": "emulation_engine_error"}),
            "emulator_infrastructure",
        )


if __name__ == "__main__":
    unittest.main()
