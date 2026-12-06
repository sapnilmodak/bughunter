"""target_context validation for scans."""

import unittest

from siorf.utils.target_context import (
    normalize_target_context,
    validate_target_context_block,
)


class TestTargetContext(unittest.TestCase):
    def test_valid_ip_and_mac(self) -> None:
        ok, errs = validate_target_context_block(
            {"host_ip": "10.0.0.1", "host_mac": "aa:bb:cc:dd:ee:ff"}
        )
        self.assertTrue(ok)
        self.assertEqual(errs, [])

    def test_invalid_ip(self) -> None:
        ok, errs = validate_target_context_block({"host_ip": "999.1.1.1"})
        self.assertFalse(ok)
        self.assertTrue(any("valid" in e.lower() for e in errs))

    def test_unknown_field(self) -> None:
        ok, errs = validate_target_context_block({"host_ip": "10.0.0.1", "foo": "x"})
        self.assertFalse(ok)

    def test_normalize(self) -> None:
        n = normalize_target_context(
            {"host_ip": " 10.0.0.1 ", "host_mac": "AABBCCDDEEFF", "label": " lab "}
        )
        self.assertEqual(n["host_ip"], "10.0.0.1")
        self.assertEqual(n["host_mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(n["label"], "lab")


if __name__ == "__main__":
    unittest.main()
