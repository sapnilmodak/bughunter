"""Tests for binary format detection and filename hints."""

import unittest

from siorf.binary_analysis.parsers.binary_detector import BinaryDetector, BinaryFormat


class TestBinaryDetector(unittest.TestCase):
    def setUp(self):
        self.detector = BinaryDetector()

    def test_bytes_plus_hint_names_classifies_img_as_firmware(self):
        """Opaque bytes with only a filename hint should still route by extension."""
        blob = b"\x00" * 64
        fmt, conf = self.detector.detect(blob, hint_name="layout.img")
        self.assertEqual(fmt, BinaryFormat.FIRMWARE)
        self.assertGreater(conf, 0.0)

    def test_partition_table_bytes_detects_as_firmware(self):
        """Classic MBR signature and valid partition entry yield FIRMWARE."""
        data = bytearray(512)
        # One non-empty partition: type 0x83, start LBA 2048, size 4096 sectors
        data[446:450] = bytes([0x80, 0x01, 0x01, 0x00])
        data[450:462] = bytes([0x83, 0xFE, 0xFF, 0xFF, 0x00, 0x08, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00])
        data[510:512] = b"\x55\xaa"
        fmt, conf = self.detector.detect(bytes(data))
        self.assertEqual(fmt, BinaryFormat.FIRMWARE)
        self.assertGreaterEqual(conf, 0.85)


if __name__ == "__main__":
    unittest.main()
