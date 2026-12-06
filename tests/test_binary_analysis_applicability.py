import unittest

from siorf.api.routers.binary_analysis import (
    _build_analysis_applicability,
    _build_fallback_memory_map,
    _build_not_applicable_message,
)


class TestBinaryAnalysisApplicability(unittest.TestCase):
    def test_partition_table_is_not_marked_executable(self):
        results = {
            "format": "firmware",
            "architecture": "generic",
            "binary_info": {
                "artifact_type": "firmware",
                "architecture": "generic",
                "indicators": ["disk_layout_metadata"],
                "metadata": {
                    "partition_table": {
                        "scheme": "gpt",
                        "gpt": {"signature": "EFI PART"},
                    }
                },
            },
        }

        applicability = _build_analysis_applicability(results)

        self.assertEqual(applicability["artifact_label"], "partition_table")
        self.assertFalse(applicability["supports_executable_analysis"])
        self.assertFalse(applicability["supports_disassembly"])
        self.assertIn("Partition table metadata", applicability["summary"])

    def test_pe_binary_supports_disassembly(self):
        results = {
            "format": "pe",
            "architecture": "x64",
            "binary_info": {
                "artifact_type": "pe",
                "architecture": "x64",
                "metadata": {},
            },
        }

        applicability = _build_analysis_applicability(results)

        self.assertTrue(applicability["supports_executable_analysis"])
        self.assertTrue(applicability["supports_disassembly"])

    def test_container_format_with_jni_so_path_uses_apk_style_applicability(self):
        """XAPK/ZIP uploads may store top-level format as archive while JNI metadata is present."""
        results = {
            "format": "archive",
            "binary_info": {
                "format": "archive",
                "native_disassembly_source": "lib/arm64-v8a/libfoo.so",
                "native_disassembly_architecture": "arm64",
                "native_libraries": [{"name": "lib/arm64-v8a/libfoo.so", "architecture": "arm64-v8a", "size": 1}],
            },
            "static_analysis": {
                "instructions": [
                    {"address": 4096, "mnemonic": "NOP", "bytes": "90", "length": 1, "operands": []},
                ],
            },
        }
        applicability = _build_analysis_applicability(results)
        self.assertTrue(applicability["supports_disassembly"])
        self.assertIn("APK includes JNI", applicability["summary"])
        self.assertIn("lib/arm64-v8a/libfoo.so", applicability["summary"])

    def test_unknown_format_summary_is_not_false_executable_promise(self):
        results = {
            "format": "unknown",
            "architecture": "generic",
            "binary_info": {"format": "unknown", "architecture": "generic", "metadata": {}},
        }
        applicability = _build_analysis_applicability(results)
        self.assertFalse(applicability["supports_disassembly"])
        self.assertNotIn("Executable binary analysis is available", applicability["summary"])

    def test_not_applicable_message_is_blunt(self):
        applicability = {
            "artifact_label": "partition_table",
            "summary": "Layout parsing is available, but executable views do not apply.",
        }

        message = _build_not_applicable_message(applicability, "Fuzzing")

        self.assertIn("Fuzzing is not applicable", message)
        self.assertIn("partition-table artifact", message)

    def test_memory_map_does_not_invent_runtime_regions_without_dynamic_output(self):
        results = {
            "binary_info": {
                "base_address": 0x400000,
                "sections": [
                    {
                        "Name": ".text",
                        "VirtualAddress": 0x1000,
                        "SizeOfRawData": 0x200,
                        "PointerToRawData": 0x400,
                        "Permissions": ["READ", "EXECUTE"],
                    }
                ],
            },
            "dynamic_analysis": {},
        }

        memory_map = _build_fallback_memory_map(results)

        self.assertEqual(len(memory_map), 1)
        self.assertEqual(memory_map[0]["type"], "section")
        self.assertEqual(memory_map[0]["file_offset"], 0x400)

    def test_memory_map_includes_runtime_regions_when_dynamic_output_exists(self):
        results = {
            "binary_info": {"sections": []},
            "dynamic_analysis": {
                "trace": [{"address": 0x401000}],
            },
        }

        memory_map = _build_fallback_memory_map(results)
        region_types = {region["type"] for region in memory_map}

        self.assertIn("emulated_code", region_types)
        self.assertIn("stack", region_types)


if __name__ == "__main__":
    unittest.main()
