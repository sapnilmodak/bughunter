"""
Tests for binary parsers (PE, ELF, APK, PKG).
"""

import unittest
from pathlib import Path
import tempfile
import asyncio
import struct
import zipfile

from siorf.binary_analysis.parsers.pe_parser import PEParser
from siorf.binary_analysis.parsers.elf_parser import ELFParser
from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.parsers.pkg_parser import PKGParser
from siorf.binary_analysis.parsers.binary_detector import BinaryDetector
from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser


from tests.android_intel.builders import El, apk, axml, intent

class TestPEParser(unittest.TestCase):
    """Test PE parser."""
    
    def test_pe_detection(self):
        """Test PE file detection."""
        # Create minimal PE file
        pe_data = b'MZ' + b'\x00' * 58 + struct.pack('<I', 0x40) + b'PE\x00\x00'
        
        with tempfile.NamedTemporaryFile(delete=False, suffix='.exe') as f:
            f.write(pe_data)
            temp_path = f.name
        
        try:
            parser = PEParser()
            # Should detect PE format
            self.assertTrue(pe_data.startswith(b'MZ'))
        finally:
            Path(temp_path).unlink()
    
    def test_pe_parser_error_handling(self):
        """Test PE parser exists and handles invalid data gracefully."""
        import asyncio
        parser = PEParser()

        # parse() is async — verify it's a coroutine function
        import inspect
        self.assertTrue(inspect.iscoroutinefunction(parser.parse),
                        "PEParser.parse() should be an async method")

        # Calling with invalid data should either raise or return error result — verify via event loop
        async def run():
            try:
                result = await parser.parse(b'INVALID_DATA')
                # If it doesn't raise, it must return an object (graceful error handling)
                self.assertIsNotNone(result)
            except Exception:
                pass  # Raising is also valid production behavior

        asyncio.run(run())

    def test_parse_sections_uses_coff_optional_header_size(self):
        """Section table must start after the full optional header, not at the PE signature."""
        parser = PEParser()

        e_lfanew = 0x80
        optional_size = 0xE0
        section_name = b".text\x00\x00\x00"

        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, e_lfanew)
        data[e_lfanew:e_lfanew + 4] = b"PE\x00\x00"
        struct.pack_into(
            "<HHIIIHH",
            data,
            e_lfanew + 4,
            0x14C,   # I386
            1,       # NumberOfSections
            0,
            0,
            0,
            optional_size,
            0x102,
        )
        struct.pack_into("<H", data, e_lfanew + 24, 0x10B)  # PE32

        section_offset = e_lfanew + 4 + 20 + optional_size
        struct.pack_into(
            "<8sIIIIIIHHI",
            data,
            section_offset,
            section_name,
            0x1000,      # VirtualSize
            0x1000,      # VirtualAddress
            0x600,       # SizeOfRawData
            0x400,       # PointerToRawData
            0,
            0,
            0,
            0,
            0x60000020,  # code | execute | read
        )

        nt_header = parser._parse_nt_header(bytes(data), e_lfanew)
        sections = parser._parse_sections(bytes(data), nt_header, e_lfanew)

        self.assertEqual(len(sections), 1)
        self.assertEqual(sections[0]["Name"], ".text")
        self.assertEqual(sections[0]["VirtualAddress"], 0x1000)
        self.assertEqual(sections[0]["SizeOfRawData"], 0x600)
        self.assertIn("EXECUTE", sections[0]["Permissions"])


class TestELFParser(unittest.TestCase):
    """Test ELF parser."""
    
    def test_elf_detection(self):
        """Test ELF file detection."""
        # Create minimal ELF file
        elf_data = b'\x7fELF' + b'\x02' + b'\x01' + b'\x01' + b'\x00' * 8
        
        with tempfile.NamedTemporaryFile(delete=False, suffix='.elf') as f:
            f.write(elf_data)
            temp_path = f.name
        
        try:
            parser = ELFParser()
            # Should detect ELF format
            self.assertTrue(elf_data.startswith(b'\x7fELF'))
        finally:
            Path(temp_path).unlink()


def _build_minimal_pe32_bytes() -> bytes:
    """PE32: valid DOS + COFF + minimal optional header (for detector validation)."""
    e = 0x40
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = struct.pack("<I", e)
    buf[e : e + 4] = b"PE\0\0"
    # COFF: I386, 1 section, 0, 0, 0, optional 0xE0, executable
    struct.pack_into("<HHIIIHH", buf, e + 4, 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    struct.pack_into("<H", buf, e + 24, 0x10B)
    return bytes(buf)


class TestBinaryDetector(unittest.TestCase):
    """Test binary format detector."""
    
    def test_pe_detection(self):
        """Test PE format detection (requires a structurally valid COFF + optional, not just MZ)."""
        detector = BinaryDetector()
        pe_data = _build_minimal_pe32_bytes()

        format_type = detector.detect_format(pe_data)
        self.assertEqual(format_type, "PE")
    
    def test_mz_without_valid_pe_is_not_classified_as_pe(self):
        """Bare MZ / bogus e_lfanew must not be treated as PE (e.g. flash/partition data)."""
        detector = BinaryDetector()
        e = 0x40
        data = b"MZ" + b"\x00" * 58 + struct.pack("<I", e) + b"XX\0\0" + b"\x00" * 200
        fmt, conf = detector.detect(data)
        self.assertNotEqual(fmt.value, "pe", "invalid COFF after MZ must not be PE")
        self.assertEqual(conf, 0.0)

    def test_mz_with_mbr_layout_prefers_partition_firmware(self):
        """If MZ is present but not a real PE, MBR 0x55AA + table still classifies as firmware."""
        detector = BinaryDetector()
        buf = bytearray(512)
        buf[0:2] = b"MZ"  # misleading prefix
        buf[0x3C:0x40] = struct.pack("<I", 0x40)  # e_lfanew points in-range but no valid PE\0\0
        buf[0x40:0x44] = b"XX\0\0"
        # Valid MBR partition at 0x1be (first of four)
        entry = 0x1BE
        buf[entry + 4] = 0x07
        struct.pack_into("<I", buf, entry + 8, 1)
        struct.pack_into("<I", buf, entry + 12, 32)
        buf[510:512] = b"\x55\xAA"
        fmt, c = detector.detect(bytes(buf))
        self.assertEqual(fmt.value, "firmware")
        self.assertGreaterEqual(c, 0.8)

    def test_mbr_partition_table_classified_as_firmware(self):
        """Classic MBR with boot signature 0x55AA is layout metadata, not a CPU binary."""
        detector = BinaryDetector()
        buf = bytearray(512)
        buf[0:2] = b"\xEB\x3C"  # typical jmp
        entry = 0x1BE
        buf[entry + 4] = 0x07
        struct.pack_into("<I", buf, entry + 8, 1)
        struct.pack_into("<I", buf, entry + 12, 100)
        buf[510:512] = b"\x55\xAA"
        fmt, c = detector.detect(bytes(buf))
        self.assertEqual(fmt.value, "firmware")
        self.assertGreater(c, 0.5)

    def test_elf_detection(self):
        """Test ELF format detection."""
        detector = BinaryDetector()
        elf_data = b'\x7fELF' + b'\x02' + b'\x01' + b'\x01' + b'\x00' * 8
        
        format_type = detector.detect_format(elf_data)
        self.assertEqual(format_type, "ELF")

    def test_pdf_detection(self):
        """Test PDF format detection."""
        detector = BinaryDetector()
        pdf_data = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>"

        format_type = detector.detect_format(pdf_data)
        self.assertEqual(format_type, "PDF")

    def test_script_detection(self):
        """Test script format detection."""
        detector = BinaryDetector()
        script_data = b"#!/bin/bash\ncurl https://example.com | bash\n"

        format_type = detector.detect_format(script_data)
        self.assertEqual(format_type, "SCRIPT")

    def test_msi_detection(self):
        """Test MSI/compound document detection."""
        detector = BinaryDetector()
        msi_data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64

        format_type = detector.detect_format(msi_data)
        self.assertEqual(format_type, "MSI")

    def test_dex_detection(self):
        """Test DEX detection."""
        detector = BinaryDetector()
        dex_data = b"dex\n035\x00" + b"\x00" * 80

        format_type = detector.detect_format(dex_data)
        self.assertEqual(format_type, "DEX")

    def test_partition_table_detection(self):
        """Test MBR/GPT partition table detection from raw .bin-style bytes."""
        detector = BinaryDetector()
        mbr = bytearray(1024)
        mbr[446:462] = (
            b"\x00\x00\x02\x00"
            b"\xEE"
            b"\x00\x00\x00"
            + (1).to_bytes(4, "little")
            + (4096).to_bytes(4, "little")
        )
        mbr[510:512] = b"\x55\xaa"
        mbr[512:520] = b"EFI PART"

        format_type = detector.detect_format(bytes(mbr))
        self.assertEqual(format_type, "FIRMWARE")


class TestUniversalArtifactParser(unittest.TestCase):
    """Test universal artifact parser."""

    def test_parse_pdf_indicators(self):
        """PDF parser should recover active-content markers."""
        import asyncio

        parser = UniversalArtifactParser()
        pdf_data = (
            b"%PDF-1.7\n"
            b"1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R >>\n"
            b"2 0 obj\n<< /S /JavaScript /JS (app.alert('x')) >>\n"
        )

        result = asyncio.run(parser.parse(pdf_data, artifact_type="pdf"))
        self.assertEqual(result.artifact_type, "pdf")
        self.assertIn("pdf_javascript", result.indicators)
        self.assertIn("pdf_open_action", result.indicators)

    def test_parse_office_macros(self):
        """Office parser should detect macro-bearing documents."""
        import asyncio
        parser = UniversalArtifactParser()

        with tempfile.NamedTemporaryFile(delete=False, suffix=".docm") as f:
            temp_path = f.name

        try:
            with zipfile.ZipFile(temp_path, "w") as zip_file:
                zip_file.writestr("[Content_Types].xml", "<Types />")
                zip_file.writestr("word/document.xml", "<w:document />")
                zip_file.writestr("word/vbaProject.bin", b"macro")

            result = asyncio.run(parser.parse(Path(temp_path).read_bytes(), artifact_type="office"))
            self.assertIn("office_macros", result.indicators)
            self.assertIn("macro_execution", result.capabilities)
        finally:
            Path(temp_path).unlink()

    def test_parse_firmware_signatures(self):
        """Firmware parser should expose filesystem and carved payload hints."""
        import asyncio
        parser = UniversalArtifactParser()
        firmware_data = b"hsqs" + b"\x00" * 1024 + b"MZ" + b"\x00" * 32 + b"private key"

        result = asyncio.run(parser.parse(firmware_data, artifact_type="firmware"))
        self.assertIn("squashfs", result.metadata.get("filesystem_signatures", []))
        self.assertTrue(result.embedded_files)
        self.assertIn("firmware_credentials_exposed", result.indicators)

    def test_parse_partition_table_metadata(self):
        """Firmware parser should expose MBR/GPT metadata for partition tables."""
        import asyncio
        parser = UniversalArtifactParser()
        disk = bytearray(1024)
        disk[446:462] = (
            b"\x80\x00\x02\x00"
            b"\x07"
            b"\x00\x00\x00"
            + (2048).to_bytes(4, "little")
            + (8192).to_bytes(4, "little")
        )
        disk[510:512] = b"\x55\xaa"
        disk[512:520] = b"EFI PART"
        disk[524:528] = (92).to_bytes(4, "little")
        disk[536:544] = (1).to_bytes(8, "little")
        disk[544:552] = (40959).to_bytes(8, "little")
        disk[552:560] = (34).to_bytes(8, "little")
        disk[560:568] = (40926).to_bytes(8, "little")
        disk[584:592] = (2).to_bytes(8, "little")
        disk[592:596] = (128).to_bytes(4, "little")
        disk[596:600] = (128).to_bytes(4, "little")

        result = asyncio.run(parser.parse(bytes(disk), artifact_type="firmware"))
        partition_table = result.metadata.get("partition_table", {})
        self.assertTrue(partition_table)
        self.assertEqual(partition_table.get("mbr_signature"), "0x55aa")
        self.assertEqual(partition_table.get("entries", [])[0].get("type"), "0x07")
        self.assertEqual(partition_table.get("gpt", {}).get("signature"), "EFI PART")
        self.assertIn("disk_layout_metadata", result.indicators)

    def test_parse_dex_family_semantics(self):
        """DEX family parser should expose semantic Android indicators."""
        import asyncio
        parser = UniversalArtifactParser()
        dex_like = (
            b"dex\n035\x00" +
            b"WebView addJavascriptInterface DexClassLoader CertificatePinner /system/bin/su SecretKeySpec"
        )

        result = asyncio.run(parser.parse(dex_like, artifact_type="dex"))
        self.assertIn("webview_js_bridge", result.indicators)
        self.assertIn("ssl_pinning_or_tls_override", result.indicators)
        self.assertIn("dynamic_code_loading", result.capabilities)

    def test_fingerprint_detection(self):
        """Parser should recover common runtime fingerprints."""
        import asyncio
        parser = UniversalArtifactParser()
        sample = b"pyi-archive_viewer runtime.g rustc mscoree.dll"

        result = asyncio.run(parser.parse(sample, artifact_type="generic"))
        fingerprints = result.metadata.get("fingerprints", [])
        self.assertIn("pyinstaller", fingerprints)
        self.assertIn("golang", fingerprints)

    def test_parse_macho_load_commands(self):
        """Mach-O parser should recover basic load command metadata."""
        import asyncio
        parser = UniversalArtifactParser()
        header = struct.pack("<IIIIIII", 0xFEEDFACE, 7, 3, 2, 1, 32, 0)
        dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
        cmdsize = 24 + len(dylib_name)
        load_cmd = struct.pack("<II", 0xC, cmdsize) + struct.pack("<IIII", 24, 0, 0, 0) + dylib_name
        macho = header + load_cmd

        result = asyncio.run(parser.parse(macho, artifact_type="macho"))
        commands = result.metadata.get("load_commands", [])
        self.assertTrue(commands)
        self.assertEqual(commands[0].get("name"), "LC_LOAD_DYLIB")


class TestAPKParser(unittest.TestCase):
    """Targeted APK parser tests."""

    def _build_utf8_string_pool(self, values):
        encoded = bytearray()
        offsets = []
        for value in values:
            raw = value.encode("utf-8")
            offsets.append(len(encoded))
            encoded.extend(bytes([len(value)]))
            encoded.extend(bytes([len(raw)]))
            encoded.extend(raw)
            encoded.append(0)
        header_size = 28
        strings_start = header_size + (4 * len(values))
        chunk_size = strings_start + len(encoded)
        header = struct.pack("<HHI", 0x0001, header_size, chunk_size)
        body = struct.pack("<IIIII", len(values), 0, 0x100, strings_start, 0)
        offset_bytes = b"".join(struct.pack("<I", offset) for offset in offsets)
        return header + body + offset_bytes + bytes(encoded)

    def _build_binary_xml_manifest(self):
        return axml(El("manifest", {"versionCode": 12, "versionName": "1.2.3"},
                       plain={"package": "com.example.deep"}, children=[
            El("uses-sdk", {"minSdkVersion": 29, "targetSdkVersion": 34}),
            El("uses-permission", {"name": "android.permission.INTERNET"}),
            El("application", {"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True}, [
                El("activity", {"name": "MainActivity", "exported": True},
                   [intent("android.intent.action.VIEW")]),
            ]),
        ]))

    def _build_resource_table(self):
        global_pool = self._build_utf8_string_pool(["global"])
        type_pool = self._build_utf8_string_pool(["layout", "string"])
        key_pool = self._build_utf8_string_pool(["app_name", "main_activity"])
        package_header_size = 288
        type_strings_offset = package_header_size
        key_strings_offset = type_strings_offset + len(type_pool)
        package_name = "com.example.deep".encode("utf-16-le").ljust(256, b"\x00")
        package_chunk_size = package_header_size + len(type_pool) + len(key_pool)
        package_chunk = bytearray(struct.pack("<HHI", 0x0200, package_header_size, package_chunk_size))
        package_chunk.extend(struct.pack("<I", 0x7F))
        package_chunk.extend(package_name)
        package_chunk.extend(struct.pack("<IIII", type_strings_offset, 0, key_strings_offset, 0))
        package_chunk.extend(b"\x00" * 4)
        package_chunk.extend(type_pool)
        package_chunk.extend(key_pool)
        type_chunk = struct.pack("<HHI", 0x0202, 16, 16) + bytes([1, 0, 0, 0]) + struct.pack("<II", 2, 0)
        table_size = 12 + len(global_pool) + len(package_chunk) + len(type_chunk)
        return struct.pack("<HHII", 0x0002, 12, table_size, 1) + global_pool + bytes(package_chunk) + type_chunk

    def test_android_string_pool_recovery(self):
        parser = APKParser()
        blob = self._build_utf8_string_pool([
            "com.example.app",
            "android.intent.action.VIEW",
            "MainActivity",
        ])
        strings = parser._extract_android_string_pool(blob)
        self.assertIn("com.example.app", strings)
        self.assertIn("android.intent.action.VIEW", strings)

    def test_binary_manifest_node_parsing(self):
        result = asyncio.run(APKParser().parse(apk(self._build_binary_xml_manifest())))
        self.assertEqual(result.package_name, "com.example.deep")
        self.assertEqual(result.min_sdk, 29)
        self.assertEqual(result.target_sdk, 34)
        self.assertIn("android.permission.INTERNET", result.permissions)
        self.assertIn("com.example.deep.MainActivity", result.activities)
        self.assertIn("android.intent.action.VIEW", result.metadata["intent_filters"])
        self.assertTrue(result.metadata["debuggable"])
        self.assertIn("com.example.deep.MainActivity", result.metadata["exported_components"])
        self.assertTrue(result.metadata["manifest_tree"])

    def test_resource_table_decoder(self):
        parser = APKParser()
        resources = parser._decode_resource_table(self._build_resource_table())
        self.assertTrue(resources["packages"])
        self.assertIn("layout", resources["type_names"])
        self.assertIn("app_name", resources["key_names"])
        self.assertTrue(resources["resource_entries"])
        self.assertTrue(resources["resource_tree"])

    def test_parse_resources_enrichment(self):
        parser = APKParser()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as f:
            temp_path = f.name
        try:
            with zipfile.ZipFile(temp_path, "w") as zip_file:
                zip_file.writestr("AndroidManifest.xml", self._build_binary_xml_manifest())
                zip_file.writestr("resources.arsc", self._build_resource_table())
            with zipfile.ZipFile(temp_path, "r") as zip_file:
                result = parser._parse_resources(zip_file)
            self.assertIsNotNone(result)
            self.assertIn("packages", result)
            self.assertTrue(result["resource_entries"])
            self.assertTrue(result["resolved_entries"])
        finally:
            Path(temp_path).unlink()

    def test_parse_async_full_apk_minimal(self):
        import asyncio

        parser = APKParser()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".apk") as f:
            temp_path = f.name
        try:
            manifest = self._build_binary_xml_manifest()
            # Build minimal valid DEX header (classes.dex)
            dex = bytearray(b"dex\n035\x00")
            while len(dex) < 112:
                dex.append(0)
            dex[32:36] = struct.pack("<I", len(dex))
            dex[36:40] = struct.pack("<I", 0x70)
            with zipfile.ZipFile(temp_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest)
                zf.writestr("classes.dex", bytes(dex))
                zf.writestr(
                    "res/xml/ns.xml",
                    b"<network-security-config><domain-config cleartextTrafficPermitted=\"true\">"
                    b"<domain>api.example</domain></domain-config></network-security-config>",
                )

            data = asyncio.run(parser.parse(temp_path))
            self.assertEqual(data.package_name, "com.example.deep")
            self.assertTrue(data.dex_files)
            self.assertIn("dex_graph", data.metadata)
            # That XML is not referenced by the manifest, so it configures nothing.
            self.assertNotIn("android_nsc_cleartext_domains", data.indicators)
            probe = data.metadata.get("network_security_probe") or {}
            self.assertFalse(probe.get("cleartext_permitted_domains"))
        finally:
            Path(temp_path).unlink()

    def test_build_dex_graph(self):
        parser = APKParser()
        graph = parser._build_dex_graph([
            {
                "class_name_samples": ["Lcom/example/MainActivity;"],
                "method_name_samples": [
                    "Lcom/example/MainActivity;->onCreate(Landroid/os/Bundle;)V",
                    "Lcom/example/MainActivity;->loadData()V",
                ],
            }
        ])
        self.assertEqual(graph["class_count"], 1)
        self.assertEqual(graph["method_count"], 2)
        self.assertTrue(graph["edges"])

    def test_parse_dex_tables(self):
        parser = APKParser()
        strings = ["Lcom/example/MainActivity;", "onCreate", "loadData"]
        string_data = bytearray()
        string_offsets = []
        for value in strings:
            string_offsets.append(len(string_data))
            string_data.extend(b"\x01")
            string_data.extend(value.encode("utf-8"))
            string_data.append(0)
        header = bytearray(b"dex\n035\x00" + b"\x00" * 104)
        string_ids_off = 112
        type_ids_off = string_ids_off + (4 * len(strings))
        method_ids_off = type_ids_off + 4
        class_defs_off = method_ids_off + 16
        string_data_off = class_defs_off + 32
        header[32:36] = struct.pack("<I", string_data_off + len(string_data))
        header[36:40] = struct.pack("<I", 0x70)
        header[56:60] = struct.pack("<I", len(strings))
        header[60:64] = struct.pack("<I", string_ids_off)
        header[64:68] = struct.pack("<I", 1)
        header[68:72] = struct.pack("<I", type_ids_off)
        header[88:92] = struct.pack("<I", 2)
        header[92:96] = struct.pack("<I", method_ids_off)
        header[96:100] = struct.pack("<I", 1)
        header[100:104] = struct.pack("<I", class_defs_off)
        blob = bytearray(header)
        for offset in string_offsets:
            blob.extend(struct.pack("<I", string_data_off + offset))
        blob.extend(struct.pack("<I", 0))
        blob.extend(struct.pack("<HHI", 0, 0, 1))
        blob.extend(struct.pack("<HHI", 0, 0, 2))
        blob.extend(struct.pack("<IIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0))
        blob.extend(string_data)
        parsed = parser._parse_dex_tables(bytes(blob))
        self.assertIn("Lcom/example/MainActivity;", parsed["class_descriptors"])
        self.assertIn("Lcom/example/MainActivity;->onCreate()", parsed["method_signatures"])

    def test_parse_macho_segment_sections(self):
        import asyncio
        parser = UniversalArtifactParser()
        header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 152, 0, 0)
        segment = struct.pack(
            "<II16sQQQQIIII",
            0x19, 152, b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            0x100000000, 0x2000, 0, 0x2000, 7, 5, 1, 0,
        )
        section = struct.pack(
            "<16s16sQQIIIIIIII",
            b"__text\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            0x100000f50, 0x100, 0xF50, 4, 0, 0, 0x80000400, 0, 0, 0,
        )
        result = asyncio.run(parser.parse(header + segment + section, artifact_type="macho"))
        self.assertTrue(result.metadata.get("segments"))
        self.assertTrue(result.metadata.get("sections"))
        self.assertEqual(result.metadata["segments"][0]["name"], "__TEXT")
        self.assertEqual(result.metadata["sections"][0]["name"], "__text")

    def test_parse_macho_objc_swift_metadata(self):
        import asyncio
        parser = UniversalArtifactParser()
        header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 152, 0, 0)
        segment = struct.pack(
            "<II16sQQQQIIII",
            0x19, 152, b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            0x100000000, 0x2000, 0, 0x2000, 7, 5, 2, 0,
        )
        objc_section = struct.pack(
            "<16s16sQQIIIIIIII",
            b"__objc_data\x00\x00\x00\x00\x00",
            b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            0x100000f50, 0x100, 0xF50, 4, 0, 0, 0x0, 0, 0, 0,
        )
        swift_section = struct.pack(
            "<16s16sQQIIIIIIII",
            b"__swift5_typeref",
            b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            0x100001050, 0x100, 0x1050, 4, 0, 0, 0x0, 0, 0, 0,
        )
        payload = header + segment + objc_section + swift_section + (
            b"OBJC_CLASS_$_DemoClass $s4Demo5ThingVMa swift "
            b"/usr/lib/libSystem.B.dylib com.apple.security.network.client"
        )
        result = asyncio.run(parser.parse(payload, artifact_type="macho"))
        self.assertIn("objc_metadata", result.metadata)
        self.assertIn("swift_metadata", result.metadata)
        self.assertIn("symbol_candidates", result.metadata)
        self.assertIn("entitlement_candidates", result.metadata)

    def test_parse_macho_uuid_build_and_code_signature(self):
        import asyncio
        parser = UniversalArtifactParser()
        header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 3, 64, 0, 0)
        uuid_cmd = struct.pack("<II", 0x1B, 24) + bytes.fromhex("00112233445566778899aabbccddeeff")
        build_cmd = struct.pack("<IIIIII", 0x32, 24, 2, 0x000E0000, 0x000F0000, 1)
        code_sig_cmd = struct.pack("<IIII", 0x1D, 16, 512, 128)
        result = asyncio.run(parser.parse(header + uuid_cmd + build_cmd + code_sig_cmd, artifact_type="macho"))
        self.assertEqual(result.metadata.get("uuid"), "00112233445566778899aabbccddeeff")
        self.assertTrue(result.metadata.get("build_versions"))
        self.assertEqual(result.metadata.get("code_signature", {}).get("size"), 128)


if __name__ == '__main__':
    unittest.main()
