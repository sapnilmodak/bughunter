"""
End-to-end APK analysis with a real embedded ELF .so (no mocks).

Builds a structurally valid APK zip (manifest + DEX) and a minimal x86-64 shared
object, then runs the production BinaryAnalysisEngine static path.
"""

from __future__ import annotations

import asyncio
import struct
import tempfile
import zipfile
from pathlib import Path

import pytest

from siorf.binary_analysis.engine import BinaryAnalysisEngine

from tests.binary_analysis import test_parsers as _apk_parser_tests

from tests.binary_analysis.elf64_minimal_so import build_elf64_x86_64_minimal_so


def _minimal_classes_dex() -> bytes:
    dex = bytearray(b"dex\n035\x00")
    while len(dex) < 112:
        dex.append(0)
    dex[32:36] = struct.pack("<I", len(dex))
    dex[36:40] = struct.pack("<I", 0x70)
    return bytes(dex)


def _build_production_like_apk_with_native(so_bytes: bytes, so_zip_path: str) -> str:
    helper = _apk_parser_tests.TestAPKParser()
    manifest = helper._build_binary_xml_manifest()
    dex = _minimal_classes_dex()
    fd, path = tempfile.mkstemp(suffix=".apk")
    import os

    os.close(fd)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)
        zf.writestr(so_zip_path, so_bytes)
    return path


def _build_apk_two_native_libs(so_a: bytes, path_a: str, so_b: bytes, path_b: str) -> str:
    helper = _apk_parser_tests.TestAPKParser()
    manifest = helper._build_binary_xml_manifest()
    dex = _minimal_classes_dex()
    fd, path = tempfile.mkstemp(suffix=".apk")
    import os

    os.close(fd)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)
        zf.writestr(path_a, so_a)
        zf.writestr(path_b, so_b)
    return path


@pytest.fixture
def engine_config() -> dict:
    return {
        "binary_analysis": {
            "enabled": True,
            "static_analysis": {"enabled": True},
            "dynamic_analysis": {"enabled": False},
            "fuzzing": {"enabled": False},
            "exploit_development": {"enabled": False},
        }
    }


def test_analyze_apk_disassembles_embedded_x86_64_so(engine_config: dict) -> None:
    so_inner_path = "lib/x86_64/libintegration.so"
    elf_blob = build_elf64_x86_64_minimal_so()
    apk_path = _build_production_like_apk_with_native(elf_blob, so_inner_path)
    try:
        engine = BinaryAnalysisEngine(config=engine_config)
        result = asyncio.run(
            engine.analyze_binary(
                apk_path,
                analysis_type="static",
                profile="deep",
                original_filename="integration.apk",
            )
        )
        assert result.get("format") == "apk"
        binfo = result.get("binary_info") or {}
        assert binfo.get("native_disassembly_source") == so_inner_path
        assert binfo.get("native_disassembly_abi") == "x86_64"
        assert binfo.get("disassembly_cpu") == "x64"

        static_ = result.get("static_analysis") or {}
        assert static_.get("analysis_mode") == "full"
        instructions = static_.get("instructions") or []
        assert len(instructions) >= 1
        mnems = {
            str(i.get("mnemonic") or "").lower()
            for i in instructions
            if isinstance(i, dict)
        }
        assert "nop" in mnems or "ret" in mnems

        flow = result.get("analysis_flow") or {}
        assert flow.get("native_static_analysis") == "full"
        assert flow.get("dynamic_eligible") is False
    finally:
        Path(apk_path).unlink(missing_ok=True)


def test_analyze_apk_multi_so_primary_plus_secondary_merge(engine_config: dict) -> None:
    """Two real x86_64 .so files: full disassembly on primary; secondary summary; merged strings."""
    elf_blob = build_elf64_x86_64_minimal_so()
    path_primary = "lib/x86_64/aaa_integration.so"
    path_secondary = "lib/x86_64/zzz_integration.so"
    apk_path = _build_apk_two_native_libs(elf_blob, path_primary, elf_blob, path_secondary)
    try:
        engine = BinaryAnalysisEngine(config=engine_config)
        result = asyncio.run(
            engine.analyze_binary(
                apk_path,
                analysis_type="static",
                profile="deep",
                original_filename="multi_native.apk",
            )
        )
        binfo = result.get("binary_info") or {}
        assert binfo.get("native_disassembly_source") == path_primary
        summaries = binfo.get("native_secondary_library_summaries") or []
        assert len(summaries) == 1
        assert summaries[0].get("library_zip_path") == path_secondary
        assert summaries[0].get("role") == "secondary"
        assert int(binfo.get("native_secondary_library_count") or 0) == 1
        assert (result.get("analysis_flow") or {}).get("apk_native_secondary_count") == 1
        inv = binfo.get("native_embedded_library_inventory") or []
        assert len(inv) == 2

        static_ = result.get("static_analysis") or {}
        strs = static_.get("strings") or []
        multi_lib = [
            s
            for s in strs
            if isinstance(s, dict) and len(s.get("apk_native_libraries") or []) > 1
        ]
        assert multi_lib, "expected merged string provenance across both .so files"
    finally:
        Path(apk_path).unlink(missing_ok=True)


def test_analyze_apk_without_so_stays_metadata_only(engine_config: dict) -> None:
    helper = _apk_parser_tests.TestAPKParser()
    manifest = helper._build_binary_xml_manifest()
    dex = _minimal_classes_dex()
    fd, apk_path = tempfile.mkstemp(suffix=".apk")
    import os

    os.close(fd)
    try:
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest)
            zf.writestr("classes.dex", dex)

        engine = BinaryAnalysisEngine(config=engine_config)
        result = asyncio.run(
            engine.analyze_binary(
                apk_path,
                analysis_type="static",
                profile="deep",
                original_filename="java_only.apk",
            )
        )
        static_ = result.get("static_analysis") or {}
        assert static_.get("analysis_mode") == "metadata_only"
        assert not (static_.get("instructions") or [])
    finally:
        Path(apk_path).unlink(missing_ok=True)
