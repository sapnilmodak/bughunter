"""
Production-oriented binary analysis pipeline primitives.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import io
from pathlib import Path
from typing import Any, Dict, List, Optional
import zipfile

from siorf.android_intel.safezip import read_bounded

from .parsers.binary_detector import BinaryDetector, BinaryFormat
from .parsers.universal_parser import UniversalArtifactParser


@dataclass
class AnalysisProfile:
    """Execution profile controlling depth and optional analyzers."""
    name: str
    recursive_unpack: bool = True
    max_recursion_depth: int = 2
    enable_dynamic: bool = True
    enable_static: bool = True
    enable_posture: bool = True
    enable_correlation: bool = True
    enable_ioc: bool = True
    enable_taint: bool = False
    max_embedded_children: int = 25
    focus_tags: List[str] = field(default_factory=list)


class AnalysisProfiles:
    """Well-known production profiles."""

    DEFAULTS: Dict[str, AnalysisProfile] = {
        "quick": AnalysisProfile(
            name="quick",
            recursive_unpack=True,
            max_recursion_depth=1,
            enable_dynamic=False,
            enable_taint=False,
            max_embedded_children=10,
        ),
        "deep": AnalysisProfile(
            name="deep",
            recursive_unpack=True,
            max_recursion_depth=3,
            enable_dynamic=True,
            enable_taint=True,
            max_embedded_children=40,
        ),
        "malware": AnalysisProfile(
            name="malware",
            recursive_unpack=True,
            max_recursion_depth=4,
            enable_dynamic=True,
            enable_taint=True,
            max_embedded_children=50,
            focus_tags=["ioc", "packer", "persistence", "process_execution"],
        ),
        "mobile": AnalysisProfile(
            name="mobile",
            recursive_unpack=True,
            max_recursion_depth=3,
            enable_dynamic=False,
            enable_taint=True,
            max_embedded_children=30,
            focus_tags=["permissions", "webview", "ats", "exported_components"],
        ),
        "firmware": AnalysisProfile(
            name="firmware",
            recursive_unpack=True,
            max_recursion_depth=5,
            enable_dynamic=False,
            enable_taint=False,
            max_embedded_children=60,
            focus_tags=["filesystem", "config", "credentials", "services"],
        ),
        "exploitability": AnalysisProfile(
            name="exploitability",
            recursive_unpack=True,
            max_recursion_depth=2,
            enable_dynamic=True,
            enable_taint=True,
            max_embedded_children=20,
            focus_tags=["mitigations", "memory_safety", "rop", "dangerous_calls"],
        ),
    }

    @classmethod
    def get(cls, name: Optional[str]) -> AnalysisProfile:
        if not name:
            return cls.DEFAULTS["deep"]
        return cls.DEFAULTS.get(str(name).lower(), cls.DEFAULTS["deep"])


class RecursiveUnpacker:
    """Recursively classify and summarize embedded artifacts."""

    ARCHIVE_EXTENSIONS = {
        ".zip", ".jar", ".war", ".ear", ".ipa", ".apk", ".docx", ".xlsx", ".pptx",
        ".bin", ".img", ".iso", ".msi", ".dex", ".oat", ".vdex", ".wasm",
    }

    # Guard against decompression-bomb nested entries during recursive unpack.
    MAX_NESTED_ENTRY_SIZE = 64 * 1024 * 1024  # 64MB

    def __init__(self, detector: Optional[BinaryDetector] = None) -> None:
        self.detector = detector or BinaryDetector()
        self.universal_parser = UniversalArtifactParser()

    async def unpack(
        self,
        binary_path: str,
        root_info: Dict[str, Any],
        profile: AnalysisProfile,
    ) -> List[Dict[str, Any]]:
        """Walk embedded files exposed by the root parser."""
        children: List[Dict[str, Any]] = []
        if not profile.recursive_unpack:
            return children

        embedded_files = root_info.get("embedded_files", []) or []
        for embedded in embedded_files[: profile.max_embedded_children]:
            child_name = str(embedded.get("name") or "")
            child_format = self._guess_format_from_name(child_name)
            child_summary = {
                "name": child_name,
                "format": child_format.value if isinstance(child_format, BinaryFormat) else str(child_format),
                "size": embedded.get("size", 0),
                "extension": embedded.get("extension"),
                "depth": 1,
                "kind": "embedded_artifact",
            }
            if child_format in {BinaryFormat.UNKNOWN, BinaryFormat.ARCHIVE, BinaryFormat.OFFICE, BinaryFormat.JAR, BinaryFormat.IPA}:
                child_summary["analysis_hint"] = "container_or_bundle"
            elif child_format in {BinaryFormat.PDF, BinaryFormat.SCRIPT, BinaryFormat.WASM, BinaryFormat.MACHO}:
                child_summary["analysis_hint"] = "direct_artifact"
            children.append(child_summary)

        if not children:
            path = Path(binary_path)
            guessed = self._guess_format_from_name(path.name)
            if guessed in {BinaryFormat.ARCHIVE, BinaryFormat.OFFICE, BinaryFormat.JAR, BinaryFormat.IPA}:
                parsed = await self.universal_parser.parse(path.read_bytes(), artifact_type=guessed.value)
                children.extend([
                    {
                        "name": item.get("name"),
                        "format": self._guess_format_from_name(str(item.get("name"))).value,
                        "size": item.get("size", 0),
                        "extension": item.get("extension"),
                        "depth": 1,
                        "kind": "embedded_artifact",
                    }
                    for item in parsed.embedded_files[: profile.max_embedded_children]
                ])

                nested_children = await self._unpack_nested_zip_bytes(
                    path.read_bytes(),
                    depth=1,
                    max_depth=profile.max_recursion_depth,
                    limit=profile.max_embedded_children,
                )
                children.extend(nested_children)

        return children

    async def _unpack_nested_zip_bytes(
        self,
        data: bytes,
        depth: int,
        max_depth: int,
        limit: int,
        parent_name: str = "",
    ) -> List[Dict[str, Any]]:
        if depth >= max_depth:
            return []

        summaries: List[Dict[str, Any]] = []
        if not zipfile.is_zipfile(io.BytesIO(data)):
            return summaries

        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            for name in archive.namelist()[:limit]:
                extension = Path(name).suffix.lower()
                if extension not in self.ARCHIVE_EXTENSIONS:
                    continue
                try:
                    entry_info = archive.getinfo(name)
                    if entry_info.file_size > self.MAX_NESTED_ENTRY_SIZE:
                        continue
                    child_bytes = read_bounded(archive, entry_info, self.MAX_NESTED_ENTRY_SIZE)
                except Exception:
                    continue
                child_format = self._guess_format_from_name(name)
                summary = {
                    "name": f"{parent_name}{name}" if parent_name else name,
                    "format": child_format.value,
                    "size": len(child_bytes),
                    "extension": extension,
                    "depth": depth + 1,
                    "kind": "nested_archive",
                    "analysis_hint": "container_or_bundle",
                }
                summaries.append(summary)
                if len(summaries) >= limit:
                    break
                summaries.extend(await self._unpack_nested_zip_bytes(
                    child_bytes,
                    depth=depth + 1,
                    max_depth=max_depth,
                    limit=max(1, limit - len(summaries)),
                    parent_name=f"{name}::",
                ))
                if len(summaries) >= limit:
                    break
        return summaries[:limit]

    def _guess_format_from_name(self, name: str) -> BinaryFormat:
        suffix = Path(name).suffix.lower()
        mapping = {
            ".apk": BinaryFormat.APK,
            ".jar": BinaryFormat.JAR,
            ".war": BinaryFormat.JAR,
            ".ear": BinaryFormat.JAR,
            ".ipa": BinaryFormat.IPA,
            ".pdf": BinaryFormat.PDF,
            ".docx": BinaryFormat.OFFICE,
            ".xlsx": BinaryFormat.OFFICE,
            ".pptx": BinaryFormat.OFFICE,
            ".ps1": BinaryFormat.SCRIPT,
            ".sh": BinaryFormat.SCRIPT,
            ".py": BinaryFormat.SCRIPT,
            ".js": BinaryFormat.SCRIPT,
            ".wasm": BinaryFormat.WASM,
            ".dex": BinaryFormat.ARCHIVE,
            ".oat": BinaryFormat.ARCHIVE,
            ".vdex": BinaryFormat.ARCHIVE,
            ".iso": BinaryFormat.ARCHIVE,
            ".img": BinaryFormat.ARCHIVE,
            ".bin": BinaryFormat.ARCHIVE,
            ".squashfs": BinaryFormat.FIRMWARE,
            ".ubifs": BinaryFormat.FIRMWARE,
            ".ubi": BinaryFormat.FIRMWARE,
            ".cramfs": BinaryFormat.FIRMWARE,
            ".zip": BinaryFormat.ARCHIVE,
            ".msi": BinaryFormat.ARCHIVE,
            ".dylib": BinaryFormat.MACHO,
            ".app": BinaryFormat.MACHO,
        }
        return mapping.get(suffix, BinaryFormat.UNKNOWN)
