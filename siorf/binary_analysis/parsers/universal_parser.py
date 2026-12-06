"""
Universal artifact parser for documents, archives, scripts, and app bundles.
"""

from __future__ import annotations

import hashlib
import io
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from siorf.android_intel.safezip import MAX_PARSER_TOTAL_BYTES, read_capped
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.models import UniversalArtifactData
from siorf.utils.logger import Logger


class UniversalArtifactParser:
    """Parse non-PE/ELF/APK artifacts into a common metadata model."""

    URL_RE = re.compile(rb"https?://[^\s\"'<>]+", re.IGNORECASE)
    SECRET_RE = re.compile(
        rb"(api[_-]?key|secret|token|password|passwd|authorization)[\"'\s:=]+([A-Za-z0-9_\-\/+=:.]{6,})",
        re.IGNORECASE,
    )
    PRINTABLE_RE = re.compile(rb"[ -~]{6,}")
    SCRIPT_EXTENSIONS = {
        ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".js",
        ".vbs", ".rb", ".pl", ".php",
    }
    SOURCE_EXTENSIONS = {
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".go", ".java", ".kt",
        ".kts", ".swift", ".rs", ".cs", ".ts",
    }
    ARCHIVE_EXTENSIONS = {
        ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz",
    }
    RAR4_MAGIC = b"Rar!\x1a\x07\x00"
    RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
    SEVEN_Z_MAGIC = b"7z\xbc\xaf\x27\x1c"

    MACHO_MAGICS = {
        0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE,
        0xCAFEBABE, 0xBEBAFECA, 0xCAFED00D, 0xD00DFECA,
    }

    CPU_TYPE_MAP = {
        7: "x86",
        0x01000007: "x64",
        12: "arm",
        0x0100000C: "arm64",
    }
    OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    MACHO_LOAD_COMMANDS = {
        0x1: "LC_SEGMENT",
        0x2: "LC_SYMTAB",
        0x19: "LC_SEGMENT_64",
        0xc: "LC_LOAD_DYLIB",
        0xd: "LC_ID_DYLIB",
        0x1b: "LC_UUID",
        0x1d: "LC_CODE_SIGNATURE",
        0x24: "LC_VERSION_MIN_MACOSX",
        0x25: "LC_VERSION_MIN_IPHONEOS",
        0x2C: "LC_ENCRYPTION_INFO",
        0x2D: "LC_DYLD_INFO",
        0x32: "LC_BUILD_VERSION",
        0x80000028: "LC_MAIN",
    }

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    async def parse(
        self,
        file_path: Union[str, Path, bytes],
        artifact_type: Optional[str] = None,
    ) -> UniversalArtifactData:
        """Parse an artifact into universal metadata."""
        data, name = self._load_input(file_path)
        artifact = (artifact_type or self._infer_type(name, data)).lower()

        base = UniversalArtifactData(
            artifact_type=artifact,
            metadata={
                "filename": name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            },
        )

        if artifact in {"archive", "office", "jar", "ipa"}:
            return self._parse_archive(base, data, artifact, name)
        if artifact == "pdf":
            return self._parse_pdf(base, data)
        if artifact == "script":
            return self._parse_script(base, data, name)
        if artifact == "macho":
            return self._parse_macho(base, data)
        if artifact == "wasm":
            return self._parse_wasm(base, data)
        if artifact == "msi":
            return self._parse_msi(base, data)
        if artifact == "iso":
            return self._parse_iso(base, data)
        if artifact == "firmware":
            return self._parse_firmware(base, data)
        if artifact in {"dex", "oat", "vdex"}:
            return self._parse_dex_family(base, data, artifact)

        base.extracted_strings = self._extract_strings(data)
        base.urls = self._extract_urls(data)
        base.secrets = self._extract_secrets(data)
        self._apply_fingerprints(base, data)
        self._apply_rule_packs(base, data)
        return base

    def _load_input(self, file_path: Union[str, Path, bytes]) -> tuple[bytes, str]:
        if isinstance(file_path, bytes):
            return file_path, "artifact.bin"

        path = Path(file_path)
        if not path.exists():
            raise BinaryParseError(f"File not found: {file_path}")
        return path.read_bytes(), path.name

    def _infer_type(self, name: str, data: bytes) -> str:
        suffix = Path(name).suffix.lower()
        if data.startswith(b"%PDF-"):
            return "pdf"
        if data.startswith(b"\x00asm"):
            return "wasm"
        if len(data) >= 4 and struct.unpack(">I", data[:4])[0] in self.MACHO_MAGICS:
            return "macho"
        if data.startswith(self.OLE_MAGIC):
            return "msi"
        if len(data) >= 0x8006 and data[0x8001:0x8006] == b"CD001":
            return "iso"
        if data.startswith((b"dex\n", b"oat\n", b"vdex")):
            return data[:4].decode("ascii", errors="ignore").strip("\n").lower()
        if b"hsqs" in data[:262144] or b"UBI#" in data[:262144] or b"Compressed ROMFS" in data[:262144]:
            return "firmware"
        if suffix in self.ARCHIVE_EXTENSIONS:
            return "archive"
        if suffix in self.SCRIPT_EXTENSIONS or suffix in self.SOURCE_EXTENSIONS or data.startswith((b"#!", b"@echo", b"function ")):
            return "script"
        if data.startswith(self.RAR5_MAGIC) or data.startswith(self.RAR4_MAGIC) or data.startswith(self.SEVEN_Z_MAGIC):
            return "archive"
        if len(data) >= 262 and data[257:262] == b"ustar":
            return "archive"
        if len(data) >= 2 and data[:2] in {b"\x1f\x8b", b"BZ", b"\xfd7"}:
            return "archive"
        if zipfile.is_zipfile(io.BytesIO(data)):
            return "archive"
        return "generic"

    def _parse_archive(
        self,
        artifact: UniversalArtifactData,
        data: bytes,
        artifact_type: str,
        name: str,
    ) -> UniversalArtifactData:
        if zipfile.is_zipfile(io.BytesIO(data)):
            return self._parse_zip_based(artifact, data, artifact_type)
        return self._parse_non_zip_archive(artifact, data, name)

    def _parse_zip_based(
        self,
        artifact: UniversalArtifactData,
        data: bytes,
        artifact_type: str,
    ) -> UniversalArtifactData:
        try:
            zip_file = zipfile.ZipFile(io.BytesIO(data), "r")
        except zipfile.BadZipFile as exc:
            raise BinaryParseError(f"Invalid ZIP-based artifact: {exc}") from exc

        with zip_file:
            names = zip_file.namelist()
            artifact.embedded_files = [self._build_embedded_file(zip_file, name) for name in names[:250]]
            artifact.metadata["entry_count"] = len(names)
            artifact.metadata["top_level_entries"] = names[:50]

            if artifact_type == "office":
                self._enrich_office(zip_file, artifact)
            elif artifact_type == "jar":
                self._enrich_jar(zip_file, artifact)
            elif artifact_type == "ipa":
                self._enrich_ipa(zip_file, artifact)
            else:
                self._enrich_archive(zip_file, artifact)

            traversal_hits = [n for n in names if "../" in n or "..\\" in n]
            if traversal_hits:
                artifact.indicators.append("path_traversal_entries")
                artifact.metadata["path_traversal_entries"] = traversal_hits[:20]

            artifact.urls = self._extract_urls(data)
            artifact.secrets = self._extract_secrets(data)
            self._apply_fingerprints(artifact, data)
            self._apply_rule_packs(artifact, data)

        return artifact

    def _parse_non_zip_archive(
        self,
        artifact: UniversalArtifactData,
        data: bytes,
        name: str,
    ) -> UniversalArtifactData:
        suffix = Path(name).suffix.lower()
        archive_kind = "archive"
        if data.startswith(self.RAR5_MAGIC) or data.startswith(self.RAR4_MAGIC) or suffix == ".rar":
            archive_kind = "rar"
        elif data.startswith(self.SEVEN_Z_MAGIC) or suffix == ".7z":
            archive_kind = "7z"
        elif (len(data) >= 262 and data[257:262] == b"ustar") or suffix in {".tar", ".tgz", ".tbz", ".tbz2", ".txz"}:
            archive_kind = "tar_family"
        elif (len(data) >= 2 and data[:2] == b"\x1f\x8b") or suffix in {".gz", ".tgz"}:
            archive_kind = "gzip_family"
        elif (len(data) >= 2 and data[:2] == b"BZ") or suffix in {".bz2", ".tbz", ".tbz2"}:
            archive_kind = "bzip2_family"
        elif (len(data) >= 2 and data[:2] == b"\xfd7") or suffix in {".xz", ".txz"}:
            archive_kind = "xz_family"

        artifact.metadata["archive_type"] = archive_kind
        artifact.metadata["archive_parser"] = "metadata_only"
        artifact.indicators.append("non_zip_archive_container")
        artifact.capabilities.append("packed_container")
        artifact.extracted_strings = self._extract_strings(data)[:160]
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        artifact.metadata["entry_hints"] = [
            item for item in artifact.extracted_strings
            if any(token in item for token in ["/", "\\", ".dll", ".so", ".exe", ".py", ".go", ".class", ".jar", ".conf"])
        ][:40]
        if any(token in " ".join(artifact.extracted_strings).lower() for token in ["password", "secret", "private key", "authorization"]):
            artifact.indicators.append("archive_sensitive_material")
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _build_embedded_file(self, zip_file: zipfile.ZipFile, name: str) -> Dict[str, Any]:
        info = zip_file.getinfo(name)
        return {
            "name": name,
            "size": info.file_size,
            "compressed_size": info.compress_size,
            "extension": Path(name).suffix.lower(),
        }

    def _enrich_office(self, zip_file: zipfile.ZipFile, artifact: UniversalArtifactData) -> None:
        names = set(zip_file.namelist())
        has_macros = any(name.lower().endswith("vbaproject.bin") for name in names)
        if has_macros:
            artifact.indicators.append("office_macros")
            artifact.capabilities.append("macro_execution")

        core_props = self._safe_zip_read(zip_file, "docProps/core.xml")
        if core_props:
            core_text = core_props.decode("utf-8", errors="ignore")
            artifact.metadata["core_properties"] = {
                "creator": self._find_xml_text(core_text, "creator"),
                "lastModifiedBy": self._find_xml_text(core_text, "lastModifiedBy"),
                "title": self._find_xml_text(core_text, "title"),
            }

        custom_xml_count = sum(1 for name in names if name.startswith("customXml/"))
        if custom_xml_count:
            artifact.metadata["custom_xml_parts"] = custom_xml_count
            artifact.indicators.append("custom_xml_payloads")

    def _enrich_jar(self, zip_file: zipfile.ZipFile, artifact: UniversalArtifactData) -> None:
        names = zip_file.namelist()
        manifest = self._safe_zip_read(zip_file, "META-INF/MANIFEST.MF")
        if manifest:
            manifest_text = manifest.decode("utf-8", errors="ignore")
            artifact.metadata["manifest"] = self._parse_manifest_pairs(manifest_text)

        class_count = sum(1 for name in names if name.endswith(".class"))
        artifact.metadata["class_count"] = class_count
        if class_count:
            artifact.capabilities.append("java_bytecode")

        if any(name.upper().startswith("WEB-INF/") for name in names):
            artifact.capabilities.append("java_web_app")
        if any(name.endswith(".jsp") for name in names):
            artifact.indicators.append("server_side_templates")

    def _enrich_ipa(self, zip_file: zipfile.ZipFile, artifact: UniversalArtifactData) -> None:
        names = zip_file.namelist()
        plist_name = next((name for name in names if name.endswith(".app/Info.plist")), None)
        if plist_name:
            plist_bytes = self._safe_zip_read(zip_file, plist_name)
            if plist_bytes:
                try:
                    plist = plistlib.loads(plist_bytes)
                except Exception:
                    plist = {}
                artifact.metadata["bundle"] = {
                    "identifier": plist.get("CFBundleIdentifier"),
                    "version": plist.get("CFBundleShortVersionString"),
                    "display_name": plist.get("CFBundleDisplayName"),
                }
                url_schemes = []
                for item in plist.get("CFBundleURLTypes", []) or []:
                    url_schemes.extend(item.get("CFBundleURLSchemes", []) or [])
                if url_schemes:
                    artifact.metadata["url_schemes"] = url_schemes
                    artifact.capabilities.append("custom_url_scheme")

                ats = plist.get("NSAppTransportSecurity")
                if isinstance(ats, dict):
                    artifact.metadata["ats"] = ats
                    if ats.get("NSAllowsArbitraryLoads"):
                        artifact.indicators.append("ats_allows_arbitrary_loads")

        frameworks = [name for name in names if ".framework/" in name]
        if frameworks:
            artifact.metadata["framework_count"] = len(frameworks)
            artifact.capabilities.append("embedded_frameworks")

        entitlements = [name for name in names if "entitlements" in name.lower()]
        if entitlements:
            artifact.indicators.append("embedded_entitlements")
            artifact.metadata["entitlement_files"] = entitlements[:20]
            parsed_entitlements: List[Dict[str, Any]] = []
            for name in entitlements[:5]:
                raw = self._safe_zip_read(zip_file, name)
                if not raw:
                    continue
                try:
                    parsed_entitlements.append(plistlib.loads(raw))
                except Exception:
                    continue
            if parsed_entitlements:
                artifact.metadata["entitlements"] = parsed_entitlements

        provisioning = [name for name in names if name.endswith(".mobileprovision")]
        if provisioning:
            artifact.metadata["provisioning_files"] = provisioning[:10]
            artifact.indicators.append("embedded_provisioning")
            raw = self._safe_zip_read(zip_file, provisioning[0])
            if raw:
                raw_text = raw.decode("latin-1", errors="ignore")
                team_match = re.search(r"<key>TeamIdentifier</key>\s*<array>\s*<string>(.*?)</string>", raw_text, re.DOTALL)
                if team_match:
                    artifact.metadata["team_identifier"] = team_match.group(1).strip()

        if any("swift" in name.lower() or "libswift" in name.lower() for name in names):
            artifact.indicators.append("swift_runtime")
            artifact.capabilities.append("swift_runtime")

    def _enrich_archive(self, zip_file: zipfile.ZipFile, artifact: UniversalArtifactData) -> None:
        names = zip_file.namelist()
        executables = [
            name for name in names
            if Path(name).suffix.lower() in {".exe", ".dll", ".so", ".dylib", ".apk", ".jar", ".ps1", ".sh", ".py"}
        ]
        if executables:
            artifact.indicators.append("executable_payloads")
            artifact.metadata["executable_entries"] = executables[:30]
        if any(name.endswith(".js") for name in names):
            artifact.capabilities.append("script_content")
        if any(name.lower().endswith((".dex", ".oat", ".vdex")) for name in names):
            artifact.indicators.append("android_runtime_payloads")

    def _parse_pdf(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        text = data.decode("latin-1", errors="ignore")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        artifact.metadata["page_estimate"] = text.count("/Type /Page")

        pdf_markers = {
            "pdf_javascript": ["/JavaScript", "/JS"],
            "pdf_open_action": ["/OpenAction"],
            "pdf_launch_action": ["/Launch"],
            "pdf_embedded_file": ["/EmbeddedFile"],
            "pdf_acroform": ["/AcroForm"],
        }
        for indicator, needles in pdf_markers.items():
            if any(needle in text for needle in needles):
                artifact.indicators.append(indicator)

        if artifact.indicators:
            artifact.capabilities.append("active_document")

        artifact.extracted_strings = self._extract_strings(data)[:100]
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_script(self, artifact: UniversalArtifactData, data: bytes, name: str) -> UniversalArtifactData:
        text = data.decode("utf-8", errors="ignore")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        artifact.extracted_strings = self._extract_strings(data)[:120]
        artifact.metadata["script_name"] = name
        suffix = Path(name).suffix.lower()
        artifact.metadata["language_hint"] = self._infer_source_language(name, text)
        if suffix in self.SOURCE_EXTENSIONS:
            artifact.capabilities.append("source_code_review")
            artifact.indicators.append("source_file_input")

        first_line = text.splitlines()[0] if text.splitlines() else ""
        if first_line.startswith("#!"):
            artifact.metadata["shebang"] = first_line

        capability_rules = {
            "network_access": ["requests.", "urllib", "curl ", "wget ", "Invoke-WebRequest", "Net.WebClient"],
            "process_execution": ["subprocess", "os.system", "Runtime.getRuntime()", "Start-Process", "cmd.exe", "powershell -"],
            "dynamic_eval": ["eval(", "exec(", "Invoke-Expression", "iex ", "Function("],
            "persistence": ["schtasks", "cron", "RunOnce", "Startup", "LaunchAgents"],
            "encoding_obfuscation": ["base64", "FromBase64String", "b64decode", "charCodeAt", "xor"],
        }
        for capability, needles in capability_rules.items():
            if any(needle.lower() in text.lower() for needle in needles):
                artifact.capabilities.append(capability)

        if "invoke-expression" in text.lower() or "iex " in text.lower():
            artifact.indicators.append("powershell_eval")
        if "chmod +x" in text.lower():
            artifact.indicators.append("self_modifying_permissions")
        if re.search(r"rm\s+-rf\s+/", text):
            artifact.indicators.append("destructive_command")

        source_rules = {
            "native_memory_ops": ["memcpy", "memmove", "strcpy", "strncpy", "sprintf", "gets("],
            "unsafe_deserialization": ["pickle.loads", "yaml.load(", "ObjectInputStream", "BinaryFormatter"],
            "command_execution": ["system(", "popen(", "exec.Command(", "Runtime.getRuntime().exec", "Process.Start("],
            "dynamic_loading": ["dlopen(", "LoadLibrary", "Assembly.Load", "plugin.Open("],
            "crypto_usage": ["AES", "RSA", "sha1", "md5", "Cipher.getInstance", "crypto/"],
        }
        lower_text = text.lower()
        for capability, needles in source_rules.items():
            if any(needle.lower() in lower_text for needle in needles):
                artifact.capabilities.append(capability)

        if any(token in lower_text for token in ["#include <", "#include \"", "malloc(", "free(", "reinterpret_cast", "std::vector"]):
            artifact.metadata["source_family"] = "c_cpp"
        elif any(token in lower_text for token in ["package main", "func main()", "import \"", "go:build"]):
            artifact.metadata["source_family"] = "go"
        elif any(token in lower_text for token in ["public class", "package ", "import java.", "@override"]):
            artifact.metadata["source_family"] = "java"
        elif any(token in lower_text for token in ["def ", "import ", "from ", "__name__ == '__main__'"]):
            artifact.metadata["source_family"] = "python"

        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_macho(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        if len(data) < 4:
            raise BinaryParseError("Mach-O file too small")

        magic = struct.unpack(">I", data[:4])[0]
        artifact.metadata["magic"] = hex(magic)

        if magic in {0xCAFEBABE, 0xBEBAFECA, 0xCAFED00D, 0xD00DFECA} and len(data) >= 8:
            artifact.metadata["fat_binary"] = True
            artifact.capabilities.append("multi_arch_binary")
            nfat_arch = struct.unpack(">I", data[4:8])[0]
            artifact.metadata["fat_arch_count"] = nfat_arch
            artifact.architecture = "multi"
            return artifact

        little_endian = magic in {0xCEFAEDFE, 0xCFFAEDFE}
        is_64bit = magic in {0xFEEDFACF, 0xCFFAEDFE}
        byte_order = "<" if little_endian else ">"

        header_len = 32 if is_64bit else 28
        if len(data) < header_len:
            raise BinaryParseError("Mach-O header truncated")

        header_fmt = byte_order + ("IIIIIIII" if is_64bit else "IIIIIII")
        header = struct.unpack(header_fmt, data[:header_len])
        cputype = header[1]
        filetype = header[3]
        ncmds = header[4]
        artifact.architecture = self.CPU_TYPE_MAP.get(cputype, "generic")
        artifact.metadata.update({
            "cputype": cputype,
            "filetype": filetype,
            "ncmds": ncmds,
            "is_64bit": is_64bit,
        })
        load_commands, segments, sections = self._parse_macho_load_commands(data, header_len, ncmds, byte_order, is_64bit)
        artifact.metadata["load_commands"] = load_commands
        artifact.metadata["segments"] = segments
        artifact.metadata["sections"] = sections
        uuid_commands = [command.get("uuid") for command in load_commands if command.get("uuid")]
        build_versions = [command.get("build_version") for command in load_commands if command.get("build_version")]
        min_versions = [command.get("min_version") for command in load_commands if command.get("min_version")]
        code_signatures = [command.get("code_signature") for command in load_commands if command.get("code_signature")]
        if uuid_commands:
            artifact.metadata["uuid"] = uuid_commands[0]
        if build_versions:
            artifact.metadata["build_versions"] = build_versions
        if min_versions:
            artifact.metadata["min_versions"] = min_versions
        if code_signatures:
            artifact.metadata["code_signature"] = code_signatures[0]
        if any(command.get("symtab") for command in load_commands):
            imported_symbols, exported_symbols = self._parse_macho_symbol_tables(data, load_commands, is_64bit, byte_order)
            if imported_symbols:
                artifact.metadata["imports"] = imported_symbols
            if exported_symbols:
                artifact.metadata["exports"] = exported_symbols
        artifact.capabilities.append("native_executable")
        artifact.extracted_strings = self._extract_strings(data)[:100]
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        metadata_hints = " ".join(artifact.extracted_strings).lower()
        if "__objc" in metadata_hints or "objc_" in metadata_hints:
            artifact.indicators.append("objective_c_metadata")
            artifact.capabilities.append("objc_runtime")
        if "swift" in metadata_hints:
            artifact.indicators.append("swift_metadata")
            artifact.capabilities.append("swift_runtime")
        if "entitlements" in metadata_hints:
            artifact.indicators.append("macho_entitlements_reference")
        objc_metadata = self._extract_macho_language_metadata(artifact.extracted_strings, sections, "__objc", "objc_")
        swift_metadata = self._extract_macho_language_metadata(artifact.extracted_strings, sections, "__swift", "swift")
        dylibs = [command.get("dylib") for command in load_commands if command.get("dylib")]
        entitlement_candidates = self._extract_macho_entitlement_candidates(artifact.extracted_strings)
        symbol_candidates = self._extract_macho_symbol_candidates(artifact.extracted_strings)
        if dylibs:
            artifact.metadata["dylibs"] = dylibs[:40]
        if symbol_candidates:
            artifact.metadata["symbol_candidates"] = symbol_candidates
        if entitlement_candidates:
            artifact.metadata["entitlement_candidates"] = entitlement_candidates
        if objc_metadata:
            artifact.metadata["objc_metadata"] = objc_metadata
        if swift_metadata:
            artifact.metadata["swift_metadata"] = swift_metadata
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_macho_load_commands(
        self,
        data: bytes,
        offset: int,
        ncmds: int,
        byte_order: str,
        is_64bit: bool,
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        commands: List[Dict[str, Any]] = []
        segments: List[Dict[str, Any]] = []
        sections: List[Dict[str, Any]] = []
        cursor = offset
        for _ in range(min(ncmds, 64)):
            if cursor + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from(byte_order + "II", data, cursor)
            if cmdsize < 8 or cursor + cmdsize > len(data):
                break
            entry: Dict[str, Any] = {
                "cmd": hex(cmd),
                "name": self.MACHO_LOAD_COMMANDS.get(cmd, "UNKNOWN"),
                "size": cmdsize,
            }
            try:
                if cmd in {0x1, 0x19}:  # segments
                    segname = data[cursor + 8:cursor + 24].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                    entry["segment"] = segname
                    segment_info, segment_sections = self._parse_macho_segment_command(
                        data=data,
                        cursor=cursor,
                        cmdsize=cmdsize,
                        byte_order=byte_order,
                        is_64bit=(cmd == 0x19 if cmd in {0x1, 0x19} else is_64bit),
                    )
                    if segment_info:
                        segments.append(segment_info)
                        sections.extend(segment_sections)
                elif cmd in {0xc, 0xd}:  # dylib
                    name_offset = struct.unpack_from(byte_order + "I", data, cursor + 8)[0]
                    name_pos = cursor + name_offset
                    if name_pos < cursor + cmdsize:
                        entry["dylib"] = data[name_pos:cursor + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                elif cmd == 0x1b and cursor + 24 <= len(data):  # uuid
                    raw = data[cursor + 8:cursor + 24]
                    entry["uuid"] = raw.hex()
                elif cmd == 0x2 and cursor + 24 <= len(data):
                    symoff, nsyms, stroff, strsize = struct.unpack_from(byte_order + "IIII", data, cursor + 8)
                    entry["symtab"] = {
                        "symoff": symoff,
                        "nsyms": nsyms,
                        "stroff": stroff,
                        "strsize": strsize,
                    }
                elif cmd in {0x24, 0x25} and cursor + 16 <= len(data):
                    version, sdk = struct.unpack_from(byte_order + "II", data, cursor + 8)
                    entry["min_version"] = {
                        "platform": self.MACHO_LOAD_COMMANDS.get(cmd, "VERSION_MIN"),
                        "version": version,
                        "sdk": sdk,
                    }
                elif cmd == 0x32 and cursor + 24 <= len(data):
                    platform, minos, sdk, ntools = struct.unpack_from(byte_order + "IIII", data, cursor + 8)
                    entry["build_version"] = {
                        "platform": platform,
                        "minos": minos,
                        "sdk": sdk,
                        "ntools": ntools,
                    }
                elif cmd == 0x2C and cursor + 20 <= len(data):
                    cryptoff, cryptsize, cryptid = struct.unpack_from(byte_order + "III", data, cursor + 8)
                    entry["encryption"] = {"offset": cryptoff, "size": cryptsize, "id": cryptid}
                elif cmd == 0x1d and cursor + 16 <= len(data):
                    dataoff, datasize = struct.unpack_from(byte_order + "II", data, cursor + 8)
                    entry["code_signature"] = {"offset": dataoff, "size": datasize}
            except Exception:
                pass
            commands.append(entry)
            cursor += cmdsize
        return commands, segments[:64], sections[:256]

    def _parse_macho_symbol_tables(
        self,
        data: bytes,
        load_commands: List[Dict[str, Any]],
        is_64bit: bool,
        byte_order: str,
    ) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        imported: List[Dict[str, Any]] = []
        exported: List[Dict[str, Any]] = []
        entry_size = 16 if is_64bit else 12
        for command in load_commands:
            symtab = command.get("symtab")
            if not isinstance(symtab, dict):
                continue
            symoff = int(symtab.get("symoff", 0) or 0)
            nsyms = int(symtab.get("nsyms", 0) or 0)
            stroff = int(symtab.get("stroff", 0) or 0)
            strsize = int(symtab.get("strsize", 0) or 0)
            if symoff <= 0 or stroff <= 0 or stroff + strsize > len(data):
                continue
            for index in range(min(nsyms, 256)):
                symbol_off = symoff + (index * entry_size)
                if symbol_off + entry_size > len(data):
                    break
                if is_64bit:
                    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(byte_order + "IBBHQ", data, symbol_off)
                else:
                    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(byte_order + "IBBhI", data, symbol_off)
                name = self._read_macho_string(data, stroff + n_strx, stroff + strsize)
                if not name:
                    continue
                symbol = {
                    "name": name,
                    "type": n_type,
                    "section": n_sect,
                    "description": n_desc,
                    "value": int(n_value),
                }
                if (n_type & 0x0E) == 0x00 and (n_type & 0x01):
                    imported.append(symbol)
                elif (n_type & 0x0E) in {0x0E, 0x0C}:
                    exported.append(symbol)
        return imported[:80], exported[:80]

    def _read_macho_string(self, data: bytes, offset: int, upper_bound: int) -> Optional[str]:
        if offset < 0 or offset >= len(data) or offset >= upper_bound:
            return None
        end = data.find(b"\x00", offset, upper_bound)
        if end == -1:
            end = min(upper_bound, len(data))
        return data[offset:end].decode("utf-8", errors="ignore") or None

    def _parse_macho_segment_command(
        self,
        data: bytes,
        cursor: int,
        cmdsize: int,
        byte_order: str,
        is_64bit: bool,
    ) -> tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
        if is_64bit:
            if cursor + 72 > len(data):
                return None, []
            unpacked = struct.unpack_from(byte_order + "II16sQQQQIIII", data, cursor)
            _, _, segname_raw, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = unpacked
            section_base = cursor + 72
            section_size = 80
        else:
            if cursor + 56 > len(data):
                return None, []
            unpacked = struct.unpack_from(byte_order + "II16sIIIIIIII", data, cursor)
            _, _, segname_raw, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = unpacked
            section_base = cursor + 56
            section_size = 68

        segname = segname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
        segment = {
            "name": segname,
            "vmaddr": vmaddr,
            "vmsize": vmsize,
            "fileoff": fileoff,
            "filesize": filesize,
            "maxprot": maxprot,
            "initprot": initprot,
            "section_count": nsects,
            "flags": flags,
        }

        sections: List[Dict[str, Any]] = []
        max_sections = min(nsects, (cmdsize - (72 if is_64bit else 56)) // section_size)
        for index in range(max_sections):
            sec_off = section_base + (index * section_size)
            if sec_off + section_size > len(data):
                break
            if is_64bit:
                values = struct.unpack_from(byte_order + "16s16sQQIIIIIIII", data, sec_off)
                sectname_raw, segname_raw, addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2, reserved3 = values
            else:
                values = struct.unpack_from(byte_order + "16s16sIIIIIIIII", data, sec_off)
                sectname_raw, segname_raw, addr, size, offset, align, reloff, nreloc, flags, reserved1, reserved2 = values
                reserved3 = None
            sections.append({
                "name": sectname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore"),
                "segment": segname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore"),
                "addr": addr,
                "size": size,
                "offset": offset,
                "align": align,
                "reloff": reloff,
                "nreloc": nreloc,
                "flags": flags,
                "reserved1": reserved1,
                "reserved2": reserved2,
                "reserved3": reserved3,
            })
        return segment, sections

    def _extract_macho_language_metadata(
        self,
        extracted_strings: List[str],
        sections: List[Dict[str, Any]],
        section_token: str,
        string_token: str,
    ) -> Dict[str, Any]:
        section_hits = [section for section in sections if section_token.lower() in str(section.get("name", "")).lower()]
        symbol_samples = [
            item for item in extracted_strings
            if string_token.lower() in item.lower() or section_token.lower() in item.lower()
        ][:20]
        class_like = [
            item for item in extracted_strings
            if any(marker in item for marker in [".", "_Tt", "$s", "OBJC_CLASS_$_", "OBJC_METACLASS_$_"])
        ][:20]
        if not section_hits and not symbol_samples and not class_like:
            return {}
        return {
            "section_hits": [
                {
                    "name": section.get("name"),
                    "segment": section.get("segment"),
                    "size": section.get("size"),
                }
                for section in section_hits[:20]
            ],
            "symbol_samples": symbol_samples,
            "class_name_candidates": class_like,
        }

    def _extract_macho_entitlement_candidates(self, extracted_strings: List[str]) -> List[str]:
        candidates: List[str] = []
        for item in extracted_strings:
            for token in [
                "com.apple.security.",
                "application-identifier",
                "keychain-access-groups",
                "aps-environment",
            ]:
                if token in item:
                    start = item.find(token)
                    candidates.append(item[start:].split()[0])
        return list(dict.fromkeys(candidates))[:30]

    def _extract_macho_symbol_candidates(self, extracted_strings: List[str]) -> List[str]:
        candidates = [
            item for item in extracted_strings
            if item.startswith("_OBJC_CLASS_$_")
            or item.startswith("_OBJC_METACLASS_$_")
            or item.startswith("$s")
            or item.startswith("__swift")
            or item.startswith("_swift_")
        ]
        return list(dict.fromkeys(candidates))[:40]

    def _parse_wasm(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        artifact.architecture = "wasm"
        if len(data) >= 8:
            artifact.metadata["version"] = struct.unpack("<I", data[4:8])[0]
        artifact.capabilities.append("sandboxed_bytecode")
        artifact.extracted_strings = self._extract_strings(data)[:120]
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        if any(item in " ".join(artifact.extracted_strings).lower() for item in ["emscripten", "wasi", "socket", "fetch"]):
            artifact.indicators.append("runtime_capabilities_exposed")
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_msi(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        artifact.metadata["compound_file"] = data.startswith(self.OLE_MAGIC)
        artifact.extracted_strings = self._extract_strings(data)[:150]
        joined = " ".join(artifact.extracted_strings).lower()
        artifact.capabilities.extend(self._extract_capabilities_from_text(joined))
        if "customaction" in joined:
            artifact.indicators.append("msi_custom_actions")
        if "powershell" in joined or "cmd.exe" in joined:
            artifact.indicators.append("installer_exec_actions")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_iso(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        artifact.metadata["iso_primary_volume"] = data[0x8001:0x8006] == b"CD001" if len(data) >= 0x8006 else False
        artifact.extracted_strings = self._extract_strings(data)[:200]
        path_like = [item for item in artifact.extracted_strings if "/" in item or "\\" in item]
        artifact.embedded_files = [
            {"name": item, "size": 0, "compressed_size": 0, "extension": Path(item).suffix.lower()}
            for item in path_like[:80]
        ]
        if any(item.lower().endswith((".exe", ".dll", ".msi")) for item in path_like):
            artifact.indicators.append("windows_installer_media")
        if any(item.lower().endswith((".sh", ".conf", ".service")) for item in path_like):
            artifact.indicators.append("unix_runtime_media")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _parse_firmware(self, artifact: UniversalArtifactData, data: bytes) -> UniversalArtifactData:
        artifact.extracted_strings = self._extract_strings(data)[:200]
        signatures = []
        if b"hsqs" in data[:262144]:
            signatures.append("squashfs")
        if b"Compressed ROMFS" in data[:262144]:
            signatures.append("cramfs")
        if b"UBI#" in data[:262144]:
            signatures.append("ubifs")
        partition_info = self._extract_partition_table_metadata(data)
        if partition_info:
            signatures.append("partition_table")
            artifact.metadata["partition_table"] = partition_info
            artifact.indicators.append("disk_layout_metadata")
        artifact.metadata["filesystem_signatures"] = signatures
        if signatures:
            artifact.capabilities.append("embedded_filesystem")
        artifact.embedded_files = self._carve_child_signatures(data)[:120]
        interesting = " ".join(artifact.extracted_strings).lower()
        if any(token in interesting for token in ["dropbear", "busybox", "/etc/passwd", "shadow", "uhttpd", "lighttpd"]):
            artifact.indicators.append("embedded_linux_rootfs")
        if any(token in interesting for token in ["private key", "authorized_keys", "bearer ", "password="]):
            artifact.indicators.append("firmware_credentials_exposed")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    def _extract_partition_table_metadata(self, data: bytes) -> Optional[Dict[str, Any]]:
        """Extract lightweight MBR/GPT metadata from raw disk-layout blobs."""
        metadata: Dict[str, Any] = {}

        if len(data) >= 512 and data[510:512] == b"\x55\xaa":
            entries = []
            protective_gpt = False
            for index in range(4):
                offset = 446 + (index * 16)
                entry = data[offset:offset + 16]
                if len(entry) < 16:
                    continue
                partition_type = entry[4]
                start_lba = int.from_bytes(entry[8:12], "little")
                sectors = int.from_bytes(entry[12:16], "little")
                if partition_type == 0 and start_lba == 0 and sectors == 0:
                    continue
                if partition_type == 0xEE:
                    protective_gpt = True
                entries.append({
                    "index": index + 1,
                    "bootable": entry[0] == 0x80,
                    "type": f"0x{partition_type:02x}",
                    "start_lba": start_lba,
                    "sector_count": sectors,
                })

            if entries:
                metadata["scheme"] = "mbr"
                metadata["mbr_signature"] = "0x55aa"
                metadata["entries"] = entries
                if protective_gpt:
                    metadata["protective_gpt"] = True

        if len(data) >= 604 and data[512:520] == b"EFI PART":
            revision = data[520:524].hex()
            header_size = int.from_bytes(data[524:528], "little")
            current_lba = int.from_bytes(data[536:544], "little")
            backup_lba = int.from_bytes(data[544:552], "little")
            first_usable_lba = int.from_bytes(data[552:560], "little")
            last_usable_lba = int.from_bytes(data[560:568], "little")
            partition_entries_lba = int.from_bytes(data[584:592], "little")
            partition_entry_count = int.from_bytes(data[592:596], "little")
            partition_entry_size = int.from_bytes(data[596:600], "little")

            metadata["scheme"] = "gpt" if metadata else "gpt"
            metadata["gpt"] = {
                "signature": "EFI PART",
                "revision": revision,
                "header_size": header_size,
                "current_lba": current_lba,
                "backup_lba": backup_lba,
                "first_usable_lba": first_usable_lba,
                "last_usable_lba": last_usable_lba,
                "partition_entries_lba": partition_entries_lba,
                "partition_entry_count": partition_entry_count,
                "partition_entry_size": partition_entry_size,
            }

        return metadata or None

    def _parse_dex_family(self, artifact: UniversalArtifactData, data: bytes, artifact_type: str) -> UniversalArtifactData:
        artifact.architecture = "android"
        artifact.metadata["container_type"] = artifact_type
        artifact.extracted_strings = self._extract_strings(data)[:220]
        class_names = [item for item in artifact.extracted_strings if "/" in item and item.endswith(";")]
        method_hints = [item for item in artifact.extracted_strings if "(" in item and ")" in item]
        artifact.metadata["class_count_estimate"] = len(class_names)
        artifact.metadata["method_hint_count"] = len(method_hints)
        joined = " ".join(artifact.extracted_strings).lower()
        artifact.capabilities.extend(self._extract_capabilities_from_text(joined))
        if "webview" in joined and "addjavascriptinterface" in joined:
            artifact.indicators.append("webview_js_bridge")
        if any(token in joined for token in ["su", "/system/bin/su", "magisk", "busybox"]):
            artifact.indicators.append("root_detection_logic")
        if any(token in joined for token in ["certificatepinner", "x509trustmanager", "trustallcerts", "hostnameverifier"]):
            artifact.indicators.append("ssl_pinning_or_tls_override")
        if any(token in joined for token in ["cipher", "secretkeyspec", "aes/", "desede", "md5", "sha1"]):
            artifact.capabilities.append("crypto")
        artifact.urls = self._extract_urls(data)
        artifact.secrets = self._extract_secrets(data)
        self._apply_fingerprints(artifact, data)
        self._apply_rule_packs(artifact, data)
        return artifact

    # Guard against decompression-bomb zip entries: cap any single entry's
    # uncompressed size we're willing to materialize in memory.
    MAX_ZIP_ENTRY_SIZE = 64 * 1024 * 1024  # 64MB
    MAX_ZIP_TOTAL_BYTES = MAX_PARSER_TOTAL_BYTES  # cumulative, repeated reads included

    def _safe_zip_read(self, zip_file: zipfile.ZipFile, name: str) -> Optional[bytes]:
        """The entry's bytes, or None if it is absent, unreadable or over a
        limit. Bounds actual inflation, not just the declared size."""
        try:
            return read_capped(zip_file, name, self.MAX_ZIP_ENTRY_SIZE, self.MAX_ZIP_TOTAL_BYTES)
        except KeyError:
            return None
        except Exception as exc:  # noqa: BLE001
            self.logger.warning(f"Skipping zip entry {name!r}: {exc}")
            return None

    def _extract_capabilities_from_text(self, text: str) -> List[str]:
        capability_rules = {
            "network_access": ["http://", "https://", "socket", "urlsession", "okhttp", "retrofit", "webclient"],
            "crypto": ["aes", "rsa", "hmac", "cipher", "secretkeyspec", "crypt"],
            "process_execution": ["createprocess", "winexec", "execve", "popen", "shell", "runtime.getruntime"],
            "persistence": ["runonce", "launchagents", "schtasks", "startup", "cron"],
            "webview": ["webview", "addjavascriptinterface", "loadurl(\"javascript:"],
            "camera_access": ["camera", "avcapturedevice"],
            "microphone_access": ["record_audio", "microphone", "audiorecord"],
            "location_access": ["locationmanager", "access_fine_location", "cllocationmanager"],
            "dynamic_code_loading": ["dexclassloader", "loadlibrary", "dlopen", "rundll32"],
        }
        return [name for name, needles in capability_rules.items() if any(needle in text for needle in needles)]

    def _infer_source_language(self, name: str, text: str) -> str:
        suffix = Path(name).suffix.lower()
        by_suffix = {
            ".py": "python",
            ".go": "go",
            ".c": "c",
            ".cc": "cpp",
            ".cpp": "cpp",
            ".cxx": "cpp",
            ".h": "c_header",
            ".hh": "cpp_header",
            ".hpp": "cpp_header",
            ".java": "java",
            ".kt": "kotlin",
            ".kts": "kotlin_script",
            ".swift": "swift",
            ".rs": "rust",
            ".cs": "csharp",
            ".ts": "typescript",
            ".js": "javascript",
            ".ps1": "powershell",
            ".sh": "shell",
        }
        if suffix in by_suffix:
            return by_suffix[suffix]
        lowered = text.lower()
        if "package main" in lowered and "func main" in lowered:
            return "go"
        if "#include" in lowered:
            return "c_cpp"
        if "import java." in lowered or "public class" in lowered:
            return "java"
        if lowered.startswith("#!") and "python" in lowered[:100]:
            return "python"
        return "generic"

    def _apply_fingerprints(self, artifact: UniversalArtifactData, data: bytes) -> None:
        joined = " ".join(artifact.extracted_strings).lower()
        fingerprints = []
        if any(token in joined for token in ["mscoree.dll", "clr.dll", "system.runtime", "mscorlib"]):
            fingerprints.append("dotnet_clr")
        if any(token in joined for token in ["pyi-archive_viewer", "pyinstaller", "pyz-00.pyz", "python3.dll", "pyiboot"]):
            fingerprints.append("pyinstaller")
        if any(token in joined for token in ["go build id", "runtime.g", "runtime.morestack", "go.string."]):
            fingerprints.append("golang")
        if any(token in joined for token in ["rustc", "core::panicking", "alloc::", "std::rt::lang_start"]):
            fingerprints.append("rust")
        if fingerprints:
            artifact.metadata["fingerprints"] = fingerprints
            artifact.indicators.extend(f"fingerprint_{item}" for item in fingerprints)

    def _apply_rule_packs(self, artifact: UniversalArtifactData, data: bytes) -> None:
        strings_joined = " ".join(artifact.extracted_strings).lower()
        rules = {
            "suspicious_powershell_loader": all(token in strings_joined for token in ["invoke-expression", "downloadstring"]),
            "credential_material": any(token in strings_joined for token in ["private key", "aws_access_key_id", "bearer ", "authorization:"]),
            "persistence_markers": any(token in strings_joined for token in ["runonce", "launchagents", "schtasks", "cron.d"]),
            "packer_or_obfuscator": any(token in strings_joined for token in ["upx!", "themida", "obfuscator", "confuserex"]),
            "mutex_or_bot_markers": any(token in strings_joined for token in ["global\\", "mutex", "user-agent:", "telegram bot token"]),
        }
        matched = [name for name, condition in rules.items() if condition]
        if matched:
            artifact.metadata["matched_rules"] = matched
            artifact.indicators.extend(matched)

    def _carve_child_signatures(self, data: bytes) -> List[Dict[str, Any]]:
        signatures = [
            (b"MZ", ".exe"),
            (b"\x7fELF", ".elf"),
            (b"PK\x03\x04", ".zip"),
            (b"dex\n", ".dex"),
            (b"%PDF-", ".pdf"),
            (b"hsqs", ".squashfs"),
            (b"UBI#", ".ubifs"),
        ]
        carved: List[Dict[str, Any]] = []
        for sig, ext in signatures:
            start = 0
            while True:
                idx = data.find(sig, start)
                if idx == -1 or len(carved) >= 120:
                    break
                carved.append({
                    "name": f"carved_{idx:x}{ext}",
                    "size": 0,
                    "compressed_size": 0,
                    "extension": ext,
                    "offset": idx,
                })
                start = idx + max(1, len(sig))
        return carved

    def _extract_urls(self, data: bytes) -> List[str]:
        # Streamed and pruned so memory does not grow with the number of matches.
        urls: set = set()
        for match in self.URL_RE.finditer(data):
            urls.add(match.group(0).decode("utf-8", errors="ignore").rstrip(").,;"))
            if len(urls) > 2000:
                urls = set(sorted(urls)[:100])
        return sorted(urls)[:100]

    def _extract_secrets(self, data: bytes) -> List[Dict[str, Any]]:
        """
        Credential-like key/value pairs whose value is long, high-entropy and
        not a placeholder. Shares the code-audit secret rules so binary and
        source scans agree on what counts as a secret.
        """
        from siorf.code_audit.detectors import _redact, is_credential_value, shannon_entropy
        from siorf.recon.js_extract import extract_secrets_from_js

        secrets: List[Dict[str, Any]] = []
        seen = set()
        for match in self.SECRET_RE.finditer(data):
            if len(secrets) >= 50:
                break
            key, value = match.groups()
            name = key.decode("utf-8", errors="ignore")
            text = value.decode("utf-8", errors="ignore")
            # Binary string tables are noisier than source: require 8+ chars.
            if len(text) < 8 or (name.lower(), text) in seen:
                continue
            if not is_credential_value(name, text):
                continue
            seen.add((name.lower(), text))
            secrets.append({
                "name": name,
                "value_preview": _redact(text),
                "entropy": round(shannon_entropy(text), 2),
            })
        # Provider-specific keys (AWS/Google/Stripe/GitHub/Slack/private keys/
        # JWTs) that a key=value regex never catches - run over the string table.
        blob = data[:8 * 1024 * 1024].decode("utf-8", errors="ignore")
        for s in extract_secrets_from_js(blob, include_generic=False):
            if len(secrets) >= 80:
                break
            kd = (s.kind, s.redacted)
            if kd in seen:
                continue
            seen.add(kd)
            secrets.append({
                "name": s.kind,
                "value_preview": s.redacted,
                "kind": s.kind,
                "confidence": s.confidence,
                "entropy": 0.0,
            })
        return secrets[:80]

    def _extract_strings(self, data: bytes) -> List[str]:
        unique: List[str] = []
        seen = set()
        for match in self.PRINTABLE_RE.finditer(data):
            item = match.group(0).decode("utf-8", errors="ignore")
            if item in seen:
                continue
            seen.add(item)
            unique.append(item)
            if len(unique) >= 200:
                break
        return unique

    def _find_xml_text(self, xml_text: str, tag: str) -> Optional[str]:
        match = re.search(rf"<[^>]*{tag}[^>]*>(.*?)</[^>]*{tag}>", xml_text, re.IGNORECASE | re.DOTALL)
        return match.group(1).strip() if match else None

    def _parse_manifest_pairs(self, manifest_text: str) -> Dict[str, str]:
        pairs: Dict[str, str] = {}
        for line in manifest_text.splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            pairs[key.strip()] = value.strip()
        return pairs
