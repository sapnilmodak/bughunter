"""
APK parser with deeper manifest, DEX, and archive metadata extraction.
"""

from __future__ import annotations

import asyncio
import io
import math
import re
import struct
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from siorf.android_intel import analyze_apk
from siorf.android_intel.safezip import MAX_PARSER_TOTAL_BYTES, read_capped
from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.binary_analysis.models import APKData
from siorf.binary_analysis.parsers import dex_bytecode
from siorf.utils.logger import Logger


class APKParser:
    """Parse Android APK packages and recover high-signal security metadata."""

    PRINTABLE_RE = re.compile(rb"[ -~]{4,}")
    URL_RE = re.compile(rb"https?://[^\s\"'<>]+", re.IGNORECASE)
    # Requires an assignment-like separator (quote/colon/equals), not bare
    # whitespace - the previous `[\"'\s:=]+` matched plain English sentences
    # wherever "token"/"key"/"secret"/"password" appeared near any 6+ char
    # word (e.g. "...token cannot be..." -> name="token", value="cannot"),
    # producing mostly false positives. See _looks_like_secret() for the
    # additional format/entropy check applied to each match.
    SECRET_RE = re.compile(
        rb"(api[_-]?key|secret|token|password)\s*[\"':=]+\s*([A-Za-z0-9_\-\/+=:.]{8,})",
        re.IGNORECASE,
    )

    # Guard against decompression-bomb zip entries: cap any single entry's
    # uncompressed size we're willing to materialize in memory.
    MAX_ZIP_ENTRY_SIZE = 64 * 1024 * 1024  # 64MB
    MAX_ZIP_TOTAL_BYTES = MAX_PARSER_TOTAL_BYTES  # cumulative, repeated reads included

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    def _safe_zip_read(self, zip_file: zipfile.ZipFile, name: str) -> Optional[bytes]:
        """The entry's bytes, or None if it is absent, unreadable or over a
        limit. Bounds actual inflation, so a header that understates the size
        does not get past MAX_ZIP_ENTRY_SIZE."""
        try:
            return read_capped(zip_file, name, self.MAX_ZIP_ENTRY_SIZE, self.MAX_ZIP_TOTAL_BYTES)
        except KeyError:
            return None
        except Exception as e:
            self.logger.warning(f"Skipping zip entry {name!r}: {e}")
            return None

    async def parse(self, file_path: Union[str, Path, bytes]) -> APKData:
        """Parse an APK file into structured metadata."""
        try:
            if isinstance(file_path, bytes):
                data = file_path
            else:
                path = Path(file_path)
                if not path.exists():
                    raise BinaryParseError(f"File not found: {file_path}")
                data = await asyncio.to_thread(path.read_bytes)
            zip_file = zipfile.ZipFile(io.BytesIO(data), "r")

            with zip_file:
                # Manifest, permission, signing and WebView facts come from the
                # shared engine, off the event loop so timeouts can fire.
                report = await asyncio.to_thread(analyze_apk, data)
                manifest_info = self._manifest_info(report)
                network_security_probe = self._network_probe(report)
                dex_files = self._parse_dex_files(zip_file)
                native_libs = self._extract_native_libraries(zip_file)
                resources = self._parse_resources(zip_file)
                certificates = self._extract_certificates(zip_file)
                embedded_files = self._list_embedded_files(zip_file)
                urls = self._extract_urls(zip_file)
                secrets = self._extract_secrets(zip_file)
                semantic_signals = self._extract_semantic_signals(zip_file)
                architecture = self._infer_architecture(native_libs)
                dex_graph = self._build_dex_graph(dex_files)
                webview_bridge_calls: List[Dict[str, Any]] = [
                    call
                    for dex in dex_files
                    for call in (dex.get("webview_bridge_calls") or [])
                ][:100]

                # Deep analysis: consolidated attack-surface map + exhaustive
                # per-entry secret/endpoint scan + native-lib overflow surface.
                # Bounded + read-only; off the event loop so timeouts can fire.
                from siorf.binary_analysis.parsers.apk_deep import (
                    build_attack_surface, classify_endpoints, detect_trackers, exhaustive_scan,
                    exported_triggers, extract_deeplinks, firebase_config, native_inventory,
                    secret_summary,
                )

                _pkg = manifest_info.get("package") or "unknown"
                _dex_classes = semantic_signals.get("dex_classes") or []

                def _deep() -> Dict[str, Any]:
                    scan = exhaustive_scan(zip_file)
                    return {
                        "attack_surface": build_attack_surface(manifest_info, network_security_probe, webview_bridge_calls),
                        "exhaustive_scan": scan,
                        "native_inventory": native_inventory(zip_file),
                        "deeplinks": extract_deeplinks(report, _pkg),
                        "exported_triggers": exported_triggers(report, manifest_info, _pkg),
                        "firebase": firebase_config(zip_file),
                        "endpoint_classification": classify_endpoints(scan.get("endpoints") or []),
                        "secret_summary": secret_summary(scan.get("secrets") or []),
                        "trackers": detect_trackers(_dex_classes),
                    }
                deep_analysis = await asyncio.to_thread(_deep)

                indicators: List[str] = []
                capabilities = sorted({
                    capability
                    for permission in manifest_info.get("permissions", [])
                    for capability in [self._permission_to_capability(permission)]
                    if capability
                })

                if report["status"] == "failed":
                    indicators.append("android_manifest_analysis_failed")
                if manifest_info.get("debuggable"):
                    indicators.append("android_debuggable")
                if manifest_info.get("allow_backup"):
                    indicators.append("android_backup_enabled")
                if manifest_info.get("uses_cleartext_traffic"):
                    indicators.append("android_cleartext_traffic")
                if manifest_info.get("network_security_config_ref"):
                    indicators.append("android_network_security_config")
                if network_security_probe.get("certificate_pinning"):
                    indicators.append("android_certificate_pinning_config")
                if network_security_probe.get("cleartext_permitted_domains"):
                    indicators.append("android_nsc_cleartext_domains")
                if manifest_info.get("queries_packages"):
                    indicators.append("android_package_visibility_queries")
                if manifest_info.get("exported_components"):
                    indicators.append("android_exported_components")
                if manifest_info.get("exported_status_undetermined"):
                    # Distinct from "no components are exported" (silence) -
                    # the manifest has components but this parser could not
                    # resolve their android:exported status, so say so
                    # instead of looking identical to a clean/empty result.
                    indicators.append("android_exported_status_undetermined")
                if urls:
                    indicators.append("embedded_network_endpoints")
                indicators.extend(signal for signal in semantic_signals["indicators"] if signal not in indicators)
                capabilities = sorted(set(capabilities + semantic_signals["capabilities"]))

                return APKData(
                    package_name=manifest_info.get("package", "unknown"),
                    architecture=architecture,
                    version_code=manifest_info.get("version_code"),
                    version_name=manifest_info.get("version_name"),
                    min_sdk=manifest_info.get("min_sdk"),
                    target_sdk=manifest_info.get("target_sdk"),
                    dex_files=dex_files,
                    native_libraries=native_libs,
                    permissions=manifest_info.get("permissions", []),
                    activities=manifest_info.get("activities", []),
                    services=manifest_info.get("services", []),
                    resources=resources,
                    urls=urls,
                    secrets=secrets,
                    indicators=indicators,
                    capabilities=capabilities,
                    metadata={
                        "receivers": manifest_info.get("receivers", []),
                        "providers": manifest_info.get("providers", []),
                        "exported_components": manifest_info.get("exported_components", []),
                        "exported_status_undetermined": manifest_info.get("exported_status_undetermined", False),
                        "component_types": manifest_info.get("component_types", {}),
                        "component_permissions": manifest_info.get("component_permissions", {}),
                        "intent_filters": manifest_info.get("intent_filters", []),
                        "manifest_summary": {
                            "package": manifest_info.get("package"),
                            "version_code": manifest_info.get("version_code"),
                            "version_name": manifest_info.get("version_name"),
                            "min_sdk": manifest_info.get("min_sdk"),
                            "target_sdk": manifest_info.get("target_sdk"),
                        },
                        "manifest_tree": manifest_info.get("manifest_tree", []),
                        "network_security_config_ref": manifest_info.get("network_security_config_ref"),
                        "uses_libraries": manifest_info.get("uses_libraries", []),
                        "queries_packages": manifest_info.get("queries_packages", []),
                        "network_security_probe": network_security_probe,
                        "resource_tree": resources.get("resource_tree", []) if resources else [],
                        "debuggable": manifest_info.get("debuggable"),
                        "allow_backup": manifest_info.get("allow_backup"),
                        "uses_cleartext_traffic": manifest_info.get("uses_cleartext_traffic"),
                        "certificates": certificates,
                        "android_report": report,
                        "webview_classes": semantic_signals["webview_classes"],
                        "dex_classes": semantic_signals["dex_classes"],
                        "dex_graph": dex_graph,
                        "webview_bridge_calls": webview_bridge_calls,
                        "ssl_signals": semantic_signals["ssl_signals"],
                        "root_signals": semantic_signals["root_signals"],
                        "deep_analysis": deep_analysis,
                    },
                    embedded_files=embedded_files,
                )
        except zipfile.BadZipFile as exc:
            raise BinaryParseError(f"Invalid ZIP file: {exc}") from exc
        except Exception as exc:
            if isinstance(exc, BinaryParseError):
                raise
            raise BinaryParseError(f"Error parsing APK file: {exc}") from exc

    @staticmethod
    def _manifest_info(report: Dict[str, Any]) -> Dict[str, Any]:
        """The shared engine's manifest in the flat shape older callers read.
        Anything the engine could not establish stays unknown or empty."""
        manifest = report.get("manifest")
        info: Dict[str, Any] = {
            "package": "unknown", "version_code": None, "version_name": None,
            "min_sdk": None, "target_sdk": None, "permissions": [], "activities": [],
            "services": [], "receivers": [], "providers": [], "exported_components": [],
            "exported_status_undetermined": False, "component_permissions": {},
            "component_types": {}, "intent_filters": [], "debuggable": None,
            "allow_backup": None, "uses_cleartext_traffic": None,
            "network_security_config_ref": None, "uses_libraries": [],
            "queries_packages": [], "manifest_tree": [],
        }
        if not manifest:
            return info
        for key in ("package", "version_code", "version_name", "min_sdk", "target_sdk",
                    "uses_libraries", "queries_packages"):
            info[key] = manifest[key]
        info["manifest_tree"] = manifest["element_tree"]
        info["permissions"] = sorted({item["name"] for item in manifest["uses_permissions"]})
        application = manifest["application"]
        for key in ("debuggable", "allow_backup", "uses_cleartext_traffic"):
            info[key] = application[key]["value"]
        info["network_security_config_ref"] = application["network_security_config_ref"]
        buckets = {"activity": "activities", "activity-alias": "activities", "service": "services",
                   "receiver": "receivers", "provider": "providers"}
        for component in manifest["components"]:
            name = component["name"]
            info[buckets[component["type"]]].append(name)
            info["component_types"][name] = component["type"]
            guards = ([component["read_guard"], component["write_guard"]]
                      if component["type"] == "provider" else [component["guard"]])
            if all(guard["permission"] for guard in guards):
                info["component_permissions"][name] = ", ".join(
                    dict.fromkeys(guard["permission"] for guard in guards))
            if component["exported"] and component["enabled"]["value"] is not False:
                info["exported_components"].append(name)
            elif component["exported"] is None:
                info["exported_status_undetermined"] = True
            for intent in component["intent_filters"]:
                info["intent_filters"].extend(intent["actions"] + intent["categories"])
        info["intent_filters"] = list(dict.fromkeys(info["intent_filters"]))
        return info

    @staticmethod
    def _network_probe(report: Dict[str, Any]) -> Dict[str, Any]:
        network = report.get("network_security") or {}
        return {
            "files_scanned": 1 if network.get("status") == "analyzed" else 0,
            "certificate_pinning": bool(network.get("pinned_domains")),
            "cleartext_permitted_domains": bool(network.get("cleartext_domains")),
            "trust_anchors_seen": bool(network.get("user_certificates_trusted")),
            "base_config_seen": network.get("base_cleartext_permitted") is not None,
        }

    def _parse_dex_files(self, zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
        dex_files: List[Dict[str, Any]] = []
        dex_names = [name for name in zip_file.namelist() if name.startswith("classes") and name.endswith(".dex")]

        for dex_name in dex_names:
            dex_data = self._safe_zip_read(zip_file, dex_name)
            if dex_data is None:
                continue

            if len(dex_data) < 40 or dex_data[:4] != b"dex\n":
                continue

            try:
                parsed_dex = self._parse_dex_tables(dex_data)
                webview_bridge_calls = parsed_dex.get("webview_bridge_calls") or []
                for call in webview_bridge_calls:
                    call["dex_file"] = dex_name
                dex_files.append({
                    "name": dex_name,
                    "magic": dex_data[:8].decode("utf-8", errors="ignore").strip("\x00"),
                    "checksum": struct.unpack("<I", dex_data[8:12])[0],
                    "signature": dex_data[12:32].hex(),
                    "file_size": struct.unpack("<I", dex_data[32:36])[0],
                    "header_size": struct.unpack("<I", dex_data[36:40])[0],
                    "endian_tag": struct.unpack("<I", dex_data[40:44])[0] if len(dex_data) >= 44 else 0,
                    "string_ids_size": struct.unpack("<I", dex_data[56:60])[0] if len(dex_data) >= 60 else 0,
                    "type_ids_size": struct.unpack("<I", dex_data[64:68])[0] if len(dex_data) >= 68 else 0,
                    "method_ids_size": struct.unpack("<I", dex_data[88:92])[0] if len(dex_data) >= 92 else 0,
                    "class_defs_size": struct.unpack("<I", dex_data[96:100])[0] if len(dex_data) >= 100 else 0,
                    "class_name_samples": parsed_dex.get("class_descriptors") or self._extract_dex_strings(dex_data, suffix=";")[:20],
                    "method_name_samples": parsed_dex.get("method_signatures") or self._extract_dex_method_signatures(dex_data)[:40],
                    "string_samples": parsed_dex.get("string_samples", []),
                    "webview_bridge_calls": webview_bridge_calls,
                })
            except Exception as exc:
                self.logger.warning(f"Error parsing DEX header for {dex_name}: {exc}")

        return dex_files

    # DEX per-file tables are hard-capped by the format itself (method/string/
    # type indices are u16 almost everywhere, hence the 64K-method multidex
    # split), so these ceilings cover any real APK's single DEX file while
    # still bounding work on a hand-crafted/corrupt one. Raised from the
    # previous 128/256 caps, which silently dropped most classes/methods in
    # any real (non-trivial) app and made cross-reference analysis useless.
    _MAX_STRINGS = 65536
    _MAX_TYPES = 65536
    _MAX_METHODS = 65536
    _MAX_PROTOS = 65536
    _MAX_CLASSES = 16384

    def _parse_dex_tables(self, dex_data: bytes) -> Dict[str, Any]:
        if len(dex_data) < 112:
            return {}
        try:
            string_ids_size = struct.unpack_from("<I", dex_data, 56)[0]
            string_ids_off = struct.unpack_from("<I", dex_data, 60)[0]
            type_ids_size = struct.unpack_from("<I", dex_data, 64)[0]
            type_ids_off = struct.unpack_from("<I", dex_data, 68)[0]
            proto_ids_size = struct.unpack_from("<I", dex_data, 72)[0]
            proto_ids_off = struct.unpack_from("<I", dex_data, 76)[0]
            method_ids_size = struct.unpack_from("<I", dex_data, 88)[0]
            method_ids_off = struct.unpack_from("<I", dex_data, 92)[0]
            class_defs_size = struct.unpack_from("<I", dex_data, 96)[0]
            class_defs_off = struct.unpack_from("<I", dex_data, 100)[0]

            strings: List[str] = []
            for index in range(min(string_ids_size, self._MAX_STRINGS)):
                string_data_off_pos = string_ids_off + (index * 4)
                if string_data_off_pos + 4 > len(dex_data):
                    break
                string_data_off = struct.unpack_from("<I", dex_data, string_data_off_pos)[0]
                if string_data_off >= len(dex_data):
                    strings.append("")
                    continue
                _, cursor = self._decode_uleb128(dex_data, string_data_off)
                value = self._read_cstring(dex_data, cursor)
                strings.append(value or "")

            type_descriptors: List[str] = []
            for index in range(min(type_ids_size, self._MAX_TYPES)):
                type_off = type_ids_off + (index * 4)
                if type_off + 4 > len(dex_data):
                    break
                descriptor_idx = struct.unpack_from("<I", dex_data, type_off)[0]
                type_descriptors.append(strings[descriptor_idx] if 0 <= descriptor_idx < len(strings) else "")

            class_descriptors: List[str] = []
            class_method_map: Dict[str, List[str]] = {}
            # class_name -> [{"method_idx", "code_off", "kind"}] - structural
            # lookup used for real bytecode evidence (webview bridge calls
            # etc.), kept separate from class_method_map's display strings.
            class_method_table: Dict[str, List[Dict[str, Any]]] = {}
            for index in range(min(class_defs_size, self._MAX_CLASSES)):
                class_off = class_defs_off + (index * 32)
                if class_off + 32 > len(dex_data):
                    break
                class_idx = struct.unpack_from("<I", dex_data, class_off)[0]
                if 0 <= class_idx < len(type_descriptors):
                    class_name = type_descriptors[class_idx]
                    class_descriptors.append(class_name)
                    class_data_off = struct.unpack_from("<I", dex_data, class_off + 24)[0]
                    if class_data_off:
                        class_method_map[class_name] = self._parse_dex_class_data(dex_data, class_data_off)
                        class_method_table[class_name] = self._parse_dex_class_data_methods(dex_data, class_data_off)

            proto_signatures = self._parse_dex_proto_ids(
                dex_data=dex_data,
                proto_ids_size=proto_ids_size,
                proto_ids_off=proto_ids_off,
                strings=strings,
                type_descriptors=type_descriptors,
            )

            method_signatures: List[str] = []
            method_records: List[Dict[str, Any]] = []
            for index in range(min(method_ids_size, self._MAX_METHODS)):
                method_off = method_ids_off + (index * 8)
                if method_off + 8 > len(dex_data):
                    break
                class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", dex_data, method_off)
                owner = type_descriptors[class_idx] if 0 <= class_idx < len(type_descriptors) else "Lunknown;"
                name = strings[name_idx] if 0 <= name_idx < len(strings) else f"method_{index}"
                prototype = proto_signatures[proto_idx] if 0 <= proto_idx < len(proto_signatures) else "()"
                signature = f"{owner}->{name}{prototype}"
                method_signatures.append(signature)
                method_records.append({
                    "owner": owner,
                    "name": name,
                    "prototype": prototype,
                    "signature": signature,
                })

            webview_bridge_calls = self._find_webview_bridge_calls(
                dex_data=dex_data,
                strings=strings,
                method_records=method_records,
                class_method_table=class_method_table,
            )

            return {
                "string_samples": strings[:40],
                "type_descriptors": type_descriptors[:80],
                "class_descriptors": list(dict.fromkeys(class_descriptors))[:80],
                "method_signatures": list(dict.fromkeys(method_signatures))[:120],
                "method_records": method_records[:160],
                "class_method_map": {
                    key: values[:40]
                    for key, values in class_method_map.items()
                },
                "webview_bridge_calls": webview_bridge_calls,
            }
        except Exception:
            return {}

    def _parse_dex_class_data_methods(self, dex_data: bytes, offset: int) -> List[Dict[str, Any]]:
        """Like _parse_dex_class_data, but returns structured (method_idx,
        code_off, kind) records instead of display strings - needed to map
        a method body's bytecode back to its declared method_id."""
        if offset <= 0 or offset >= len(dex_data):
            return []
        try:
            static_fields_size, cursor = self._decode_uleb128(dex_data, offset)
            instance_fields_size, cursor = self._decode_uleb128(dex_data, cursor)
            direct_methods_size, cursor = self._decode_uleb128(dex_data, cursor)
            virtual_methods_size, cursor = self._decode_uleb128(dex_data, cursor)
            for _ in range(min(static_fields_size + instance_fields_size, 4096)):
                _, cursor = self._decode_uleb128(dex_data, cursor)
                _, cursor = self._decode_uleb128(dex_data, cursor)
            records: List[Dict[str, Any]] = []
            # method_idx_diff resets to "absolute index of the first element"
            # at the start of EACH of the two lists (direct, then virtual) -
            # it is not one running total across both; conflating them
            # mis-attributes every virtual method's method_idx whenever a
            # class has any direct methods at all.
            running_idx = 0
            for i in range(min(direct_methods_size, 8192)):
                method_idx_diff, cursor = self._decode_uleb128(dex_data, cursor)
                access_flags, cursor = self._decode_uleb128(dex_data, cursor)
                code_off, cursor = self._decode_uleb128(dex_data, cursor)
                running_idx += method_idx_diff
                records.append({"method_idx": running_idx, "code_off": code_off, "kind": "direct"})
            running_idx = 0
            for i in range(min(virtual_methods_size, 8192)):
                method_idx_diff, cursor = self._decode_uleb128(dex_data, cursor)
                access_flags, cursor = self._decode_uleb128(dex_data, cursor)
                code_off, cursor = self._decode_uleb128(dex_data, cursor)
                running_idx += method_idx_diff
                records.append({"method_idx": running_idx, "code_off": code_off, "kind": "virtual"})
            return records
        except Exception:
            return []

    def _find_webview_bridge_calls(
        self,
        dex_data: bytes,
        strings: List[str],
        method_records: List[Dict[str, Any]],
        class_method_table: Dict[str, List[Dict[str, Any]]],
    ) -> List[Dict[str, Any]]:
        """Real evidence for WebView.addJavascriptInterface() usage: actual
        invoke-virtual/invoke-virtual-range call sites decoded from DEX
        instructions, not a keyword match over raw bytes. See
        siorf/binary_analysis/parsers/dex_bytecode.py for the instruction
        walker this relies on.
        """
        target_method_indices = {
            idx for idx, rec in enumerate(method_records)
            if rec.get("name") == "addJavascriptInterface" and "webview" in str(rec.get("owner", "")).lower()
        }
        if not target_method_indices:
            return []

        results: List[Dict[str, Any]] = []
        for class_name, method_entries in class_method_table.items():
            for entry in method_entries:
                code_off = entry.get("code_off") or 0
                method_idx = entry.get("method_idx")
                if not code_off or method_idx is None or not (0 <= method_idx < len(method_records)):
                    continue
                if code_off + 16 > len(dex_data):
                    continue
                registers_size, ins_size, outs_size, tries_size = struct.unpack_from("<HHHH", dex_data, code_off)
                insns_size = struct.unpack_from("<I", dex_data, code_off + 12)[0]
                insns_start = code_off + 16
                insns_end = insns_start + (insns_size * 2)
                if insns_size == 0 or insns_end > len(dex_data):
                    continue
                insns = dex_data[insns_start:insns_end]
                instructions, fully_decoded = dex_bytecode.decode_method_body(insns)

                for pos, decoded in enumerate(instructions):
                    if decoded.invoke_method_idx not in target_method_indices:
                        continue
                    regs = decoded.invoke_registers
                    name_reg = regs[-1] if regs else None
                    registered_interface_name = None
                    resolution_note = "no const-string found for the name argument earlier in this method"
                    if name_reg is not None:
                        for prior in reversed(instructions[:pos]):
                            if prior.const_string_reg == name_reg and prior.const_string_idx is not None:
                                if 0 <= prior.const_string_idx < len(strings):
                                    registered_interface_name = strings[prior.const_string_idx]
                                    resolution_note = (
                                        "resolved from the nearest preceding const-string into the same "
                                        "register in this method; not full data-flow (a value assigned via "
                                        "a field, parameter, or another method would not be resolved)"
                                    )
                                break

                    enclosing = method_records[method_idx]
                    target = method_records[decoded.invoke_method_idx]
                    mnemonic = "invoke-virtual" if decoded.fmt == "35c" else "invoke-virtual/range"
                    results.append({
                        "dex_file": None,  # filled in by caller, which knows the dex filename
                        "class_name": class_name,
                        "method_signature": enclosing.get("signature"),
                        "instruction_offset_units": decoded.offset_units,
                        "instruction": f"{mnemonic} {{{', '.join('v' + str(r) for r in regs)}}}, {target.get('signature')}",
                        "target_method_signature": target.get("signature"),
                        "registered_interface_name": registered_interface_name,
                        "resolution_note": resolution_note,
                        "method_fully_decoded": fully_decoded,
                    })
        return results

    def _parse_dex_proto_ids(
        self,
        dex_data: bytes,
        proto_ids_size: int,
        proto_ids_off: int,
        strings: List[str],
        type_descriptors: List[str],
    ) -> List[str]:
        prototypes: List[str] = []
        for index in range(min(proto_ids_size, 256)):
            proto_off = proto_ids_off + (index * 12)
            if proto_off + 12 > len(dex_data):
                break
            _, return_type_idx, parameters_off = struct.unpack_from("<III", dex_data, proto_off)
            return_type = type_descriptors[return_type_idx] if 0 <= return_type_idx < len(type_descriptors) else "V"
            params = self._parse_dex_type_list(dex_data, parameters_off, type_descriptors)
            param_text = ",".join(params)
            prototypes.append(f"({param_text}){return_type}")
        return prototypes

    def _parse_dex_type_list(self, dex_data: bytes, offset: int, type_descriptors: List[str]) -> List[str]:
        if offset <= 0 or offset + 4 > len(dex_data):
            return []
        size = struct.unpack_from("<I", dex_data, offset)[0]
        params: List[str] = []
        cursor = offset + 4
        for _ in range(min(size, 32)):
            if cursor + 2 > len(dex_data):
                break
            type_idx = struct.unpack_from("<H", dex_data, cursor)[0]
            cursor += 2
            if 0 <= type_idx < len(type_descriptors):
                params.append(type_descriptors[type_idx])
        return params

    def _parse_dex_class_data(self, dex_data: bytes, offset: int) -> List[str]:
        if offset <= 0 or offset >= len(dex_data):
            return []
        try:
            static_fields_size, cursor = self._decode_uleb128(dex_data, offset)
            instance_fields_size, cursor = self._decode_uleb128(dex_data, cursor)
            direct_methods_size, cursor = self._decode_uleb128(dex_data, cursor)
            virtual_methods_size, cursor = self._decode_uleb128(dex_data, cursor)
            for _ in range(min(static_fields_size + instance_fields_size, 128)):
                _, cursor = self._decode_uleb128(dex_data, cursor)
                _, cursor = self._decode_uleb128(dex_data, cursor)
            method_indexes: List[str] = []
            # Same two-list reset as _parse_dex_class_data_methods - see its comment.
            running_idx = 0
            for _ in range(min(direct_methods_size, 256)):
                method_idx_diff, cursor = self._decode_uleb128(dex_data, cursor)
                _, cursor = self._decode_uleb128(dex_data, cursor)
                code_off, cursor = self._decode_uleb128(dex_data, cursor)
                running_idx += method_idx_diff
                method_indexes.append(f"method_idx_{running_idx}@{code_off}")
            running_idx = 0
            for _ in range(min(virtual_methods_size, 256)):
                method_idx_diff, cursor = self._decode_uleb128(dex_data, cursor)
                _, cursor = self._decode_uleb128(dex_data, cursor)
                code_off, cursor = self._decode_uleb128(dex_data, cursor)
                running_idx += method_idx_diff
                method_indexes.append(f"method_idx_{running_idx}@{code_off}")
            return method_indexes
        except Exception:
            return []

    def _decode_uleb128(self, data: bytes, offset: int) -> tuple[int, int]:
        result = 0
        shift = 0
        cursor = offset
        while cursor < len(data):
            byte = data[cursor]
            cursor += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                break
            shift += 7
        return result, cursor

    def _read_cstring(self, data: bytes, offset: int) -> Optional[str]:
        end = data.find(b"\x00", offset)
        if end == -1:
            return None
        return data[offset:end].decode("utf-8", errors="ignore")

    def _extract_native_libraries(self, zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
        native_libs: List[Dict[str, Any]] = []
        lib_files = [name for name in zip_file.namelist() if name.startswith("lib/") and name.endswith(".so")]

        for lib_name in lib_files:
            try:
                # Declared size only — avoids materializing every .so's bytes
                # in memory just to report a size.
                lib_size = zip_file.getinfo(lib_name).file_size
                parts = lib_name.split("/")
                native_libs.append({
                    "name": lib_name,
                    "architecture": parts[1] if len(parts) >= 2 else "unknown",
                    "size": lib_size,
                })
            except Exception as exc:
                self.logger.warning(f"Error extracting native library {lib_name}: {exc}")

        return native_libs

    def _parse_resources(self, zip_file: zipfile.ZipFile) -> Optional[Dict[str, Any]]:
        if "resources.arsc" not in zip_file.namelist():
            return None

        try:
            resources_data = self._safe_zip_read(zip_file, "resources.arsc")
            if resources_data is None or len(resources_data) < 12:
                return None
            header = struct.unpack("<HHII", resources_data[:12])
            resource_strings = self._extract_android_string_pool(resources_data)
            package_table = self._decode_resource_table(resources_data)
            return {
                "size": len(resources_data),
                "header": {
                    "type": header[0],
                    "header_size": header[1],
                    "chunk_size": header[2],
                    "package_count": header[3],
                },
                "string_pool_preview": resource_strings[:50],
                "resource_name_count_estimate": len(resource_strings),
                "packages": package_table.get("packages", []),
                "type_names": package_table.get("type_names", []),
                "key_names": package_table.get("key_names", []),
                "resource_entries": package_table.get("resource_entries", []),
                "resolved_entries": package_table.get("resolved_entries", []),
                "resource_tree": package_table.get("resource_tree", []),
                "value_table_preview": package_table.get("value_table_preview", []),
            }
        except Exception as exc:
            self.logger.warning(f"Error parsing resources.arsc: {exc}")
            return None

    def _extract_certificates(self, zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
        certificates: List[Dict[str, Any]] = []
        cert_files = [
            name for name in zip_file.namelist()
            if name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC"))
        ]

        for cert_name in cert_files:
            try:
                cert_size = zip_file.getinfo(cert_name).file_size
                certificates.append({"name": cert_name, "size": cert_size})
            except Exception as exc:
                self.logger.warning(f"Error extracting certificate {cert_name}: {exc}")

        return certificates

    def _list_embedded_files(self, zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
        embedded_files: List[Dict[str, Any]] = []
        for name in zip_file.namelist()[:250]:
            try:
                info = zip_file.getinfo(name)
            except KeyError:
                continue
            embedded_files.append({
                "name": name,
                "size": info.file_size,
                "compressed_size": info.compress_size,
                "extension": Path(name).suffix.lower(),
            })
        return embedded_files

    def _extract_android_string_pool(self, data: bytes) -> List[str]:
        return self._extract_android_string_pool_entries(data)["strings"]

    def _extract_android_string_pool_entries(self, data: bytes) -> Dict[str, Any]:
        strings: List[str] = []
        offsets: List[int] = []
        utf8 = False
        try:
            queue = [0]
            if len(data) >= 8:
                root_type = struct.unpack_from("<H", data, 0)[0]
                root_header = struct.unpack_from("<H", data, 2)[0]
                if root_type in {0x0002, 0x0003} and 0 < root_header < len(data):
                    queue.append(root_header)

            seen_offsets = set()
            while queue:
                cursor = queue.pop(0)
                while cursor + 28 <= len(data):
                    if cursor in seen_offsets:
                        break
                    seen_offsets.add(cursor)
                    chunk_type = struct.unpack_from("<H", data, cursor)[0]
                    header_size = struct.unpack_from("<H", data, cursor + 2)[0]
                    chunk_size = struct.unpack_from("<I", data, cursor + 4)[0]
                    if chunk_size <= 0 or cursor + chunk_size > len(data):
                        break
                    if chunk_type == 0x0001 and header_size >= 28 and cursor + 28 <= len(data):
                        string_count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", data, cursor + 8)
                        utf8 = bool(flags & 0x100)
                        offsets_base = cursor + header_size
                        strings_base = cursor + strings_start
                        for idx in range(min(string_count, 256)):
                            off_pos = offsets_base + (idx * 4)
                            if off_pos + 4 > len(data):
                                break
                            string_offset = struct.unpack_from("<I", data, off_pos)[0]
                            offsets.append(string_offset)
                            string_pos = strings_base + string_offset
                            if string_pos >= cursor + chunk_size or string_pos >= len(data):
                                continue
                            decoded = self._decode_android_pool_string(data, string_pos, utf8)
                            if decoded:
                                strings.append(decoded)
                    cursor += max(chunk_size, 8)
        except Exception:
            pass
        return {"strings": strings, "utf8": utf8, "offsets": offsets}

    def _decode_android_pool_string(self, data: bytes, pos: int, utf8: bool) -> Optional[str]:
        try:
            if utf8:
                _, pos = self._decode_length8(data, pos)
                byte_len, pos = self._decode_length8(data, pos)
                return data[pos:pos + byte_len].decode("utf-8", errors="ignore").strip("\x00")
            char_len, pos = self._decode_length16(data, pos)
            return data[pos:pos + (char_len * 2)].decode("utf-16-le", errors="ignore").strip("\x00")
        except Exception:
            return None

    def _decode_length8(self, data: bytes, pos: int) -> tuple[int, int]:
        first = data[pos]
        pos += 1
        if first & 0x80:
            second = data[pos]
            pos += 1
            return (((first & 0x7F) << 8) | second), pos
        return first, pos

    def _decode_length16(self, data: bytes, pos: int) -> tuple[int, int]:
        first = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        if first & 0x8000:
            second = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            return (((first & 0x7FFF) << 16) | second), pos
        return first, pos

    def _string_at(self, string_pool: List[str], index: int) -> Optional[str]:
        if index == 0xFFFFFFFF:
            return None
        if 0 <= index < len(string_pool):
            return string_pool[index]
        return None

    def _decode_resource_table(self, data: bytes) -> Dict[str, Any]:
        decoded = {
            "packages": [],
            "type_names": [],
            "key_names": [],
            "resource_entries": [],
            "resolved_entries": [],
            "resource_tree": [],
        }
        if len(data) < 12:
            return decoded

        cursor = 0
        if struct.unpack_from("<H", data, 0)[0] == 0x0002 and len(data) >= 12:
            cursor = struct.unpack_from("<H", data, 2)[0]
        global_string_pool = self._extract_android_string_pool(data)
        type_names: List[str] = []
        key_names: List[str] = []
        package_names: List[str] = []
        package_ids: Dict[str, int] = {}
        entry_counter: Counter[tuple[str, str]] = Counter()
        type_entry_counts: Dict[tuple[str, str], int] = {}
        resolved_entries: List[Dict[str, Any]] = []

        while cursor + 8 <= len(data):
            try:
                chunk_type = struct.unpack_from("<H", data, cursor)[0]
                header_size = struct.unpack_from("<H", data, cursor + 2)[0]
                chunk_size = struct.unpack_from("<I", data, cursor + 4)[0]
            except struct.error:
                break
            if chunk_size < 8 or cursor + chunk_size > len(data):
                break

            if chunk_type == 0x0200 and header_size >= 288:
                package_id = struct.unpack_from("<I", data, cursor + 8)[0]
                raw_name = data[cursor + 12:cursor + 268]
                package_name = raw_name.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
                type_strings_offset, _, key_strings_offset, _ = struct.unpack_from("<IIII", data, cursor + 268)
                if package_name:
                    package_names.append(f"{package_id}:{package_name}")
                    package_ids[package_name] = package_id
                if type_strings_offset:
                    type_pool = self._extract_android_string_pool(data[cursor + type_strings_offset:cursor + chunk_size])
                    type_names.extend(type_pool)
                if key_strings_offset:
                    key_pool = self._extract_android_string_pool(data[cursor + key_strings_offset:cursor + chunk_size])
                    key_names.extend(key_pool)
            elif chunk_type == 0x0202 and header_size >= 16:
                type_id = data[cursor + 8]
                entry_count = struct.unpack_from("<I", data, cursor + 12)[0]
                type_name = type_names[type_id - 1] if 0 < type_id <= len(type_names) else f"type_{type_id}"
                package_name = package_names[-1].split(":", 1)[1] if package_names else "package"
                entry_counter[(package_name, type_name)] += entry_count
                type_entry_counts[(package_name, type_name)] = type_id
                resolved_entries.extend(
                    self._parse_arsc_type_entries(
                        data=data,
                        cursor=cursor,
                        chunk_size=chunk_size,
                        header_size=header_size,
                        package_name=package_name,
                        type_name=type_name,
                        package_id=package_ids.get(package_name, 0x7F),
                        type_id=type_id,
                        key_names=key_names,
                        global_string_pool=global_string_pool,
                    )
                )

            cursor += chunk_size

        decoded["packages"] = package_names[:20]
        decoded["type_names"] = list(dict.fromkeys(type_names or global_string_pool))[:80]
        decoded["key_names"] = list(dict.fromkeys(key_names))[:120]
        decoded["resource_entries"] = [
            {"package": package, "type": type_name, "entry_count": count}
            for (package, type_name), count in entry_counter.most_common(40)
        ]
        if not resolved_entries:
            for (package, type_name), count in entry_counter.most_common(20):
                package_id = package_ids.get(package, 0x7F)
                type_id = type_entry_counts.get((package, type_name), 1)
                for idx, key_name in enumerate(key_names[: min(count, 12)]):
                    resolved_entries.append({
                        "resource_id": f"0x{((package_id << 24) | (type_id << 16) | idx):08x}",
                        "package": package,
                        "type": type_name,
                        "key": key_name,
                        "qualified_name": f"{package}:{type_name}/{key_name}",
                        "value_preview": global_string_pool[idx] if idx < len(global_string_pool) else None,
                        "value_type": "fallback",
                    })
        decoded["resolved_entries"] = resolved_entries[:120]
        decoded["resource_tree"] = [
            {
                "package": package,
                "type": type_name,
                "entry_count": count,
                "sample_keys": key_names[:12],
                "resolved_entries": [
                    item for item in resolved_entries
                    if item["package"] == package and item["type"] == type_name
                ][:8],
            }
            for (package, type_name), count in entry_counter.most_common(20)
        ]
        decoded["value_table_preview"] = [
            {
                "resource_id": item["resource_id"],
                "qualified_name": item["qualified_name"],
                "value_kind": "string" if item.get("value_preview") else "unknown",
                "value_preview": item.get("value_preview"),
            }
            for item in resolved_entries[:40]
        ]
        return decoded

    def _parse_arsc_type_entries(
        self,
        data: bytes,
        cursor: int,
        chunk_size: int,
        header_size: int,
        package_name: str,
        type_name: str,
        package_id: int,
        type_id: int,
        key_names: List[str],
        global_string_pool: List[str],
    ) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        if header_size < 0x34 or cursor + header_size > len(data):
            return entries
        entry_count = struct.unpack_from("<I", data, cursor + 12)[0]
        entries_start = struct.unpack_from("<I", data, cursor + 16)[0]
        offsets_base = cursor + header_size
        entry_base = cursor + entries_start
        for idx in range(min(entry_count, 32)):
            entry_offset_pos = offsets_base + (idx * 4)
            if entry_offset_pos + 4 > len(data):
                break
            entry_offset = struct.unpack_from("<I", data, entry_offset_pos)[0]
            if entry_offset == 0xFFFFFFFF:
                continue
            value_pos = entry_base + entry_offset
            if value_pos + 16 > cursor + chunk_size or value_pos + 16 > len(data):
                continue
            size, flags, key_index = struct.unpack_from("<HHI", data, value_pos)
            key_name = key_names[key_index] if 0 <= key_index < len(key_names) else f"key_{key_index}"
            value_size, _, value_type, value_data = struct.unpack_from("<HBBI", data, value_pos + 8)
            entries.append({
                "resource_id": f"0x{((package_id << 24) | (type_id << 16) | idx):08x}",
                "package": package_name,
                "type": type_name,
                "key": key_name,
                "qualified_name": f"{package_name}:{type_name}/{key_name}",
                "entry_flags": flags,
                "value_type": value_type,
                "value_size": value_size,
                "value_preview": self._decode_arsc_value(value_type, value_data, global_string_pool),
            })
        return entries

    def _decode_arsc_value(self, value_type: int, value_data: int, global_string_pool: List[str]) -> Any:
        if value_type == 0x03 and 0 <= value_data < len(global_string_pool):
            return global_string_pool[value_data]
        if value_type == 0x12:
            return bool(value_data)
        if value_type in {0x10, 0x11}:
            return value_data
        if value_type == 0x01:
            return f"@0x{value_data:08x}"
        return value_data

    def _extract_urls(self, zip_file: zipfile.ZipFile) -> List[str]:
        urls = set()
        for name in zip_file.namelist()[:120]:
            content = self._safe_zip_read(zip_file, name)
            if content is None:
                continue
            for match in self.URL_RE.findall(content):
                urls.add(match.decode("utf-8", errors="ignore").rstrip(").,;"))
        return sorted(urls)[:100]

    def _extract_secrets(self, zip_file: zipfile.ZipFile) -> List[Dict[str, Any]]:
        from siorf.recon.js_extract import extract_secrets_from_js

        secrets: List[Dict[str, Any]] = []
        seen: set = set()
        for name in zip_file.namelist()[:120]:
            content = self._safe_zip_read(zip_file, name)
            if content is None:
                continue
            for key, value in self.SECRET_RE.findall(content):
                text = value.decode("utf-8", errors="ignore")
                if not self._looks_like_secret(text):
                    continue
                kd = (key.decode("utf-8", errors="ignore"), value[:12].decode("utf-8", errors="ignore"))
                if kd in seen:
                    continue
                seen.add(kd)
                secrets.append({
                    "name": kd[0],
                    "value_preview": kd[1],
                    "source": name,
                    "entropy": round(self._shannon_entropy(text), 2),
                })
            # High-signal provider patterns (AWS/Google/Stripe/GitHub/private
            # keys/JWTs) the keyword regex above misses. Values are pre-redacted.
            blob = content.decode("utf-8", errors="ignore")
            for s in extract_secrets_from_js(blob, source=name, include_generic=False):
                kd = (s.kind, s.redacted)
                if kd in seen:
                    continue
                seen.add(kd)
                secrets.append({
                    "name": s.kind,
                    "value_preview": s.redacted,
                    "source": name,
                    "kind": s.kind,
                    "confidence": s.confidence,
                    "entropy": 0.0,
                })
        return secrets[:50]

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text)
        length = len(text)
        return -sum((n / length) * math.log2(n / length) for n in counts.values())

    def _looks_like_secret(self, text: str) -> bool:
        """Reject plain English words matched by SECRET_RE's keyword+separator
        pattern (e.g. `token: ` immediately followed by prose) - a real
        credential-shaped value almost never is a single all-lowercase or
        all-uppercase dictionary word with no digits/symbols and low entropy.
        """
        if len(text) < 8:
            return False
        if text.isalpha() or text.strip(".,;:!?").isalpha():
            # Plain word, either case, with or without trailing sentence
            # punctuation ("cannot", "RESPONSE", "instead.") - not a
            # key/token/secret shape.
            return False
        has_digit = any(c.isdigit() for c in text)
        has_mixed_case = any(c.islower() for c in text) and any(c.isupper() for c in text)
        if has_digit or has_mixed_case:
            return True
        # No digits and single-case, but contains symbols (e.g. "foo/bar.baz") -
        # still plausible path-like noise, so require real entropy here.
        return self._shannon_entropy(text) >= 3.0

    def _infer_architecture(self, native_libs: List[Dict[str, Any]]) -> str:
        mapping = {
            "arm64-v8a": "arm64",
            "armeabi-v7a": "arm",
            "armeabi": "arm",
            "x86_64": "x64",
            "x86": "x86",
        }
        for lib in native_libs:
            architecture = mapping.get(lib.get("architecture"))
            if architecture:
                return architecture
        return "android"

    def _extract_semantic_signals(self, zip_file: zipfile.ZipFile) -> Dict[str, Any]:
        indicators: List[str] = []
        capabilities: List[str] = []
        dex_classes: List[str] = []
        webview_classes: List[str] = []
        ssl_signals: List[str] = []
        root_signals: List[str] = []

        for name in zip_file.namelist()[:160]:
            content = self._safe_zip_read(zip_file, name)
            if content is None:
                continue
            lowered = content.lower()

            if name.endswith(".dex"):
                class_names = self._extract_dex_strings(content, suffix=";")
                dex_classes.extend(class_names[:40])
                if any("webview" in cls.lower() for cls in class_names):
                    webview_classes.extend([cls for cls in class_names if "webview" in cls.lower()][:10])

            if b"addjavascriptinterface" in lowered or b"setjavascriptenabled" in lowered:
                indicators.append("webview_js_bridge")
                capabilities.append("webview")
            if any(token in lowered for token in [b"/system/bin/su", b"magisk", b"busybox", b"which su"]):
                indicators.append("root_detection_logic")
                root_signals.append(name)
            if any(token in lowered for token in [b"certificatepinner", b"x509trustmanager", b"hostnameverifier", b"trustallcerts"]):
                indicators.append("ssl_pinning_or_tls_override")
                ssl_signals.append(name)
                capabilities.append("crypto")
            if any(token in lowered for token in [b"cipher", b"secretkeyspec", b"aes/", b"desede", b"sha1", b"md5"]):
                capabilities.append("crypto")
            if any(token in lowered for token in [b"dexclassloader", b"loadlibrary", b"system.loadlibrary"]):
                capabilities.append("dynamic_code_loading")

        return {
            "indicators": sorted(set(indicators)),
            "capabilities": sorted(set(capabilities)),
            "dex_classes": sorted(set(dex_classes))[:80],
            "webview_classes": sorted(set(webview_classes))[:20],
            "ssl_signals": ssl_signals[:20],
            "root_signals": root_signals[:20],
        }

    def _extract_dex_strings(self, content: bytes, suffix: Optional[str] = None) -> List[str]:
        strings = []
        for match in self.PRINTABLE_RE.findall(content):
            decoded = match.decode("utf-8", errors="ignore").strip()
            if not decoded:
                continue
            if suffix and not decoded.endswith(suffix):
                continue
            strings.append(decoded)
        unique: List[str] = []
        seen = set()
        for item in strings:
            if item in seen:
                continue
            seen.add(item)
            unique.append(item)
        return unique

    def _extract_dex_method_signatures(self, content: bytes) -> List[str]:
        candidates = []
        for match in self.PRINTABLE_RE.findall(content):
            decoded = match.decode("utf-8", errors="ignore").strip()
            if "->" in decoded and "(" in decoded and ")" in decoded:
                candidates.append(decoded)
            elif "/" in decoded and "(" in decoded and ")" in decoded:
                candidates.append(decoded)
        unique: List[str] = []
        seen = set()
        for item in candidates:
            if item in seen:
                continue
            seen.add(item)
            unique.append(item)
        return unique

    def _build_dex_graph(self, dex_files: List[Dict[str, Any]]) -> Dict[str, Any]:
        classes: List[str] = []
        methods: List[str] = []
        edges: List[Dict[str, str]] = []
        for dex in dex_files:
            class_names = dex.get("class_name_samples", []) or []
            method_names = dex.get("method_name_samples", []) or []
            method_records = dex.get("method_records", []) or []
            class_method_map = dex.get("class_method_map", {}) or {}
            classes.extend(class_names[:20])
            methods.extend(method_names[:40])
            for method in method_names[:40]:
                owner = None
                if "->" in method:
                    owner = method.split("->", 1)[0]
                elif "/" in method:
                    owner = method.rsplit("/", 1)[0]
                if owner:
                    edges.append({"source": owner, "target": method, "kind": "declares"})
            for record in method_records[:80]:
                owner = record.get("owner")
                signature = record.get("signature")
                prototype = record.get("prototype")
                if owner and signature:
                    edges.append({"source": owner, "target": signature, "kind": "proto"})
                    if prototype:
                        edges.append({"source": signature, "target": prototype, "kind": "signature"})
            for owner, encoded_methods in list(class_method_map.items())[:40]:
                for encoded in encoded_methods[:20]:
                    edges.append({"source": owner, "target": encoded, "kind": "class_data"})
        unique_classes = list(dict.fromkeys(classes))[:60]
        unique_methods = list(dict.fromkeys(methods))[:120]
        unique_edges = []
        seen_edges = set()
        for edge in edges:
            key = (edge["source"], edge["target"], edge["kind"])
            if key in seen_edges:
                continue
            seen_edges.add(key)
            unique_edges.append(edge)
        return {
            "class_count": len(unique_classes),
            "method_count": len(unique_methods),
            "classes": unique_classes,
            "methods": unique_methods,
            "string_samples": list(dict.fromkeys([
                sample
                for dex in dex_files
                for sample in (dex.get("string_samples", []) or [])
            ]))[:60],
            "edges": unique_edges[:120],
        }

    def _permission_to_capability(self, permission: str) -> Optional[str]:
        mapping = {
            "android.permission.internet": "network_access",
            "android.permission.send_sms": "sms_access",
            "android.permission.read_sms": "sms_access",
            "android.permission.receive_sms": "sms_access",
            "android.permission.read_contacts": "contacts_access",
            "android.permission.write_contacts": "contacts_access",
            "android.permission.record_audio": "microphone_access",
            "android.permission.camera": "camera_access",
            "android.permission.access_fine_location": "location_access",
            "android.permission.access_coarse_location": "location_access",
            "android.permission.read_external_storage": "storage_access",
            "android.permission.write_external_storage": "storage_access",
        }
        return mapping.get(permission.lower())
