"""
Platform security posture checks for parsed artifacts.
"""

from __future__ import annotations

from typing import Any, Dict, List


class PlatformPostureAnalyzer:
    """Derive mitigation and hardening posture from parsed artifact metadata."""

    def analyze(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        format_name = str(binary_info.get("format") or binary_info.get("artifact_type") or "").lower()
        if format_name == "pe":
            return self._analyze_pe(binary_info)
        if format_name == "elf":
            return self._analyze_elf(binary_info)
        if format_name in {"macho", "pkg", "ipa"}:
            return self._analyze_macho(binary_info)
        if format_name == "apk":
            return self._analyze_apk(binary_info)
        return {"platform": format_name or "generic", "checks": [], "risks": [], "score": 0.0}

    def _analyze_pe(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []
        risks: List[str] = []
        dll_characteristics = int(binary_info.get("dll_characteristics") or 0)
        imports = binary_info.get("imports", []) or []

        aslr = bool(dll_characteristics & 0x0040)
        dep = bool(dll_characteristics & 0x0100)
        checks.append({"name": "ASLR", "enabled": aslr})
        checks.append({"name": "DEP/NX", "enabled": dep})
        if not aslr:
            risks.append("aslr_disabled")
        if not dep:
            risks.append("dep_disabled")

        suspicious_imports = []
        for imp in imports:
            for func in imp.get("Functions", []) or []:
                func_name = str(func.get("Name") or "").lower()
                if func_name in {"virtualprotect", "writeprocessmemory", "createremotethread", "winexec"}:
                    suspicious_imports.append(func_name)
        if suspicious_imports:
            risks.append("suspicious_imports")
            checks.append({"name": "Suspicious Imports", "enabled": False, "details": sorted(set(suspicious_imports))})

        score = sum(1 for check in checks if check.get("enabled")) / max(len(checks), 1)
        return {"platform": "pe", "checks": checks, "risks": risks, "score": round(score, 2)}

    def _analyze_elf(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        # Values come from binary_info["mitigations"] (static_analyzer/mitigations.py,
        # read from ELF headers). A mitigation that could not be determined is
        # reported as unknown, never guessed.
        checks: List[Dict[str, Any]] = []
        risks: List[str] = []
        m = binary_info.get("mitigations") if isinstance(binary_info.get("mitigations"), dict) else {}
        values = {
            "PIE": m.get("pie"),
            "RELRO": None if not m else m.get("relro") in {"partial", "full"},
            "Full RELRO": None if not m else m.get("relro") == "full",
            "NX": m.get("nx"),
            "Stack Canary": m.get("stack_canary"),
        }
        risk_names = {"PIE": "pie_disabled", "RELRO": "relro_missing", "NX": "nx_disabled", "Stack Canary": "stack_canary_absent"}
        for name, value in values.items():
            checks.append({"name": name, "enabled": value, "determined": value is not None})
            if value is False and name in risk_names:
                risks.append(risk_names[name])

        determined = [c for c in checks if c["determined"]]
        score = sum(1 for c in determined if c["enabled"]) / max(len(determined), 1)
        return {"platform": "elf", "checks": checks, "risks": risks, "score": round(score, 2) if determined else None}

    def _analyze_macho(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []
        risks: List[str] = []
        metadata = binary_info.get("metadata", {}) if isinstance(binary_info.get("metadata"), dict) else {}

        ats = metadata.get("ats", {})
        entitlements = metadata.get("entitlements") or binary_info.get("entitlements")
        fat_binary = bool(metadata.get("fat_binary"))
        checks.append({"name": "ATS Strict", "enabled": not bool(ats.get("NSAllowsArbitraryLoads")) if isinstance(ats, dict) else True})
        checks.append({"name": "Entitlements Present", "enabled": bool(entitlements)})
        checks.append({"name": "Fat Binary", "enabled": fat_binary})
        if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads"):
            risks.append("ats_arbitrary_loads")
        if not entitlements:
            risks.append("missing_entitlements_visibility")
        score = sum(1 for check in checks if check.get("enabled")) / max(len(checks), 1)
        return {"platform": "macho", "checks": checks, "risks": risks, "score": round(score, 2)}

    def _analyze_apk(self, binary_info: Dict[str, Any]) -> Dict[str, Any]:
        checks: List[Dict[str, Any]] = []
        risks: List[str] = []
        metadata = binary_info.get("metadata", {}) if isinstance(binary_info.get("metadata"), dict) else {}

        # None means the manifest did not establish the setting; it is neither
        # a pass nor a risk.
        def setting(key: str) -> Any:
            value = metadata.get(key)
            return None if value is None else bool(value)

        exported: Any = None
        if metadata.get("exported_components"):
            exported = True
        elif "exported_components" in metadata and not metadata.get("exported_status_undetermined") \
                and (metadata.get("android_report") or {}).get("status") != "failed":
            exported = False

        for name, risk, value in (
            ("Debuggable Disabled", "debuggable_enabled", setting("debuggable")),
            ("Backup Disabled", "backup_enabled", setting("allow_backup")),
            ("Cleartext Traffic Disabled", "cleartext_traffic", setting("uses_cleartext_traffic")),
            ("Exported Components Restricted", "exported_components", exported),
        ):
            checks.append({"name": name, "enabled": None if value is None else not value,
                           "determined": value is not None})
            if value:
                risks.append(risk)

        determined = [check for check in checks if check["determined"]]
        score = sum(1 for check in determined if check["enabled"]) / max(len(determined), 1)
        return {"platform": "apk", "checks": checks, "risks": risks,
                "score": round(score, 2) if determined else None}
