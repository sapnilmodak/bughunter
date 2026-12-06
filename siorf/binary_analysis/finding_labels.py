"""
Shared labels for vulnerability / emulation findings (API + engine).
"""

from typing import Any, Dict, Optional


def emulation_crash_class(crash_type: Optional[str]) -> str:
    """
    Classify a crash from CPUEmulator / Unicorn.

    - emulator_failure: environment or emulator bug, not the target binary's behavior.
    - emulated_target: Unicorn reported an issue while running emulated code.
    """
    ct = (crash_type or "").strip()
    if ct in ("UNICORN_NOT_INSTALLED", "INTERNAL_ERROR"):
        return "emulator_failure"
    return "emulated_target"


def infer_vulnerability_verification(vuln: Any) -> str:
    """
    Default `verification` for API responses (align with orchestrator scan findings).
    """
    if not isinstance(vuln, dict):
        return "static_pattern_match"
    raw = vuln.get("verification")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    t = str(vuln.get("type", "") or "")
    if t == "emulation_engine_error":
        return "emulator_infrastructure"
    if t == "memory_safety_crash":
        return "dynamic_emulation"
    ev = vuln.get("evidence")
    if isinstance(ev, dict):
        src = str(ev.get("source", "") or "")
        if src == "dynamic_emulation":
            cr = ev.get("crash")
            if isinstance(cr, dict):
                ccls = str(cr.get("crash_class", "") or "")
                if ccls == "emulator_failure":
                    return "emulator_infrastructure"
                ctyp = str(cr.get("type", "") or "")
                if ctyp == "INTERNAL_ERROR":
                    return "emulator_infrastructure"
            return "dynamic_emulation"
        if src in {"section_metadata", "binary_header", "import_table", "call_site", "artifact_metadata", "sandbox_replay"}:
            return src
    if t in ("writable_executable_section", "packed_or_obfuscated_binary"):
        return "section_metadata"
    return "static_pattern_match"
