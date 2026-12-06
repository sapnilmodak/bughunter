"""
Binary findings assembly - the single source of binary vulnerabilities for
the API, statistics, reports and comparisons.

Kept free of FastAPI/router imports so it can be unit-tested directly; the
router passes in its normalized static results and the instruction-trust
decision.

Rules:
* Findings stored by the current engine carry `confidence_tier` and are kept.
* Findings stored by older engine versions (no tier) came from substring /
  keyword heuristics; they are discarded and regenerated from the stored
  imports, instructions and metadata with the current scanner, so old
  analyses show corrected output without re-upload.
* In-process emulation executes the file's raw bytes from offset 0 (headers
  included) at a fixed address without a loader, imports or input, so a
  fault there is recorded only as a suppressed observation.
* The stored results are never mutated.
"""

from __future__ import annotations

from typing import Any, Dict, List

from siorf.binary_analysis.models import Instruction
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner

TIER_RANK = {"confirmed": 0, "needs_review": 1, "suppressed": 2}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _instructions_from_dicts(items: Any) -> List[Instruction]:
    out: List[Instruction] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            raw_bytes = item.get("bytes", "")
            if isinstance(raw_bytes, str):
                instruction_bytes = bytes.fromhex(raw_bytes) if raw_bytes else b""
            elif isinstance(raw_bytes, bytes):
                instruction_bytes = raw_bytes
            else:
                instruction_bytes = b""
            out.append(Instruction(
                address=int(item.get("address", 0) or 0),
                bytes=instruction_bytes,
                mnemonic=str(item.get("mnemonic", "")),
                operands=[str(op) for op in (item.get("operands", []) or [])],
                length=int(item.get("length", 0) or 0),
                prefixes=[str(prefix) for prefix in (item.get("prefixes", []) or [])],
            ))
        except (TypeError, ValueError):
            continue
    return out


def recover_vulnerabilities(
    results: Dict[str, Any],
    static_results: Dict[str, Any],
    instruction_heuristics_trusted: bool,
) -> List[Dict[str, Any]]:
    existing = static_results.get("vulnerabilities", [])
    existing_list = existing if isinstance(existing, list) else []
    legacy_present = any(isinstance(v, dict) and not v.get("confidence_tier") for v in existing_list)
    # When the stored array mixes tier-less (legacy) entries with tiered
    # ones, every entry in it came from the same two calls this function is
    # about to redo anyway (scan() unconditionally below, scan_artifact_
    # metadata() right after) - keeping the tiered stragglers here as well
    # produced duplicate findings (same signal, two description strings:
    # the stale stored one and the freshly regenerated one) whenever a
    # scanner's wording changed between the analysis's original run and now.
    # Discard the whole stored array in that case instead of partially
    # keeping it, matching this function's own stated contract above.
    recovered: List[Dict[str, Any]] = [] if legacy_present else [
        dict(v) for v in existing_list if isinstance(v, dict) and v.get("confidence_tier")
    ]

    instructions = _instructions_from_dicts(static_results.get("instructions"))
    binary_info = results.get("binary_info", {}) if isinstance(results.get("binary_info"), dict) else {}
    scanner = VulnerabilityScanner()
    imports_list = binary_info.get("imports", [])
    if not isinstance(imports_list, list):
        imports_list = []
    if instructions or imports_list:
        base_addr = int(binary_info.get("base_address", 0) or 0)
        recovered.extend(
            dict(vuln.__dict__)
            for vuln in scanner.scan(
                instructions if instruction_heuristics_trusted else [],
                imports=imports_list,
                base_address=base_addr,
                include_instruction_heuristics=instruction_heuristics_trusted,
            )
        )
    if legacy_present or not recovered:
        recovered.extend(dict(v.__dict__) for v in scanner.scan_artifact_metadata(binary_info))

    dynamic_results = results.get("dynamic_analysis", {}) if isinstance(results.get("dynamic_analysis"), dict) else {}
    for crash in dynamic_results.get("crashes", []) or []:
        if not isinstance(crash, dict):
            continue
        crash_type = str(crash.get("type", "") or "")
        if crash_type == "UNICORN_NOT_INSTALLED":
            continue
        recovered.append({
            "type": "emulation_observation",
            "address": int(crash.get("address", 0) or 0),
            "severity": "info",
            "description": (
                f"Raw-bytes emulation stopped with {crash_type or 'a fault'}; the emulator does not load or run "
                "the program, so this is not evidence of a defect in the binary."
            ),
            "evidence": {"source": "dynamic_emulation", "crash": crash},
            "verification": "emulator_infrastructure",
            "confidence_tier": "suppressed",
        })

    # Real execution in the container sandbox (sandbox/runner.py): each entry
    # is already triaged - confirmed only when two replays crashed identically.
    sandbox = results.get("sandbox_dynamic") if isinstance(results.get("sandbox_dynamic"), dict) else {}
    for crash in sandbox.get("crashes") or []:
        if isinstance(crash, dict) and crash.get("confidence_tier"):
            recovered.append(dict(crash))
    if sandbox.get("status") == "error":
        # Without this, an infra failure (docker missing/unreachable) and a
        # genuinely clean fuzzing run both contribute zero crash findings -
        # indistinguishable in the findings list even though one means
        # "dynamic analysis never ran" and the other means "it ran and found
        # nothing." Surface the blocker explicitly instead.
        recovered.append({
            "type": "sandbox_dynamic_analysis_unavailable",
            "address": 0,
            "severity": "info",
            "description": f"Sandbox dynamic analysis did not run: {sandbox.get('reason', 'unknown error')}",
            "evidence": {"source": "sandbox_dynamic", "reason": sandbox.get("reason"),
                         "location": {"type": "not_applicable"}},
            "verification": "infrastructure_status",
            "confidence_tier": "suppressed",
        })

    base_address = int(binary_info.get("base_address", 0) or 0)
    suspicious_sections = []
    for section in binary_info.get("sections", []) or []:
        if not isinstance(section, dict):
            continue
        permissions = {str(token).upper() for token in (section.get("Permissions", []) or [])}
        if "WRITE" in permissions and "EXECUTE" in permissions:
            recovered.append({
                "type": "writable_executable_section",
                "address": base_address + int(section.get("VirtualAddress", 0) or 0),
                "severity": "high",
                "description": f"Section {section.get('Name') or '<unnamed>'} is mapped both writable and executable",
                "evidence": {"section": section.get("Name"), "permissions": sorted(permissions), "source": "section_metadata"},
                "verification": "section_metadata",
                "confidence_tier": "confirmed",
                "recommendation": "Split code and writable data into separate sections; never map a section W+X.",
            })
        section_name = str(section.get("Name") or "")
        printable_name = section_name.strip() and all(32 <= ord(ch) < 127 for ch in section_name)
        raw_size = int((section.get("SizeOfRawData") or 0) or 0)
        virtual_size = int((section.get("VirtualSize") or 0) or 0)
        if (raw_size > 0 or virtual_size > 0) and (not printable_name or not section.get("Permissions")):
            suspicious_sections.append({
                "name": section_name, "raw_size": raw_size, "virtual_size": virtual_size,
                "permissions": section.get("Permissions", []) or [],
            })

    if suspicious_sections:
        recovered.append({
            "type": "packed_or_obfuscated_binary",
            "address": int(binary_info.get("entry_point", 0) or 0) + base_address,
            "severity": "low",
            "description": "Binary contains sections with non-printable names or no permissions, consistent with packing",
            "evidence": {"source": "section_metadata", "suspicious_sections": suspicious_sections[:10], "count": len(suspicious_sections)},
            "verification": "section_metadata",
            "confidence_tier": "needs_review",
        })

    unique: List[Dict[str, Any]] = []
    seen = set()
    for vuln in recovered:
        if not isinstance(vuln, dict):
            continue
        key = (str(vuln.get("type", "")), int(vuln.get("address", 0) or 0), str(vuln.get("description", "")))
        if key in seen:
            continue
        seen.add(key)
        vuln.setdefault("confidence_tier", "needs_review")
        unique.append(vuln)

    unique.sort(key=lambda v: (
        TIER_RANK.get(str(v.get("confidence_tier")), 3),
        SEVERITY_RANK.get(str(v.get("severity")), 5),
        int(v.get("address", 0) or 0),
    ))
    return unique


def visible(vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Confirmed + needs_review - what a reviewer is shown."""
    return [v for v in vulnerabilities if v.get("confidence_tier") != "suppressed"]
