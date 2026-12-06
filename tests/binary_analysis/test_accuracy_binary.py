"""
Accuracy regression tests for binary findings: symbol matching, tiers,
header-derived mitigations, and the API recovery layer.
"""

import os

import pytest

from siorf.binary_analysis.models import Instruction
from siorf.binary_analysis.static_analyzer.mitigations import (
    canary_from_symbols,
    check_mitigations,
    findings_from_mitigations,
)
from siorf.binary_analysis.static_analyzer.vulnerability_scanner import VulnerabilityScanner, normalize_symbol

from siorf.benchmarks.elf_fixtures import (  # noqa: E402
    DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, EM_AARCH64, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, build_elf,
)


# ─────────────────────────── symbols / imports ───────────────────────────

@pytest.mark.parametrize("raw,expected", [
    ("_strcpy", "strcpy"), ("__imp_strcpy", "strcpy"), ("strcpy@plt", "strcpy"),
    ("strcpy@@GLIBC_2.2.5", "strcpy"), ("j_strcpy", "strcpy"), ("__isoc99_scanf", "scanf"),
    ("GetSystemInfo", "getsysteminfo"),
])
def test_normalize_symbol(raw, expected):
    assert normalize_symbol(raw) == expected


def _imports(*names, dll="msvcrt.dll"):
    return [{"DLL": dll, "Functions": [{"Name": n, "RVA": 0x1000 + i * 8} for i, n in enumerate(names)]}]


def test_substring_names_do_not_match():
    vulns = VulnerabilityScanner().scan([], imports=_imports(
        "GetSystemInfo", "GetSystemTimeAsFileTime", "SystemParametersInfoW", "ShellExecuteExW", "RtlExecuteRoutine",
    ))
    assert vulns == []


def test_import_tiers():
    vulns = {v.type: v for v in VulnerabilityScanner().scan([], imports=_imports("gets", "strcpy", "memcpy", "printf", "system"))}
    assert vulns["unsafe_input_api"].confidence_tier == "confirmed"
    assert vulns["unbounded_copy_api"].confidence_tier == "needs_review"
    assert vulns["command_execution_api"].confidence_tier == "needs_review"
    assert vulns["memory_copy_api"].confidence_tier == "suppressed"
    assert vulns["format_capable_api"].confidence_tier == "suppressed"


def test_call_site_matching_is_exact():
    calls = [
        Instruction(0x10, b"", "call", ["<GetSystemTimeAsFileTime>"], 5, prefixes=[]),
        Instruction(0x20, b"", "call", ["0x401020 <strcpy@plt>"], 5, prefixes=[]),
        Instruction(0x30, b"", "call", ["<printf@plt>"], 5, prefixes=[]),
    ]
    vulns = VulnerabilityScanner().scan(calls, imports=[], include_instruction_heuristics=True)
    call_sites = [v for v in vulns if v.evidence.get("source") == "call_site"]
    assert [(v.address, v.type) for v in call_sites] == [(0x20, "unbounded_copy_api_call")]


def test_metadata_tiers_and_removed_noise():
    vulns = VulnerabilityScanner().scan_artifact_metadata({
        "artifact_type": "apk",
        "indicators": ["android_debuggable", "root_detection_logic", "android_exported_components"],
        "urls": [f"https://example{i}.com" for i in range(40)],
        "metadata": {"fingerprints": ["okhttp"], "exported_components": ["MainActivity"]},
        "capabilities": ["webview"],
    })
    by_type = {v.type: v for v in vulns}
    assert by_type["android_debuggable_build"].confidence_tier == "confirmed"
    assert by_type["android_exposed_components"].confidence_tier == "needs_review"
    assert by_type["root_detection_evasion_surface"].confidence_tier == "suppressed"
    assert by_type["webview_execution_surface"].confidence_tier == "suppressed"
    assert "high_external_dependency_surface" not in by_type
    assert "platform_fingerprint" not in by_type


def test_universal_parser_secret_filter():
    from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser

    parser = UniversalArtifactParser()
    data = (b'password="changeme" token=REPLACE_ME_PLEASE api_key="your-api-key" '
            b'secret="9fK2qLm7Xv4RtB8wZ3nP"')
    secrets = parser._extract_secrets(data)
    assert len(secrets) == 1
    assert "9fK2qLm7Xv4RtB8wZ3nP" not in str(secrets)  # redacted


# ─────────────────────────── mitigations ───────────────────────────

def test_elf_exec_stack_no_pie_no_relro(tmp_path):
    path = build_elf(tmp_path / "a", e_type=ET_EXEC, stack_flags=PF_R | PF_W | PF_X)
    m = check_mitigations(path)
    assert (m["nx"], m["pie"], m["relro"]) == (False, False, "none")
    tiers = {f["type"]: f["confidence_tier"] for f in findings_from_mitigations(m)}
    assert tiers == {"executable_stack": "confirmed", "pie_disabled": "confirmed", "relro_missing": "confirmed"}


def test_elf_missing_gnu_stack_x86_is_executable_but_arm64_is_not(tmp_path):
    assert check_mitigations(build_elf(tmp_path / "x", gnu_stack=False))["nx"] is False
    assert check_mitigations(build_elf(tmp_path / "y", gnu_stack=False, machine=EM_AARCH64))["nx"] is True


def test_elf_hardened_pie_full_relro(tmp_path):
    path = build_elf(tmp_path / "b", e_type=ET_DYN, interp=True, relro=True,
                     dyn_tags=[(DT_FLAGS, 0x8), (DT_FLAGS_1, 0x08000001)])
    m = check_mitigations(path)
    assert (m["nx"], m["pie"], m["relro"], m["kind"]) == (True, True, "full", "executable")
    # Stack-canary status is unknown without a symbol table, so it is not reported.
    assert m["stack_canary"] is None
    assert findings_from_mitigations(m) == []


def test_elf_partial_relro_is_not_reported(tmp_path):
    m = check_mitigations(build_elf(tmp_path / "c", e_type=ET_DYN, interp=True, relro=True, dyn_tags=[]))
    assert m["relro"] == "partial"
    assert not [f for f in findings_from_mitigations(m) if f["type"] == "relro_missing"]


def test_shared_library_is_not_flagged_for_pie(tmp_path):
    m = check_mitigations(build_elf(tmp_path / "lib.so", e_type=ET_DYN, relro=True, dyn_tags=[(DT_BIND_NOW, 0)]))
    assert m["kind"] == "shared_library" and m["pie"] is None
    assert not [f for f in findings_from_mitigations(m) if f["type"] == "pie_disabled"]


def test_canary_from_symbols():
    assert canary_from_symbols(["main", "__stack_chk_fail"], True) is True
    assert canary_from_symbols(["main"], True) is False
    assert canary_from_symbols([], False) is None


def test_non_binary_returns_empty(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hello")
    assert check_mitigations(str(p)) == {}


@pytest.mark.skipif(not os.path.exists(r"C:\Windows\System32\notepad.exe"), reason="Windows system binary not available")
def test_pe_system_binary_is_fully_hardened():
    m = check_mitigations(r"C:\Windows\System32\notepad.exe")
    assert m["format"] == "pe" and m["bits"] == 64
    assert m["nx"] is True and m["aslr"] is True and m["high_entropy_va"] is True and m["cfg"] is True
    assert [f for f in findings_from_mitigations(m) if f["confidence_tier"] == "confirmed"] == []


def test_metadata_scanner_emits_mitigation_findings(tmp_path):
    m = check_mitigations(build_elf(tmp_path / "d", stack_flags=PF_R | PF_W | PF_X))
    vulns = VulnerabilityScanner().scan_artifact_metadata({"format": "elf", "mitigations": m})
    assert {v.type for v in vulns if v.confidence_tier == "confirmed"} >= {"executable_stack", "pie_disabled"}


# ─────────────────────────── API recovery layer ───────────────────────────

def test_recover_vulnerabilities_regenerates_legacy_and_demotes_emulation():
    from siorf.binary_analysis.findings import recover_vulnerabilities, visible

    def _recover_vulnerabilities(r):
        return recover_vulnerabilities(r, r["static_analysis"], False)

    def _visible_vulnerabilities(r):
        return visible(_recover_vulnerabilities(r))

    legacy = [
        {"type": "command_injection", "address": 0x10, "severity": "critical",
         "description": "Potential command injection function call", "evidence": {"function": "GetSystemInfo"}},
        {"type": "platform_fingerprint", "address": 0, "severity": "low", "description": "fp"},
    ]
    results = {
        "static_analysis": {"vulnerabilities": legacy, "instructions": [], "instruction_heuristics_trusted": False},
        "binary_info": {
            "format": "pe",
            "imports": _imports("GetSystemInfo", "gets"),
            "sections": [{"Name": ".text", "Permissions": ["READ", "EXECUTE"], "VirtualAddress": 0x1000, "SizeOfRawData": 10}],
        },
        "dynamic_analysis": {"crashes": [{"type": "INVALID_MEM_READ", "address": 0x41414141, "crash_class": "emulated_target"}]},
    }
    snapshot = [dict(v) for v in legacy]
    all_v = _recover_vulnerabilities(results)
    shown = _visible_vulnerabilities(results)

    assert results["static_analysis"]["vulnerabilities"] == snapshot  # stored data not mutated
    assert not any(v["type"] in {"command_injection", "platform_fingerprint", "memory_safety_crash"} for v in all_v)
    assert [v["type"] for v in shown] == ["unsafe_input_api"]
    emu = [v for v in all_v if v["type"] == "emulation_observation"]
    assert emu and emu[0]["confidence_tier"] == "suppressed"
    # Calling twice yields the same list (no accumulation).
    assert _recover_vulnerabilities(results) == all_v
