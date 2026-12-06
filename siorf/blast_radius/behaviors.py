"""Malware behavior extraction from a completed binary-analysis result.

This is a small, honest, heuristic *keyword/marker* mapping table -- NOT a machine-learning
model and NOT a disassembler. It reuses `siorf.binary_analysis.findings.recover_vulnerabilities`
(the project's existing single source of binary findings: static scanner output + sandbox
crash-replay findings (`evidence.source == "sandbox_replay"`, see
siorf/binary_analysis/sandbox/crash_triage.py) + in-process dynamic-emulation crash
observations (`evidence.source == "dynamic_emulation"`)) and then pattern-matches each
finding's type/description/evidence text against a short table of well-known malware-behavior
markers (API/import names, crash classifications, filesystem/registry path fragments).

Every behavior is tagged with a best-effort MITRE ATT&CK technique. These tags are a coarse
label for triage, not a certified mapping -- a human analyst should confirm anything this
module flags before treating it as ground truth.

If nothing matches, `extract_behaviors` returns an empty list. That is the EXPECTED, correct
result for a benign or undetermined sample -- this module never fabricates a behavior to avoid
returning "nothing found".
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from siorf.binary_analysis.findings import recover_vulnerabilities

# --------------------------------------------------------------------------------------------- severities
_VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")

# --------------------------------------------------------------------------------------------- the mapping table
# Each row: (kind, mitre_technique, default_severity, regex, why).
# `regex` is matched against a lower-cased blob built from the finding's type + description +
# evidence (see `_haystack`). Order matters only in that the FIRST matching row wins for a given
# finding, so more specific signals are listed before more generic ones. Add a row here to teach
# the module a new marker -- do not add a new code path.
_RULES: List[Dict[str, Any]] = [
    {
        # Confirmed/needs_review reproducible crashes from sandbox replay (crash_triage.py) or
        # heap/stack integrity failures surfaced anywhere else. Not a single clean ATT&CK
        # technique for "the sample reproducibly crashes the host program" -- T1499 (Endpoint
        # Denial of Service) is the closest tactic label available and is used here only as a
        # coarse marker, not a claim that this is a network-facing DoS.
        "kind": "crash_dos",
        "mitre_technique": "T1499",
        "default_severity": "medium",
        "regex": re.compile(r"heap[_ ]corrupt|stack[_ ]buffer|stack smashing|double free|use after free|"
                             r"heap[_ ]buffer|global[_ ]buffer|invalid memory access|reproducible_crash|intermittent_crash"),
        "why": "crash replay / heap or stack integrity failure",
    },
    {
        # ptrace() and /proc/<pid>/mem are the classic Linux process-memory-scraping primitives
        # used to read another process's memory (e.g. dumping credentials held in another
        # process); ReadProcessMemory/MiniDumpWriteDump are the Windows equivalents used against
        # lsass.exe for the same purpose.
        "kind": "credential_access_attempt",
        "mitre_technique": "T1003",
        "default_severity": "high",
        "regex": re.compile(r"\bptrace\b|/proc/\d*\*?/mem|/proc/\[?pid\]?/mem|lsass|readprocessmemory|minidumpwritedump|"
                             r"\bsamlib\b|\blsadump\b"),
        "why": "process-memory access marker associated with credential dumping (ptrace/LSASS/ProcessMemory)",
    },
    {
        # Writes to well-known autostart locations: systemd units/init scripts, XDG autostart,
        # cron, or the Windows "Run" registry keys. This is the textbook persistence mechanism
        # covered by ATT&CK T1547 (Boot or Logon Autostart Execution).
        "kind": "persistence_write",
        "mitre_technique": "T1547",
        "default_severity": "high",
        "regex": re.compile(r"/etc/systemd|/etc/init\.d|\.config/autostart|/etc/cron|crontab|"
                             r"currentversion\\\\?run|software\\\\microsoft\\\\windows\\\\currentversion\\run|"
                             r"\\run\\|hkcu\\software|hklm\\software.*\\run"),
        "why": "write to a known autostart path (systemd/init/cron/XDG autostart) or a Windows Run registry key",
    },
    {
        # Process-injection primitives (write another process's memory, allocate memory in it,
        # then run a thread there) are used for both privilege escalation and defense evasion;
        # ATT&CK files this family under T1055 (Process Injection).
        "kind": "privilege_escalation_attempt",
        "mitre_technique": "T1055",
        "default_severity": "high",
        "regex": re.compile(r"createremotethread|writeprocessmemory|virtualallocex|\bsetuid\b|\bsetgid\b|"
                             r"sedebugprivilege|seimpersonateprivilege|process[_ ]hollowing|process injection"),
        "why": "cross-process memory/thread primitive or explicit privilege token manipulation",
    },
    {
        # Outbound socket primitives: a sample that resolves/calls connect/send/recv is talking
        # to the network, which is the behavior ATT&CK T1071 (Application Layer Protocol) covers
        # for C2/exfiltration channels.
        "kind": "network_connect",
        "mitre_technique": "T1071",
        "default_severity": "medium",
        "regex": re.compile(r"\bconnect\b|\bsocket\b|\bsendto\b|\brecvfrom\b|\bsend\(|\brecv\(|\bwsaconnect\b|"
                             r"\bgetaddrinfo\b|\bgethostbyname\b"),
        "why": "outbound network primitive (connect/socket/send/recv)",
    },
    {
        # execve/CreateProcess*/ShellExecute/WinExec/system/popen are the process-launch and
        # command-execution APIs ATT&CK groups under T1059 (Command and Scripting Interpreter).
        "kind": "process_exec",
        "mitre_technique": "T1059",
        "default_severity": "low",
        "regex": re.compile(r"\bexecve\b|createprocessa|createprocessw|\bcreateprocess\b|shellexecutea|shellexecutew|"
                             r"\bwinexec\b|\bsystem\(|\bpopen\b|/bin/sh|cmd\.exe|powershell"),
        "why": "process-launch / command-execution API",
    },
    {
        # Direct writes/reads targeting credential or secret-bearing files that aren't already
        # covered by the autostart-path rule above. ATT&CK T1565 (Data Manipulation) is the
        # closest fit for "the sample touches a sensitive stored-data file"; this is deliberately
        # last in the table so the more specific rules above get first refusal.
        "kind": "file_write_sensitive",
        "mitre_technique": "T1565",
        "default_severity": "high",
        "regex": re.compile(r"/etc/passwd|/etc/shadow|\\sam\b|system32\\config|\.ssh/authorized_keys|\.ssh\\id_rsa"),
        "why": "write/read targeting a credential- or secret-bearing file path",
    },
]


def _haystack(finding: Dict[str, Any]) -> str:
    """Flatten a finding's type/description/evidence into one lower-case string to match against."""
    parts = [str(finding.get("type") or ""), str(finding.get("description") or "")]
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        try:
            parts.append(json.dumps(evidence, default=str, sort_keys=True))
        except (TypeError, ValueError):
            parts.append(str(evidence))
    return " ".join(parts).lower()


def _source_of(finding: Dict[str, Any]) -> str:
    evidence = finding.get("evidence")
    src = evidence.get("source") if isinstance(evidence, dict) else None
    if isinstance(src, str) and src.strip():
        return src.strip()
    raw = finding.get("verification")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return "unknown"


def _severity_of(finding: Dict[str, Any], default: str) -> str:
    sev = finding.get("severity")
    if isinstance(sev, str) and sev.strip().lower() in _VALID_SEVERITIES:
        return sev.strip().lower()
    return default


def _classify_one(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    hay = _haystack(finding)
    if not hay.strip():
        return None
    for rule in _RULES:
        if rule["regex"].search(hay):
            source = _source_of(finding)
            return {
                "kind": rule["kind"],
                "mitre_technique": rule["mitre_technique"],
                "severity": _severity_of(finding, rule["default_severity"]),
                "source": source if source in ("sandbox_replay", "dynamic_emulation", "static_pattern_match") else "static_scan",
                "detail": {
                    "why": rule["why"],
                    "finding_type": finding.get("type"),
                    "description": (finding.get("description") or "")[:500],
                    "confidence_tier": finding.get("confidence_tier"),
                    "evidence_source": source,
                },
            }
    return None


def extract_behaviors(binary_analysis_result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Classify a completed binary-analysis result into malware behaviors.

    Reuses `siorf.binary_analysis.findings.recover_vulnerabilities` -- the project's existing
    single source of binary findings -- to assemble the full candidate list (static scanner
    findings + sandbox crash-replay findings + dynamic-emulation crash observations), then maps
    each one through the mapping table above. Returns [] when nothing matches; that is expected
    for a benign or undetermined sample, not an error.
    """
    if not isinstance(binary_analysis_result, dict):
        return []
    static_results = binary_analysis_result.get("static_analysis")
    static_results = static_results if isinstance(static_results, dict) else {}
    trusted = bool(static_results.get("instruction_heuristics_trusted", True))
    try:
        findings = recover_vulnerabilities(binary_analysis_result, static_results, trusted)
    except Exception:
        # A malformed/partial stored result must yield "no behaviors found", never a crash.
        fallback = static_results.get("vulnerabilities") or binary_analysis_result.get("vulnerabilities") or []
        findings = [f for f in fallback if isinstance(f, dict)]
    behaviors: List[Dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        behavior = _classify_one(finding)
        if behavior:
            behaviors.append(behavior)
    return behaviors
