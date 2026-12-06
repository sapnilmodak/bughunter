"""Bridge between the shellcode/binary-exploit capability and generated
threat-actor scenarios.

Connecting here is metadata only: it tells an operator which emulation phases
involve the binary-exploit/shellcode path, what the platform can build, and
what each phase needs before it will run. It issues no shellcode and starts no
exploit. Actual generation stays behind the dedicated, gated endpoint
POST /purple-team/runs/{run_id}/phases/{phase_id}/exploit, which requires a
linked binary analysis with a confirmed finding (see
siorf/api/routers/purple_team.py) - exactly the same gates as
POST /binary-analysis/{id}/exploit.
"""
from __future__ import annotations

from typing import Any, Dict

# ATT&CK techniques whose emulation on this platform uses the binary-exploit /
# shellcode path (execution_kind "binary_exploit_dev"). Kept in sync with the
# binary_exploit_dev entries in siorf.threat_intel.group_sync.AUTO_TECHNIQUE_KIND.
SHELLCODE_TECHNIQUES = {"T1203", "T1055", "T1620"}

# Declared capability matrix mirroring the dispatch in
# siorf/binary_analysis/shellcode/generator.py (generate_reverse_shell /
# generate_bind_shell / generate_execve). This is a description of what exists,
# not a generator; update it if the generator's branches change.
SHELLCODE_TARGETS: Dict[str, list] = {
    "linux": ["x64", "x86", "arm64", "arm"],
    "windows": ["x64", "x86"],
}
SHELLCODE_PAYLOAD_TYPES = ["reverse_shell", "bind_shell", "execve"]

_PHASE_REQUIREMENT = (
    "Binary-exploit phase: attach a binary analysis with a confirmed finding, then "
    "generate via POST /purple-team/runs/{run_id}/phases/{phase_id}/exploit "
    "(not /execute). Gated by analysis ownership, applicability and the authorized "
    "scope - no shellcode is produced without a confirmed, in-scope finding."
)


def is_shellcode_phase(phase: Dict[str, Any]) -> bool:
    tid = (phase.get("mitre_technique_id") or "").split(".")[0]
    return phase.get("execution_kind") == "binary_exploit_dev" or tid in SHELLCODE_TECHNIQUES


def annotate_phase(phase: Dict[str, Any]) -> Dict[str, Any]:
    """Add shellcode/binary-exploit metadata to a phase in place; a no-op for
    phases that are not binary-exploit. Returns the same phase for chaining."""
    if is_shellcode_phase(phase):
        phase["uses_shellcode"] = True
        phase["requires"] = _PHASE_REQUIREMENT
        phase["shellcode_targets"] = SHELLCODE_TARGETS
    return phase


def shellcode_capabilities() -> Dict[str, Any]:
    """Read-only descriptor of what the shellcode generator can build."""
    return {
        "payload_types": list(SHELLCODE_PAYLOAD_TYPES),
        "targets": {k: list(v) for k, v in SHELLCODE_TARGETS.items()},
        "techniques": sorted(SHELLCODE_TECHNIQUES),
        "note": _PHASE_REQUIREMENT,
    }
