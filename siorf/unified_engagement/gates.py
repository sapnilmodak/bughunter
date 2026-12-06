"""Execution gates for the unified attack-path plan.

This is the line the whole feature is built around: the unified plan is a
*map* of what an attacker could chain, never a trigger. Any step whose
underlying capability is active (code execution, shellcode/binary exploit,
privilege escalation toward an admin boundary) is annotated here with an
explicit, honest gate descriptor. The descriptor states, in machine- and
human-readable form:

  * ``auto_executable: False`` - always. Nothing in this package fires it.
  * ``mode: "operator_gated"`` - a human operator must trigger it, step by
    step, through the module's own already-gated endpoint.
  * ``requires`` - every precondition that endpoint enforces (admin role,
    authorized-target scope, a confirmed finding, the operator's own tooling).

These mirror the real gates already enforced elsewhere so the plan tells the
truth about what execution would take:
  - binary/shellcode  -> siorf/purple_team/shellcode_link.py + the admin-only
    POST /binary-analysis/{id}/exploit endpoint.
  - active web exploit -> the authorized-target, operator-triggered active
    verify-runner (not run from here).
  - metasploit         -> siorf/api/routers/metasploit.py (purple:admin +
    redteam entitlement + authorized_targets row; operator's own msfrpcd).

If you add a new execution path, add its gate here. A step with no active
capability gets the passive review gate (there is nothing to fire).
"""

from __future__ import annotations

from typing import Any, Dict, List

from siorf.exploitation.chain_planner import (
    CAP_CODE_EXECUTION,
    CAP_PRIVILEGE_ESCALATION,
    _matching_capabilities,
)
from siorf.unified_engagement.normalizers import SRC_BINARY

# Capability tags that mean "firing this would run attacker-controlled
# behaviour against the target" - never auto-executable.
_ACTIVE_CAPABILITIES = {CAP_CODE_EXECUTION, CAP_PRIVILEGE_ESCALATION}

# Substrings in a vulnerability name that denote the binary-exploit /
# shellcode path specifically (kept in step with shellcode_link.py).
_BINARY_EXPLOIT_MARKERS = (
    "buffer_overflow", "bufferoverflow", "overflow", "rop", "shellcode",
    "binary_exploit", "use_after_free", "uaf", "format_string",
)

_NEVER_AUTO = "This step is never fired automatically, and never chained. The operator who owns this plan may REQUEST execution; only an admin (poc:execute) actually fires it, one step at a time, through the module's own gated endpoint, and only against a CISO-authorized, in-scope target."


def _passive_gate() -> Dict[str, Any]:
    return {
        "auto_executable": False,
        "mode": "review_only",
        "action": "review",
        "operation": None,
        "requires": [],
        "endpoint": None,
        "note": "No active capability. This is evidence to review; there is nothing to execute.",
    }


# The canonical execution gate is Permission.POC_EXECUTE (admin-only) enforced on
# each active-fire endpoint; the authorized-target allow-list is owned by the CISO
# (Permission.AUTHORIZED_TARGETS_MANAGE) and re-checked inside the endpoint
# (siorf/core/target_authorization.py, fail-closed, localhost-only unless opted in).
# This feature adds only a non-firing request/queue on top; it fires nothing.
def _binary_shellcode_gate() -> Dict[str, Any]:
    return {
        "auto_executable": False,
        "mode": "operator_gated",
        "action": "shellcode_generation",
        "operation": "binary_exploit",
        "requires": [
            "admin executes (poc:execute) — operators/CISO get 403",
            "a linked binary analysis with a CONFIRMED finding",
            "target CISO-authorized (authorized_targets:manage) and in IP scope",
            "one step at a time — never chained, never auto-fired",
        ],
        "endpoint": "POST /api/v1/binary-analysis/{analysis_id}/exploit (poc:execute)",
        "note": _NEVER_AUTO,
    }


def _web_active_exploit_gate() -> Dict[str, Any]:
    return {
        "auto_executable": False,
        "mode": "operator_gated",
        "action": "active_verify",
        "operation": "web_active_exploit",
        "requires": [
            "admin executes (poc:execute) — operators/CISO get 403",
            "target CISO-authorized (authorized_targets:manage) and in IP scope",
            "one step at a time — never chained, never auto-fired",
        ],
        "endpoint": "POST /api/v1/findings/{scan_id}/{finding_index}/active-verify (poc:execute)",
        "note": _NEVER_AUTO,
    }


def classify_step(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Return the execution-gate descriptor for one finding/step.

    Order matters: the binary-exploit path is checked first because its gate
    is the strictest (admin + confirmed finding), so a binary finding that
    also carries a code-execution capability still gets the binary gate.
    """
    if not isinstance(finding, dict):
        return _passive_gate()

    vuln = str(finding.get("vulnerability") or finding.get("type") or "").lower()
    source = str(finding.get("source_scan_type") or "").lower()
    caps = set(_matching_capabilities(vuln))

    is_binary = source == SRC_BINARY or any(m in vuln for m in _BINARY_EXPLOIT_MARKERS)
    if is_binary:
        return _binary_shellcode_gate()

    if caps & _ACTIVE_CAPABILITIES:
        return _web_active_exploit_gate()

    return _passive_gate()


def annotate_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach an ``execution`` gate to every finding (in place) and return it."""
    for f in findings:
        if isinstance(f, dict):
            f["execution"] = classify_step(f)
    return findings


def annotate_chains(
    chains: List[Dict[str, Any]], findings: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """For each serialized chain, tag every step with its gate and roll the
    chain up to a single honest flag: ``auto_executable`` is False for the
    whole chain if ANY step is active, and the chain's required-to-execute set
    is the union of its steps' requirements."""
    for chain in chains:
        chain_requires: List[str] = []
        chain_auto = True
        for step in chain.get("steps", []):
            idx = step.get("finding_index")
            finding = findings[idx] if isinstance(idx, int) and 0 <= idx < len(findings) else {}
            gate = classify_step(finding)
            step["execution"] = gate
            if not gate["auto_executable"]:
                chain_auto = False
            for req in gate["requires"]:
                if req not in chain_requires:
                    chain_requires.append(req)
        chain["execution"] = {
            "auto_executable": chain_auto,  # False whenever any step is active
            "mode": "operator_gated" if not chain_auto else "review_only",
            "requires": chain_requires,
            "note": _NEVER_AUTO if not chain_auto else "All steps are review-only.",
        }
    return chains
