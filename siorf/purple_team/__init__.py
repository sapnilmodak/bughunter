"""
Purple-team scenario definitions — MITRE ATT&CK–aligned exercise flows.

These are defensive orchestration templates: they do not execute attacks.
They link binary analysis and optional exploit PoC generation to phased exercises.
"""

from .templates import list_builtin_scenarios, get_builtin_scenario
from .lab_integration import flow_steps, get_flow_payload, resolve_stored_lab_root
from .scenarios import get_library_scenario, list_library_scenarios

__all__ = [
    "list_builtin_scenarios",
    "get_builtin_scenario",
    "list_library_scenarios",
    "get_library_scenario",
    "flow_steps",
    "get_flow_payload",
    "resolve_stored_lab_root",
]
