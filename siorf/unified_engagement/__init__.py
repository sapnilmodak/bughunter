"""Unified Engagement - brings every per-module result into one place.

This package does NOT run any engine and NEVER executes an exploit. It takes
findings a scan/analysis already produced (web DAST, recon, binary/APK
analysis, code audit), normalizes them into the single finding shape the
existing attack-graph / chain-planner consume, and composes ONE cross-module
attack-path plan over the combination.

Every exploitation step in that plan carries an execution gate (see
``gates.py``): the plan is a map, not a trigger. Shellcode and active-exploit
steps stay exactly as gated as they already are elsewhere in the codebase -
admin-only, authorized-scope, confirmed-finding-required, operator-triggered -
and are never fired automatically from here.
"""

from siorf.unified_engagement.planner import build_unified_plan
from siorf.unified_engagement.service import UnifiedEngagementService

__all__ = ["build_unified_plan", "UnifiedEngagementService"]
