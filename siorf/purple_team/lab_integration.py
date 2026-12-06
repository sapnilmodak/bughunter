"""
External red-team lab path resolution (stored in SIORF database, not environment).

Optional fall-back: when the database has no path, ``SIORF_RED_TEAM_LAB_ROOT`` (or
``RED_TEAM_LAB_ROOT``) is resolved so Docker deployments can mount the lab at a
fixed in-container path without saving a host path in the DB.

Flow copy for the Purple Team API is loaded from ``data/flow_definition.json`` (shipped
with the package) so operators can patch text without code changes.

This module — and lab_attack_inventory.py's directory walk — only ever resolve
paths and list files for operator reference; neither imports, subprocesses, nor
otherwise executes anything under the configured lab path. This is separate from
phase execution (see siorf/purple_team/phase_executors.py), which does invoke
real scan/exploit engines, but only against rows in authorized_targets — never
against files discovered by this lab browser.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

_FLOW_JSON = Path(__file__).resolve().parent / "data" / "flow_definition.json"


@lru_cache(maxsize=1)
def _load_flow_definition_raw() -> Dict[str, Any]:
    if not _FLOW_JSON.is_file():
        raise FileNotFoundError(
            f"Purple team flow definition missing: {_FLOW_JSON}. "
            "Restore siorf/purple_team/data/flow_definition.json from the distribution."
        )
    with _FLOW_JSON.open(encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("flow_definition.json must contain a JSON object")
    steps = data.get("flow_steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("flow_definition.json: flow_steps must be a non-empty array")
    if not all(isinstance(s, str) and s.strip() for s in steps):
        raise ValueError("flow_definition.json: each flow_steps entry must be a non-empty string")
    desc = data.get("description")
    if not isinstance(desc, str) or not desc.strip():
        raise ValueError("flow_definition.json: description must be a non-empty string")
    flag = data.get("siorf_flow_required")
    if not isinstance(flag, bool):
        raise ValueError("flow_definition.json: siorf_flow_required must be a boolean")
    return data


def get_flow_payload() -> Dict[str, Any]:
    """Return API-ready flow metadata (excluding lab status, which comes from the DB)."""
    raw = _load_flow_definition_raw()
    return {
        "siorf_flow_required": raw["siorf_flow_required"],
        "description": raw["description"],
        "flow_steps": list(raw["flow_steps"]),
    }


def flow_steps() -> List[str]:
    """Canonical SIORF-side steps when combining external lab with purple team."""
    return list(get_flow_payload()["flow_steps"])


@dataclass(frozen=True)
class ExternalLabStatus:
    """Resolved status for operator UI."""

    source: str
    configured: bool
    path_exists: bool
    resolved_path: Optional[str]
    updated_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "configured": self.configured,
            "path_exists": self.path_exists,
            "resolved_path": self.resolved_path,
            "updated_at": self.updated_at,
        }


def resolve_stored_lab_root(stored: str, updated_at: Optional[float] = None) -> ExternalLabStatus:
    """
    Resolve lab root from database value. Does not execute code under the path.

    Args:
        stored: Raw path string from DB (may be empty).
        updated_at: Optional DB timestamp for display.
    """
    raw = (stored or "").strip()
    if not raw:
        return ExternalLabStatus(
            source="database",
            configured=False,
            path_exists=False,
            resolved_path=None,
            updated_at=updated_at,
        )
    try:
        p = Path(raw).expanduser().resolve(strict=False)
    except (OSError, ValueError):
        return ExternalLabStatus(
            source="database",
            configured=True,
            path_exists=False,
            resolved_path=raw,
            updated_at=updated_at,
        )
    exists = p.is_dir()
    return ExternalLabStatus(
        source="database",
        configured=True,
        path_exists=exists,
        resolved_path=str(p),
        updated_at=updated_at,
    )


def _env_default_lab_root() -> str:
    """Unquoted path from environment; empty if unset."""
    for key in ("SIORF_RED_TEAM_LAB_ROOT", "RED_TEAM_LAB_ROOT"):
        raw = os.environ.get(key)
        if raw and str(raw).strip():
            return str(raw).strip()
    return ""


def resolve_effective_lab_status(
    stored_from_db: str, updated_at: Optional[float] = None
) -> ExternalLabStatus:
    """
    Lab status for API/UI: database path wins if set; otherwise optional env default.

    Use this for ``get_lab_status`` so container-local paths (e.g. ``/opt/siorf-red-team-lab``)
    work when operators mount the repo's ``red_team/`` and set ``SIORF_RED_TEAM_LAB_ROOT``,
    without persisting a Windows path that does not exist inside the API container.
    """
    raw = (stored_from_db or "").strip()
    if raw:
        return resolve_stored_lab_root(raw, updated_at)

    env_path = _env_default_lab_root()
    if not env_path:
        return ExternalLabStatus(
            source="database",
            configured=False,
            path_exists=False,
            resolved_path=None,
            updated_at=updated_at,
        )

    try:
        p = Path(env_path).expanduser().resolve(strict=False)
    except (OSError, ValueError):
        return ExternalLabStatus(
            source="environment",
            configured=True,
            path_exists=False,
            resolved_path=env_path,
            updated_at=updated_at,
        )
    exists = p.is_dir()
    return ExternalLabStatus(
        source="environment",
        configured=True,
        path_exists=exists,
        resolved_path=str(p),
        updated_at=updated_at,
    )
