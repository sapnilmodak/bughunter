"""JSON-backed purple-team scenario library loader."""

from __future__ import annotations

import json
from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

_LIBRARY_PATH = Path(__file__).resolve().parent / "library.json"


@lru_cache(maxsize=1)
def _load_raw() -> List[Dict[str, Any]]:
    if not _LIBRARY_PATH.is_file():
        return []
    data = json.loads(_LIBRARY_PATH.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        sid = item.get("scenario_id")
        if not sid or not item.get("name") or not isinstance(item.get("phases"), list):
            continue
        row = dict(item)
        row["source"] = row.get("source") or "library"
        out.append(row)
    return out


def reload_library() -> None:
    """Clear cached library (tests / hot-reload)."""
    _load_raw.cache_clear()


def list_library_scenarios() -> List[Dict[str, Any]]:
    """Return deep copies of all library scenarios."""
    return [deepcopy(item) for item in _load_raw()]


def get_library_scenario(scenario_id: str) -> Optional[Dict[str, Any]]:
    """Return one library scenario by id, or None."""
    for item in _load_raw():
        if item.get("scenario_id") == scenario_id:
            return deepcopy(item)
    return None


def library_path() -> Path:
    return _LIBRARY_PATH
