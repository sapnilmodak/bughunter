"""Normalize scan targets for storage and duplicate detection."""

from __future__ import annotations

from urllib.parse import urlparse


def normalize_scan_target(target: str) -> str:
    """
    Normalize URL for consistent storage and per-target concurrency checks.

    - Strips whitespace
    - Adds https:// if no scheme
    """
    t = (target or "").strip()
    if not t:
        return t
    if not t.lower().startswith(("http://", "https://")):
        t = "https://" + t
    return t
