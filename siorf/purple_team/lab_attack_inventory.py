"""
Read-only walk of the configured red-team lab tree for operator reference.

SIORF never imports or subprocesses these paths — listing only, with strict bounds
to reduce accidental exposure of large/binary trees.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List, Set

# Text-oriented lab artifacts; skip binaries and huge trees by extension.
ALLOWED_SUFFIXES: Set[str] = {
    ".md",
    ".py",
    ".yml",
    ".yaml",
    ".json",
    ".js",
    ".ts",
    ".tsx",
    ".sh",
    ".txt",
    ".toml",
    ".cfg",
    ".ini",
    ".ps1",
    ".bat",
}

SKIP_DIR_NAMES: Set[str] = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "comprehensive_diagrams",  # large PNGs in typical lab trees
    ".snapshots",
    ".idea",
    ".vs",
}

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # still list, but we skip walk into huge "files" only for bytes check on stat? We stat each candidate file; skip if too large? User might want to see 5MB - cap listing size per file: skip if >2MB to avoid OOM on weird mounts


def _safe_relative_to_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def build_red_team_lab_inventory(
    root: Path,
    *,
    max_depth: int = 4,
    limit: int = 400,
) -> Dict[str, Any]:
    """
    Walk ``root`` (must be a directory). Returns { items, by_category, truncated, limits }.
    """
    try:
        root = root.resolve()
    except (OSError, ValueError):
        return {
            "items": [],
            "by_category": {},
            "truncated": False,
            "limits": {"max_depth": max_depth, "max_items": limit},
            "message": "Could not resolve lab root",
        }

    if not root.is_dir():
        return {
            "items": [],
            "by_category": {},
            "truncated": False,
            "limits": {"max_depth": max_depth, "max_items": limit},
            "message": "Lab path is not a directory",
        }

    max_depth = max(1, min(int(max_depth), 8))
    limit = max(1, min(int(limit), 2000))
    items: List[Dict[str, Any]] = []
    truncated = False
    stop = False

    for dirpath, dirnames, filenames in os.walk(str(root), topdown=True, followlinks=False):
        if stop:
            break
        cdir = Path(dirpath)
        try:
            cdir = cdir.resolve()
        except OSError:
            continue
        if not _safe_relative_to_root(root, cdir):
            continue

        rel_dir = cdir.relative_to(root)
        depth = len(rel_dir.parts)
        if depth > max_depth:
            dirnames[:] = []
            continue

        # Prune: hidden/skip dirs, symlinks in dirnames
        new_dirs: List[str] = []
        for d in dirnames:
            if d in SKIP_DIR_NAMES or d.startswith("."):
                continue
            p = cdir / d
            if p.is_symlink():
                continue
            if not p.is_dir():
                continue
            new_dirs.append(d)
        dirnames[:] = new_dirs

        for fn in filenames:
            if len(items) >= limit:
                truncated = True
                stop = True
                break
            if fn.startswith("."):
                continue
            fpath = cdir / fn
            if fpath.is_symlink():
                continue
            if not fpath.is_file():
                continue
            if not _safe_relative_to_root(root, fpath):
                continue
            suf = fpath.suffix.lower()
            if suf not in ALLOWED_SUFFIXES:
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            if st.st_size > MAX_FILE_SIZE_BYTES:
                continue
            rel_file = fpath.resolve().relative_to(root)
            rel_str = str(rel_file).replace("\\", "/")
            parts = rel_str.split("/", 1)
            category = parts[0] if parts else "root"
            items.append(
                {
                    "path": rel_str,
                    "name": fpath.name,
                    "size": int(st.st_size),
                    "category": category,
                }
            )

    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for it in items:
        by_category.setdefault(it["category"], []).append(it)
    for k in by_category:
        by_category[k].sort(key=lambda x: (x["path"]))

    return {
        "items": sorted(items, key=lambda x: x["path"]),
        "by_category": by_category,
        "truncated": truncated,
        "limits": {"max_depth": max_depth, "max_items": limit},
    }
