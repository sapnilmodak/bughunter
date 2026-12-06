"""
Secrets Tree Walker - safe in-memory zip extraction for secrets scanning.

Unlike siorf/code_audit/tree_walker.py, this walker:
- Does NOT filter by file extension (secrets can be in any file: .env,
  .pem, .p12, binary keystores, config files with no extension at all).
- Does NOT skip ".git" - a dedicated pass separates ".git/objects/",
  ".git/refs/", "HEAD", and "packed-refs" out for git-history parsing,
  while everything else under ".git/" is ignored (hooks, logs, etc. are
  not part of the object database and carry no historical secret risk).

Same zip-slip/zip-bomb protections as the code_audit walker: bounded by
total uncompressed size, file count, per-file size, and nesting depth,
checked against zip metadata before any entry is decompressed.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

SKIP_DIR_SEGMENTS = {
    "node_modules", "__pycache__", ".pytest_cache", "dist", "build",
    ".venv", "venv", ".idea", ".vs", ".next", "vendor", "target",
}


@dataclass
class ExtractedFile:
    path: str
    content: bytes
    size_bytes: int


class ZipBombError(ValueError):
    """Raised when an uploaded zip exceeds safe processing bounds."""


def _is_within_tree(name: str) -> bool:
    if not name or name.startswith("/") or name.startswith("\\"):
        return False
    posix = PurePosixPath(name.replace("\\", "/"))
    return ".." not in posix.parts


def _git_subpath(normalized: str) -> Optional[str]:
    """Return the path relative to the first `.git/` segment, if present."""
    parts = normalized.split("/")
    for i, part in enumerate(parts):
        if part == ".git":
            return "/".join(parts[i + 1:])
    return None


def _is_skipped_working_tree_dir(parts: Tuple[str, ...]) -> bool:
    return any(p in SKIP_DIR_SEGMENTS for p in parts[:-1])


def extract_repo(
    zip_bytes: bytes,
    *,
    max_total_uncompressed_bytes: int,
    max_file_count: int,
    max_file_size_bytes: int,
    max_depth: int,
) -> Tuple[
    List[ExtractedFile], Dict[str, bytes], Dict[str, str],
    Dict[str, Tuple[bytes, bytes]], int,
]:
    """
    Extract an uploaded zip into:
    - working_tree_files: every non-.git file (extension-agnostic), for
      working-tree content/filename scanning.
    - git_loose_objects: {relative_path_under_objects: bytes} for paths
      shaped like "xx/yyyy..." under .git/objects/ (excludes the "pack/" dir).
    - git_refs_text: {relative_path_under_.git: decoded_text} for
      refs/heads/*, refs/tags/*, and packed-refs.
    - git_packs: {basename: (pack_bytes, idx_bytes)} for every packfile
      found under .git/objects/pack/ that has BOTH a .pack and .idx file
      present (a .pack without a matching .idx can't be resolved and is
      dropped).
    - skipped_count.

    Raises ZipBombError if declared uncompressed size/entry count exceeds caps.
    """
    if not zipfile.is_zipfile(io.BytesIO(zip_bytes)):
        raise ValueError("Uploaded file is not a valid zip archive")

    working_tree_files: List[ExtractedFile] = []
    git_loose_objects: Dict[str, bytes] = {}
    git_refs_text: Dict[str, str] = {}
    git_head_text: str | None = None
    pack_file_bytes: Dict[str, bytes] = {}
    pack_idx_bytes: Dict[str, bytes] = {}
    skipped = 0

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as archive:
        infos = archive.infolist()

        if len(infos) > max_file_count:
            raise ZipBombError(
                f"Archive contains {len(infos)} entries, exceeds cap of {max_file_count}"
            )

        total_declared = sum(i.file_size for i in infos)
        if total_declared > max_total_uncompressed_bytes:
            raise ZipBombError(
                f"Archive declares {total_declared} uncompressed bytes, "
                f"exceeds cap of {max_total_uncompressed_bytes}"
            )

        for info in infos:
            name = info.filename
            if info.is_dir():
                continue
            if not _is_within_tree(name):
                logger.warning("Skipping zip entry with unsafe path: %s", name)
                skipped += 1
                continue

            normalized = name.replace("\\", "/")
            # Strip a single leading top-level directory if the zip wraps
            # everything in one folder (e.g. "myrepo/.git/...", "myrepo/src/...")
            # so ".git" is recognized regardless of that wrapper.
            depth = len(PurePosixPath(normalized).parts)
            if depth > max_depth:
                skipped += 1
                continue
            if info.file_size > max_file_size_bytes:
                skipped += 1
                continue

            try:
                raw = archive.read(info)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed to read zip entry %s: %s", name, exc)
                skipped += 1
                continue

            git_subpath = _git_subpath(normalized)
            if git_subpath is not None:
                if git_subpath == "HEAD":
                    git_head_text = raw.decode("utf-8", errors="replace")
                elif git_subpath == "packed-refs":
                    git_refs_text["packed-refs"] = raw.decode("utf-8", errors="replace")
                elif git_subpath.startswith("refs/heads/") or git_subpath.startswith("refs/tags/"):
                    git_refs_text[git_subpath] = raw.decode("utf-8", errors="replace")
                elif git_subpath.startswith("objects/pack/"):
                    pack_name = git_subpath[len("objects/pack/"):]
                    if pack_name.endswith(".pack"):
                        pack_file_bytes[pack_name[:-5]] = raw
                    elif pack_name.endswith(".idx"):
                        pack_idx_bytes[pack_name[:-4]] = raw
                elif git_subpath.startswith("objects/"):
                    rel = git_subpath[len("objects/"):]
                    parts = rel.split("/")
                    if len(parts) == 2 and len(parts[0]) == 2 and len(parts[1]) == 38:
                        git_loose_objects[rel] = raw
                continue

            parts = PurePosixPath(normalized).parts
            if _is_skipped_working_tree_dir(parts):
                skipped += 1
                continue

            working_tree_files.append(
                ExtractedFile(path=normalized, content=raw, size_bytes=len(raw))
            )

        if git_head_text is not None:
            git_refs_text["HEAD"] = git_head_text

    pack_pairs = sorted(set(pack_file_bytes.keys()) & set(pack_idx_bytes.keys()))
    packs_out: Dict[str, Tuple[bytes, bytes]] = {
        name: (pack_file_bytes[name], pack_idx_bytes[name]) for name in pack_pairs
    }

    return working_tree_files, git_loose_objects, git_refs_text, packs_out, skipped
