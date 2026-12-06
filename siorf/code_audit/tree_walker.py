"""
Tree Walker - Safe in-memory extraction and walk of an uploaded codebase zip.

Never writes extracted entries to disk and never uses zip entry names as
filesystem paths, so zip-slip is structurally impossible. Bounded by total
uncompressed size, file count, per-file size, and nesting depth to reject
zip bombs before any entry is decompressed.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import List, Set, Tuple

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

# Source/text file extensions worth scanning; binary/media/lockfiles are noise for this audit.
ALLOWED_SUFFIXES: Set[str] = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".kt", ".rs", ".cs",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".rb", ".php", ".swift", ".scala",
    ".yml", ".yaml", ".json", ".md", ".sh", ".ps1", ".toml", ".cfg", ".ini",
    ".env", ".txt", ".sql", ".dart", ".vue", ".svelte",
}

ALLOWED_BASENAMES: Set[str] = {"dockerfile", "makefile", "procfile", "jenkinsfile"}

SKIP_DIR_SEGMENTS: Set[str] = {
    ".git", "__pycache__", ".pytest_cache", "node_modules", "dist", "build",
    ".venv", "venv", ".idea", ".vs", ".next", "vendor", "target",
}


@dataclass
class ExtractedFile:
    path: str  # normalized posix relative path, e.g. "siorf/config.py"
    content: str
    size_bytes: int


class ZipBombError(ValueError):
    """Raised when an uploaded zip exceeds safe processing bounds."""


def _is_within_tree(name: str) -> bool:
    """Reject absolute paths and any entry that escapes the archive root via '..'."""
    if not name or name.startswith("/") or name.startswith("\\"):
        return False
    posix = PurePosixPath(name.replace("\\", "/"))
    return ".." not in posix.parts


def _is_skipped_dir(name: str) -> bool:
    parts = PurePosixPath(name.replace("\\", "/")).parts
    return any(p in SKIP_DIR_SEGMENTS or p.startswith(".") and p not in (".env",) for p in parts[:-1])


def extract_source_files(
    zip_bytes: bytes,
    *,
    max_total_uncompressed_bytes: int,
    max_file_count: int,
    max_file_size_bytes: int,
    max_depth: int,
) -> Tuple[List[ExtractedFile], int]:
    """
    Return (files, skipped_count) for in-scope text/source entries in the
    uploaded zip. skipped_count covers directories, unsafe paths, excluded
    dirs, depth/size caps, non-source extensions, and unreadable/undecodable
    entries - so the audit's own file-count reporting stays honest.

    Raises ZipBombError if the archive's declared uncompressed size or entry
    count exceeds the configured caps - checked against zip metadata (ZipInfo)
    before any entry is decompressed via .read().
    """
    if not zipfile.is_zipfile(io.BytesIO(zip_bytes)):
        raise ValueError("Uploaded file is not a valid zip archive")

    files: List[ExtractedFile] = []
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
            if _is_skipped_dir(name):
                skipped += 1
                continue

            normalized = name.replace("\\", "/")
            depth = len(PurePosixPath(normalized).parts)
            if depth > max_depth:
                skipped += 1
                continue

            suffix = PurePosixPath(normalized).suffix.lower()
            base = PurePosixPath(normalized).name.lower()
            # Suffix-less build/run files name the real entrypoints (CMD ["uvicorn", "pkg.app:app"],
            # `python -m pkg.job`), which entrypoint/reachability analysis needs to see.
            is_run_file = base in ALLOWED_BASENAMES or base.startswith("dockerfile")
            if suffix not in ALLOWED_SUFFIXES and not is_run_file:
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

            try:
                content = raw.decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                skipped += 1
                continue

            files.append(ExtractedFile(path=normalized, content=content, size_bytes=len(raw)))

    return files, skipped

