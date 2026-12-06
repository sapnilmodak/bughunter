"""
Bounded, read-only access to an untrusted APK. Nothing is ever extracted to
disk; entries are inflated into memory under hard limits.
"""

from __future__ import annotations

import io
import time
import zipfile
import zlib
from collections import Counter
from contextvars import ContextVar
from typing import Dict, List, Optional

MAX_ENTRIES = 100_000
MAX_TOTAL_UNCOMPRESSED = 4 * 1024 * 1024 * 1024
MAX_ENTRY_SIZE = 64 * 1024 * 1024
MAX_TOTAL_READ = 768 * 1024 * 1024
# Default cumulative limit for one archive opened by the binary_analysis parsers.
MAX_PARSER_TOTAL_BYTES = 1024 * 1024 * 1024
SUSPICIOUS_RATIO = 200
SUSPICIOUS_RATIO_MIN_SIZE = 8 * 1024 * 1024


# time.monotonic() value after which no further entry is read; set by the caller
# running the scan, and inherited by threads started with asyncio.to_thread.
SCAN_DEADLINE: ContextVar[Optional[float]] = ContextVar("siorf_scan_deadline", default=None)


class ArchiveError(ValueError):
    """The archive is invalid or exceeds safety limits."""


def read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    """Inflate one entry without ever producing much more than `limit` bytes.

    `ZipFile.read` inflates the whole stream before cutting it to the declared
    size, so a header that understates the size defeats a declared-size check.
    A sized read bounds the deflate output; bzip2 and LZMA offer no such bound
    in `zipfile`, and Android and iOS packages do not use them.
    """
    name = info.filename
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ArchiveError(f"{name} uses unsupported compression method {info.compress_type}")
    if info.file_size > limit:
        raise ArchiveError(f"{name} is {info.file_size} bytes (limit {limit})")
    if info.flag_bits & 0x1:
        raise ArchiveError(f"{name} has the ZIP encryption flag set and cannot be read")
    try:
        with archive.open(info) as handle:
            content = handle.read(info.file_size + 1)
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError, NotImplementedError, RuntimeError) as exc:
        raise ArchiveError(f"Cannot decompress {name}: {exc}") from exc
    if len(content) > limit:
        raise ArchiveError(f"{name} inflates past its limit of {limit} bytes")
    return content


def read_capped(
    archive: zipfile.ZipFile, name: str, entry_limit: int, total_limit: int = MAX_PARSER_TOTAL_BYTES,
) -> bytes:
    """read_bounded plus a cumulative limit over every read of this open archive.
    Raises KeyError for an absent entry, ArchiveError for a refused one."""
    info = archive.getinfo(name)
    used = getattr(archive, "_siorf_inflated_bytes", 0)
    if info.file_size > total_limit - used:
        raise ArchiveError(f"{name} would exceed the per-archive byte limit of {total_limit}")
    # Charged before reading, so entries that fail part-way still count.
    archive._siorf_inflated_bytes = used + info.file_size
    return read_bounded(archive, info, entry_limit)


class SafeApk:
    def __init__(self, data: bytes) -> None:
        try:
            self._zip = zipfile.ZipFile(io.BytesIO(data), "r")
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as exc:
            raise ArchiveError(f"Not a readable ZIP archive: {exc}") from exc
        infos = self._zip.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ArchiveError(f"Archive has {len(infos)} entries (limit {MAX_ENTRIES})")
        total = sum(info.file_size for info in infos)
        if total > MAX_TOTAL_UNCOMPRESSED:
            raise ArchiveError(f"Archive expands to {total} bytes (limit {MAX_TOTAL_UNCOMPRESSED})")
        self._read_bytes = 0
        self.names: List[str] = [info.filename for info in infos]
        self._infos: Dict[str, zipfile.ZipInfo] = {info.filename: info for info in infos}
        self.anomalies: List[Dict[str, str]] = []
        for name, count in Counter(self.names).items():
            if count > 1:
                self._anomaly("duplicate_entry", name, f"appears {count} times")
        for info in infos:
            parts = info.filename.replace("\\", "/").split("/")
            if ".." in parts or info.filename.startswith(("/", "\\")):
                self._anomaly("path_traversal_name", info.filename, "entry name escapes the archive root")
            if (info.file_size >= SUSPICIOUS_RATIO_MIN_SIZE
                    and info.file_size > SUSPICIOUS_RATIO * max(1, info.compress_size)):
                self._anomaly("extreme_compression_ratio", info.filename,
                              f"{info.compress_size} -> {info.file_size} bytes")

    def _anomaly(self, kind: str, name: str, detail: str) -> None:
        if len(self.anomalies) < 100:
            self.anomalies.append({"kind": kind, "entry": name[:300], "detail": detail})

    def __contains__(self, name: str) -> bool:
        return name in self._infos

    def read(self, name: str, limit: int = MAX_ENTRY_SIZE) -> bytes:
        info = self._infos.get(name)
        if info is None:
            raise ArchiveError(f"{name} is not in the archive")
        deadline = SCAN_DEADLINE.get()
        if deadline is not None and time.monotonic() > deadline:
            raise ArchiveError(f"Scan deadline passed before {name} was read")
        content = read_bounded(self._zip, info, limit)
        self._read_bytes += len(content)
        if self._read_bytes > MAX_TOTAL_READ:
            raise ArchiveError("Total decompressed bytes exceed the analysis limit")
        return content
