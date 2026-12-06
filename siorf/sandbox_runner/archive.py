"""Bounded extraction of an uploaded source zip (traversal-, link- and bomb-safe)."""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path, PurePosixPath
from typing import IO, Union

MAX_FILES = 50_000
MAX_TOTAL_BYTES = 1024 * 1024 * 1024


class ArchiveError(ValueError):
    pass


def safe_extract(
    source: Union[str, Path, IO[bytes]],
    destination: Path,
    max_files: int = MAX_FILES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> None:
    """Extract regular files and directories only; the size cap applies to bytes actually written."""
    destination.mkdir(parents=True, exist_ok=True)
    written = 0
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        if len(members) > max_files:
            raise ArchiveError(f"archive has more than {max_files} entries")
        for member in members:
            name = PurePosixPath(member.filename.replace("\\", "/"))
            parts = [p for p in name.parts if p not in ("/", ".", "..")]
            if not parts or stat.S_ISLNK(member.external_attr >> 16):
                continue
            target = destination.joinpath(*parts)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as reader, open(target, "wb") as writer:
                    while chunk := reader.read(1024 * 1024):
                        written += len(chunk)
                        if written > max_total_bytes:
                            raise ArchiveError(f"archive expands to more than {max_total_bytes} bytes")
                        writer.write(chunk)
            except (FileExistsError, IsADirectoryError, NotADirectoryError):
                continue  # entries that are both a file and a directory
            if (member.external_attr >> 16) & 0o111:
                target.chmod(0o755)  # build wrappers such as gradlew keep their executable bit
