"""
Flutter identification. Compiled Dart (libapp.so) is not disassembled; the only
thing recovered is the package URIs the snapshot keeps as plain strings.
"""

from __future__ import annotations

import re
from typing import List

DART_IMPORT = re.compile(rb"package:[A-Za-z0-9_]+/[A-Za-z0-9_./]{1,200}?\.dart")
MAX_IMPORTS = 500


def dart_package_imports(library: bytes) -> List[str]:
    found = {match.group(0).decode("ascii") for match in DART_IMPORT.finditer(library)}
    return sorted(found)[:MAX_IMPORTS]


def is_dart_snapshot(name: str) -> bool:
    return name.rsplit("/", 1)[-1].lower() == "libapp.so"
