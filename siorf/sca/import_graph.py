"""
Import graph builder for SCA reachability.

Parses Python imports via the ``ast`` module and JS/TS ``import`` /
``require`` statements from source files inside a zip archive or a
directory tree. The resulting set of imported module/package names is
used by :mod:`siorf.sca.reachability` to score OSV findings.
"""

from __future__ import annotations

import ast
import os
import re
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Dict, Set

# Extensions scanned for import statements.
_PYTHON_EXTS = {".py", ".pyi"}
_JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

# Cap how much source we parse to keep zip-bomb / huge-monorepo scans bounded.
_DEFAULT_MAX_FILES = 5000
_DEFAULT_MAX_FILE_BYTES = 512 * 1024
_DEFAULT_MAX_ENTRIES = 20000

# JS/TS: `import x from 'pkg'`, `import 'pkg'`, `export ... from 'pkg'`,
# `require('pkg')`, `import('pkg')`. Capture the bare specifier (no relative paths).
_JS_FROM_RE = re.compile(
    r"""(?:import|export)\s+(?:[\s\w{},*]+?\s+from\s+)?['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_JS_REQUIRE_RE = re.compile(
    r"""(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)""",
    re.MULTILINE,
)


@dataclass
class ImportGraph:
    """Normalized import set built from application source."""

    imports: Set[str] = field(default_factory=set)
    files_scanned: int = 0
    files_skipped: int = 0
    languages: Dict[str, int] = field(default_factory=dict)

    @property
    def built(self) -> bool:
        """True when at least one source file was successfully scanned."""
        return self.files_scanned > 0


def _top_level_module(name: str) -> str:
    """Return the top-level package/module segment (strip submodules)."""
    name = name.strip()
    if not name or name.startswith("."):
        return ""
    # Scoped npm packages keep @scope/name as the package id.
    if name.startswith("@"):
        parts = name.split("/")
        if len(parts) >= 2:
            return f"{parts[0]}/{parts[1]}"
        return name
    return name.split("/")[0].split(".")[0]


def parse_python_imports(source: str) -> Set[str]:
    """Extract top-level imported module names from Python source via AST."""
    found: Set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return found

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = _top_level_module(alias.name)
                if top:
                    found.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                # Relative import — skip; not a third-party package name.
                continue
            if node.module:
                top = _top_level_module(node.module)
                if top:
                    found.add(top)
    return found


def parse_js_imports(source: str) -> Set[str]:
    """Extract package names from JS/TS import/require/export-from statements."""
    found: Set[str] = set()
    for pattern in (_JS_FROM_RE, _JS_REQUIRE_RE):
        for match in pattern.finditer(source):
            top = _top_level_module(match.group(1))
            if top:
                found.add(top)
    return found


def _decode_source(raw: bytes) -> str | None:
    if not raw or b"\x00" in raw[:1024]:
        return None
    for encoding in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None


def _scan_text(path: str, text: str, graph: ImportGraph) -> None:
    lower = path.lower()
    ext = Path(lower).suffix
    if ext in _PYTHON_EXTS:
        mods = parse_python_imports(text)
        graph.languages["python"] = graph.languages.get("python", 0) + 1
    elif ext in _JS_EXTS:
        mods = parse_js_imports(text)
        graph.languages["javascript"] = graph.languages.get("javascript", 0) + 1
    else:
        graph.files_skipped += 1
        return
    graph.imports.update(mods)
    graph.files_scanned += 1


def build_import_graph_from_directory(
    root: str | Path,
    *,
    max_files: int = _DEFAULT_MAX_FILES,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
) -> ImportGraph:
    """Walk a directory tree and collect imports from Python/JS/TS sources."""
    graph = ImportGraph()
    root_path = Path(root)
    if not root_path.is_dir():
        return graph

    for dirpath, dirnames, filenames in os.walk(root_path):
        # Skip common vendor / VCS noise.
        dirnames[:] = [
            d
            for d in dirnames
            if d not in {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
        ]
        for name in filenames:
            if graph.files_scanned >= max_files:
                return graph
            path = Path(dirpath) / name
            ext = path.suffix.lower()
            if ext not in _PYTHON_EXTS and ext not in _JS_EXTS:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                graph.files_skipped += 1
                continue
            if size > max_file_bytes:
                graph.files_skipped += 1
                continue
            try:
                raw = path.read_bytes()
            except OSError:
                graph.files_skipped += 1
                continue
            text = _decode_source(raw)
            if text is None:
                graph.files_skipped += 1
                continue
            rel = str(path.relative_to(root_path)).replace("\\", "/")
            _scan_text(rel, text, graph)
    return graph


def build_import_graph_from_zip(
    zip_bytes: bytes,
    *,
    max_files: int = _DEFAULT_MAX_FILES,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
    max_entries: int = _DEFAULT_MAX_ENTRIES,
) -> ImportGraph:
    """Extract Python/JS/TS sources from a zip and collect imports."""
    graph = ImportGraph()
    try:
        zf = zipfile.ZipFile(BytesIO(zip_bytes))
    except zipfile.BadZipFile:
        return graph

    with zf:
        for scanned, info in enumerate(zf.infolist()):
            if scanned >= max_entries or graph.files_scanned >= max_files:
                break
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            # Skip vendor / VCS paths inside the archive.
            parts = name.split("/")
            if any(
                p in {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
                for p in parts
            ):
                continue
            ext = Path(name.lower()).suffix
            if ext not in _PYTHON_EXTS and ext not in _JS_EXTS:
                continue
            if info.file_size > max_file_bytes:
                graph.files_skipped += 1
                continue
            try:
                raw = zf.read(info.filename)
            except Exception:  # noqa: BLE001
                graph.files_skipped += 1
                continue
            text = _decode_source(raw)
            if text is None:
                graph.files_skipped += 1
                continue
            _scan_text(name, text, graph)
    return graph


def build_import_graph(
    source: bytes | str | Path,
    *,
    max_files: int = _DEFAULT_MAX_FILES,
    max_file_bytes: int = _DEFAULT_MAX_FILE_BYTES,
) -> ImportGraph:
    """
    Build an import graph from a zip (bytes), a directory path, or a Path.

    ``source`` as ``bytes`` is treated as a zip archive; a string/Path that
    names an existing directory is walked; a string/Path naming a ``.zip``
    file is read and parsed as a zip.
    """
    if isinstance(source, (bytes, bytearray)):
        return build_import_graph_from_zip(
            bytes(source), max_files=max_files, max_file_bytes=max_file_bytes
        )

    path = Path(source)
    if path.is_dir():
        return build_import_graph_from_directory(
            path, max_files=max_files, max_file_bytes=max_file_bytes
        )
    if path.is_file() and path.suffix.lower() == ".zip":
        return build_import_graph_from_zip(
            path.read_bytes(), max_files=max_files, max_file_bytes=max_file_bytes
        )
    return ImportGraph()
