"""SAST finding reachability gating.

The SCA reachability module (``siorf.sca.reachability``) answers a different
question: "is this third-party *package* imported anywhere?". For SAST we want
to know whether the *file a finding lives in* is actually reached from an
application entrypoint, so that a vulnerability in dead/orphaned code can be
de-prioritized relative to one on a live code path.

This builds an intra-repository module graph (who-imports-whom) from the
uploaded source, marks entrypoint files, and computes the set of files
reachable from those entrypoints. Each finding is then annotated with a
``reachability`` block:

    {
        "supported": bool,     # False for languages we can't resolve imports for
        "status": "entrypoint" | "reachable" | "not_imported" | "unknown",
        "reason": str,
    }

It is intentionally conservative: it never deletes or hides findings.
"not_imported" is only claimed when the static import graph can be taken as
complete: an entrypoint was found, nothing in the upload loads code in a way the
graph cannot follow (importlib, plugin discovery, computed require/import,
unparsable source, ...) and no file imports this one. Otherwise the status is
"unknown", which changes nothing. Real entrypoints vary by framework, so even
"not_imported" only lowers a confirmed finding to needs_review (see
siorf/sast/triage.py). Languages without import resolution get
``supported: false`` and are never penalized.
"""

from __future__ import annotations

import ast
import re
from collections import deque
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Sequence, Set, Tuple

# Languages whose intra-repo imports we can resolve well enough to gate on.
_SUPPORTED_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

# Files that are entrypoints by convention even if nothing imports them.
_PY_ENTRYPOINT_NAMES = {
    "main.py", "__main__.py", "app.py", "manage.py", "wsgi.py", "asgi.py",
    "server.py", "cli.py", "run.py", "application.py",
}
_JS_ENTRYPOINT_NAMES = {
    "index.js", "index.ts", "main.js", "main.ts", "server.js", "server.ts",
    "app.js", "app.ts",
}
_PY_MAIN_GUARD = re.compile(r"__name__\s*==\s*['\"]__main__['\"]")
# Next.js / framework route files live under these dirs and are entrypoints.
_JS_ROUTE_HINTS = ("pages/", "app/", "routes/", "api/")

_JS_FROM_RE = re.compile(r"""(?:import|export)[^'"]*from\s+['"]([^'"]+)['"]""")
_JS_REQUIRE_RE = re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)""")
_JS_IMPORT_CALL_RE = re.compile(r"""(?<![\w.])import\(\s*['"]([^'"]+)['"]\s*\)""")

# Ways of loading code that a static import graph cannot follow.
_PY_DYNAMIC_RE = re.compile(
    r"""import_module\s*\(|__import__\s*\(|spec_from_file_location|module_from_spec|SourceFileLoader"""
    r"""|\bimp\.load_(?:source|module)|pkgutil\.(?:iter_modules|walk_packages)|runpy\.run_(?:path|module)"""
    r"""|\bexec\s*\(\s*(?:open|compile)\b|autodiscover|import_string\s*\(|\bentry_points\s*\("""
    r"""|\bINSTALLED_APPS\b|\binclude\(\s*['"]"""
)
_JS_DYNAMIC_RE = re.compile(
    r"""(?<![\w.])(?:require|import)\(\s*(?![\s'")])|require\.context\s*\(|import\.meta\.glob"""
)


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def _language_group(suffix: str) -> str:
    return "py" if suffix == ".py" else "js"


def _norm(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _py_module_id(path: str) -> str:
    """repo/pkg/sub/mod.py -> pkg.sub.mod (best effort, drops leading repo dir
    only when it is a single wrapper folder is NOT assumed; keep full path)."""
    p = _norm(path)
    if p.endswith("__init__.py"):
        p = p[: -len("/__init__.py")] if "/" in p else ""
    elif p.endswith(".py"):
        p = p[:-3]
    return p.replace("/", ".").strip(".")


def _py_imports(source: str) -> Optional[Tuple[Set[str], Set[Tuple[int, str]]]]:
    """Return (absolute module names, {(level, module)} relative imports), or
    None when the source cannot be parsed. ``from a import b`` yields both
    ``a`` and ``a.b``, because ``b`` may be a module."""
    absolute: Set[str] = set()
    relative: Set[Tuple[int, str]] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                absolute.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names if a.name != "*"]
            if node.level and node.level > 0:
                module = node.module or ""
                relative.add((node.level, module))
                relative.update((node.level, f"{module}.{name}".strip(".")) for name in names)
            elif node.module:
                absolute.add(node.module)
                absolute.update(f"{node.module}.{name}" for name in names)
    return absolute, relative


def _js_import_targets(source: str) -> Set[str]:
    targets: Set[str] = set()
    for pattern in (_JS_FROM_RE, _JS_REQUIRE_RE, _JS_IMPORT_CALL_RE):
        for m in pattern.finditer(source):
            spec = m.group(1)
            # Only intra-repo (relative or alias) specifiers matter here.
            if spec.startswith(".") or spec.startswith("@/") or spec.startswith("~/"):
                targets.add(spec)
    return targets


def _resolve_relative(from_path: str, level: int, module: str) -> List[str]:
    """Resolve a Python ``from ..pkg import x`` to candidate module ids."""
    base = PurePosixPath(_norm(from_path))
    # one level = current package (the file's directory)
    parent = base.parent
    for _ in range(level - 1):
        parent = parent.parent
    target = parent
    if module:
        target = target / module.replace(".", "/")
    return [str(target).replace("/", ".").strip(".")]


def _is_entrypoint(path: str, source: str) -> bool:
    name = PurePosixPath(_norm(path)).name
    suf = _suffix(path)
    if suf == ".py":
        if name in _PY_ENTRYPOINT_NAMES:
            return True
        if _PY_MAIN_GUARD.search(source):
            return True
        return False
    # JS/TS
    if name in _JS_ENTRYPOINT_NAMES:
        return True
    norm = _norm(path)
    if any(hint in norm for hint in _JS_ROUTE_HINTS):
        return True
    return False


class _Node:
    __slots__ = ("path", "suffix", "is_entry", "out")

    def __init__(self, path: str, suffix: str, is_entry: bool):
        self.path = path
        self.suffix = suffix
        self.is_entry = is_entry
        self.out: Set[str] = set()  # paths this file imports


def build_reachability(files: Sequence[Tuple[str, str]]) -> Dict[str, Dict[str, object]]:
    """Build a per-file reachability map.

    Args:
        files: sequence of (path, source_text).

    Returns:
        {path: {"supported", "status", "reason"}} for supported-language files.
    """
    nodes: Dict[str, _Node] = {}
    # Index Python module-id -> path, and path stems -> path for JS resolution.
    py_module_to_path: Dict[str, str] = {}
    # Dotted suffixes too: an upload may wrap the project in a folder (or src/).
    py_suffix_to_paths: Dict[str, Set[str]] = {}
    path_set: Set[str] = set()
    # Per language: why the import graph may be incomplete.
    incomplete: Dict[str, str] = {}

    for path, source in files:
        suf = _suffix(path)
        if suf not in _SUPPORTED_SUFFIXES:
            continue
        np = _norm(path)
        path_set.add(np)
        nodes[np] = _Node(np, suf, _is_entrypoint(path, source))
        if suf == ".py":
            module_id = _py_module_id(path)
            py_module_to_path[module_id] = np
            parts = module_id.split(".")
            for start in range(1, len(parts)):
                py_suffix_to_paths.setdefault(".".join(parts[start:]), set()).add(np)

    # Build edges.
    for path, source in files:
        suf = _suffix(path)
        if suf not in _SUPPORTED_SUFFIXES:
            continue
        np = _norm(path)
        node = nodes[np]
        language = _language_group(suf)
        loader = (_PY_DYNAMIC_RE if language == "py" else _JS_DYNAMIC_RE).search(source)
        if loader:
            incomplete.setdefault(language, f"{np} loads code dynamically ({loader.group(0).strip()[:40]})")
        if suf == ".py":
            imports = _py_imports(source)
            if imports is None:
                incomplete.setdefault(language, f"the imports of {np} could not be parsed")
                continue
            absolute, relative = imports
            for mod in absolute:
                # Longest-prefix match against known internal modules.
                hit = _match_py_module(mod, py_module_to_path)
                if hit:
                    node.out.add(hit)
                node.out.update(py_suffix_to_paths.get(mod, ()))
            for level, mod in relative:
                for cand in _resolve_relative(np, level, mod):
                    hit = _match_py_module(cand, py_module_to_path)
                    if hit:
                        node.out.add(hit)
        else:
            for spec in _js_import_targets(source):
                hit = _resolve_js(np, spec, path_set)
                if hit:
                    node.out.add(hit)

    # BFS from all entrypoints.
    reachable: Set[str] = set()
    queue: deque[str] = deque(p for p, n in nodes.items() if n.is_entry)
    seen = set(queue)
    while queue:
        cur = queue.popleft()
        reachable.add(cur)
        for nxt in nodes[cur].out:
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)

    # Also compute "is imported by anyone" for the not_imported signal.
    imported_by_someone: Set[str] = set()
    for n in nodes.values():
        imported_by_someone.update(n.out)

    result: Dict[str, Dict[str, object]] = {}
    any_entry = any(n.is_entry for n in nodes.values())
    for p, n in nodes.items():
        if n.is_entry:
            status, reason = "entrypoint", "file is an application entrypoint"
        elif p in reachable:
            status, reason = "reachable", "reached from an entrypoint via imports"
        elif not any_entry:
            # No entrypoints detected at all: can't judge -> unknown.
            status, reason = "unknown", "no entrypoints detected in upload"
        elif p in imported_by_someone:
            status, reason = "reachable", "imported by another module"
        elif _language_group(n.suffix) in incomplete:
            status = "unknown"
            reason = f"no static import found, but one cannot be ruled out: {incomplete[_language_group(n.suffix)]}"
        else:
            status, reason = "not_imported", "no entrypoint or module imports this file"
        result[p] = {"supported": True, "status": status, "reason": reason}
    return result


def _match_py_module(mod: str, module_to_path: Dict[str, str]) -> Optional[str]:
    """Longest-prefix match of an imported dotted name to an internal module."""
    mod = mod.strip(".")
    if not mod:
        return None
    if mod in module_to_path:
        return module_to_path[mod]
    # try trimming submodule tail: a.b.c -> a.b -> a
    parts = mod.split(".")
    for i in range(len(parts) - 1, 0, -1):
        cand = ".".join(parts[:i])
        if cand in module_to_path:
            return module_to_path[cand]
    return None


def _resolve_js(from_path: str, spec: str, path_set: Set[str]) -> Optional[str]:
    base = PurePosixPath(_norm(from_path)).parent
    if spec.startswith("@/") or spec.startswith("~/"):
        # Common alias for the project root / src. Try both.
        rel = spec[2:]
        candidates = [rel, f"src/{rel}", f"frontend/{rel}"]
        target_bases = [PurePosixPath(c) for c in candidates]
    else:
        target_bases = [base / spec]
    exts = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
            "/index.ts", "/index.tsx", "/index.js", "/index.jsx"]
    for tb in target_bases:
        tbs = str(tb).replace("\\", "/")
        for ext in exts:
            cand = _norm(tbs + ext)
            if cand in path_set:
                return cand
    return None


def gate_findings(
    findings: List[Dict[str, object]],
    reach_map: Dict[str, Dict[str, object]],
) -> Dict[str, int]:
    """Annotate findings in place with a ``reachability`` block. Returns a status
    histogram for reporting; tiering decides what a status means."""
    hist: Dict[str, int] = {}
    for f in findings:
        path = _norm(str(f.get("file") or ""))
        info = reach_map.get(path)
        if info is None:
            info = {"supported": False, "status": "unknown",
                    "reason": "language not supported for reachability"}
        f["reachability"] = info
        status = str(info.get("status"))
        hist[status] = hist.get(status, 0) + 1
    return hist
