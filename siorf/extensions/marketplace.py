"""
Local extension catalog: what is in the server's plugin directory.

Browsing never executes plugin code. Files are read as bytes, hashed, and inspected with ``ast``
only; nothing is imported. There is no remote marketplace and nothing is downloaded. Installing is
done by the admin-only ``POST /api/v1/extensions/install`` route.

Metadata is taken from an optional module-level literal::

    __plugin_metadata__ = {"name": "MyPlugin", "version": "1.2.0", "description": "...",
                           "author": "...", "category": "...", "dependencies": ["Other>=1.0,<2"]}

and otherwise from literal ``self.name`` / ``self.version`` / ``self.description`` assignments in
the plugin class, falling back to the same defaults ``SIORFPlugin`` uses.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

MAX_FILES = 200
MAX_FILE_BYTES = 512 * 1024
MAX_WALK = 5000
MAX_DEPENDENCIES = 30

_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_. -]{0,99}$")
_VERSION = re.compile(r"^v?\d+(?:\.\d+){0,5}(?:[-+.]?[A-Za-z0-9.]+)?$")
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_][A-Za-z0-9_.-]*(?: [A-Za-z0-9_.-]+)*)\s*(.*)$")
_CONSTRAINT = re.compile(r"^(==|!=|>=|<=|>|<)\s*(v?\d+(?:\.\d+){0,5})$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def parse_allowlist(value: Any) -> Optional[frozenset]:
    """None means "no allowlist configured". Anything configured but unreadable allows nothing."""
    if value is None:
        return None
    if isinstance(value, str):
        value = re.split(r"[\s,]+", value)
    if not isinstance(value, Iterable):
        return frozenset()
    return frozenset(h for h in (str(v).strip().lower() for v in value) if _SHA256.match(h))


def version_key(version: str) -> Tuple[Tuple[int, ...], int]:
    """Numeric release parts, then pre-releases ("1.0-rc1") before the release itself."""
    match = re.match(r"^v?(\d+(?:\.\d+)*)(.*)$", version.strip())
    if not match:
        return ((), 0)
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    suffix = match.group(2)
    return (tuple(parts), 1 if not suffix or suffix.startswith("+") else 0)


def parse_requirement(spec: str) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    match = _REQUIREMENT.match(spec)
    if not match:
        return None
    constraints = []
    for raw in filter(None, (c.strip() for c in match.group(2).split(","))):
        parsed = _CONSTRAINT.match(raw)
        if not parsed:
            return None
        constraints.append((parsed.group(1), parsed.group(2)))
    return match.group(1).strip(), constraints


def satisfies(version: str, constraints: List[Tuple[str, str]]) -> bool:
    have = version_key(version)
    checks = {"==": lambda w: have == w, "!=": lambda w: have != w, ">=": lambda w: have >= w,
              "<=": lambda w: have <= w, ">": lambda w: have > w, "<": lambda w: have < w}
    return all(checks[op](version_key(wanted)) for op, wanted in constraints)


def _base_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else ""


def _plugin_class(tree: ast.Module) -> Optional[ast.ClassDef]:
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef)]
    plugin_names = {"SIORFPlugin"}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            plugin_names.update(a.asname for a in node.names if a.name == "SIORFPlugin" and a.asname)
    found: Dict[str, ast.ClassDef] = {}
    changed = True
    while changed:
        changed = False
        for node in classes:
            if node.name not in found and any(_base_name(b) in plugin_names for b in node.bases):
                found[node.name] = node
                plugin_names.add(node.name)
                changed = True
    # The loader instantiates the first SIORFPlugin subclass in name order.
    return found[min(found)] if found else None


def _literal_attributes(cls: ast.ClassDef) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for node in ast.walk(cls):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for target in node.targets:
                if (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                        and target.value.id == "self" and target.attr in ("name", "version", "description")):
                    out[target.attr] = node.value.value
    return out


def inspect_source(source: bytes) -> Dict[str, Any]:
    """Static metadata for one plugin file. Never executes or imports the source."""
    info: Dict[str, Any] = {"is_plugin": False, "class_name": None, "name": None, "version": None,
                            "description": "", "author": "", "category": "", "dependencies": [],
                            "errors": [], "warnings": []}
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        line = f" at line {exc.lineno}" if isinstance(exc, SyntaxError) and exc.lineno else ""
        info["errors"].append(f"Not valid Python{line}")
        return info

    metadata: Dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "__plugin_metadata__" for t in node.targets):
            try:
                value = ast.literal_eval(node.value)
                if not isinstance(value, dict):
                    raise ValueError
                metadata = value
            except (ValueError, TypeError, SyntaxError, RecursionError, MemoryError):
                info["errors"].append("__plugin_metadata__ must be a literal dictionary")

    cls = _plugin_class(tree)
    attributes: Dict[str, str] = {}
    if cls is None:
        info["errors"].append("No SIORFPlugin subclass found by static inspection")
    else:
        info.update(is_plugin=True, class_name=cls.name)
        attributes = _literal_attributes(cls)

    def text(key: str, default: str, limit: int) -> str:
        value = metadata.get(key, attributes.get(key, default))
        if not isinstance(value, str):
            info["errors"].append(f"{key} must be a string")
            return default
        return value.strip()[:limit]

    name = text("name", cls.name if cls else "", 100)
    version = text("version", "1.0.0", 50)
    info["description"] = text("description", (ast.get_docstring(cls) or "") if cls else "", 1000)
    info["author"] = text("author", "", 200)
    info["category"] = text("category", "", 100)
    if cls is not None:
        if not _NAME.match(name):
            info["errors"].append("Plugin name is empty or has unsupported characters")
        if not _VERSION.match(version):
            info["errors"].append("Version is not a dotted number such as 1.2.0")
        if "name" in metadata and metadata.get("name") != attributes.get("name", cls.name):
            info["warnings"].append("Metadata name differs from the class's runtime name")
    info["name"], info["version"] = name or None, version

    dependencies = metadata.get("dependencies", [])
    if not isinstance(dependencies, (list, tuple)) or len(dependencies) > MAX_DEPENDENCIES:
        info["errors"].append(f"dependencies must be a list of at most {MAX_DEPENDENCIES} strings")
        dependencies = []
    for spec in dependencies:
        if not isinstance(spec, str) or len(spec) > 200 or parse_requirement(spec) is None:
            info["errors"].append("A dependency is not in the form 'Name' or 'Name>=1.0,<2'")
        else:
            info["dependencies"].append(spec.strip())
    return info


class ExtensionMarketplace:
    """Read-only catalog of the local plugin directory."""

    def __init__(self, plugin_directory: Path, sha256_allowlist: Optional[Iterable[str]] = None):
        self.plugin_directory = Path(plugin_directory)
        self.allowlist = None if sha256_allowlist is None else parse_allowlist(sha256_allowlist)

    def _files(self) -> Tuple[List[Path], bool]:
        found: List[Path] = []
        walked = 0
        for root, dirs, files in os.walk(self.plugin_directory, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__" and not d.startswith("."))
            for name in sorted(files):
                walked += 1
                if walked > MAX_WALK or len(found) >= MAX_FILES:
                    return found, True
                if name.endswith(".py") and name != "__init__.py" and not name.startswith("."):
                    found.append(Path(root) / name)
        return found, False

    def _entry(self, path: Path) -> Dict[str, Any]:
        relative = path.relative_to(self.plugin_directory).as_posix()
        entry: Dict[str, Any] = {"file": relative, "sha256": None, "size": None, "allowlist": "not_enforced"}
        entry.update(inspect_source(b""))
        entry["errors"] = []
        try:
            if self.plugin_directory.resolve() not in path.resolve().parents:
                entry["errors"].append("Links outside the plugin directory")
            elif not path.is_file():
                entry["errors"].append("Not a regular file")
            else:
                with open(path, "rb") as handle:
                    source = handle.read(MAX_FILE_BYTES + 1)
                if len(source) > MAX_FILE_BYTES:
                    entry["errors"].append(f"Larger than {MAX_FILE_BYTES // 1024} KB; not inspected")
                else:
                    entry.update(inspect_source(source))
                    entry["sha256"] = hashlib.sha256(source).hexdigest()
                    entry["size"] = len(source)
        except OSError:
            entry["errors"].append("The file could not be read")
        if self.allowlist is not None:
            entry["allowlist"] = "allowed" if entry["sha256"] in self.allowlist else "not_listed"
        entry["installable"] = bool(entry["is_plugin"] and not entry["errors"] and entry["allowlist"] != "not_listed")
        return entry

    def catalog(self) -> Dict[str, Any]:
        exists = self.plugin_directory.is_dir()
        files, truncated = self._files() if exists else ([], False)
        entries = [self._entry(p) for p in files]
        seen: Dict[Tuple[str, Any], List[Dict[str, Any]]] = {}
        for entry in entries:
            if entry["name"]:
                seen.setdefault((entry["name"], version_key(entry["version"] or "")), []).append(entry)
        for group in seen.values():
            if len(group) > 1:
                for entry in group:
                    entry["warnings"].append("Another file declares the same name and version")
        versions: Dict[str, set] = {}
        for entry in entries:
            if entry["is_plugin"] and entry["name"]:
                versions.setdefault(entry["name"], set()).add(entry["version"])
        for entry in entries:
            entry["available_versions"] = sorted(versions.get(entry["name"], ()), key=version_key, reverse=True)
        return {"entries": entries, "directory_exists": exists, "truncated": truncated,
                "allowlist_enforced": self.allowlist is not None}

    def resolve(self, file: str, entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Dependency-first install order for one catalog file. Iterative, so cycles terminate."""
        entries = self.catalog()["entries"] if entries is None else entries
        root = next((e for e in entries if e["file"] == file), None)
        if root is None:
            raise KeyError(file)
        by_name: Dict[str, List[Dict[str, Any]]] = {}
        for entry in entries:
            if entry["installable"]:
                by_name.setdefault(entry["name"], []).append(entry)
        for candidates in by_name.values():
            candidates.sort(key=lambda e: version_key(e["version"]), reverse=True)

        order: List[Dict[str, Any]] = []
        missing: List[Dict[str, str]] = []
        conflicts: List[Dict[str, str]] = []
        cycles: List[List[str]] = []
        chosen = {root["name"]: root}
        done: set = set()
        path = [root["name"]]
        stack = [(root, iter(root["dependencies"]))]
        while stack:
            entry, pending = stack[-1]
            spec = next(pending, None)
            if spec is None:
                stack.pop()
                path.pop()
                done.add(entry["name"])
                order.append({"name": entry["name"], "version": entry["version"], "file": entry["file"]})
                continue
            name, constraints = parse_requirement(spec)
            if name in chosen:
                if not satisfies(chosen[name]["version"], constraints):
                    conflicts.append({"required_by": entry["name"], "requirement": spec,
                                      "selected_version": chosen[name]["version"]})
                if name not in done:
                    cycle = path[path.index(name):] + [name]
                    if cycle not in cycles:
                        cycles.append(cycle)
                continue
            match = next((c for c in by_name.get(name, []) if satisfies(c["version"], constraints)), None)
            if match is None:
                available = ", ".join(c["version"] for c in by_name.get(name, []))
                missing.append({"required_by": entry["name"], "requirement": spec, "available_versions": available})
                continue
            chosen[name] = match
            path.append(name)
            stack.append((match, iter(match["dependencies"])))
        ok = root["installable"] and not (missing or conflicts or cycles)
        return {"file": file, "resolvable": ok, "order": order, "missing": missing,
                "conflicts": conflicts, "cycles": cycles}
