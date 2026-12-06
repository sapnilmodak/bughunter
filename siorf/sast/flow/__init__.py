"""
Anaveshak's own data-flow analysis for Java, JavaScript/TypeScript and Go
(Python has its own engine in ``siorf.sast.pytaint``). Source is parsed with
tree-sitter and interpreted abstractly; nothing uploaded is compiled or run.
"""

from __future__ import annotations

import importlib
import time
from pathlib import PurePosixPath
from typing import Any, Dict, List, Sequence, Tuple

from siorf.sast.flow.interp import TIME_BUDGET_SECONDS, Interpreter

# language -> (frontend module, library class, file suffixes)
_FRONTENDS = {
    "Java": ("siorf.sast.flow.java", "JavaLibrary", (".java",)),
    "JavaScript": ("siorf.sast.flow.javascript", "JavaScriptLibrary",
                   (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")),
    "Go": ("siorf.sast.flow.golang", "GoLibrary", (".go",)),
}
SUFFIXES = tuple(s for _, _, suffixes in _FRONTENDS.values() for s in suffixes)
MAX_FILE_CHARS = 600_000  # larger files are generated or minified code


def _generated(path: str) -> bool:
    """Third-party or minified code: not the project's own."""
    parts = PurePosixPath(path.lower()).parts
    return bool({"node_modules", "vendor", "bower_components", "dist"} & set(parts[:-1])) \
        or path.lower().endswith((".min.js", ".bundle.js", ".d.ts"))


def analyze_flow(files: Sequence[Tuple[str, str]], time_budget: float = TIME_BUDGET_SECONDS) -> Dict[str, Any]:
    """Analyse (path, source) pairs of the supported languages; other files are ignored.

    ``parse_errors`` lists files with syntax the parser could not read,
    ``incomplete`` files a limit cut short, ``unavailable`` languages whose
    parser is not installed.
    """
    deadline = time.monotonic() + time_budget
    findings: List[Dict[str, Any]] = []
    parse_errors: List[str] = []
    incomplete: List[str] = []
    unavailable: Dict[str, str] = {}
    analysed = 0
    for language, (module_name, library_name, suffixes) in _FRONTENDS.items():
        selected = [(p, s) for p, s in files if PurePosixPath(p).suffix.lower() in suffixes
                    and not _generated(p)]
        if not selected:
            continue
        try:
            frontend = importlib.import_module(module_name)
            frontend.parse("probe" + suffixes[0], "")
        except ImportError as exc:
            unavailable[language] = f"parser not installed: {exc}"
            continue
        modules = []
        for path, source in selected:
            if len(source) > MAX_FILE_CHARS or time.monotonic() > deadline:
                incomplete.append(path)
                continue
            try:
                module = frontend.parse(path, source)
            except (RecursionError, ValueError, AttributeError, IndexError, TypeError):
                parse_errors.append(path)
                continue
            if getattr(module, "has_errors", False):
                parse_errors.append(path)
            modules.append(module)
        outcome = Interpreter(modules, getattr(frontend, library_name)(),
                              max(0.0, deadline - time.monotonic())).run()
        findings.extend(outcome["findings"])
        incomplete.extend(outcome["incomplete"])
        analysed += outcome["files"]
    return {"findings": findings, "files": analysed, "parse_errors": sorted(set(parse_errors)),
            "incomplete": sorted(set(incomplete)), "unavailable": unavailable}
