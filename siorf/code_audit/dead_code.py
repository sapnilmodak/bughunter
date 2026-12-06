"""
Dead-code detection that separates *provable* from *probable*.

proof   (shown as "confirmed")  - decidable from the code itself, no guessing:
          * statements after return/raise/break/continue
          * branches guarded by a constant-false condition
          * imports whose bound name is never used in the file (and cannot be a
            re-export: nobody imports it from this module, no test patches it)
strong  (shown as "needs_review") - a closed-world claim over the uploaded tree:
          * a production file nothing imports, that is not an entrypoint, is not
            named in CI/Docker/package config, and sits outside any package that
            loads modules dynamically
          * a `_private` module symbol whose name appears nowhere else in the tree
weak    (hidden) - public functions in a distributable library, where external
          callers are invisible to us.

Every finding lists the checks that were actually performed in
`evidence["checked"]`, so a reviewer can see exactly what was ruled out.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from functools import lru_cache
from pathlib import PurePosixPath
from typing import List, Optional, Set

from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.paths import PRODUCTION
from siorf.code_audit.project_index import ProjectIndex, is_js, is_python

CATEGORY = "possible_orphaned_code"

_HOOK_NAME_RE = re.compile(r"^(?:on_|handle_|handler|test_|pytest_|setup|teardown|main$|run$|cli$|lambda_handler|application$|app$)")

# Anchored to the start of a line, so the word "import" in a comment or string is not a statement.
_JS_IMPORT_STMT_RE = re.compile(
    r"""^[ \t]*import\s+(?:type\s+)?(?P<clause>[^'"`;]*?)\s*from\s*['"][^'"]+['"]\s*;?""", re.DOTALL | re.MULTILINE
)
# Top-level names are private to a file only when it is a module. In a classic browser script
# they are globals that HTML attributes and other scripts can use.
_JS_MODULE_RE = re.compile(r"^[ \t]*(?:import|export)\b|\brequire\s*\(|\bmodule\.exports\b|\bexports\.\w", re.MULTILINE)


def find_dead_code(index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for path, tree in index.py_trees.items():
        if index.kinds[path] != PRODUCTION:
            continue
        out.extend(_unreachable_statements(path, tree, index))
        out.extend(_unused_python_imports(path, tree, index))
        out.extend(_unreferenced_private_symbols(path, tree, index))
        out.extend(_unreferenced_public_functions(path, tree, index))
    for path, content in index.files.items():
        if is_js(path) and index.kinds[path] == PRODUCTION and not path.endswith(".d.ts"):
            out.extend(_unused_js_imports(path, content))
            out.extend(_unused_js_declarations(path, content))
    out.extend(_dead_files(index))
    return out


def _finding(path: str, line: int, rule_id: str, severity: str, strength: str, description: str,
             snippet: str, evidence: dict, method: str = "ast") -> CodeAuditFinding:
    return CodeAuditFinding(
        category=CATEGORY, rule_id=rule_id, file=path, line=line, severity=severity,
        description=description, snippet=snippet[:200], evidence=evidence,
        detection_method=method, evidence_strength=strength,
    )


def _line(index: ProjectIndex, path: str, lineno: int) -> str:
    lines = index.files[path].splitlines()
    return lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""


# ───────────────────────── proof: unreachable statements ─────────────────────────

_TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)


def _is_inert(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Yield, ast.YieldFrom)):
        return True  # `raise X` + bare `yield` is the idiom for an (abstract) generator function
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)  # docstring / Ellipsis


def _is_falsy_const(test: ast.expr) -> Optional[bool]:
    if isinstance(test, ast.Constant):
        return not bool(test.value)
    return None


def _unreachable_statements(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for node in ast.walk(tree):
        for _field, value in ast.iter_fields(node):
            if not (isinstance(value, list) and value and isinstance(value[0], ast.stmt)):
                continue
            for i, stmt in enumerate(value[:-1]):
                if isinstance(stmt, _TERMINATORS):
                    dead = value[i + 1:]
                    if all(_is_inert(s) for s in dead):
                        break
                    kind = type(stmt).__name__.lower()
                    lineno = dead[0].lineno
                    out.append(_finding(
                        path, lineno, "unreachable_code", "low", "proof",
                        f"{len(dead)} statement(s) follow a `{kind}` in the same block and can never execute.",
                        _line(index, path, lineno),
                        {"terminator_line": stmt.lineno, "unreachable_statements": len(dead),
                         "checked": ["statements are in the same block as the terminator"]},
                    ))
                    break
        if isinstance(node, (ast.If, ast.While)):
            falsy = _is_falsy_const(node.test)
            if falsy is True and not all(_is_inert(s) for s in node.body):
                out.append(_finding(
                    path, node.body[0].lineno, "constant_false_branch", "info", "proof",
                    "Branch is guarded by a constant-false condition and can never execute.",
                    _line(index, path, node.lineno),
                    {"condition": ast.unparse(node.test) if hasattr(ast, "unparse") else "constant",
                     "checked": ["condition is a literal constant"]},
                ))
            elif falsy is False and isinstance(node, ast.If) and node.orelse \
                    and not all(_is_inert(s) for s in node.orelse):
                out.append(_finding(
                    path, node.orelse[0].lineno, "constant_true_else", "info", "proof",
                    "`else` branch follows a constant-true condition and can never execute.",
                    _line(index, path, node.lineno),
                    {"checked": ["condition is a literal constant"]},
                ))
    return out


# ───────────────────────── proof: unused imports ─────────────────────────

def _all_names(tree: ast.Module) -> Set[str]:
    names: Set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            if isinstance(node.value, (ast.List, ast.Tuple)):
                names |= {e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    return names


def _reexported(index: ProjectIndex, path: str, name: str) -> bool:
    return any(path in rec.targets and rec.name == name for rec in index.from_imports)


_ANNOTATION_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _loaded_names(scope: ast.AST) -> Set[str]:
    """Names actually read inside `scope`, plus names inside string annotations ("List[int]")."""
    used: Set[str] = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Store):
            used.add(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
            # a string that is *only* identifiers/brackets is a forward-reference annotation or a
            # getattr()/__all__ style reference; prose (docstrings, messages) never matches.
            if len(text) < 200 and re.fullmatch(r"[\w\s.,\[\]|\"']+", text) and not re.search(r"\w\s+\w", text):
                used.update(_ANNOTATION_IDENT_RE.findall(text))
    return used


def _unused_python_imports(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    if PurePosixPath(path).name == "__init__.py":
        return []  # imports in __init__ are the package's public surface
    out: List[CodeAuditFinding] = []
    exported = _all_names(tree)
    lines = index.files[path].splitlines()
    stem = PurePosixPath(path).stem
    module_used = _loaded_names(tree)

    # imports wrapped in try/except are optional-dependency probes (ImportError fallbacks)
    optional_imports: Set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for sub in ast.walk(node):
                if isinstance(sub, (ast.Import, ast.ImportFrom)):
                    optional_imports.add(id(sub))

    # (import node, names visible inside `scope`): module level uses the whole file, a function-level
    # import is only visible in that function.
    candidates = [(n, tree) for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            candidates.extend((n, fn) for n in fn.body if isinstance(n, (ast.Import, ast.ImportFrom)))

    for node, scope in candidates:
        if id(node) in optional_imports:
            continue
        if isinstance(node, ast.ImportFrom) and (node.module == "__future__" or any(a.name == "*" for a in node.names)):
            continue
        stmt_src = "\n".join(lines[node.lineno - 1: getattr(node, "end_lineno", node.lineno)])
        if "noqa" in stmt_src or "type: ignore" in stmt_src or "pylint: disable" in stmt_src:
            continue
        used = module_used if scope is tree else _loaded_names(scope)
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            if alias.asname and alias.asname == alias.name:
                continue  # `import x as x` is the explicit re-export idiom
            if bound in exported or bound == "_" or bound in used:
                continue
            if scope is tree and _reexported(index, path, bound):
                continue  # another module imports this name from here
            if index.mentioned_in_tests(f"{stem}.{bound}"):
                continue  # e.g. mock.patch("pkg.mod.name")
            out.append(_finding(
                path, node.lineno, "unused_import", "info", "proof",
                f"Import '{bound}' is never used in this file.",
                _line(index, path, node.lineno),
                {"name": bound, "scope": "module" if scope is tree else "function", "checked": [
                    "name is never read anywhere in its scope (AST, incl. string annotations)",
                    "not listed in __all__", "no module imports it from this file",
                    "not patched by name in tests", "not inside try/except ImportError"]},
            ))
    return out


def _unused_js_imports(path: str, content: str) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for m in _JS_IMPORT_STMT_RE.finditer(content):
        clause = m.group("clause").strip()
        if not clause:
            continue  # side-effect import
        names: List[str] = []
        brace = re.search(r"\{([^}]*)\}", clause)
        if brace:
            for part in brace.group(1).split(","):
                part = re.sub(r"^\s*type\s+", "", part.strip())
                if part:
                    names.append(part.split(" as ")[-1].strip())
            clause = clause.replace(brace.group(0), "")
        ns = re.search(r"\*\s*as\s+([\w$]+)", clause)
        if ns:
            names.append(ns.group(1))
            clause = clause.replace(ns.group(0), "")
        default = re.sub(r"[,\s]", "", clause)
        if default and re.fullmatch(r"[\w$]+", default):
            names.append(default)
        stmt = m.group(0)
        line = content.count("\n", 0, m.start()) + 1
        for name in names:
            if name in {"React", "_"} or not re.fullmatch(r"[\w$]+", name):
                continue  # React: classic JSX runtime needs it without ever naming it
            pattern = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])")
            if len(pattern.findall(content)) - len(pattern.findall(stmt)) > 0:
                continue
            out.append(_finding(
                path, line, "unused_import", "info", "proof",
                f"Import '{name}' is never used in this file.",
                stmt.strip().splitlines()[0],
                {"name": name, "checked": ["name never appears outside its import statement (code, JSX, types, strings)"]},
                method="pattern",
            ))
    return out


_JS_TOP_DECL_RE = re.compile(
    r"^(?:async\s+function\s+|function\*?\s+|class\s+|(?:const|let|var)\s+|type\s+|interface\s+|enum\s+)([A-Za-z_$][\w$]*)",
    re.M,
)


def _unused_js_declarations(path: str, content: str) -> List[CodeAuditFinding]:
    """
    A top-level declaration that is NOT exported is visible only inside its own file, so if the name
    appears nowhere else in that file (code, JSX, types, strings) nothing can ever use it. Declarations
    at column 0 only: `export ...` lines never match (they start with `export`), nested ones are skipped.
    """
    out: List[CodeAuditFinding] = []
    if path.endswith(".min.js") or not _JS_MODULE_RE.search(content):
        return out
    for m in _JS_TOP_DECL_RE.finditer(content):
        name = m.group(1)
        if name in {"_", "React"} or name.startswith("_"):
            continue
        ident = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])")
        if len(ident.findall(content)) > 1:
            continue
        # `export { name }` / `export default name` mention it, so the count above already skipped those.
        line = content.count("\n", 0, m.start()) + 1
        out.append(_finding(
            path, line, "unused_local_declaration", "low", "proof",
            f"'{name}' is declared but never used, and it is not exported so no other file can use it.",
            content.splitlines()[line - 1].strip(),
            {"name": name, "checked": [
                "declaration is at top level and not exported",
                "name appears nowhere else in the file (code, JSX, types, strings, export lists)"]},
            method="pattern",
        ))
    return out


# ───────────────────────── strong: closed-world symbol / file claims ─────────────────────────

@lru_cache(maxsize=8192)
def _def_counts(tree: ast.Module) -> Counter:
    """How many times each name is bound (def/class/assignment) in a file - computed once per tree."""
    counts: Counter = Counter()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] += 1
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            counts[node.id] += 1
    return counts


def _def_sites(tree: ast.Module, name: str) -> int:
    return _def_counts(tree).get(name, 0)


def _unreferenced_private_symbols(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    if PurePosixPath(path).name == "__init__.py":
        return []
    out: List[CodeAuditFinding] = []
    exported = _all_names(tree)
    counts = index.tokens_in(path)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            name, decorated = node.name, bool(node.decorator_list)
        else:
            continue
        if not name.startswith("_") or (name.startswith("__") and name.endswith("__")) or decorated or name in exported:
            continue
        if index.refs_outside(name, path) > 0:
            continue
        if counts.get(name, 0) - _def_sites(tree, name) > 0:
            continue
        out.append(_finding(
            path, node.lineno, "unreferenced_private_symbol", "low", "strong",
            f"Private symbol '{name}' is defined but its name appears nowhere else in the uploaded tree.",
            _line(index, path, node.lineno),
            {"symbol": name, "checked": [
                "name not used elsewhere in this file", "name not used in any other file (code, tests, config, strings)",
                "not decorated (no framework registration)", "not exported via __all__"]},
        ))
    return out


def _unreferenced_public_functions(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    if PurePosixPath(path).name == "__init__.py" or path not in index.alive:
        return []
    exported = _all_names(tree)
    has_module_getattr = any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "__getattr__"
                             for n in tree.body)
    if has_module_getattr:
        return []
    out: List[CodeAuditFinding] = []
    counts = index.tokens_in(path)
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        name = node.name
        if name.startswith("_") or node.decorator_list or name in exported or _HOOK_NAME_RE.match(name):
            continue
        if index.total_refs(name) - _def_sites(tree, name) > 0:
            continue
        if counts.get(name, 0) - _def_sites(tree, name) > 0:
            continue
        # A distributable library's public functions are called by code we cannot see.
        strength = "weak" if index.has_packaging_metadata else "strong"
        out.append(_finding(
            path, node.lineno, "unreferenced_function", "low", strength,
            f"Function '{name}' is never referenced anywhere in the uploaded tree.",
            _line(index, path, node.lineno),
            {"symbol": name, "library_api_possible": index.has_packaging_metadata, "checked": [
                "name appears only at its definition across every file in the tree",
                "no decorator (no route/task/fixture registration)", "not a framework hook name",
                "file is reachable from an entrypoint"]},
        ))
    return out


def _dead_files(index: ProjectIndex) -> List[CodeAuditFinding]:
    if not index.has_roots:
        return []  # without any identified entrypoint reachability proves nothing
    out: List[CodeAuditFinding] = []
    for path in sorted(index.files):
        if index.kinds[path] != PRODUCTION or not (is_python(path) or is_js(path)) or path.endswith(".d.ts"):
            continue
        if path in index.alive or path in index.roots:
            continue
        inbound = index.inbound.get(path, set())
        rule = "unimported_file" if not inbound else "transitively_unreachable_file"
        description = (
            "No file in the tree imports this module, and it is not an entrypoint, not named in CI/Docker/"
            "package config." if not inbound else
            f"Only imported by other unreachable files ({', '.join(sorted(inbound)[:3])}); no entrypoint reaches it."
        )
        out.append(_finding(
            path, 1, rule, "low", "strong", description, PurePosixPath(path).name,
            {"importers": sorted(inbound)[:10], "entrypoints_found": len(index.roots), "checked": [
                "no import edge from any entrypoint, test or other reachable file",
                "not a framework-convention file (Next.js app router, Django, __main__, scripts/)",
                "not referenced by path/module in CI, Docker, package.json or other config",
                "static analysis only - dynamic loading is checked by the verifier"]},
            method="graph",
        ))
    return out
