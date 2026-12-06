"""
Whole-project index used to *prove* (or fail to prove) claims about code.

A single file can never show that a function is dead, that a validator is
unused, or that a "mock" constant reaches production. Those are claims about
the *project*, so the index gives every detector and the verifier the same
evidence: a resolved import graph (Python + JS/TS), the set of production
entrypoints, reachability from them, per-file identifier counts, and the
places where code is loaded dynamically (where static proof is impossible).

Design rule: whenever the index is unsure it must err towards "this code is
alive" - a missed dead-code report costs little, a false one costs trust.
"""

from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Dict, Iterable, List, Optional, Set, Tuple

from siorf.code_audit.paths import AMBIGUOUS_TEST_DIRS, DOCS, PRODUCTION, TEST, VENDOR, path_kind
from siorf.code_audit.tree_walker import ExtractedFile
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

PY_SUFFIXES = {".py"}
JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_JS_RESOLVE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json")

_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

_JS_IMPORT_RES = (
    re.compile(r"""(?:import|export)\s[^'"`;]*?\sfrom\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\bimport\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\b(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
)
_JS_DYNAMIC_RE = re.compile(r"""\b(?:require|import)\s*\(\s*(?!['"])[^)\s]""")
_PY_DYNAMIC_RE = re.compile(
    r"""importlib\.import_module\(\s*(?!['"])|__import__\(\s*(?!['"])|pkgutil\.(?:iter_modules|walk_packages)|"""
    r"""\bentry_points\s*\(|spec_from_file_location|runpy\.run_(?:module|path)"""
)

# Python files that frameworks / tools load by *convention*, never by import.
_PY_ROOT_NAMES = {
    "main.py", "app.py", "wsgi.py", "asgi.py", "manage.py", "setup.py", "conftest.py", "__main__.py",
    "server.py", "run.py", "cli.py", "settings.py", "urls.py", "models.py", "admin.py", "apps.py",
    "views.py", "tasks.py", "signals.py", "consumers.py", "middleware.py", "routing.py", "celery.py",
    "noxfile.py", "fabfile.py", "tox.py", "gunicorn.conf.py", "alembic.ini", "env.py",
}
# Directories whose contents are executed directly or discovered by tooling.
_ROOT_DIRS = {
    "scripts", "script", "tools", "bin", "cli", "commands", "management", "migrations", "versions",
    "alembic", "seeds", "seed", "hooks", "plugins", "benchmarks", "bench", "jobs", "workers", "cmd",
    "ci", "deploy", "ops", "tasks",
}
_PY_ROOT_CONTENT_RE = re.compile(
    r"""__name__\s*==\s*['"]__main__['"]|\bFastAPI\s*\(|\bFlask\s*\(|\bCelery\s*\(|\bStarlette\s*\("""
    r"""|get_asgi_application|get_wsgi_application|typer\.Typer\s*\(|@click\.(?:group|command)"""
)

_TEST_FRAMEWORK_RE = re.compile(
    r"\b(?:import|from)\s+(?:pytest|unittest)\b|MagicMock|@pytest\.|\bdef\s+test_|\bdescribe\s*\(|"
    r"\b(?:it|test)\s*\(\s*['\"`]|\bjest\.(?:fn|mock)|\bvi\.(?:fn|mock)|\bsinon\b|\bexpect\s*\("
)

_NEXT_APP_FILE_RE = re.compile(
    r"(?:^|/)app/(?:.*/)?(?:page|layout|route|loading|error|not-found|template|default|global-error|"
    r"opengraph-image|twitter-image|icon|apple-icon|sitemap|robots|manifest)\.(?:tsx?|jsx?|mjs)$"
)
_JS_ROOT_RE = re.compile(
    r"(?:^|/)pages/"
    r"|(?:^|/)(?:middleware|instrumentation|server|sw|service-worker|setupTests|setup-tests)\.(?:tsx?|jsx?|mjs|cjs)$"
    r"|(?:^|/)[\w.\-]*\.config\.(?:tsx?|jsx?|mjs|cjs)$"
    r"|\.d\.ts$"
    r"|(?:^|/)\.?(?:eslintrc|babel\.config|jest\.config)[\w.]*$"
)
_JS_ENTRY_NAMES_RE = re.compile(r"(?:^|/)(?:index|main|App)\.(?:tsx?|jsx?|mjs)$")

# Prose (.md/.txt) and docs/ trees are deliberately excluded: inventory/symbol dumps list
# every file in the repo and would make everything look "referenced".
_CONFIG_SUFFIXES = {".yml", ".yaml", ".toml", ".json", ".cfg", ".ini", ".sh", ".ps1", ".env"}
_CONFIG_BASENAMES = {"dockerfile", "makefile", "procfile", "jenkinsfile"}
_SKIP_CONFIG_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "composer.lock"}


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def is_python(path: str) -> bool:
    return _suffix(path) in PY_SUFFIXES


def is_js(path: str) -> bool:
    return _suffix(path) in JS_SUFFIXES


def is_code(path: str) -> bool:
    return is_python(path) or is_js(path)


def _dotted_suffixes(path: str) -> List[str]:
    p = PurePosixPath(path)
    parts = list(p.parts)
    if p.stem == "__init__":
        parts = parts[:-1]
    else:
        parts[-1] = p.stem
    return [".".join(parts[i:]) for i in range(len(parts)) if parts[i:]]


@dataclass
class ImportRecord:
    """One `from X import name` seen in a file (used to detect re-exports)."""
    importer: str
    targets: Tuple[str, ...]
    name: str


class ProjectIndex:
    def __init__(self, files: Iterable[ExtractedFile]):
        self.files: Dict[str, str] = {f.path: f.content for f in files}
        self.kinds: Dict[str, str] = {p: path_kind(p) for p in self.files}
        self.py_trees: Dict[str, ast.Module] = {}
        self.edges: Dict[str, Set[str]] = defaultdict(set)
        self.inbound: Dict[str, Set[str]] = defaultdict(set)
        self.from_imports: List[ImportRecord] = []
        self.dynamic_sites: Set[str] = set()
        self._tokens: Dict[str, Counter] = {}
        self._total: Counter = Counter()
        self._py_mod: Dict[str, List[str]] = defaultdict(list)
        self._config_blob = ""
        self.roots: Set[str] = set()
        self.alive: Set[str] = set()
        self.has_packaging_metadata = False

        self._build_tokens()
        self._parse_python()
        self._build_js_resolver()
        self._build_edges()
        self._refine_kinds()
        self._build_config_blob()
        self._find_roots()
        self._compute_alive()

    # ───────────────────────── tokens / references ─────────────────────────

    def _build_tokens(self) -> None:
        for path, content in self.files.items():
            counts = Counter(_IDENT_RE.findall(content))
            self._tokens[path] = counts
            self._total.update(counts)

    def tokens_in(self, path: str) -> Counter:
        return self._tokens.get(path, Counter())

    def total_refs(self, name: str) -> int:
        """Occurrences of `name` as an identifier/word anywhere in the tree (code, config, docs, strings)."""
        return self._total.get(name, 0)

    def refs_outside(self, name: str, path: str) -> int:
        return self._total.get(name, 0) - self._tokens.get(path, Counter()).get(name, 0)

    def mentioned_in_tests(self, needle: str) -> bool:
        return any(needle in c for p, c in self.files.items() if self.kinds[p] == TEST)

    # ───────────────────────── python ─────────────────────────

    def _parse_python(self) -> None:
        for path, content in self.files.items():
            if not is_python(path):
                continue
            for dotted in _dotted_suffixes(path):
                self._py_mod[dotted].append(path)
            try:
                self.py_trees[path] = ast.parse(content, filename=path)
            except (SyntaxError, ValueError, RecursionError):
                continue
            if _PY_DYNAMIC_RE.search(content):
                self.dynamic_sites.add(path)

    def _py_add_dotted(self, dotted: str, out: Set[str]) -> None:
        if not dotted:
            return
        for tgt in self._py_mod.get(dotted, ()):
            out.add(tgt)
        parts = dotted.split(".")
        for i in range(1, len(parts)):
            for tgt in self._py_mod.get(".".join(parts[:i]), ()):
                if tgt.endswith("__init__.py"):
                    out.add(tgt)

    def _py_relative_targets(self, path: str, level: int, module: Optional[str], name: Optional[str]) -> Set[str]:
        base = list(PurePosixPath(path).parts[:-1])
        if level > 1:
            base = base[: max(0, len(base) - (level - 1))]
        out: Set[str] = set()
        tail = [p for p in (module or "").split(".") if p]
        if name:
            tail = tail + [name]
        candidates = []
        stem = "/".join(base + tail)
        candidates.append(f"{stem}.py")
        candidates.append(f"{stem}/__init__.py")
        if base:
            candidates.append("/".join(base) + "/__init__.py")
        for cand in candidates:
            if cand in self.files:
                out.add(cand)
        return out

    def _python_edges(self, path: str, tree: ast.Module) -> Set[str]:
        out: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self._py_add_dotted(alias.name, out)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base_targets = self._py_relative_targets(path, node.level, node.module, None)
                    out |= base_targets
                    for alias in node.names:
                        out |= self._py_relative_targets(path, node.level, node.module, alias.name)
                        self.from_imports.append(ImportRecord(path, tuple(sorted(base_targets)), alias.name))
                else:
                    mod = node.module or ""
                    self._py_add_dotted(mod, out)
                    mod_targets = tuple(sorted(self._py_mod.get(mod, ())))
                    for alias in node.names:
                        self._py_add_dotted(f"{mod}.{alias.name}", out)
                        self.from_imports.append(ImportRecord(path, mod_targets, alias.name))
        out.discard(path)
        return out

    # ───────────────────────── javascript / typescript ─────────────────────────

    def _build_js_resolver(self) -> None:
        self._js_files: Set[str] = {p for p in self.files if is_js(p)}
        self._js_by_suffix: Dict[str, List[str]] = defaultdict(list)
        for p in self.files:
            if _suffix(p) in JS_SUFFIXES or _suffix(p) == ".json":
                parts = PurePosixPath(p).parts
                for i in range(len(parts)):
                    self._js_by_suffix["/".join(parts[i:])].append(p)

    def _js_resolve(self, importer: str, spec: str) -> Set[str]:
        out: Set[str] = set()
        spec = spec.split("?")[0]
        if spec.startswith("."):
            base = PurePosixPath(importer).parent
            parts: List[str] = list(base.parts)
            for seg in spec.split("/"):
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if parts:
                        parts.pop()
                else:
                    parts.append(seg)
            stem = "/".join(parts)
            out |= self._js_candidates(stem, exact=True)
        elif spec.startswith(("@/", "~/", "src/")):
            # tsconfig path alias ("@/components/X") - resolved by suffix, which can only
            # add edges (never remove them), so ambiguity errs towards "alive".
            rest = spec.split("/", 1)[1] if spec.startswith(("@/", "~/")) else spec
            out |= self._js_candidates(rest, exact=False)
        return out

    def _js_candidates(self, stem: str, exact: bool) -> Set[str]:
        found: Set[str] = set()
        forms = [stem] + [stem + ext for ext in _JS_RESOLVE_EXTS] + [f"{stem}/index{ext}" for ext in _JS_RESOLVE_EXTS]
        for form in forms:
            if exact:
                if form in self.files:
                    found.add(form)
            else:
                for hit in self._js_by_suffix.get(form, ()):
                    found.add(hit)
        return found

    def _js_edges(self, path: str, content: str) -> Set[str]:
        out: Set[str] = set()
        for rx in _JS_IMPORT_RES:
            for m in rx.finditer(content):
                out |= self._js_resolve(path, m.group(1))
        if _JS_DYNAMIC_RE.search(content):
            self.dynamic_sites.add(path)
        out.discard(path)
        return out

    # ───────────────────────── graph ─────────────────────────

    def _build_edges(self) -> None:
        for path, content in self.files.items():
            if is_python(path) and path in self.py_trees:
                targets = self._python_edges(path, self.py_trees[path])
            elif is_js(path):
                targets = self._js_edges(path, content)
            else:
                continue
            self.edges[path] = targets
            for t in targets:
                self.inbound[t].add(path)

    def _refine_kinds(self) -> None:
        """
        A *filename* alone (`test_runner.py`, `PlaceholderCard.tsx`, `mock_detectors.py`) is weak
        evidence of "not production": plenty of real modules are named that way. If such a file
        sits in an ordinary directory, imports no test framework, and production code imports it,
        it is production code - otherwise findings inside it would be silently hidden, and
        imports of it would be misreported as "production imports a mock module".
        """
        for path, kind in list(self.kinds.items()):
            if kind == PRODUCTION or not is_code(path):
                continue
            # Drop the ambiguous directory names and the filename; if the rest still isn't production,
            # an unambiguous tests/mocks/docs/examples directory decided it and we keep that verdict.
            parent = "/".join(p for p in PurePosixPath(path).parts[:-1] if p.lower() not in AMBIGUOUS_TEST_DIRS)
            if path_kind((parent + "/" if parent else "") + "zz_neutral_name.py") != PRODUCTION:
                continue
            if _TEST_FRAMEWORK_RE.search(self.files[path]):
                continue
            if any(self.kinds.get(imp) == PRODUCTION for imp in self.inbound.get(path, ())):
                self.kinds[path] = PRODUCTION

    def _build_config_blob(self) -> None:
        chunks = []
        for path, content in self.files.items():
            name = PurePosixPath(path).name.lower()
            if name in _SKIP_CONFIG_NAMES or self.kinds[path] in (DOCS, VENDOR):
                continue
            if _suffix(path) in _CONFIG_SUFFIXES or name in _CONFIG_BASENAMES or name.startswith("dockerfile"):
                chunks.append(content.lower().replace("\\", "/"))
            if name in {"setup.py", "setup.cfg"} or (name == "pyproject.toml" and (
                    "[project]" in content or "[tool.poetry]" in content)):
                self.has_packaging_metadata = True
        self._config_blob = "\n".join(chunks)

    def referenced_by_config(self, path: str) -> bool:
        """Mentioned (by path, dotted module name or filename) in CI/Docker/package/config/docs text."""
        blob = self._config_blob
        low = path.lower()
        if low in blob:
            return True
        p = PurePosixPath(low)
        if p.name in blob and p.suffix in (PY_SUFFIXES | JS_SUFFIXES):
            return True
        if p.suffix == ".py":
            for dotted in _dotted_suffixes(low):
                if "." in dotted and dotted in blob:
                    return True
        return False

    # ───────────────────────── roots / reachability ─────────────────────────

    def is_root(self, path: str) -> bool:
        p = PurePosixPath(path)
        name = p.name.lower()
        if is_python(path):
            if p.name == "__init__.py" or name in _PY_ROOT_NAMES or name.endswith("_pb2.py"):
                return True
            if {d.lower() for d in p.parts[:-1]} & _ROOT_DIRS:
                return True
            return bool(_PY_ROOT_CONTENT_RE.search(self.files.get(path, "")))
        if is_js(path):
            norm = path.replace("\\", "/")
            if _NEXT_APP_FILE_RE.search(norm) or _JS_ROOT_RE.search(norm):
                return True
            if _JS_ENTRY_NAMES_RE.search(norm) and len(p.parts) <= 3:
                return True
            if {d.lower() for d in p.parts[:-1]} & {"scripts", "bin", "public"}:
                return True
        return False

    def _find_roots(self) -> None:
        for path in self.files:
            if is_code(path) and self.kinds[path] == PRODUCTION and (self.is_root(path) or self.referenced_by_config(path)):
                self.roots.add(path)

    def _compute_alive(self) -> None:
        seeds = set(self.roots)
        # Tests exercise code on purpose: anything a test imports is not dead.
        seeds |= {p for p in self.files if is_code(p) and self.kinds[p] != PRODUCTION}
        seen: Set[str] = set()
        stack = list(seeds)
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            stack.extend(self.edges.get(cur, ()))
        self.alive = seen

    @property
    def has_roots(self) -> bool:
        """File-level dead-code claims are only meaningful when real entrypoints were found."""
        return bool(self.roots)

    def top_package(self, path: str) -> str:
        parts = PurePosixPath(path).parts
        return parts[0] if len(parts) > 1 else ""

    def dynamic_load_near(self, path: str) -> bool:
        """True when a dynamic import exists in the same top-level package (static proof impossible there)."""
        top = self.top_package(path)
        return any(self.top_package(s) == top for s in self.dynamic_sites)
