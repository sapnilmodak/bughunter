"""Passive repository discovery for the Phase 0 platform audit.

Everything here is read-only static analysis. Repository code is never
imported or executed; Python is parsed with ``ast`` and other formats with
bounded text parsing. All reads are confined to the resolved repository root,
symlinks are not followed, and ``.env*`` files are never opened.

Each discoverer returns plain dicts. Every record carries ``evidence``: a list
of ``{type, path, line_start, line_end, sha256}`` references so conclusions
are traceable to a file and line range.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from siorf.platform_audit.generic import CODE_EXT, GenericDiscovery

# Skipped at any depth: VCS, virtualenvs, build output, caches, and the (data-only) YAML test library.
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", ".next", "__pycache__", ".pytest_cache", "tests_yaml"}
# Skipped ONLY at the repository root: runtime data directories. They must not match nested source packages
# such as siorf/storage/ (the database layer), which is code that has to be audited.
ROOT_ONLY_SKIP_DIRS = {"storage", "logs", ".phase4-benchmark-runs", "test-results", ".claude"}
MAX_FILE_BYTES = 2 * 1024 * 1024
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
AUTH_DEP_NAMES = ("require_permission", "require_role", "get_current_user", "get_current_active_user",
                  "require_admin", "verify_token", "require_auth", "get_current_user_dependency")


class RepoBoundaryError(ValueError):
    """Raised when a path resolves outside the audited repository root."""


class Cancelled(Exception):
    """Raised by a cancellation probe to stop a stage cooperatively."""


class RepoScanner(GenericDiscovery):
    def __init__(self, root: str | os.PathLike, cancel_check: Optional[Callable[[], bool]] = None,
                 max_files: int = 50_000, profile: Optional[str] = None):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise RepoBoundaryError(f"Audit root is not a directory: {root}")
        # "platform" = this codebase's own layout (siorf/api/routers, frontend/app/(dashboard), ...): its dedicated, deeper
        # discoverers run. "generic" = any other project: layout-agnostic discoverers (generic.py) run instead.
        self.profile = profile or ("platform" if (self.root / "siorf" / "api" / "routers").is_dir() else "generic")
        self._cancel = cancel_check or (lambda: False)
        self.max_files = max_files
        self._hash_cache: Dict[str, str] = {}
        self._files: Optional[List[Path]] = None
        self.parse_errors: List[Dict[str, str]] = []

    # ---- filesystem safety -------------------------------------------------
    def rel(self, p: Path) -> str:
        return p.resolve().relative_to(self.root).as_posix()

    def safe(self, rel_path: str) -> Path:
        p = (self.root / rel_path).resolve()
        try:
            p.relative_to(self.root)
        except ValueError as exc:
            raise RepoBoundaryError(f"Path escapes audit root: {rel_path}") from exc
        return p

    def check_cancel(self) -> None:
        if self._cancel():
            raise Cancelled()

    def files(self) -> List[Path]:
        if self._files is not None:
            return self._files
        out: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            at_root = Path(dirpath) == self.root
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (at_root and d in ROOT_ONLY_SKIP_DIRS)
                           and not os.path.islink(os.path.join(dirpath, d))]
            self.check_cancel()
            for fn in filenames:
                if fn.startswith(".env"):
                    continue  # never open env files (may hold secrets)
                fp = Path(dirpath) / fn
                if fp.is_symlink():
                    continue
                out.append(fp)
                if len(out) >= self.max_files:
                    self._files = out
                    return out
        self._files = out
        return out

    def read(self, p: Path) -> Optional[str]:
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self.parse_errors.append({"path": self.rel(p), "error": type(exc).__name__})
            return None

    def sha(self, p: Path) -> str:
        """SHA-256 of the file, with CRLF folded to LF for text files so the hash is identical on Windows
        (autocrlf) and Linux checkouts of the same commit. Binary files (NUL in the first 8 KiB) are hashed as-is."""
        key = str(p)
        if key not in self._hash_cache:
            try:
                data = p.read_bytes()
                if b"\0" not in data[:8192]:
                    data = data.replace(b"\r\n", b"\n")
                self._hash_cache[key] = hashlib.sha256(data).hexdigest()
            except OSError:
                self._hash_cache[key] = ""
        return self._hash_cache[key]

    def ev(self, p: Path, etype: str, start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        return {"type": etype, "path": self.rel(p), "line_start": start, "line_end": end or start, "sha256": self.sha(p)}

    def parse_py(self, p: Path) -> Optional[ast.Module]:
        src = self.read(p)
        if src is None:
            return None
        try:
            return ast.parse(src, filename=str(p))
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:   # hostile or generated files must not abort a stage
            self.parse_errors.append({"path": self.rel(p), "error": f"{type(exc).__name__}"})
            return None

    # ---- stage: repository -------------------------------------------------
    def repository(self) -> Dict[str, Any]:
        by_ext: Dict[str, int] = {}
        for f in self.files():
            by_ext[f.suffix.lower() or "(none)"] = by_ext.get(f.suffix.lower() or "(none)", 0) + 1
        head, branch = None, None

        def git_text(rel_path: str) -> Optional[str]:
            """A short file from .git, never following a symlink out of the audited root (the target may be hostile)."""
            try:
                p = self.root / rel_path
                if p.is_symlink() or not p.is_file():
                    return None
                self.safe(rel_path)
                with open(p, "rb") as fh:
                    return fh.read(4096).decode("utf-8", "replace").strip()
            except (OSError, RepoBoundaryError):
                return None

        txt = git_text(".git/HEAD")
        if txt:
            if txt.startswith("ref:") and " " in txt:
                ref_name = txt.split(" ", 1)[1].strip()
                branch = ref_name.split("/", 2)[-1] if re.fullmatch(r"refs/[\w./\-]+", ref_name) else None
                ref_txt = git_text(".git/" + ref_name) if branch else None
                head = ref_txt if ref_txt and re.fullmatch(r"[0-9a-f]{40,64}", ref_txt) else None
            elif re.fullmatch(r"[0-9a-f]{40,64}", txt):
                head = txt
        top = sorted(d.name for d in self.root.iterdir() if d.is_dir() and d.name not in SKIP_DIRS | ROOT_ONLY_SKIP_DIRS)
        langs: Dict[str, int] = {}
        for ext, n in by_ext.items():
            if ext in CODE_EXT:
                langs[CODE_EXT[ext]] = langs.get(CODE_EXT[ext], 0) + n
        return {"name": self.root.name, "branch": branch, "head": head, "top_level_dirs": top, "profile": self.profile,
                "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1])),
                "file_count": len(self.files()), "files_by_extension": dict(sorted(by_ext.items(), key=lambda kv: -kv[1])[:25]),
                "truncated": len(self.files()) >= self.max_files}

    # ---- stage: technology / dependencies ----------------------------------
    def dependencies(self) -> List[Dict[str, Any]]:
        if self.profile == "generic":
            return self.generic_dependencies()
        deps: List[Dict[str, Any]] = []
        req = self.root / "requirements.txt"
        if req.is_file():
            for i, line in enumerate((self.read(req) or "").splitlines(), 1):
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([<>=!~]=?[^;\s]*)?", line)
                if m:
                    deps.append({"ecosystem": "pypi", "name": m.group(1).lower(), "spec": (m.group(3) or "").strip(),
                                 "pinned": (m.group(3) or "").startswith("=="), "manifest": "requirements.txt",
                                 "evidence": [self.ev(req, "dependency_manifest", i)]})
        pkg = self.root / "frontend" / "package.json"
        if pkg.is_file():
            try:
                data = json.loads(self.read(pkg) or "{}")
            except json.JSONDecodeError:
                data = {}
            for section in ("dependencies", "devDependencies"):
                for name, spec in (data.get(section) or {}).items():
                    deps.append({"ecosystem": "npm", "name": name, "spec": spec, "pinned": bool(re.fullmatch(r"\d[^\^~<>*x ]*", spec)),
                                 "dev": section == "devDependencies", "manifest": "frontend/package.json",
                                 "evidence": [self.ev(pkg, "dependency_manifest")]})
        return deps

    # ---- stage: backend routes (API discovery + auth analysis) --------------
    def _router_defs(self, tree: ast.Module) -> Dict[str, Dict[str, Any]]:
        routers: Dict[str, Dict[str, Any]] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                fn = node.value.func
                if (isinstance(fn, ast.Name) and fn.id == "APIRouter") or (isinstance(fn, ast.Attribute) and fn.attr == "APIRouter"):
                    prefix, router_auth = "", False
                    for kw in node.value.keywords:
                        if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                            prefix = str(kw.value.value)
                        if kw.arg == "dependencies":
                            router_auth = any(n in ast.dump(kw.value) for n in AUTH_DEP_NAMES)
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            routers[t.id] = {"prefix": prefix, "router_auth": router_auth}
        return routers

    @staticmethod
    def _auth_consts(tree: ast.Module) -> Dict[str, Optional[str]]:
        """Module-level ``NAME = Depends(<auth dependency>)`` aliases -> permission name (or None)."""
        out: Dict[str, Optional[str]] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and "Depends" in ast.dump(node.value.func) \
                    and any(n in ast.dump(node.value) for n in AUTH_DEP_NAMES):
                perm = next((s.attr for s in ast.walk(node.value) if isinstance(s, ast.Attribute)
                             and isinstance(s.value, ast.Name) and s.value.id == "Permission"), None)
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        out[t.id] = perm
        return out

    def _imported_consts(self, tree: ast.Module) -> Tuple[Dict[str, Optional[str]], set]:
        """Resolve Depends/auth constants imported from another module of THIS repository (absolute `siorf.*` imports only).
        Anything that cannot be resolved to a repo file is left unresolved, i.e. the route is NOT credited with authentication."""
        auth: Dict[str, Optional[str]] = {}
        dep: set = set()
        for node in tree.body:
            if not (isinstance(node, ast.ImportFrom) and node.level == 0 and node.module and node.module.split(".")[0] == "siorf"):
                continue
            rel = Path(*node.module.split("."))
            target = next((c for c in (self.root / rel.with_suffix(".py"), self.root / rel / "__init__.py") if c.is_file()), None)
            if target is None:
                continue
            other = self.parse_py(target)
            if other is None:
                continue
            o_auth, o_dep = self._auth_consts(other), self._depends_consts(other)
            for alias in node.names:
                name = alias.asname or alias.name
                if alias.name in o_auth:
                    auth[name] = o_auth[alias.name]
                if alias.name in o_dep:
                    dep.add(name)
        return auth, dep

    @staticmethod
    def _route_auth(fn: ast.AST, consts: Dict[str, Optional[str]]) -> Tuple[bool, Optional[str], bool]:
        """Return (authenticated, permission, signature_verified)."""
        args = fn.args  # type: ignore[attr-defined]
        defaults = list(args.defaults) + [d for d in args.kw_defaults if d is not None]
        perm, auth, signed = None, False, False
        for d in defaults:
            if isinstance(d, ast.Name) and d.id in consts:
                auth, perm = True, consts[d.id] or perm
                continue
            dump = ast.dump(d)
            if "Depends" in dump and any(n in dump for n in AUTH_DEP_NAMES):
                auth = True
                for sub in ast.walk(d):
                    if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "Permission":
                        perm = sub.attr
            # Webhook-style endpoints authenticate by signature/secret header (e.g. Stripe-Signature).
            # Only the *declared* header is detected; verification inside the handler is not proven here.
            if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "Header" and any(
                    k.arg == "alias" and isinstance(k.value, ast.Constant) and "signature" in str(k.value.value).lower() for k in d.keywords):
                signed = True
        names = [a.arg for a in args.args] + [a.arg for a in args.kwonlyargs]
        if any(n.startswith(("x_") ) and ("signature" in n or "webhook_secret" in n) for n in names):
            signed = True
        return auth, perm, signed

    def api_endpoints(self) -> List[Dict[str, Any]]:
        if self.profile == "generic":
            return self.generic_endpoints()
        out: List[Dict[str, Any]] = []
        base = self.root / "siorf" / "api" / "routers"
        if not base.is_dir():
            return out
        # Routers, plus the two other places routes are declared in this codebase: routes on the app object itself
        # (siorf/api/server.py) and the WebSocket router. Routes registered programmatically (add_api_route in a loop)
        # or with prefixes/dependencies applied at include_router time cannot be resolved statically.
        sources = list(sorted(base.glob("*.py")))
        for extra in ("siorf/api/websocket/router.py", "siorf/api/server.py"):
            if (self.root / extra).is_file():
                sources.append(self.root / extra)
        for p in sources:
            self.check_cancel()
            tree = self.parse_py(p)
            if tree is None:
                continue
            routers = self._router_defs(tree)
            if p.name == "server.py":
                routers["app"] = {"prefix": "", "router_auth": False}     # @app.get(...) inside create_app()
            consts = self._auth_consts(tree)
            models = self._pydantic_models(tree)
            dep_consts = self._depends_consts(tree)
            imp_auth, imp_dep = self._imported_consts(tree)         # `from siorf.api.routers.x import READ` (constants defined elsewhere)
            consts = {**imp_auth, **consts}
            dep_consts = dep_consts | imp_dep
            for node in ast.walk(tree):
                if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
                    continue
                for dec in node.decorator_list:
                    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                            and (dec.func.attr in HTTP_METHODS or dec.func.attr == "websocket") and isinstance(dec.func.value, ast.Name)
                            and dec.func.value.id in routers):
                        continue
                    sub = dec.args[0].value if dec.args and isinstance(dec.args[0], ast.Constant) else ""
                    r = routers[dec.func.value.id]
                    auth, perm, signed = self._route_auth(node, consts)
                    in_handler, handler_perm = self._in_handler_auth(node)
                    full_path = (r["prefix"] + str(sub)) or "/"
                    out.append({
                        "method": dec.func.attr.upper(), "path": full_path,
                        "handler": node.name, "router_file": self.rel(p),
                        "auth_required": auth or r["router_auth"] or signed or in_handler, "permission": perm or handler_perm,
                        "auth_mechanism": "rbac" if (auth or r["router_auth"]) else ("signature" if signed else ("in_handler" if in_handler else "none")),
                        "has_response_model": any(k.arg == "response_model" for k in dec.keywords),
                        **self._endpoint_schema(node, dec, models, full_path, dep_consts),
                        "evidence": [self.ev(p, "route_definition", node.lineno, getattr(node, "end_lineno", node.lineno))],
                    })
        return out

    @staticmethod
    def _in_handler_auth(fn: ast.AST) -> Tuple[bool, Optional[str]]:
        """Token verification performed inside the handler body (typical for WebSockets, which cannot use header
        dependencies). Detects a call to verify_token/get_current_user and the Permission checked by check_permission."""
        verified, perm = False, None
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Call):
                nm = getattr(sub.func, "id", getattr(sub.func, "attr", ""))
                if nm in ("verify_token", "get_current_user"):
                    verified = True
                if nm == "check_permission":
                    perm = next((s.attr for s in ast.walk(sub) if isinstance(s, ast.Attribute) and isinstance(s.value, ast.Name) and s.value.id == "Permission"), perm)
        return verified, perm

    @staticmethod
    def _pydantic_models(tree: ast.Module) -> Dict[str, List[str]]:
        """Module-level classes deriving from BaseModel -> their annotated field names."""
        models: Dict[str, List[str]] = {}
        for n in tree.body:
            if isinstance(n, ast.ClassDef) and any("BaseModel" in ast.unparse(b) for b in n.bases):
                models[n.name] = [s.target.id for s in n.body if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
        return models

    _PARAM_FACTORIES = {"Query": "query", "Path": "path", "Header": "header", "Cookie": "cookie", "Body": "body", "File": "file", "Form": "form"}
    _CONSTRAINTS = {"ge", "gt", "le", "lt", "min_length", "max_length", "pattern", "regex"}

    @staticmethod
    def _depends_consts(tree: ast.Module) -> set:
        """Names bound at module level to Depends(...), e.g. READ = Depends(require_permission(...))."""
        return {t.id for n in tree.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                and getattr(n.value.func, "id", getattr(n.value.func, "attr", "")) == "Depends"
                for t in n.targets if isinstance(t, ast.Name)}

    def _endpoint_schema(self, fn: ast.AST, dec: ast.Call, models: Dict[str, List[str]], path: str, dep_consts: set = frozenset()) -> Dict[str, Any]:
        """Request params/body model, response model, documented error codes and a validation classification (all static)."""
        args = fn.args  # type: ignore[attr-defined]
        pos = list(args.args)
        defaults = [None] * (len(pos) - len(args.defaults)) + list(args.defaults)
        pairs = list(zip(pos, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
        path_names = set(re.findall(r"\{(\w+)", path))
        params: List[Dict[str, Any]] = []
        body_model: Optional[str] = None
        constrained = False
        for a, d in pairs:
            ann = ast.unparse(a.annotation) if a.annotation is not None else None
            base_ann = (ann or "").replace("Optional[", "").rstrip("]").split("[")[0]
            fname = getattr(d.func, "id", getattr(d.func, "attr", "")) if isinstance(d, ast.Call) else ""
            is_dependency = fname == "Depends" or (isinstance(d, ast.Name) and d.id in dep_consts)
            is_transport = (base_ann in ("Request", "Response", "WebSocket", "BackgroundTasks")
                            or (not a.annotation and a.arg in ("request", "response", "websocket"))) and base_ann not in models
            if is_dependency or is_transport:
                continue                      # injected by FastAPI, not part of the client-facing contract
            kind = self._PARAM_FACTORIES.get(fname) or ("path" if a.arg in path_names else "query")
            if isinstance(d, ast.Call) and any(k.arg in self._CONSTRAINTS for k in d.keywords):
                constrained = True
            if base_ann in models:
                kind, body_model = "body", base_ann
            params.append({"name": a.arg, "in": kind, "type": ann})
        errors: set = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "HTTPException":
                for kw in n.keywords:
                    if kw.arg == "status_code":
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                            errors.add(kw.value.value)
                        else:
                            m = re.search(r"HTTP_(\d{3})", ast.unparse(kw.value))
                            if m:
                                errors.add(int(m.group(1)))
        declared: List[int] = []
        for kw in dec.keywords:
            if kw.arg == "responses" and isinstance(kw.value, ast.Dict):
                declared = [k.value for k in kw.value.keys if isinstance(k, ast.Constant) and isinstance(k.value, int)]
        resp = next((ast.unparse(k.value) for k in dec.keywords if k.arg == "response_model"), None)
        typed = any(p["type"] for p in params)
        validation = "pydantic_body" if body_model else ("constrained_params" if constrained else ("typed_params" if typed else "none"))
        return {"request_schema": {"params": params, "body_model": body_model, "body_fields": models.get(body_model or "", [])},
                "response_model": resp, "documented_error_codes": sorted(set(declared)), "raised_error_codes": sorted(errors),
                "validation": validation}

    # ---- cross-references: API <-> frontend / tests / tables ----------------------
    @staticmethod
    def _segments(path: str) -> List[str]:
        """Normalise a route/URL template into comparable segments; any {x} / ${x} / :x becomes '{}'."""
        p = path.split("?", 1)[0]
        p = re.sub(r"^/?api/v\d+", "", p if p.startswith("/") else "/" + p)
        segs = [s for s in p.split("/") if s]
        return ["{}" if (re.fullmatch(r"\{[^}]*\}|\$\{[^}]*\}|:\w+", s) or "${" in s or s.startswith("{")) else s for s in segs]

    @staticmethod
    def _same_route(a: List[str], b: List[str]) -> bool:
        return len(a) == len(b) and all(x == y or x == "{}" or y == "{}" for x, y in zip(a, b))

    def frontend_api_calls(self) -> List[Dict[str, Any]]:
        """apiClient.<verb>(<url template>) call sites in frontend/lib/api/*.ts. Only literal URL templates are resolved."""
        base = self.root / "frontend" / "lib" / "api"
        out: List[Dict[str, Any]] = []
        if not base.is_dir():
            return out
        for f in sorted(base.glob("*.ts")):
            self.check_cancel()
            src = self.read(f)
            if not src:
                continue
            # Simple module-level string constants used as URL prefixes: const B = '/platform-audit';  `${B}/runs`
            consts = {m.group(1): m.group(2) for m in re.finditer(r"""^\s*(?:export\s+)?const\s+(\w+)\s*=\s*['"`](/[^'"`$]*)['"`]\s*;?\s*$""", src, re.M)}
            for m in re.finditer(r"apiClient\.(get|post|put|patch|delete)\b", src):
                i = m.end()
                while i < len(src) and src[i] in " \t\n":
                    i += 1
                if i < len(src) and src[i] == "<":          # skip generic type arguments, which may nest
                    depth = 0
                    while i < len(src):
                        depth += (src[i] == "<") - (src[i] == ">")
                        i += 1
                        if depth == 0:
                            break
                while i < len(src) and src[i] in " \t\n(":
                    i += 1
                q = src[i:i + 1]
                if q not in ("'", '"', "`"):
                    continue
                end = src.find(q, i + 1)
                url = src[i + 1:end] if end > i else ""
                pre = re.match(r"\$\{(\w+)\}", url)
                if pre and pre.group(1) in consts:
                    url = consts[pre.group(1)] + url[pre.end():]
                if not url.startswith("/"):
                    continue
                line = src.count("\n", 0, m.start()) + 1
                out.append({"method": m.group(1).upper(), "segments": self._segments(url), "client": self.rel(f), "line": line, "url": url,
                            "evidence": [self.ev(f, "frontend_api_call", line)]})
        return out

    def test_path_refs(self) -> List[Dict[str, Any]]:
        """'/api/v1/...' string literals found in tests/*.py. Shows a route is *referenced* by a test, not that the test passes."""
        if self.profile == "generic":
            return self.generic_test_path_refs()
        out: List[Dict[str, Any]] = []
        lit = re.compile(r"""["'`](/api/v1/[A-Za-z0-9_\-/{}.$:]*)""")
        for f in self.files():
            rel = self.rel(f)
            if f.suffix != ".py" or not rel.startswith("tests/"):
                continue
            self.check_cancel()
            src = self.read(f)
            if not src:
                continue
            seen = set()
            for m in lit.finditer(src):
                segs = tuple(self._segments(m.group(1)))
                if segs and segs not in seen:
                    seen.add(segs)
                    out.append({"segments": list(segs), "file": rel})
        return out

    _SQL_REF = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?[\"`]?(\w+)", re.I)

    def table_usage(self, table_names: set, router_files: List[str]) -> List[Dict[str, Any]]:
        """Which tables a router can reach: SQL in the router itself plus in service/storage modules it imports. INFERRED."""
        cache: Dict[str, Optional[str]] = {}

        def text_of(rel: str) -> Optional[str]:
            if rel not in cache:
                p = self.safe(rel)
                cache[rel] = self.read(p) if p.is_file() else None
            return cache[rel]

        def resolve(mod: str) -> Optional[str]:
            if not mod.startswith(("siorf.api.services", "siorf.storage")):
                return None
            base = mod.replace(".", "/")
            for cand in (base + ".py", base + "/__init__.py"):
                if self.safe(cand).is_file():
                    return cand
            return None

        out: List[Dict[str, Any]] = []
        for rf in router_files:
            self.check_cancel()
            src = text_of(rf)
            if not src:
                continue
            tree = self.parse_py(self.safe(rf)) if rf.endswith(".py") else None
            files = [rf]
            if tree:
                for n in ast.walk(tree):
                    mods = [n.module] if isinstance(n, ast.ImportFrom) and n.module else []
                    if isinstance(n, ast.ImportFrom) and n.module:           # `from siorf.api.services import x` form
                        mods += [f"{n.module}.{a.name}" for a in n.names]
                    for mod in mods:
                        r = resolve(mod)
                        if r and r not in files:
                            files.append(r)
            found: Dict[str, str] = {}
            for fr in files:
                t = text_of(fr)
                if not t:
                    continue
                for m in self._SQL_REF.finditer(t):
                    name = m.group(1)
                    if name in table_names and name not in found:
                        found[name] = fr
            for name, via in found.items():
                out.append({"router_file": rf, "table": name, "via": via, "evidence": [self.ev(self.safe(via), "sql_reference")]})
        return out

    # ---- stage: database schema --------------------------------------------
    _CREATE =re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"`]?(\w+)[\"`]?\s*\(", re.I)
    _INDEX = re.compile(r"CREATE\s+(UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s+ON\s+(\w+)\s*\(([^)]*)\)", re.I)

    @staticmethod
    def _split_top(body: str) -> List[str]:
        parts, depth, cur = [], 0, []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if "".join(cur).strip():
            parts.append("".join(cur).strip())
        return parts

    def _parse_ddl(self, text: str, p: Path, source: str) -> Iterator[Dict[str, Any]]:
        for m in self._CREATE.finditer(text):
            start = m.end()
            depth, i = 1, start
            while i < len(text) and depth:
                depth += (text[i] == "(") - (text[i] == ")")
                i += 1
            body = text[start:i - 1]
            cols, fks, pks = [], [], []
            for part in self._split_top(body):
                up = part.upper()
                if up.startswith("PRIMARY KEY"):
                    pks += re.findall(r"\w+", part[part.index("(") + 1:part.rindex(")")]) if "(" in part else []
                elif up.startswith("FOREIGN KEY"):
                    fm = re.search(r"FOREIGN KEY\s*\((\w+)\)\s*REFERENCES\s+(\w+)\s*\((\w+)\)", part, re.I)
                    if fm:
                        fks.append({"column": fm.group(1), "ref_table": fm.group(2), "ref_column": fm.group(3)})
                elif up.startswith(("UNIQUE", "CHECK", "CONSTRAINT")):
                    continue
                else:
                    tok = part.split()
                    if len(tok) >= 2 and re.fullmatch(r"\w+", tok[0]):
                        cols.append({"name": tok[0], "type": tok[1].upper(), "nullable": "NOT NULL" not in up and "PRIMARY KEY" not in up})
                        if "PRIMARY KEY" in up:
                            pks.append(tok[0])
                        rm = re.search(r"REFERENCES\s+(\w+)\s*\((\w+)\)", part, re.I)
                        if rm:
                            fks.append({"column": tok[0], "ref_table": rm.group(1), "ref_column": rm.group(2)})
            line = text.count("\n", 0, m.start()) + 1
            yield {"name": m.group(1), "columns": cols, "primary_key": pks, "foreign_keys": fks, "source": source,
                   "defined_in": self.rel(p), "evidence": [self.ev(p, "schema_definition", line)]}

    def _alembic_tables(self, p: Path) -> Iterator[Dict[str, Any]]:
        tree = self.parse_py(p)
        if tree is None:
            return
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "create_table" \
                    and node.args and isinstance(node.args[0], ast.Constant):
                cols, pks, fks = [], [], []
                for a in node.args[1:]:
                    if isinstance(a, ast.Call) and getattr(a.func, "attr", "") == "Column" and a.args and isinstance(a.args[0], ast.Constant):
                        name = a.args[0].value
                        typ = ast.unparse(a.args[1]).split("(")[0].replace("sa.", "").upper() if len(a.args) > 1 else "?"
                        pk = any(k.arg == "primary_key" and getattr(k.value, "value", False) for k in a.keywords)
                        nn = any(k.arg == "nullable" and getattr(k.value, "value", True) is False for k in a.keywords)
                        cols.append({"name": name, "type": typ, "nullable": not (nn or pk)})
                        if pk:
                            pks.append(name)
                        for sub in a.args[2:]:
                            if isinstance(sub, ast.Call) and getattr(sub.func, "attr", "") == "ForeignKey" and sub.args \
                                    and isinstance(sub.args[0], ast.Constant) and "." in str(sub.args[0].value):
                                rt, rc = str(sub.args[0].value).split(".", 1)
                                fks.append({"column": name, "ref_table": rt, "ref_column": rc})
                yield {"name": node.args[0].value, "columns": cols, "primary_key": pks, "foreign_keys": fks,
                       "source": "alembic", "defined_in": self.rel(p),
                       "evidence": [self.ev(p, "migration", node.lineno)]}

    def database(self) -> Dict[str, Any]:
        if self.profile == "generic":
            return self.generic_database()
        tables: Dict[str, Dict[str, Any]] = {}
        indexes: List[Dict[str, Any]] = []
        migrations: List[Dict[str, Any]] = []
        for f in self.files():
            if f.suffix != ".py" or "tests" in f.relative_to(self.root).parts[:1]:
                continue
            self.check_cancel()
            rel = self.rel(f)
            if rel.startswith("alembic/versions/"):
                src = self.read(f) or ""
                # Both `revision = 'x'` and annotated `revision: str = 'x'` forms are used in this repo.
                rev = re.search(r'^revision\s*(?::[^=\n]+)?=\s*["\'](\w+)["\']', src, re.M)
                down = re.search(r'^down_revision\s*(?::[^=\n]+)?=\s*(?:["\'](\w+)["\']|None)', src, re.M)
                migrations.append({"file": rel, "revision": rev.group(1) if rev else None, "down_revision": down.group(1) if down and down.group(1) else None,
                                   "has_downgrade": "def downgrade" in src, "evidence": [self.ev(f, "migration")]})
                for t in self._alembic_tables(f):
                    tables.setdefault(t["name"], {**t, "in_alembic": True, "in_runtime_ddl": False})
                    tables[t["name"]]["in_alembic"] = True
                continue
            if not rel.startswith("siorf/"):
                continue
            text = self.read(f)
            if not text or "CREATE" not in text.upper():
                continue
            for t in self._parse_ddl(text, f, "runtime_ddl"):
                if t["name"] in tables:
                    tables[t["name"]]["in_runtime_ddl"] = True
                    tables[t["name"]].setdefault("also_defined_in", []).append(rel)
                    if not tables[t["name"]]["columns"]:
                        tables[t["name"]].update(columns=t["columns"], primary_key=t["primary_key"], foreign_keys=t["foreign_keys"])
                else:
                    tables[t["name"]] = {**t, "in_alembic": False, "in_runtime_ddl": True}
            for im in self._INDEX.finditer(text):
                indexes.append({"name": im.group(2), "table": im.group(3), "unique": bool(im.group(1)),
                                "columns": [c.strip() for c in im.group(4).split(",")], "defined_in": rel})
        migrations.sort(key=lambda m: m["revision"] or "")
        known = {m["revision"] for m in migrations}
        chain_breaks = [m["revision"] for m in migrations if m["down_revision"] and m["down_revision"] not in known]
        for t in tables.values():
            t["indexes"] = [i for i in indexes if i["table"] == t["name"]]
        rels = [{"from_table": t["name"], "from_column": fk["column"], "to_table": fk["ref_table"], "to_column": fk["ref_column"],
                 "target_exists": fk["ref_table"] in tables, "evidence": t["evidence"]}
                for t in tables.values() for fk in t["foreign_keys"]]
        engine_files = {"sqlite": "siorf/storage/database.py", "postgresql": "siorf/storage/postgres.py"}
        engines = [{"engine": e, "driver_module": rel, "evidence": [self.ev(self.safe(rel), "database_driver")]}
                   for e, rel in engine_files.items() if self.safe(rel).is_file()]
        # Foreign-key columns with no index whose leading column is that FK column: join/delete-cascade scans.
        unindexed_fks = []
        for t in tables.values():
            lead = {i["columns"][0].split()[0] for i in t["indexes"] if i["columns"]} | set(t["primary_key"][:1])
            for fk in t["foreign_keys"]:
                if fk["column"] not in lead:
                    unindexed_fks.append({"table": t["name"], "column": fk["column"], "references": f"{fk['ref_table']}.{fk['ref_column']}", "evidence": t["evidence"]})
        return {"tables": list(tables.values()), "relationships": rels, "migrations": migrations, "migration_chain_breaks": chain_breaks,
                "engines": engines, "unindexed_foreign_keys": unindexed_fks}

    _TS_FROM = re.compile(r"""(?:from|import)\s*\(?\s*['"]([^'"]+)['"]""")

    def _resolve_ts(self, spec: str, base: Path) -> Optional[Path]:
        """Resolve a project-local TS import ('@/x' or relative) to a file inside the repo; None for packages."""
        if spec.startswith("@/"):
            p = self.root / "frontend" / spec[2:]
        elif spec.startswith("."):
            p = base / spec
        else:
            return None
        for cand in (p.with_suffix(".tsx") if not p.suffix else p, p.with_suffix(".ts") if not p.suffix else p, p / "index.tsx", p / "index.ts", p):
            try:
                c = cand.resolve()
                c.relative_to(self.root)           # never leave the audited root, even via '..'
            except (ValueError, OSError):
                continue
            if c.is_file():
                return c
        return None

    def _ts_api_clients(self, page: Path, max_depth: int = 3, max_files: int = 60) -> set:
        """Names of frontend/lib/api/<name> clients imported by a page directly or via the local components it imports."""
        clients: set = set()
        seen = {page.resolve()}
        stack = [(page.resolve(), 0)]
        while stack and len(seen) <= max_files:
            f, depth = stack.pop()
            src = self.read(f) or ""
            for m in self._TS_FROM.finditer(src):
                spec = m.group(1)
                api = re.fullmatch(r"@/lib/api/([\w\-]+)", spec)
                if api:
                    clients.add(api.group(1))
                    continue
                if depth < max_depth:
                    nxt = self._resolve_ts(spec, f.parent)
                    if nxt and nxt not in seen and nxt.suffix in (".ts", ".tsx"):
                        seen.add(nxt)
                        stack.append((nxt, depth + 1))
        return clients

    # ---- stage: frontend ----------------------------------------------------
    def frontend_modules(self) -> List[Dict[str, Any]]:
        if self.profile == "generic":
            return self.generic_frontend_modules()
        dash = self.root / "frontend" / "app" / "(dashboard)"
        out: List[Dict[str, Any]] = []
        if not dash.is_dir():
            return out
        api_dir = self.root / "frontend" / "lib" / "api"
        api_files = {p.stem for p in api_dir.glob("*.ts")} if api_dir.is_dir() else set()
        tests = [f for f in self.files() if f.suffix in (".ts", ".tsx") and (".test." in f.name or ".spec." in f.name)]
        for d in sorted(x for x in dash.iterdir() if x.is_dir()):
            self.check_cancel()
            pages = sorted(d.rglob("page.tsx"))
            if not pages:
                continue
            clients: set = set()
            ev = []
            for pg in pages:
                clients |= self._ts_api_clients(pg)
                ev.append(self.ev(pg, "frontend_page"))
            route = "/" + d.name
            related_tests = [self.rel(t) for t in tests if d.name in t.name or d.name in self.rel(t)]
            out.append({"name": d.name, "route": route, "source_dir": self.rel(d), "page_count": len(pages),
                        "api_clients": sorted(c for c in clients if c in api_files), "unresolved_api_imports": sorted(c for c in clients if c not in api_files),
                        "test_files": related_tests, "evidence": ev[:5]})
        return out

    # ---- stage: engines (backend packages) ----------------------------------
    CATEGORY_HINTS = {
        "web/dast": ("scanner_modules", "yaml_interpreter", "api_fuzzer", "adaptive"),
        "recon": ("recon", "discovery", "network_discovery"),
        "sast": ("sast", "code_audit"), "sca": ("sca",), "secrets": ("secrets", "secrets_scan", "secret_probe"),
        "container/iac": ("container",), "cloud": ("cspm", "cloud_snapshot"),
        "binary/reverse-engineering": ("binary_analysis",), "mobile": ("mobile", "android_exploiter"),
        "exploit intelligence": ("exploit_engine", "intel", "threat_intel"), "attack graph": ("attack_graph", "attack_engine"),
        "purple team": ("purple_team", "detection"), "poc/exploitation": ("exploitation", "runtime_engine"),
        "remediation": ("remediation",), "reporting/compliance": ("reporting",), "ai assurance": ("ai_ml_assurance",),
    }

    def engines(self) -> List[Dict[str, Any]]:
        if self.profile == "generic":
            return self.generic_modules()
        base = self.root / "siorf"
        out: List[Dict[str, Any]] = []
        if not base.is_dir():
            return out
        cat_of = {pkg: cat for cat, pkgs in self.CATEGORY_HINTS.items() for pkg in pkgs}
        routers = {p.stem for p in (base / "api" / "routers").glob("*.py")} if (base / "api" / "routers").is_dir() else set()
        for d in sorted(x for x in base.iterdir() if x.is_dir() and x.name in cat_of):
            self.check_cancel()
            pys = [f for f in d.rglob("*.py") if "__pycache__" not in f.parts]
            loc = sum(len((self.read(f) or "").splitlines()) for f in pys)
            test_dir = self.root / "tests" / d.name
            tests = list(test_dir.rglob("test_*.py")) if test_dir.is_dir() else []
            out.append({"name": d.name, "category": cat_of[d.name], "source_path": self.rel(d), "python_files": len(pys), "lines_of_code": loc,
                        "api_router": f"siorf/api/routers/{d.name}.py" if d.name in routers else None,
                        "frontend_module": f"frontend/app/(dashboard)/{d.name.replace('_', '-')}" if (self.root / "frontend" / "app" / "(dashboard)" / d.name.replace("_", "-")).is_dir() else None,
                        "test_files": len(tests), "evidence": [self.ev(f, "engine_source") for f in pys[:3]]})
        return out

    # ---- stage: runtime components (middleware / workers / background tasks / agents / error handlers) ----
    WORKER_NAME_HINTS = ("Pool", "Scheduler", "Queue", "Loop", "Worker", "Orchestrator")
    TASK_CALLS = {"create_task", "ensure_future"}

    def _siorf_py(self) -> List[Path]:
        return [f for f in self.files() if f.suffix == ".py" and self.rel(f).startswith("siorf/")]

    def runtime_components(self) -> Dict[str, List[Dict[str, Any]]]:
        """Discover runtime building blocks by AST. Class-name matches are INFERRED (naming convention), the rest static facts."""
        middleware: List[Dict[str, Any]] = []
        workers: List[Dict[str, Any]] = []
        agents: List[Dict[str, Any]] = []
        task_sites: Dict[str, List[int]] = {}
        error_handlers: List[Dict[str, Any]] = []
        if self.profile == "generic":     # the conventions below (siorf/api/middleware, siorf/controller) exist only in this codebase
            return {"middleware": [], "workers": [], "agents": [], "background_task_sites": [], "error_handlers": []}
        for f in self._siorf_py():
            self.check_cancel()
            rel = self.rel(f)
            tree = self.parse_py(f)
            if tree is None:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.ClassDef):
                    bases = [ast.unparse(b) for b in node.bases]
                    if rel.startswith("siorf/api/middleware/") and (node.name.endswith("Middleware") or any("Middleware" in b for b in bases)):
                        middleware.append({"name": node.name, "file": rel, "bases": bases, "evidence": [self.ev(f, "middleware", node.lineno, getattr(node, "end_lineno", node.lineno))]})
                    if rel.startswith("siorf/controller/") and node.name.endswith(self.WORKER_NAME_HINTS):
                        workers.append({"name": node.name, "file": rel, "evidence": [self.ev(f, "worker_class", node.lineno, getattr(node, "end_lineno", node.lineno))]})
                    if node.name.endswith("Agent") and "/tests/" not in rel:
                        agents.append({"name": node.name, "file": rel, "evidence": [self.ev(f, "agent_class", node.lineno, getattr(node, "end_lineno", node.lineno))]})
                elif isinstance(node, ast.Call):
                    fn = node.func
                    nm = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
                    if nm in self.TASK_CALLS:
                        task_sites.setdefault(rel, []).append(node.lineno)
            if rel == "siorf/api/server.py":
                for node in ast.walk(tree):
                    if isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
                        for dec in node.decorator_list:
                            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "exception_handler" and dec.args:
                                error_handlers.append({"name": node.name, "handles": ast.unparse(dec.args[0]), "file": rel,
                                                       "evidence": [self.ev(f, "error_handler", node.lineno, getattr(node, "end_lineno", node.lineno))]})
        sites = []
        for rel, lines in sorted(task_sites.items()):
            p = self.safe(rel)
            sites.append({"name": rel, "file": rel, "count": len(lines), "lines": lines[:20],
                          "evidence": [self.ev(p, "background_task_site", lines[0], lines[-1])]})
        return {"middleware": middleware, "workers": workers, "agents": agents, "background_task_sites": sites, "error_handlers": error_handlers}

    def yaml_test_library(self) -> Dict[str, Any]:
        """Count YAML assessment-test definitions per category (files only; contents are not parsed)."""
        base = self.root / "siorf" / "tests_yaml" / "tests"
        cats: Dict[str, int] = {}
        if base.is_dir():
            for d in sorted((x for x in os.scandir(base) if x.is_dir(follow_symlinks=False)), key=lambda e: e.name):  # DirEntry is not orderable
                cats[d.name] = sum(1 for e in os.scandir(d.path) if e.is_file(follow_symlinks=False) and e.name.endswith((".yaml", ".yml")))
        return {"categories": cats, "total": sum(cats.values()), "source_path": "siorf/tests_yaml/tests"}

    # ---- stage: tests -------------------------------------------------------
    def tests(self) -> List[Dict[str, Any]]:
        if self.profile == "generic":
            return self.generic_tests()
        out: List[Dict[str, Any]] = []
        for f in self.files():
            if f.suffix == ".py" and f.name.startswith("test_") and self.rel(f).startswith("tests/"):
                self.check_cancel()
                tree = self.parse_py(f)
                if tree is None:
                    continue
                names = [n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")]
                skipped = sum(1 for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
                              and any("skip" in ast.dump(dc) for dc in n.decorator_list))
                out.append({"path": self.rel(f), "framework": "pytest", "test_count": len(names), "statically_skipped": skipped,
                            "evidence": [self.ev(f, "test_source")]})
            elif f.suffix in (".ts", ".tsx") and (".test." in f.name or ".spec." in f.name):
                src = self.read(f) or ""
                n = len(re.findall(r"^\s*(?:it|test)\s*\(", src, re.M))
                out.append({"path": self.rel(f), "framework": "vitest/playwright", "test_count": n, "statically_skipped": len(re.findall(r"\.skip\s*\(", src)),
                            "evidence": [self.ev(f, "test_source")]})
        return out

    @staticmethod
    def _final_stage_user(text: str) -> Optional[str]:
        """Effective USER of the final build stage (None = root). Inherits through `FROM <earlier-stage>`."""
        stage_user: Dict[str, Optional[str]] = {}
        cur_user: Optional[str] = None
        cur_alias: Optional[str] = None
        for line in text.splitlines():
            s = line.strip()
            m = re.match(r"FROM\s+(\S+)(?:\s+AS\s+(\S+))?", s, re.I)
            if m:
                if cur_alias:                                   # close the previous stage
                    stage_user[cur_alias] = cur_user
                cur_user = stage_user.get(m.group(1).lower())   # inherit if the base is an earlier stage
                cur_alias = m.group(2).lower() if m.group(2) else None
                continue
            u = re.match(r"USER\s+(\S+)", s, re.I)
            if u:
                cur_user = u.group(1)
        return cur_user

    def _entrypoint_drops_privileges(self, dockerfile: Path, text: str) -> bool:
        """True when an ENTRYPOINT/CMD shell script in the image explicitly drops root (setpriv/gosu/su-exec)."""
        for m in re.finditer(r"^(?:ENTRYPOINT|CMD)\s+(.+)$", text, re.M | re.I):
            for script in re.findall(r"([\w./\-]+\.sh)", m.group(1)):
                for cand in (dockerfile.parent / Path(script).name, self.root / Path(script).name):
                    if cand.is_file() and re.search(r"\b(setpriv|gosu|su-exec)\b", self.read(cand) or ""):
                        return True
        return False

    # ---- stage: deployment --------------------------------------------------
    def deployment(self) -> Dict[str, Any]:
        compose, docker, ci = [], [], []
        for f in self.files():
            r = self.rel(f)
            if re.fullmatch(r"docker-compose[\w.\-]*\.ya?ml", f.name) and "/" not in r:
                in_services = (self.read(f) or "").split("services:", 1)[-1].split("\nvolumes:", 1)[0].split("\nnetworks:", 1)[0]
                services = re.findall(r"^  ([A-Za-z0-9_\-]+):\s*$", in_services, re.M)
                compose.append({"file": r, "services": services, "evidence": [self.ev(f, "deployment_config")]})
            elif f.name == "Dockerfile" or f.name.startswith("Dockerfile."):
                text = self.read(f) or ""
                froms = re.findall(r"^FROM\s+(\S+)", text, re.M | re.I)
                user = self._final_stage_user(text)
                root = user in (None, "root", "0", "0:0", "root:root")
                drops = root and self._entrypoint_drops_privileges(f, text)
                docker.append({"file": r, "base_images": froms, "final_user": user or "root (default)",
                               "runs_as_root": root and not drops, "drops_privileges_in_entrypoint": bool(drops),
                               "evidence": [self.ev(f, "deployment_config")]})
            elif f.name == ".gitlab-ci.yml" or r.startswith(".github/workflows/"):
                ci.append({"file": r, "evidence": [self.ev(f, "deployment_config")]})
        k8s = [self.rel(f) for f in self.files() if self.rel(f).startswith(("deploy/k8s", "k8s/")) and f.suffix in (".yml", ".yaml")]
        return {"compose": compose, "dockerfiles": docker, "ci": ci, "kubernetes_manifests": k8s}
