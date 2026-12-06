"""Project-agnostic discovery for the platform audit.

``RepoScanner`` was written around this platform's own layout (``siorf/api/routers``, ``frontend/app/(dashboard)``...).
When a run targets some *other* project those paths do not exist, so the scanner switches to the discoverers below, which
recognise common layouts instead: FastAPI/Flask/Express/NestJS routes, Next.js pages, SQL/Alembic/SQLAlchemy/Prisma
schemas, the usual dependency manifests and test conventions.

Everything is static and read-only (``ast`` for Python, bounded regexes for everything else). Conclusions that rest on a
naming heuristic (for example "this middleware name looks like authentication") are reported as INFERRED by the caller,
never as verified.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

try:                                         # Python 3.11+
    import tomllib
except ImportError:                          # pragma: no cover
    tomllib = None                           # type: ignore[assignment]

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
CODE_EXT = {".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript",
            ".tsx": "TypeScript", ".go": "Go", ".java": "Java", ".kt": "Kotlin", ".rb": "Ruby", ".php": "PHP", ".rs": "Rust",
            ".cs": "C#", ".swift": "Swift", ".c": "C", ".cc": "C++", ".cpp": "C++", ".scala": "Scala", ".vue": "Vue", ".svelte": "Svelte"}
MAX_DEPS = 5000
MAX_LOC_FILES = 30_000

_AUTH_DECOR = re.compile(r"(login_required|jwt_required|auth_required|requires_auth|token_required|permission_required|roles?_required|"
                         r"require_auth|authenticated|admin_required|verify_jwt|fresh_jwt_required)", re.I)
_AUTH_DEP = re.compile(r"(auth|current_user|token|jwt|oauth2|security|api_key|permission|credential|bearer|session|require_)", re.I)
_JS_AUTH = re.compile(r"(auth|jwt|passport|protect|verify|guard|session|login|bearer|requireuser|ensure|isloggedin|authenticate)", re.I)
_ROUTER_FACTORIES = {"FastAPI", "APIRouter", "Flask", "Blueprint", "Quart", "Sanic", "Starlette"}
_REQ_LINE = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*([<>=!~]=?[^;\s,]*)?")


class GenericDiscovery:
    """Mixin for :class:`siorf.platform_audit.scanner.RepoScanner`; relies on its ``root``, ``files``, ``read``, ``rel``, ``ev``."""

    # ---- helpers -------------------------------------------------------------------------------------------------
    def _is_test_path(self, rel: str) -> bool:
        low = rel.lower()
        parts = low.split("/")
        name = parts[-1]
        return (any(p in ("test", "tests", "__tests__", "spec", "specs", "e2e", "testing") for p in parts[:-1]) or name.startswith("test_")
                or name.endswith(("_test.py", "_test.go", ".test.ts", ".test.tsx", ".test.js", ".test.jsx", ".spec.ts", ".spec.tsx",
                                  ".spec.js", ".spec.jsx", "test.java", "tests.java", "_spec.rb")))

    def _code_files(self, exts: Optional[set] = None, include_tests: bool = False) -> List[Path]:
        out = []
        for f in self.files():
            if (exts is None and f.suffix.lower() not in CODE_EXT) or (exts is not None and f.suffix.lower() not in exts):
                continue
            if not include_tests and self._is_test_path(self.rel(f)):
                continue
            out.append(f)
        return out

    # ---- dependencies ---------------------------------------------------------------------------------------------
    def generic_dependencies(self) -> List[Dict[str, Any]]:
        deps: List[Dict[str, Any]] = []

        def add(eco: str, name: str, spec: str, pinned: bool, f: Path, line: Optional[int] = None, dev: bool = False) -> None:
            if len(deps) < MAX_DEPS and name:
                manifest = self.rel(f)
                deps.append({"ecosystem": eco, "name": name, "spec": spec, "pinned": pinned, "dev": dev, "manifest": manifest,
                             "key": f"{eco}:{name}@{manifest}", "evidence": [self.ev(f, "dependency_manifest", line)]})

        for f in self.files():
            self.check_cancel()
            n = f.name.lower()
            if (re.fullmatch(r"requirements[\w.\-]*\.txt", n) or (n.endswith(".txt") and f.parent.name.lower() == "requirements")):
                for i, line in enumerate((self.read(f) or "").splitlines(), 1):
                    line = line.split("#", 1)[0].strip()
                    m = None if (not line or line.startswith(("-", "git+", "http"))) else _REQ_LINE.match(line)
                    if m:
                        spec = (m.group(3) or "").strip()
                        add("pypi", m.group(1).lower(), spec, spec.startswith("=="), f, i)
            elif n == "package.json":
                try:
                    data = json.loads(self.read(f) or "{}")
                except json.JSONDecodeError:
                    continue
                if not isinstance(data, dict):
                    continue
                for section in ("dependencies", "devDependencies"):
                    for name, spec in (data.get(section) or {}).items() if isinstance(data.get(section), dict) else []:
                        spec = str(spec)
                        add("npm", name, spec, bool(re.fullmatch(r"\d[^\^~<>*x ]*", spec)), f, dev=section == "devDependencies")
            elif n == "pyproject.toml" and tomllib:
                try:
                    data = tomllib.loads(self.read(f) or "")
                except Exception:                                    # malformed TOML in an untrusted repo is not an audit failure
                    continue
                strings = list(data.get("project", {}).get("dependencies", []) or [])
                for grp in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
                    strings += list(grp or [])
                for s in strings:
                    m = _REQ_LINE.match(str(s).split(";", 1)[0].strip())
                    if m:
                        add("pypi", m.group(1).lower(), (m.group(3) or "").strip(), (m.group(3) or "").startswith("=="), f)
                poetry = data.get("tool", {}).get("poetry", {})
                for name, spec in {**(poetry.get("dependencies") or {}), **(poetry.get("dev-dependencies") or {})}.items():
                    if name.lower() != "python":
                        sp = spec if isinstance(spec, str) else str((spec or {}).get("version", "")) if isinstance(spec, dict) else ""
                        add("pypi", name.lower(), sp, bool(re.fullmatch(r"\d[\w.]*", sp)), f)
            elif n == "go.mod":
                for i, line in enumerate((self.read(f) or "").splitlines(), 1):
                    m = re.match(r"^\s*(?:require\s+)?([\w.\-/~]+\.[\w.\-/~]+)\s+(v[\w.\-+]+)", line)
                    if m:
                        add("go", m.group(1), m.group(2), True, f, i)
            elif n == "cargo.toml" and tomllib:
                try:
                    data = tomllib.loads(self.read(f) or "")
                except Exception:
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for name, spec in (data.get(section) or {}).items():
                        sp = spec if isinstance(spec, str) else str((spec or {}).get("version", "")) if isinstance(spec, dict) else ""
                        add("cargo", name, sp, sp.startswith("="), f, dev=section != "dependencies")
            elif n == "composer.json":
                try:
                    data = json.loads(self.read(f) or "{}")
                except json.JSONDecodeError:
                    continue
                for section in ("require", "require-dev"):
                    for name, spec in (data.get(section) or {}).items() if isinstance(data.get(section), dict) else []:
                        if name != "php" and not name.startswith("ext-"):
                            add("composer", name, str(spec), bool(re.fullmatch(r"\d[\w.]*", str(spec))), f, dev=section == "require-dev")
            elif n == "gemfile":
                for i, line in enumerate((self.read(f) or "").splitlines(), 1):
                    m = re.match(r"""^\s*gem\s+['"]([\w.\-]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", line)
                    if m:
                        add("rubygems", m.group(1), m.group(2) or "", bool(m.group(2) and re.fullmatch(r"\d[\w.]*", m.group(2))), f, i)
            elif n == "pom.xml":
                src = self.read(f) or ""
                for m in re.finditer(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>(?:\s*<version>([^<]+)</version>)?", src):
                    ver = (m.group(3) or "").strip()
                    add("maven", f"{m.group(1).strip()}:{m.group(2).strip()}", ver, bool(ver) and "$" not in ver, f,
                        src.count("\n", 0, m.start()) + 1)
        return deps

    # ---- backend routes -------------------------------------------------------------------------------------------
    @staticmethod
    def _empty_schema() -> Dict[str, Any]:
        return {"request_schema": {"params": [], "body_model": None, "body_fields": []}, "response_model": None,
                "documented_error_codes": [], "raised_error_codes": [], "validation": "none"}

    def generic_endpoints(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for f in self._code_files({".py"}):
            self.check_cancel()
            src = self.read(f)
            if not src or not re.search(r"\b(FastAPI|APIRouter|Flask|Blueprint|Quart|Sanic|Starlette)\b", src):
                continue
            tree = self.parse_py(f)
            if tree is not None:
                out += self._py_routes(f, tree)
        for f in self._code_files({".js", ".mjs", ".cjs", ".ts"}):
            if f.name.endswith(".d.ts"):
                continue
            self.check_cancel()
            src = self.read(f)
            if src and re.search(r"\b(?:express|fastify|koa|hono)\b|Router\s*\(|@Controller|@nestjs", src):
                out += self._js_routes(f, src)
        return out

    def _py_routes(self, p: Path, tree: ast.Module) -> List[Dict[str, Any]]:
        routers: Dict[str, Dict[str, Any]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                fn = node.value.func
                nm = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if nm in _ROUTER_FACTORIES:
                    prefix, rauth = "", False
                    for kw in node.value.keywords:
                        if kw.arg in ("prefix", "url_prefix") and isinstance(kw.value, ast.Constant):
                            prefix = str(kw.value.value)
                        if kw.arg == "dependencies":
                            rauth = bool(_AUTH_DEP.search(ast.dump(kw.value)))
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            routers[t.id] = {"prefix": prefix, "router_auth": rauth, "flask": nm in ("Flask", "Blueprint", "Quart", "Sanic")}
        if not routers:
            return []
        models, consts = self._pydantic_models(tree), self._auth_consts(tree)
        dep_consts = self._depends_consts(tree)
        res: List[Dict[str, Any]] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)):
                continue
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and isinstance(dec.func.value, ast.Name)
                        and dec.func.value.id in routers):
                    continue
                attr, r = dec.func.attr, routers[dec.func.value.id]
                if attr in HTTP_METHODS:
                    methods = [attr.upper()]
                elif attr in ("route", "api_route"):
                    methods = ["GET"]
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            methods = [str(e.value).upper() for e in kw.value.elts if isinstance(e, ast.Constant)] or ["GET"]
                elif attr == "websocket":
                    methods = ["WEBSOCKET"]
                else:
                    continue
                sub = ""
                if dec.args and isinstance(dec.args[0], ast.Constant):
                    sub = str(dec.args[0].value)
                else:
                    sub = next((str(k.value.value) for k in dec.keywords if k.arg in ("path", "rule") and isinstance(k.value, ast.Constant)), "")
                path = (r["prefix"] + sub) or "/"
                if not path.startswith("/"):
                    path = "/" + path
                auth, mech, perm = self._py_auth(node, dec, r, consts)
                try:
                    schema = self._endpoint_schema(node, dec, models, path, dep_consts) if not r["flask"] else self._empty_schema()
                except Exception:                                    # an odd signature must not abort the whole stage
                    schema = self._empty_schema()
                for m in methods:
                    res.append({"method": m, "path": path, "handler": node.name, "router_file": self.rel(p), "auth_required": auth,
                                "permission": perm, "auth_mechanism": mech, "has_response_model": schema.get("response_model") is not None,
                                **schema, "framework": "flask-like" if r["flask"] else "fastapi",
                                "evidence": [self.ev(p, "route_definition", node.lineno, getattr(node, "end_lineno", node.lineno))]})
        return res

    def _py_auth(self, fn: ast.AST, dec: ast.Call, router: Dict[str, Any], consts: Dict[str, Optional[str]]):
        authed, perm, _signed = self._route_auth(fn, consts)
        if authed:
            return True, "dependency", perm
        for d in list(fn.args.defaults) + [x for x in fn.args.kw_defaults if x is not None]:       # type: ignore[attr-defined]
            if "Depends" in ast.dump(d) and _AUTH_DEP.search(ast.dump(d)):
                return True, "dependency", perm
        if any(kw.arg == "dependencies" and _AUTH_DEP.search(ast.dump(kw.value)) for kw in dec.keywords):
            return True, "dependency", perm
        for other in fn.decorator_list:                                                          # type: ignore[attr-defined]
            if other is not dec and _AUTH_DECOR.search(ast.unparse(other)):
                return True, "decorator", perm
        if router["router_auth"]:
            return True, "router_dependency", perm
        in_handler, hperm = self._in_handler_auth(fn)
        return (True, "in_handler", hperm) if in_handler else (False, "none", perm)

    _EXPRESS = re.compile(r"""^\s*(\w+)\.(get|post|put|patch|delete|head|options|all)\s*\(\s*(['"`])(/[^'"`]*|\*)\3(.*)$""")
    _NEST_ROUTE = re.compile(r"""@(Get|Post|Put|Patch|Delete|Options|Head|All)\(\s*(?:(['"`])([^'"`]*)\2)?\s*\)""")
    _ROUTER_NAME = re.compile(r"^(app|router|server|api|fastify|route|routes|r|v\d+)$|(router|routes|app)$", re.I)

    def _js_routes(self, p: Path, src: str) -> List[Dict[str, Any]]:
        res: List[Dict[str, Any]] = []
        rel = self.rel(p)
        lines = src.splitlines()
        use_auth_line: Optional[int] = None
        ctrl_prefix, ctrl_auth = "", False
        for i, line in enumerate(lines, 1):
            mu = re.search(r"\.use\(\s*(?:\w+\.)?(\w*)\(?", line)
            if mu and _JS_AUTH.search(mu.group(1) or "") and use_auth_line is None:
                use_auth_line = i                                    # router.use(authMiddleware) protects the routes that follow
            mc = re.search(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`])?\s*\)", line)
            if mc:
                ctrl_prefix = "/" + (mc.group(1) or "").strip("/")
                ctrl_auth = "@UseGuards" in "\n".join(lines[max(0, i - 4):i])
                continue
            me = self._EXPRESS.match(line)
            if me and self._ROUTER_NAME.search(me.group(1)):
                rest = me.group(5)
                mw = _JS_AUTH.search(rest) is not None
                auth = mw or (use_auth_line is not None and i >= use_auth_line)
                hm = re.search(r",\s*(?:async\s*)?(\w+)\s*\)\s*;?\s*$", rest)
                res.append(self._js_record(p, rel, me.group(2).upper(), me.group(4), hm.group(1) if hm else f"<inline:{i}>", i, auth,
                                           "middleware" if auth else "none", "express-like"))
                continue
            mn = self._NEST_ROUTE.search(line)
            if mn:
                sub = (mn.group(3) or "").strip("/")
                path = (ctrl_prefix.rstrip("/") + ("/" + sub if sub else "")) or "/"
                window = "\n".join(lines[max(0, i - 4):i])
                auth = ctrl_auth or "@UseGuards" in window
                hm = next((re.search(r"(?:async\s+)?(\w+)\s*\(", l) for l in lines[i:i + 4] if re.search(r"(?:async\s+)?\w+\s*\(", l)), None)
                res.append(self._js_record(p, rel, mn.group(1).upper(), path, hm.group(1) if hm else f"<method:{i}>", i, auth,
                                           "guard" if auth else "none", "nestjs"))
        return res

    def _js_record(self, p: Path, rel: str, method: str, path: str, handler: str, line: int, auth: bool, mech: str, framework: str) -> Dict[str, Any]:
        return {"method": "ANY" if method == "ALL" else method, "path": path, "handler": handler, "router_file": rel, "auth_required": auth,
                "permission": None, "auth_mechanism": mech, "has_response_model": False, **self._empty_schema(), "framework": framework,
                "evidence": [self.ev(p, "route_definition", line, line)]}

    def generic_test_path_refs(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        lit = re.compile(r"""["'`](/[A-Za-z0-9_\-/{}.$:]{2,})""")
        for f in self.files():
            rel = self.rel(f)
            if f.suffix.lower() not in CODE_EXT or not self._is_test_path(rel):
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

    # ---- database -------------------------------------------------------------------------------------------------
    _PRISMA_MODEL = re.compile(r"^model\s+(\w+)\s*\{(.*?)^\}", re.M | re.S)
    _PRISMA_SCALAR = {"String", "Int", "BigInt", "Boolean", "DateTime", "Float", "Decimal", "Json", "Bytes"}

    def generic_database(self) -> Dict[str, Any]:
        tables: Dict[str, Dict[str, Any]] = {}
        indexes: List[Dict[str, Any]] = []
        migrations: List[Dict[str, Any]] = []
        for f in self.files():
            suffix = f.suffix.lower()
            if suffix not in (".py", ".sql", ".js", ".ts", ".prisma"):
                continue
            rel = self.rel(f)
            if self._is_test_path(rel):
                continue
            self.check_cancel()
            if suffix == ".py" and re.search(r"(^|/)(alembic|migrations)/versions/", rel):
                src = self.read(f) or ""
                rev = re.search(r'^revision\s*(?::[^=\n]+)?=\s*["\'](\w+)["\']', src, re.M)
                down = re.search(r'^down_revision\s*(?::[^=\n]+)?=\s*(?:["\'](\w+)["\']|None)', src, re.M)
                migrations.append({"file": rel, "revision": rev.group(1) if rev else None,
                                   "down_revision": down.group(1) if down and down.group(1) else None,
                                   "has_downgrade": "def downgrade" in src, "evidence": [self.ev(f, "migration")]})
                for t in self._alembic_tables(f):
                    tables.setdefault(t["name"], {**t, "in_alembic": True, "in_runtime_ddl": False})["in_alembic"] = True
                continue
            text = self.read(f)
            if not text:
                continue
            if suffix == ".prisma":
                for m in self._PRISMA_MODEL.finditer(text):
                    cols, pks = [], []
                    for line in m.group(2).splitlines():
                        fm = re.match(r"^\s+(\w+)\s+(\w+)(\?|\[\])?(.*)$", line)
                        if fm and fm.group(2) in self._PRISMA_SCALAR and fm.group(3) != "[]":
                            cols.append({"name": fm.group(1), "type": fm.group(2).upper(), "nullable": fm.group(3) == "?"})
                            if "@id" in fm.group(4):
                                pks.append(fm.group(1))
                    mp = re.search(r'@@map\(\s*"([^"]+)"', m.group(2))
                    name = mp.group(1) if mp else m.group(1)
                    line_no = text.count("\n", 0, m.start()) + 1
                    tables.setdefault(name, {"name": name, "columns": cols, "primary_key": pks, "foreign_keys": [], "source": "prisma",
                                             "defined_in": rel, "evidence": [self.ev(f, "schema_definition", line_no)],
                                             "in_alembic": False, "in_runtime_ddl": False})
                continue
            if "CREATE" in text.upper():
                for t in self._parse_ddl(text, f, "sql_file" if suffix == ".sql" else "runtime_ddl"):
                    if t["name"] in tables:
                        tables[t["name"]]["in_runtime_ddl"] = suffix != ".sql" or tables[t["name"]]["in_runtime_ddl"]
                        tables[t["name"]].setdefault("also_defined_in", []).append(rel)
                        if not tables[t["name"]]["columns"]:
                            tables[t["name"]].update(columns=t["columns"], primary_key=t["primary_key"], foreign_keys=t["foreign_keys"])
                    else:
                        tables[t["name"]] = {**t, "in_alembic": False, "in_runtime_ddl": suffix != ".sql"}
                for im in self._INDEX.finditer(text):
                    indexes.append({"name": im.group(2), "table": im.group(3), "unique": bool(im.group(1)),
                                    "columns": [c.strip() for c in im.group(4).split(",")], "defined_in": rel})
            if suffix == ".py":
                for m in re.finditer(r"""^\s*__tablename__\s*=\s*['"](\w+)['"]""", text, re.M):
                    if m.group(1) not in tables:
                        tables[m.group(1)] = {"name": m.group(1), "columns": [], "primary_key": [], "foreign_keys": [], "source": "orm_model",
                                              "defined_in": rel, "evidence": [self.ev(f, "schema_definition", text.count("\n", 0, m.start()) + 1)],
                                              "in_alembic": False, "in_runtime_ddl": False}
        migrations.sort(key=lambda m: m["revision"] or "")
        known = {m["revision"] for m in migrations}
        breaks = [m["revision"] for m in migrations if m["down_revision"] and m["down_revision"] not in known]
        for t in tables.values():
            t["indexes"] = [i for i in indexes if i["table"] == t["name"]]
        rels = [{"from_table": t["name"], "from_column": fk["column"], "to_table": fk["ref_table"], "to_column": fk["ref_column"],
                 "target_exists": fk["ref_table"] in tables, "evidence": t["evidence"]} for t in tables.values() for fk in t["foreign_keys"]]
        unindexed = []
        for t in tables.values():
            lead = {i["columns"][0].split()[0] for i in t["indexes"] if i["columns"]} | set(t["primary_key"][:1])
            for fk in t["foreign_keys"]:
                if fk["column"] not in lead:
                    unindexed.append({"table": t["name"], "column": fk["column"], "references": f"{fk['ref_table']}.{fk['ref_column']}", "evidence": t["evidence"]})
        return {"tables": list(tables.values()), "relationships": rels, "migrations": migrations, "migration_chain_breaks": breaks,
                "engines": [], "unindexed_foreign_keys": unindexed}

    # ---- frontend -------------------------------------------------------------------------------------------------
    def generic_frontend_modules(self) -> List[Dict[str, Any]]:
        """Next.js route modules (``app/**/page.*`` and ``pages/**``), grouped by first route segment."""
        groups: Dict[str, Dict[str, Any]] = {}
        for f in self.files():
            suffix = f.suffix.lower()
            if suffix not in (".tsx", ".jsx", ".ts", ".js"):
                continue
            rel = self.rel(f)
            parts = rel.split("/")
            segs: Optional[List[str]] = None
            if re.fullmatch(r"page\.(tsx|jsx|ts|js)", parts[-1]) and "app" in parts[:-1]:
                segs = parts[parts.index("app") + 1:-1]
            elif "pages" in parts[:-1] and not parts[-1].startswith("_") and ".test." not in parts[-1] and ".spec." not in parts[-1]:
                tail = parts[parts.index("pages") + 1:]
                if tail and tail[0] == "api":
                    continue
                segs = tail[:-1] + ([] if re.fullmatch(r"index\.\w+", tail[-1]) else [re.sub(r"\.\w+$", "", tail[-1])])
            if segs is None:
                continue
            segs = [s for s in segs if not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
            name = segs[0] if segs else "(root)"
            g = groups.setdefault(name, {"name": name, "route": "/" + (segs[0] if segs else ""), "source_dir": str(Path(rel).parent.as_posix()),
                                         "page_count": 0, "api_clients": [], "unresolved_api_imports": [], "test_files": [], "evidence": [],
                                         "generic": True, "routes": []})
            g["page_count"] += 1
            g["routes"].append("/" + "/".join(segs))
            if len(g["evidence"]) < 5:
                g["evidence"].append(self.ev(f, "frontend_page"))
        tests = [self.rel(f) for f in self.files() if f.suffix.lower() in (".ts", ".tsx", ".js", ".jsx") and self._is_test_path(self.rel(f))]
        for g in groups.values():
            key = g["name"].strip("()").lower()
            g["test_files"] = [t for t in tests if key and key in t.lower()][:20]
            g["routes"] = sorted(set(g["routes"]))[:30]
        return [groups[k] for k in sorted(groups)]

    # ---- modules (the generic stand-in for "engines") ---------------------------------------------------------------
    def generic_modules(self) -> List[Dict[str, Any]]:
        by_dir: Dict[str, Dict[str, Any]] = {}
        read_budget = MAX_LOC_FILES
        for f in self.files():
            suffix = f.suffix.lower()
            lang = CODE_EXT.get(suffix)
            rel = self.rel(f)
            parts = rel.split("/")
            if not lang or len(parts) < 2:
                continue
            m = by_dir.setdefault(parts[0], {"files": [], "langs": {}, "loc": 0, "tests": 0})
            if self._is_test_path(rel):
                m["tests"] += 1
                continue
            m["files"].append(f)
            m["langs"][lang] = m["langs"].get(lang, 0) + 1
            if read_budget > 0:
                read_budget -= 1
                try:
                    if f.stat().st_size <= 2 * 1024 * 1024:
                        m["loc"] += f.read_bytes().count(b"\n") + 1
                except OSError:
                    pass
        out = []
        for name, m in sorted(by_dir.items()):
            if not m["files"]:
                continue
            self.check_cancel()
            lang = max(m["langs"], key=m["langs"].get)
            out.append({"name": name, "category": lang, "source_path": name, "python_files": m["langs"].get("Python", 0),
                        "source_files": len(m["files"]), "lines_of_code": m["loc"], "api_router": None, "frontend_module": None,
                        "test_files": m["tests"], "languages": m["langs"], "generic": True,
                        "evidence": [self.ev(f, "engine_source") for f in m["files"][:3]]})
        return out

    # ---- tests ----------------------------------------------------------------------------------------------------
    def generic_tests(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for f in self.files():
            n, suffix, rel = f.name, f.suffix.lower(), self.rel(f)
            if suffix == ".py" and (n.startswith("test_") or n.endswith("_test.py")):
                tree = self.parse_py(f)
                if tree is None:
                    continue
                fns = [x for x in ast.walk(tree) if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) and x.name.startswith("test")]
                skipped = sum(1 for x in fns if any("skip" in ast.dump(d) for d in x.decorator_list))
                out.append({"path": rel, "framework": "pytest/unittest", "test_count": len(fns), "statically_skipped": skipped,
                            "evidence": [self.ev(f, "test_source")]})
            elif suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs") and (".test." in n or ".spec." in n):
                src = self.read(f) or ""
                out.append({"path": rel, "framework": "jest/vitest/playwright",
                            "test_count": len(re.findall(r"^\s*(?:it|test)\s*\(", src, re.M)),
                            "statically_skipped": len(re.findall(r"\.skip\s*\(", src)), "evidence": [self.ev(f, "test_source")]})
            elif suffix == ".go" and n.endswith("_test.go"):
                src = self.read(f) or ""
                out.append({"path": rel, "framework": "go test", "test_count": len(re.findall(r"^func\s+Test\w*\(", src, re.M)),
                            "statically_skipped": len(re.findall(r"\.Skip(?:f|Now)?\(", src)), "evidence": [self.ev(f, "test_source")]})
            elif suffix in (".java", ".kt") and re.search(r"Tests?\.(java|kt)$", n):
                src = self.read(f) or ""
                out.append({"path": rel, "framework": "junit", "test_count": len(re.findall(r"@Test\b", src)),
                            "statically_skipped": len(re.findall(r"@(?:Disabled|Ignore)\b", src)), "evidence": [self.ev(f, "test_source")]})
            elif suffix == ".rb" and n.endswith("_spec.rb"):
                src = self.read(f) or ""
                out.append({"path": rel, "framework": "rspec", "test_count": len(re.findall(r"^\s*it\s+['\"]", src, re.M)),
                            "statically_skipped": len(re.findall(r"^\s*(?:xit|skip)\b", src, re.M)), "evidence": [self.ev(f, "test_source")]})
        return out
