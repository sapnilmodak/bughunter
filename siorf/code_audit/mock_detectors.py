"""
Mock / dummy / fake-data detection that looks at *behaviour in production code*,
not at the word "mock".

The old detector flagged any line containing mock|dummy|fake|stub|placeholder,
which is why it was hidden entirely (it was ~100% noise). These rules instead
look for the structures that make a product *pretend*:

  production code importing a test/mock module        (graph-proven)
  a mock-named dataset that production code returns    (reference-proven)
  an endpoint whose whole body is a literal            (AST-proven)
  `except`/`catch` that answers with fake data         (AST / brace-block)
  random numbers returned as real data                 (AST dataflow)
  a function that admits in its own docstring/comment it is fake, and returns a literal
  demo/mock mode flags that default to ON

Everything is restricted to files that `path_kind()` calls production.
Nothing here is "proof" - intent needs a human - so all rules are `strong`
(needs_review), except where a dev-only gate in the same file makes the
signal ambiguous, in which case they drop to `weak` (hidden).
"""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Set

from siorf.code_audit.ast_detectors import name_tokens
from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.paths import EXAMPLE, PRODUCTION, TEST
from siorf.code_audit.project_index import ProjectIndex, is_js, is_python

CATEGORY = "possible_mock"

MOCK_WORDS = {"mock", "mocks", "dummy", "fake", "stub", "stubs", "demo", "placeholder", "hardcoded", "fixture", "fixtures"}
# "sample" is deliberately absent: SAMPLE_RATE / sample_size are everyday numeric names.

_DATA_VERBS = {
    "get", "fetch", "load", "list", "query", "search", "scan", "analyze", "analyse", "lookup", "retrieve",
    "compute", "calculate", "detect", "predict", "estimate", "measure", "monitor", "metrics", "metric",
    "stats", "stat", "status", "score", "usage", "report", "summary", "check",
}
_NOT_DATA = {
    "jitter", "backoff", "retry", "delay", "sleep", "shuffle", "token", "nonce", "salt", "uuid", "id", "secret",
    "password", "otp", "code", "seed", "sample", "simulate", "simulation", "mock", "fake", "dummy", "generate",
    "random", "choose", "pick", "select", "spawn", "example", "augment", "noise", "split", "name", "color",
}
_STATIC_ENDPOINT_WORDS = {
    "health", "healthz", "ping", "ready", "readyz", "live", "livez", "version", "root", "index", "favicon",
    "robots", "openapi", "docs", "info", "about", "meta", "metadata", "config", "capabilities", "features",
    "schema", "options", "constants", "enums", "choices", "types", "manifest", "sitemap",
}
_METRIC_WORDS = {
    "value", "count", "total", "score", "latency", "cpu", "memory", "usage", "percent", "percentage", "rate",
    "metric", "metrics", "stat", "stats", "risk", "severity", "confidence", "uptime", "response", "throughput",
    "temperature", "revenue", "users", "requests", "errors", "traffic",
}
_NOT_METRIC = {
    "id", "key", "jitter", "delay", "backoff", "seed", "uuid", "nonce", "color", "colour", "angle", "offset",
    "x", "y", "z", "pos", "position", "size", "width", "height", "opacity", "duration", "speed", "particle",
    "animation", "scale", "rotation", "radius", "index", "idx", "random", "hue", "timeout", "interval",
}
_VERDICT_NAMES = {"vulnerable", "verdict", "is_valid", "is_vulnerable", "passed", "exploited", "confirmed", "is_exploitable"}
# "hardcoded" / "for now" are deliberately absent: "hardcoded signature list" describes a design
# choice, not an admission that the function is fake.
_FAKE_WORD_RE = re.compile(
    r"\b(mock(?:ed)?|dummy|fake[ds]?|simulat(?:e|es|ed|ion)|placeholder|stub(?:bed)?|"
    r"stand-in|temporary implementation|not (?:yet )?implemented)\b",
    re.IGNORECASE,
)
# Fallbacks that honestly report failure ({"error": ..}, {"available": False, ..}) are not fake data.
_FAILURE_KEYS = {"error", "errors", "reason", "available", "success", "ok", "failed", "failure", "detail",
                 "message", "exception", "skipped", "unavailable", "note", "warning"}
# Verbs for which answering a failure with canned success-looking data is a lie. Generic "get/list/load/
# check/status" are excluded: returning defaults from those is ordinary design.
_FALLBACK_VERBS = _DATA_VERBS - {"get", "check", "status", "list", "load"}
_RANDOM_CALL_RE = re.compile(r"\b(?:random|np\.random|numpy\.random|secrets)\.(?:random|randint|uniform|choice|choices|gauss|randrange|sample|rand|randn|normal)\s*\(")
_SIM_FILE_RE = re.compile(r"simulat|synthetic|fake|mock|seed|generat|random|noise|augment|game|dice|shuffle|animation|particle|confetti", re.I)
_DEV_GATE_RE = re.compile(r"NODE_ENV|__DEV__|import\.meta\.env\.DEV|TYPE_CHECKING|settings\.DEBUG|\bDEBUG\b|pytest|if\s+__debug__")
_ALLOWED_WRAPPER_CALLS = {"jsonify", "dict", "list", "tuple", "set", "str", "int", "float", "bool", "JSONResponse",
                          "Response", "HTMLResponse", "PlainTextResponse", "ORJSONResponse"}


def _has_mock_word(name: str) -> bool:
    return bool(set(name_tokens(name)) & MOCK_WORDS)


def _finding(path: str, line: int, rule_id: str, severity: str, strength: str, description: str,
             snippet: str, evidence: dict, method: str) -> CodeAuditFinding:
    return CodeAuditFinding(
        category=CATEGORY, rule_id=rule_id, file=path, line=line, severity=severity,
        description=description, snippet=snippet[:200], evidence=evidence,
        detection_method=method, evidence_strength=strength,
    )


def _src_line(index: ProjectIndex, path: str, lineno: int) -> str:
    lines = index.files[path].splitlines()
    return lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""


def find_mock_and_dummy(index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for path, content in index.files.items():
        if index.kinds[path] != PRODUCTION:
            continue
        if is_python(path) and path in index.py_trees:
            out.extend(_python_rules(path, index.py_trees[path], index))
            out.extend(_env_flag_rules(path, content, python=True))
        elif is_js(path) and not path.endswith(".d.ts"):
            out.extend(_js_rules(path, content, index))
            out.extend(_env_flag_rules(path, content, python=False))
        if is_python(path) or is_js(path):
            out.extend(_imports_of_mock_modules(path, content, index))
    out.extend(_mock_routes(index))
    return out


# ───────────────────────── graph: production → mock module ─────────────────────────

def _imports_of_mock_modules(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    gated = bool(_DEV_GATE_RE.search(content))
    for target in sorted(index.edges.get(path, ())):
        if index.kinds.get(target) not in (TEST, EXAMPLE):
            continue
        if PurePosixPath(target).suffix == ".json" and not re.search(r"mock|fixture|dummy|fake", target, re.I):
            continue  # a plain data file that merely sits in a tests/ tree is not "a mock module"
        line = _first_line_mentioning(content, PurePosixPath(target).stem)
        out.append(_finding(
            path, line, "production_imports_mock_module", "medium", "weak" if gated else "strong",
            f"Production code imports '{target}', a test/mock/example module.",
            _src_line(index, path, line),
            {"imported_module": target, "dev_gate_in_file": gated, "checked": [
                "importing file is classified as production code", "imported file is classified as test/mock/example",
                "import edge resolved through the project import graph"]},
            method="graph",
        ))
    return out


def _first_line_mentioning(content: str, needle: str) -> int:
    for i, line in enumerate(content.splitlines(), start=1):
        if needle in line and ("import" in line or "require" in line or "from" in line):
            return i
    return 1


def _mock_routes(index: ProjectIndex) -> List[CodeAuditFinding]:
    """Next.js routes physically living under a mock/mocks directory are served to users."""
    out: List[CodeAuditFinding] = []
    route_re = re.compile(r"(?:^|/)(?:app|pages)/(?:.*/)?(?:mock|mocks)/(?:.*/)?(?:page|route|index)\.(?:tsx?|jsx?)$|"
                          r"(?:^|/)pages/(?:.*/)?(?:mock|mocks)/[^/]+\.(?:tsx?|jsx?)$")
    for path in index.files:
        if route_re.search(path.replace("\\", "/")):
            out.append(_finding(
                path, 1, "mock_route_in_app", "medium", "strong",
                "A routable page/API endpoint lives under a 'mock' directory, so it is served by the app.",
                PurePosixPath(path).name,
                {"checked": ["path matches the Next.js app/pages router convention", "directory is named mock(s)"]},
                method="pattern",
            ))
    return out


# ───────────────────────── python ─────────────────────────

def _leaf_count(node: ast.AST) -> int:
    if isinstance(node, ast.Dict):
        return len(node.keys)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return len(node.elts)
    return 0


def _is_record_collection(node: ast.AST) -> bool:
    """Looks like *data* (records, numeric series), not a flat word list / set of keywords."""
    def numeric(e: ast.AST) -> bool:
        return isinstance(e, ast.Constant) and isinstance(e.value, (int, float)) and not isinstance(e.value, bool)

    if isinstance(node, (ast.List, ast.Tuple)):
        return sum(isinstance(e, (ast.Dict, ast.List, ast.Tuple)) for e in node.elts) >= 2 \
            or sum(numeric(e) for e in node.elts) >= 3
    if isinstance(node, ast.Dict):
        return any(isinstance(v, (ast.Dict, ast.List, ast.Tuple)) for v in node.values) \
            or sum(numeric(v) for v in node.values) >= 2
    return False


def _signals_failure(node: ast.AST) -> bool:
    return isinstance(node, ast.Dict) and any(
        isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.lower() in _FAILURE_KEYS
        for k in node.keys)


def _has_positive_leaf(node: ast.AST) -> bool:
    """True when the literal claims something good happened (True / a positive number / a non-empty string)."""
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, bool):
            return v
        if isinstance(v, (int, float)):
            return v > 0
        return isinstance(v, str) and bool(v.strip())
    if isinstance(node, ast.Dict):
        return any(_has_positive_leaf(v) for v in node.values)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_has_positive_leaf(e) for e in node.elts)
    return False


def _is_literal(node: Optional[ast.AST]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Dict):
        return all(k is not None and _is_literal(k) for k in node.keys) and all(_is_literal(v) for v in node.values)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_literal(e) for e in node.elts)
    return False


def _calls(node: ast.AST) -> List[str]:
    """Names of calls made by a function's *body* (its decorators, e.g. `@router.get(...)`, don't count)."""
    roots = list(node.body) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else [node]
    names = []
    for root in roots:
        for sub in ast.walk(root):
            if isinstance(sub, ast.Call):
                f = sub.func
                names.append(f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "?"))
    return names


def _decorator_http_path(fn: "ast.FunctionDef | ast.AsyncFunctionDef") -> Optional[str]:
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) \
                and dec.func.attr in {"get", "post", "put", "delete", "patch", "route", "api_route"}:
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                return dec.args[0].value
            return ""
    return None


def _body_no_doc(fn: "ast.FunctionDef | ast.AsyncFunctionDef") -> List[ast.stmt]:
    body = fn.body
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        return body[1:]
    return body


def _python_rules(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    out.extend(_py_mock_dataset(path, tree, index))
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tokens = set(name_tokens(node.name))
        out.extend(_py_route_constant(path, node, tokens, index))
        out.extend(_py_fake_fallback(path, node, tokens, index))
        out.extend(_py_random_data(path, node, tokens, index))
        out.extend(_py_declared_fake(path, node, index))
    return out


def _py_mock_dataset(path: str, tree: ast.Module, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for stmt in tree.body:
        if not isinstance(stmt, ast.Assign) or not _is_record_collection(stmt.value):
            continue
        for target in stmt.targets:
            if not (isinstance(target, ast.Name) and _has_mock_word(target.id)):
                continue
            name = target.id
            users: List[str] = []
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if any(isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load) for n in ast.walk(node)):
                        users.append(f"{path}:{node.name}")
            for rec in index.from_imports:
                if rec.name == name and path in rec.targets and index.kinds.get(rec.importer) == PRODUCTION:
                    users.append(rec.importer)
            if not users:
                continue
            out.append(_finding(
                path, stmt.lineno, "mock_dataset_used_in_production", "medium", "strong",
                f"Mock-named dataset '{name}' is read by production code ({users[0]}).",
                _src_line(index, path, stmt.lineno),
                {"dataset": name, "used_by": users[:5], "checked": [
                    "name contains a mock/dummy/fake/stub/demo word", "value is a multi-entry literal",
                    "a production function or production importer reads it"]},
                method="ast",
            ))
    return out


def _py_route_constant(path: str, fn, tokens: Set[str], index: ProjectIndex) -> List[CodeAuditFinding]:
    http_path = _decorator_http_path(fn)
    if http_path is None:
        return []
    path_tokens = set(re.split(r"[^a-z0-9]+", http_path.lower())) - {""}
    if (tokens | path_tokens) & _STATIC_ENDPOINT_WORDS:
        return []
    body = _body_no_doc(fn)
    if not body or any(isinstance(s, (ast.Await,)) for s in ast.walk(fn)):
        return []
    if set(_calls(fn)) - _ALLOWED_WRAPPER_CALLS:
        return []
    returns = [s for s in ast.walk(fn) if isinstance(s, ast.Return)]
    if not returns:
        return []
    for ret in returns:
        value = ret.value
        # JSONResponse({...}) / jsonify({...}) wrappers
        if isinstance(value, ast.Call) and value.args:
            value = value.args[0]
        if _leaf_count(value) >= 3 and _is_literal(value):
            return [_finding(
                path, fn.lineno, "endpoint_returns_literal", "medium", "strong",
                f"Endpoint '{fn.name}' ({http_path or 'route'}) performs no call and returns a hardcoded literal.",
                f"def {fn.name}(...): return <literal with {_leaf_count(value)} entries>",
                {"route": http_path, "entries": _leaf_count(value), "checked": [
                    "function is registered as an HTTP route", "body makes no call other than response wrappers",
                    "no await/IO", "returned value is a literal with 3+ entries",
                    "route/function name is not a health/version/config style static endpoint"]},
                method="ast",
            )]
    return []


def _py_fake_fallback(path: str, fn, tokens: Set[str], index: ProjectIndex) -> List[CodeAuditFinding]:
    if not tokens & _FALLBACK_VERBS or tokens & _NOT_DATA:
        return []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Try) or not any(isinstance(n, ast.Call) for s in node.body for n in ast.walk(s)):
            continue
        for handler in node.handlers:
            for sub in ast.walk(handler):
                if isinstance(sub, ast.Return) and sub.value is not None and _leaf_count(sub.value) >= 3 \
                        and _is_literal(sub.value) and not _signals_failure(sub.value) \
                        and _has_positive_leaf(sub.value):
                    return [_finding(
                        path, sub.lineno, "fake_data_on_failure", "medium", "strong",
                        f"'{fn.name}' answers a failed operation with canned success-looking data instead of an error.",
                        _src_line(index, path, sub.lineno),
                        {"function": fn.name, "entries": _leaf_count(sub.value), "checked": [
                            "try body performs a real call", "except handler returns a 3+ entry literal",
                            "literal contains positive values (True / numbers > 0 / text), not an empty default",
                            "literal has no error/reason/available/success key (it does not report the failure)",
                            "function name says it scans/fetches/computes data"]},
                        method="ast",
                    )]
    return []


def _py_random_data(path: str, fn, tokens: Set[str], index: ProjectIndex) -> List[CodeAuditFinding]:
    if not tokens & _DATA_VERBS or tokens & _NOT_DATA or _SIM_FILE_RE.search(PurePosixPath(path).name):
        return []
    src = ast.get_source_segment(index.files[path], fn) or ""
    if not _RANDOM_CALL_RE.search(src):
        return []
    random_names: Set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and _RANDOM_CALL_RE.search(ast.get_source_segment(index.files[path], node.value) or ""):
            random_names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    # `verdict = random.choice(...)` is already a *proof*-level finding (random_verdict_assignment);
    # reporting it a second time as "data" would only duplicate it.
    if {n.lower() for n in random_names} & _VERDICT_NAMES:
        return []
    for node in ast.walk(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            seg = ast.get_source_segment(index.files[path], node.value) or ""
            names = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            if _RANDOM_CALL_RE.search(seg) or names & random_names:
                return [_finding(
                    path, node.lineno, "random_value_returned_as_data", "medium", "strong",
                    f"'{fn.name}' returns a value derived from a random-number call as if it were real data.",
                    _src_line(index, path, node.lineno),
                    {"function": fn.name, "checked": [
                        "function name says it fetches/measures/computes data",
                        "returned expression depends on random()/randint()/choice()",
                        "name/file are not simulation, seeding, jitter or id/token generation"]},
                    method="ast",
                )]
    return []


def _py_declared_fake(path: str, fn, index: ProjectIndex) -> List[CodeAuditFinding]:
    if any(isinstance(d, (ast.Name, ast.Attribute)) and getattr(d, "id", getattr(d, "attr", "")) in
           {"abstractmethod", "overload"} for d in fn.decorator_list):
        return []
    body = _body_no_doc(fn)
    if not body or any(isinstance(s, ast.Raise) for s in body):
        return []
    # Cheapest check first: the function must admit it is fake before we walk its body.
    doc = ast.get_docstring(fn) or ""
    lines = index.files[path].splitlines()[fn.lineno - 1: getattr(fn, "end_lineno", fn.lineno)]
    comments = " ".join(m for line in lines for m in re.findall(r"#(.*)$", line))
    m = _FAKE_WORD_RE.search(doc) or _FAKE_WORD_RE.search(comments)
    if not m:
        return []
    if set(_calls(fn)) - _ALLOWED_WRAPPER_CALLS:
        return []
    for ret in (s for s in ast.walk(fn) if isinstance(s, ast.Return)):
        if ret.value is not None and _is_literal(ret.value) and not (
                isinstance(ret.value, ast.Constant) and ret.value.value is None):
            return [_finding(
                path, fn.lineno, "self_declared_fake_implementation", "medium", "strong",
                f"'{fn.name}' says it is '{m.group(1)}' in its own docstring/comment and returns a hardcoded literal.",
                f"def {fn.name}(...): return <literal>  # {m.group(1)}",
                {"function": fn.name, "admission": m.group(1), "checked": [
                    "docstring or inline comment admits mock/placeholder/simulated behaviour",
                    "body makes no real call", "function returns a non-None literal"]},
                method="ast",
            )]
    return []


# ───────────────────────── env flags (python + js) ─────────────────────────

_JS_FLAG_RE = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Z0-9_]*(?:DEMO|MOCK|FAKE|STUB)[A-Z0-9_]*)")
_PY_FLAG_RE = re.compile(r"""(?:os\.getenv|os\.environ\.get)\(\s*['"]([A-Z0-9_]*(?:DEMO|MOCK|FAKE|STUB)[A-Z0-9_]*)['"]\s*(?:,\s*([^)]+))?\)""")
_TRUTHY = {"true", "1", "yes", "on", "enabled"}


def _env_flag_rules(path: str, content: str, python: bool) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    seen: Set[str] = set()
    for i, line in enumerate(content.splitlines(), start=1):
        if python:
            m = _PY_FLAG_RE.search(line)
            if not m or m.group(1) in seen:
                continue
            default = (m.group(2) or "").strip().strip("'\"").lower()
            default_on = default in _TRUTHY
        else:
            m = _JS_FLAG_RE.search(line)
            if not m or m.group(1) in seen:
                continue
            rest = line[m.end():]
            default_on = bool(re.match(r"""\s*(?:!==|!=)\s*['"]false['"]""", rest)
                              or re.match(r"""\s*(?:\?\?|\|\|)\s*(?:true|['"](?:true|1)['"])""", rest))
        seen.add(m.group(1))
        out.append(_finding(
            path, i, "demo_mode_default_on" if default_on else "demo_mode_flag",
            "medium", "strong" if default_on else "weak",
            f"Environment flag {m.group(1)} " + ("is ON unless explicitly disabled, so production runs on mock/demo behaviour by default."
                                               if default_on else "switches the app to mock/demo behaviour."),
            line.strip(),
            {"flag": m.group(1), "default_on": default_on, "checked": [
                "flag name contains DEMO/MOCK/FAKE/STUB", "default value parsed from the same expression"]},
            method="pattern",
        ))
    return out


# ───────────────────────── javascript / typescript ─────────────────────────

_JS_CONST_RE = re.compile(r"^(?:export\s+)?(?:default\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*([\[{])", re.M)
_JS_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{")
_JS_DOT_CATCH_RE = re.compile(r"\.catch\s*\(")
# One field's value: stops at , ; } { so `{ latency: Math.random(), id: ... }` yields one match per field.
_JS_RANDOM_LINE_RE = re.compile(r"(?P<key>[A-Za-z_$][\w$]*)\s*[:=]\s*[^,;\n{}]*?\bMath\.random\s*\(")
_JS_ROUTE_RE = re.compile(r"(?:^|/)(?:app/(?:.*/)?route|pages/api/.*)\.(?:ts|js|tsx|jsx|mjs)$")
_JS_RESPONSE_JSON_RE = re.compile(r"(?:NextResponse|Response)\.json\(\s*([\[{])")
_JS_IO_RE = re.compile(r"\bawait\b|\bfetch\s*\(|prisma|\bdb\b|sql|supabase|axios|cookies\(|headers\(|searchParams|\breq\.|\brequest\.|process\.env|mongoose|redis", re.I)


def _balanced(content: str, open_idx: int, limit: int = 4000) -> str:
    pair = {"{": "}", "[": "]"}
    opener = content[open_idx]
    closer = pair[opener]
    depth = 0
    for j in range(open_idx, min(len(content), open_idx + limit)):
        c = content[j]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return content[open_idx: j + 1]
    return content[open_idx: open_idx + limit]


def _line_of(content: str, idx: int) -> int:
    return content.count("\n", 0, idx) + 1


def _js_rules(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    out.extend(_js_mock_dataset(path, content, index))
    out.extend(_js_catch_fallback(path, content, index))
    out.extend(_js_math_random(path, content, index))
    out.extend(_js_static_route(path, content, index))
    return out


def _js_looks_like_records(literal: str) -> bool:
    """Objects / numeric series, not a flat list of strings."""
    inner = literal[1:]
    numbers = len(re.findall(r"(?<![\w.])\d+(?:\.\d+)?(?![\w.])", literal))
    if literal.startswith("["):
        return "{" in inner or numbers >= 3
    return "{" in inner or "[" in inner or numbers >= 2


def _js_mock_dataset(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    for m in _JS_CONST_RE.finditer(content):
        name = m.group(1)
        if not _has_mock_word(name):
            continue
        literal = _balanced(content, m.end() - 1)
        if len(literal) < 40 or literal.count(",") < 2 or not _js_looks_like_records(literal):
            continue
        ident = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])")
        same_file_uses = len(ident.findall(content)) - 1
        importers = [p for p in index.inbound.get(path, ()) if index.kinds.get(p) == PRODUCTION and ident.search(index.files[p])]
        if same_file_uses <= 0 and not importers:
            continue
        out.append(_finding(
            path, _line_of(content, m.start()), "mock_dataset_used_in_production", "medium", "strong",
            f"Mock-named dataset '{name}' is used by production code" + (f" ({importers[0]})." if importers else " in the same file."),
            content.splitlines()[_line_of(content, m.start()) - 1].strip(),
            {"dataset": name, "used_by": importers[:5] or [path], "checked": [
                "name contains a mock/dummy/fake/stub/demo word", "value is a multi-entry literal",
                "name is referenced by a production file"]},
            method="pattern",
        ))
    return out


def _js_catch_fallback(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    out: List[CodeAuditFinding] = []
    spans = []
    for m in _JS_CATCH_RE.finditer(content):
        spans.append((m.start(), _balanced(content, m.end() - 1, 1200)))
    for m in _JS_DOT_CATCH_RE.finditer(content):
        spans.append((m.start(), content[m.end(): m.end() + 300]))
    for start, block in spans:
        for ident in _identifiers(block):
            if _has_mock_word(ident) and not ident.startswith(("console", "logger")):
                line = _line_of(content, start)
                out.append(_finding(
                    path, line, "fake_data_on_failure", "medium", "strong",
                    f"Error handler falls back to mock-named data '{ident}' instead of surfacing the failure.",
                    content.splitlines()[line - 1].strip(),
                    {"identifier": ident, "checked": ["identifier sits inside a catch block / .catch() handler",
                                                      "identifier contains a mock/dummy/fake/stub/demo word"]},
                    method="pattern",
                ))
                break
    return out


def _identifiers(text: str) -> List[str]:
    return re.findall(r"[A-Za-z_$][\w$]*", text)


def _js_math_random(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    if _SIM_FILE_RE.search(PurePosixPath(path).name):
        return []
    out: List[CodeAuditFinding] = []
    for i, line in enumerate(content.splitlines(), start=1):
        for m in _JS_RANDOM_LINE_RE.finditer(line):
            toks = set(name_tokens(m.group("key")))
            if not (toks & _METRIC_WORDS and not toks & _NOT_METRIC):
                continue
            out.append(_finding(
                path, i, "random_value_as_metric", "medium", "strong",
                f"'{m.group('key')}' is assigned from Math.random(), so the number shown to users is fabricated.",
                line.strip(),
                {"field": m.group("key"), "checked": [
                    "assigned field name is a metric/score/count style name",
                    "field is not an id/color/animation/jitter style name", "file is not a simulation/animation helper"]},
                method="pattern",
            ))
    return out


def _js_static_route(path: str, content: str, index: ProjectIndex) -> List[CodeAuditFinding]:
    norm = path.replace("\\", "/")
    if not _JS_ROUTE_RE.search(norm) or _JS_IO_RE.search(content):
        return []
    if set(re.split(r"[^a-z0-9]+", norm.lower())) & _STATIC_ENDPOINT_WORDS:
        return []
    for m in _JS_RESPONSE_JSON_RE.finditer(content):
        literal = _balanced(content, m.end() - 1)
        if len(literal) >= 80 and literal.count(",") >= 2 and "${" not in literal:
            return [_finding(
                path, _line_of(content, m.start()), "endpoint_returns_literal", "medium", "strong",
                "API route does no I/O, reads nothing from the request and returns a hardcoded literal.",
                content.splitlines()[_line_of(content, m.start()) - 1].strip(),
                {"checked": ["file is a Next.js route handler", "no await/fetch/db/request/cookie/env access in the file",
                             "response body is a literal with several entries",
                             "route is not a health/version/config style static endpoint"]},
                method="pattern",
            )]
    return []
