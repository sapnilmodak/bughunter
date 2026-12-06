"""
Python taint engine: an abstract interpreter over the `ast` module.

Every function is analysed on its own and again wherever project code calls it
(across files, with the caller's values). Branches whose condition is a known
constant are followed one way only; otherwise both are analysed and merged.
Uploaded code is parsed, never imported or executed.

Limits that bound the work (and therefore what can be missed): call depth,
a per-entry step budget and a whole-project time budget.
"""

from __future__ import annotations

import ast
import operator
import re
import sys
import time
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from siorf.sast.pytaint import catalog as C
from siorf.sast.pytaint.compat import parse_python
from siorf.sast.pytaint.values import UNKNOWN, Env, Step, Taint, Value, fork, join, join_taint, merge

MAX_CALL_DEPTH = 6
STEP_BUDGET = 40_000       # statements + expressions per analysed entry
TIME_BUDGET_SECONDS = 120.0
MAX_ITEMS = 200
MAX_STRING = 10_000

_BIN_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
            ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
_CMP_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
            ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda a, b: a in b,
            ast.NotIn: lambda a, b: a not in b, ast.Is: operator.is_, ast.IsNot: operator.is_not}


class _Budget(Exception):
    pass


class Module:
    def __init__(self, path: str, source: str, tree: ast.Module):
        self.path = path
        self.lines = source.splitlines()
        self.tree = tree
        parts = list(PurePosixPath(path).with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        self.name = ".".join(parts)
        self.globals: Optional[Env] = None
        self.is_flask = any(
            (isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "flask")
            or (isinstance(n, ast.Import) and any(a.name.split(".")[0] == "flask" for a in n.names))
            for n in ast.walk(tree))


class Function:
    def __init__(self, node, module: Module, closure: Env, owner: Optional["Class"] = None):
        self.node, self.module, self.closure, self.owner = node, module, closure, owner


class Class:
    def __init__(self, node: ast.ClassDef, module: Module, closure: Env):
        self.node, self.module, self.closure = node, module, closure
        self.methods = {n.name: n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


class Bound:
    def __init__(self, function: Function, receiver: Value):
        self.function, self.receiver = function, receiver


class Frame:
    def __init__(self, module: Module, route: bool = False):
        self.module = module
        self.route = route
        self.returns: List[Value] = []
        self.loop_exits: List[List[Env]] = []


class TaintAnalyzer:
    def __init__(self, files: Sequence[Tuple[str, str]], time_budget: float = TIME_BUDGET_SECONDS):
        self.modules: Dict[str, Module] = {}
        self.parse_errors: List[str] = []
        for path, source in files:
            if not path.lower().endswith(".py"):
                continue
            try:
                tree = parse_python(source)
            except (SyntaxError, ValueError, RecursionError):
                self.parse_errors.append(path)
                continue
            module = Module(path, source, tree)
            self.modules[module.name] = module
        # "pkg.mod" -> the module "src/pkg/mod.py", when only one file ends that way.
        suffixes: Dict[str, Optional[Module]] = {}
        for name, module in self.modules.items():
            parts = name.split(".")
            for cut in range(1, len(parts)):
                suffix = ".".join(parts[cut:])
                suffixes[suffix] = None if suffix in suffixes else module
        self.module_suffixes = {k: v for k, v in suffixes.items() if v is not None}
        self.time_budget = time_budget
        self.deadline = 0.0
        self.steps = 0
        self.stack: List[int] = []
        self.clean_calls: Dict[tuple, Value] = {}
        self.findings: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        self.incomplete: List[str] = []

    # ------------------------------------------------------------------ driver

    def run(self) -> Dict[str, Any]:
        self.deadline = time.monotonic() + self.time_budget
        entries = [(module, node, owner) for module in self.modules.values()
                   for node, owner in self._functions_of(module.tree)]
        # Request handlers first: if time runs out, what is skipped matters least.
        entries.sort(key=lambda e: not (self._is_route(e[1]) or self._takes_request(e[1])))
        for module in self.modules.values():
            self._guarded(module, self._module_globals, module)
        for module, node, owner in entries:
            self._guarded(module, self._analyse_entry, module, node, owner)
        findings = sorted(self.findings.values(), key=lambda f: (f["file"], f["line"], f["rule_id"]))
        return {"findings": findings, "files": len(self.modules), "parse_errors": self.parse_errors,
                "incomplete": sorted(set(self.incomplete))}

    def _guarded(self, module: Module, function, *args) -> None:
        if time.monotonic() > self.deadline:
            self.incomplete.append(module.path)
            return
        try:
            function(*args)
        except RecursionError:
            self.incomplete.append(module.path)

    @staticmethod
    def _takes_request(node) -> bool:
        return bool(node.args.args) and node.args.args[0].arg == "request"

    @staticmethod
    def _functions_of(tree):
        pending = [(tree, None)]
        while pending:
            node, owner = pending.pop()
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield child, owner
                    pending.append((child, None))
                elif isinstance(child, ast.ClassDef):
                    pending.append((child, child))
                else:
                    pending.append((child, owner))

    def _module_globals(self, module: Module) -> Env:
        if module.globals is None:
            module.globals = {}  # set first: import cycles see a partial namespace
            saved, self.steps = self.steps, 0
            try:
                self._block(module.tree.body, module.globals, Frame(module))
            except _Budget:
                self.incomplete.append(module.path)
            self.steps = saved
        return module.globals

    def _analyse_entry(self, module: Module, node, owner: Optional[ast.ClassDef]) -> None:
        namespace = self._module_globals(module)
        env: Env = {}  # module names are looked up on demand, see _eval_Name
        route = self._is_route(node)
        django_view = bool(node.args.args) and node.args.args[0].arg == "request"
        cls = Class(owner, module, module.globals) if owner is not None else None
        arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        for index, arg in enumerate(arguments):
            annotation = self._dotted(arg.annotation, namespace)
            if cls is not None and index == 0 and arg.arg in ("self", "cls"):
                env[arg.arg] = Value(origin=f"{module.name}.{cls.node.name}")
                env[arg.arg].ref = cls
            elif annotation in C.REQUEST_ANNOTATIONS or (arg.arg == "request" and (route or django_view)):
                env[arg.arg] = Value(qual="flask.request")
            elif route and annotation not in C.SAFE_ANNOTATIONS and not self._is_dependency(node, arg, namespace):
                env[arg.arg] = Value(Taint((Step(module.path, node.lineno,
                                                  f"request parameter '{arg.arg}' of {node.name}()"),)))
            else:
                env[arg.arg] = Value()
        for extra in (node.args.vararg, node.args.kwarg):
            if extra is not None:
                env[extra.arg] = Value()
        self.steps = 0
        self.stack = [id(node)]
        try:
            self._block(node.body, env, Frame(module, route))
        except _Budget:
            self.incomplete.append(module.path)

    @staticmethod
    def _is_route(node) -> bool:
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if (isinstance(target, ast.Attribute) and target.attr in C.ROUTE_DECORATORS
                    and isinstance(decorator, ast.Call) and decorator.args
                    and isinstance(decorator.args[0], ast.Constant)
                    and str(decorator.args[0].value).startswith("/")):
                return True
        return False

    def _is_dependency(self, node, arg, env: Env) -> bool:
        """FastAPI `x = Depends(...)` is supplied by the server, not the client."""
        positional = [*node.args.posonlyargs, *node.args.args]
        defaults: Dict[str, Any] = {}
        for param, default in zip(reversed(positional), reversed(node.args.defaults)):
            defaults[param.arg] = default
        for param, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
            defaults[param.arg] = default
        default = defaults.get(arg.arg)
        for candidate in (default, arg.annotation):
            if candidate is not None and any(
                    isinstance(n, ast.Call) and (self._dotted(n.func, env) or "").split(".")[-1]
                    in ("Depends", "Security") for n in ast.walk(candidate)):
                return True
        return False

    def _dotted(self, node, env: Env) -> Optional[str]:
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            return value.qual if value is not None and value.qual else node.id
        if isinstance(node, ast.Attribute):
            base = self._dotted(node.value, env)
            return f"{base}.{node.attr}" if base else None
        return None

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > STEP_BUDGET or (self.steps % 500 == 0 and time.monotonic() > self.deadline):
            raise _Budget()

    # -------------------------------------------------------------- statements

    def _block(self, body, env: Env, frame: Frame) -> bool:
        """Run statements in `env`; True when control cannot fall through."""
        for node in body:
            self._tick()
            if self._statement(node, env, frame):
                return True
        return False

    def _statement(self, node, env: Env, frame: Frame) -> bool:
        if isinstance(node, ast.Expr):
            self._eval(node.value, env, frame)
        elif isinstance(node, ast.Assign):
            value = self._eval(node.value, env, frame)
            for target in node.targets:
                self._assign(target, value, env, frame, node.lineno)
        elif isinstance(node, ast.AnnAssign):
            if node.value is not None:
                self._assign(node.target, self._eval(node.value, env, frame), env, frame, node.lineno)
        elif isinstance(node, ast.AugAssign):
            load = ast.copy_location(ast.BinOp(left=node.target, op=node.op, right=node.value), node)
            self._assign(node.target, self._eval(load, env, frame), env, frame, node.lineno)
        elif isinstance(node, ast.Return):
            value = self._eval(node.value, env, frame) if node.value is not None else Value(const=None)
            frame.returns.append(value)
            if frame.route and frame.module.is_flask and node.value is not None:
                self._returned_html(value, node, frame)
            return True
        elif isinstance(node, ast.Raise):
            if node.exc is not None:
                self._eval(node.exc, env, frame)
            return True
        elif isinstance(node, (ast.Break, ast.Continue)):
            if frame.loop_exits:
                frame.loop_exits[-1].append(fork(env))
            return True
        elif isinstance(node, ast.If):
            return self._if(node, env, frame)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            self._loop(node, env, frame)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self._eval(item.context_expr, env, frame)
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, value, env, frame, node.lineno)
            return self._block(node.body, env, frame)
        elif isinstance(node, ast.Try) or type(node).__name__ == "TryStar":
            return self._try(node, env, frame)
        elif type(node).__name__ == "Match":
            return self._match(node, env, frame)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = Function(node, frame.module, env)
            env[node.name] = Value(ref=function)
        elif isinstance(node, ast.ClassDef):
            env[node.name] = Value(ref=Class(node, frame.module, env))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                env[name] = Value(qual=alias.name if alias.asname else name)
        elif isinstance(node, ast.ImportFrom):
            base = self._import_base(node, frame.module)
            for alias in node.names:
                if alias.name != "*":
                    env[alias.asname or alias.name] = Value(qual=f"{base}.{alias.name}" if base else alias.name)
        elif isinstance(node, ast.Assert):
            self._eval(node.test, env, frame)
            self._narrow(node.test, env, True)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    env.pop(target.id, None)
        return False

    @staticmethod
    def _import_base(node: ast.ImportFrom, module: Module) -> str:
        if not node.level:
            return node.module or ""
        parts = module.name.split(".")
        if not module.path.endswith("__init__.py"):
            parts = parts[:-1]
        parts = parts[:len(parts) - (node.level - 1)] if node.level > 1 else parts
        return ".".join([*parts, *([node.module] if node.module else [])])

    def _if(self, node: ast.If, env: Env, frame: Frame) -> bool:
        test = self._eval(node.test, env, frame)
        if test.known and test.taint is None:
            return self._block(node.body if test.const else node.orelse, env, frame)
        self._mark_checked(node.test, env)
        then_env, else_env = fork(env), fork(env)
        self._narrow(node.test, then_env, True)
        self._narrow(node.test, else_env, False)
        then_ends = self._block(node.body, then_env, frame)
        else_ends = self._block(node.orelse, else_env, frame)
        live = [e for e, ends in ((then_env, then_ends), (else_env, else_ends)) if not ends]
        if not live:
            return True
        self._replace(env, merge(live))
        return False

    @staticmethod
    def _mark_checked(test, env: Env) -> None:
        """A value handed to a call inside a condition may be validated by it."""
        for call in (n for n in ast.walk(test) if isinstance(n, ast.Call)):
            if isinstance(call.func, ast.Name) and call.func.id in ("len", "bool", "isinstance"):
                continue
            for name in (n for n in ast.walk(call) if isinstance(n, ast.Name)):
                value = env.get(name.id)
                if value is not None and value.taint is not None:
                    value.taint = value.taint.unsure()

    @staticmethod
    def _replace(env: Env, new: Env) -> None:
        env.clear()
        env.update(new)

    def _loop(self, node, env: Env, frame: Frame) -> None:
        before = fork(env)
        frame.loop_exits.append([])
        # A second pass carries values assigned late in the body to its start. Inner
        # loops get one, or deep nesting would double the work at every level.
        for _ in range(2 if len(frame.loop_exits) == 1 else 1):
            body_env = fork(env)
            if isinstance(node, ast.While):
                test = self._eval(node.test, body_env, frame)
                if test.known and test.taint is None and not test.const:
                    break
                self._narrow(node.test, body_env, True)
            else:
                iterated = self._eval(node.iter, body_env, frame)
                self._assign(node.target, self._element(iterated), body_env, frame, node.lineno)
            if not self._block(node.body, body_env, frame):
                self._replace(env, merge([env, body_env]))
        exits = frame.loop_exits.pop()
        self._replace(env, merge([before, env, *exits]))
        self._block(node.orelse, env, frame)

    def _try(self, node, env: Env, frame: Frame) -> bool:
        before = fork(env)
        body_ends = self._block(node.body, env, frame)
        if not body_ends:
            body_ends = self._block(node.orelse, env, frame)
        live = [] if body_ends else [fork(env)]
        raised_from = merge([before, env])
        for handler in node.handlers:
            handler_env = fork(raised_from)
            if handler.name:
                handler_env[handler.name] = Value()
            if not self._block(handler.body, handler_env, frame):
                live.append(handler_env)
        self._replace(env, merge(live) if live else raised_from)
        final_ends = self._block(node.finalbody, env, frame)
        return final_ends or not live

    def _match(self, node, env: Env, frame: Frame) -> bool:
        subject = self._eval(node.subject, env, frame)
        live: List[Env] = []
        exhaustive = False
        for case in node.cases:
            matched = self._case_matches(case.pattern, subject, env, frame) if case.guard is None else None
            if matched is False:
                continue
            case_env = fork(env)
            for name in (n.name for n in ast.walk(case.pattern) if getattr(n, "name", None)):
                case_env[name] = subject.copy({})
            if case.guard is not None:
                self._eval(case.guard, case_env, frame)
            if not self._block(case.body, case_env, frame):
                live.append(case_env)
            irrefutable = type(case.pattern).__name__ == "MatchAs" and case.pattern.pattern is None
            if matched is True or (irrefutable and case.guard is None):
                exhaustive = True
                break
        if not exhaustive:
            live.append(fork(env))
        if not live:
            return True
        self._replace(env, merge(live))
        return False

    def _case_matches(self, pattern, subject: Value, env: Env, frame: Frame) -> Optional[bool]:
        """True / False when decided by constants, None when it could go either way."""
        name = type(pattern).__name__
        if name == "MatchAs" and pattern.pattern is None:
            return True
        if not subject.known:
            return None
        if name == "MatchValue":
            value = self._eval(pattern.value, env, frame)
            return bool(value.const == subject.const) if value.known else None
        if name == "MatchOr":
            results = [self._case_matches(p, subject, env, frame) for p in pattern.patterns]
            return True if True in results else (None if None in results else False)
        return None

    # ------------------------------------------------------------- assignment

    def _assign(self, target, value: Value, env: Env, frame: Frame, line: int) -> None:
        if value.taint is not None and isinstance(target, ast.Name):
            value = self._copy_with(value, value.taint.step(
                Step(frame.module.path, line, f"stored in '{target.id}'")))
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            items = value.items if isinstance(value.items, list) and len(value.items) == len(target.elts) else None
            for index, element in enumerate(target.elts):
                part = items[index] if items else self._element(value)
                self._assign(element.value if isinstance(element, ast.Starred) else element, part, env, frame, line)
        elif isinstance(target, ast.Attribute):
            self._eval(target.value, env, frame).attrs[target.attr] = value
        elif isinstance(target, ast.Subscript):
            container = self._eval(target.value, env, frame)
            key = self._eval(target.slice, env, frame)
            if self._is_session(container):
                taint = join_taint(key.deep_taint(), value.deep_taint())
                self._sink("trustbound", taint, target, frame)
            self._store(container, key, value)

    @staticmethod
    def _copy_with(value: Value, taint: Taint) -> Value:
        if value.items is not None or value.attrs:
            return value  # containers and objects are shared by reference
        clone = value.copy({})
        clone.taint = taint
        return clone

    @staticmethod
    def _is_session(value: Value) -> bool:
        return (value.qual or "") in ("flask.session", "flask.request.session")

    @staticmethod
    def _store(container: Value, key: Value, value: Value) -> None:
        if isinstance(container.items, dict) and key.known and _hashable(key.const):
            if len(container.items) < MAX_ITEMS:
                container.items[key.const] = value
                return
        if isinstance(container.items, list) and key.known and isinstance(key.const, int):
            if -len(container.items) <= key.const < len(container.items):
                container.items[key.const] = value
                return
        container.collapse()
        container.taint = join_taint(container.taint, join_taint(value.deep_taint(), key.deep_taint()))

    def _element(self, value: Value) -> Value:
        """Some element of an iterable."""
        if isinstance(value.items, list) and value.items:
            out = value.items[0]
            for item in value.items[1:]:
                out = join(out, item)
            return out
        if isinstance(value.items, dict):
            return Value(value.taint)  # iterating a mapping gives its (literal) keys
        return Value(value.deep_taint(), origin=value.origin)

    # ------------------------------------------------------------- narrowing

    def _narrow(self, test, env: Env, truth: bool) -> None:
        """Apply what a condition proves about a variable to one branch."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            self._narrow(test.operand, env, not truth)
        elif isinstance(test, ast.BoolOp):
            if isinstance(test.op, ast.And) == truth:  # every part holds (or every part fails)
                for part in test.values:
                    self._narrow(part, env, truth)
            else:  # at least one part: only what every alternative proves survives the merge
                alternatives = []
                for part in test.values:
                    alternative = fork(env)
                    self._narrow(part, alternative, truth)
                    alternatives.append(alternative)
                self._replace(env, merge(alternatives))
        elif isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            if truth and test.func.attr in ("isdigit", "isalnum", "isnumeric", "isalpha", "isdecimal"):
                self._clear(test.func.value, env, (C.ALL,))
            elif truth and test.func.attr == "startswith":
                base = test.func.value
                if isinstance(base, ast.Name) and "normalized" in getattr(env.get(base.id), "flags", ()):
                    self._clear(base, env, ("path",))
            elif truth and test.func.attr == "is_relative_to":
                self._clear(test.func.value, env, ("path",))
        elif isinstance(test, ast.Compare) and len(test.ops) == 1:
            self._narrow_compare(test.left, test.ops[0], test.comparators[0], env, truth)

    def _narrow_compare(self, left, op, right, env: Env, truth: bool) -> None:
        member = isinstance(op, (ast.In, ast.NotIn))
        positive = isinstance(op, (ast.In, ast.Eq)) == truth
        if member and positive and isinstance(right, ast.Attribute) and right.attr == "parents":
            self._clear(right.value, env, ("path",))  # `base in path.parents`: it stays inside base
            return
        if isinstance(op, (ast.Eq, ast.NotEq)) and positive and isinstance(right, ast.Call) \
                and isinstance(right.func, ast.Attribute) and isinstance(right.func.value, ast.Name):
            other = env.get(right.func.value.id)
            if other is not None and other.deep_taint() is None:
                self._clear(left, env, (C.ALL,))
            return
        if member and isinstance(left, ast.Constant) and isinstance(left.value, str):
            # `'..' in name` being false proves the marker is absent
            if not positive:
                if left.value in ("..", "../", "..\\"):
                    self._clear(right, env, ("path",))
                elif left.value in ("'", '"'):
                    self._clear(right, env, ("xpathi",))
            return
        if not isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) or not positive:
            return
        allowed = isinstance(right, ast.Constant) or (
            isinstance(right, (ast.List, ast.Tuple, ast.Set))
            and all(isinstance(e, ast.Constant) for e in right.elts))
        if isinstance(right, ast.Name):
            value = env.get(right.id)
            allowed = value is not None and value.items is not None and value.deep_taint() is None
        if not allowed:
            return
        if isinstance(left, ast.Attribute) and left.attr in ("netloc", "hostname") and isinstance(left.value, ast.Name):
            parsed = env.get(left.value.id)
            if parsed is not None and parsed.source_of is not None:
                source = parsed.source_of
                for name, value in list(env.items()):
                    if value.taint is not None and source.taint is not None \
                            and value.taint.steps == source.taint.steps:
                        self._clear(ast.Name(id=name), env, ("redirect", "ssrf"))
        else:
            self._clear(left, env, (C.ALL,))

    @staticmethod
    def _clear(node, env: Env, kinds) -> None:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "resolve":
            node = node.func.value
        if isinstance(node, ast.Name):
            value = env.get(node.id)
            if value is not None and value.taint is not None:
                clone = value.copy({})
                clone.taint = value.taint.clear(kinds)
                env[node.id] = clone

    # ------------------------------------------------------------ expressions

    def _eval(self, node, env: Env, frame: Frame) -> Value:
        self._tick()
        method = getattr(self, f"_eval_{type(node).__name__}", None)
        if method is not None:
            return method(node, env, frame)
        taint = None
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                taint = join_taint(taint, self._eval(child, env, frame).deep_taint())
        return Value(taint)

    def _eval_Constant(self, node, env, frame) -> Value:
        return Value(const=node.value)

    def _eval_Name(self, node, env, frame) -> Value:
        value = env.get(node.id)
        if value is None and frame.module.globals is not None:
            value = frame.module.globals.get(node.id)
            if value is not None and (value.items is not None or value.attrs):
                # a private copy, so one entry's changes do not leak into the next
                value = env[node.id] = value.copy({})
        if value is None:
            return Value(qual=node.id)
        if value.qual and "." in value.qual and value.ref is None and value.taint is None:
            # `from package.module import name` where that module is in the upload
            return self._project_member(value.qual) or value
        return value

    def _eval_Attribute(self, node, env, frame) -> Value:
        base = self._eval(node.value, env, frame)
        if node.attr in base.attrs:
            return base.attrs[node.attr]
        if isinstance(base.ref, Class):
            method = base.ref.methods.get(node.attr)
            if method is not None:
                function = Function(method, base.ref.module, self._module_globals(base.ref.module), base.ref)
                return Value(ref=Bound(function, base))
        if base.qual:
            qual = f"{base.qual}.{node.attr}"
            if base.qual in C.REQUEST_NAMES:
                if node.attr in C.REQUEST_ATTRS:
                    step = Step(frame.module.path, node.lineno, f"data from request.{node.attr}")
                    return Value(Taint((step,)), qual=f"{base.qual}.{node.attr}")
                return Value(qual=qual)
            project = self._project_member(qual)
            if project is not None:
                return project
            if base.taint is None:
                return Value(qual=qual, origin=base.origin)
        return Value(base.deep_taint(), origin=base.origin)

    def _project_member(self, qual: str) -> Optional[Value]:
        """`pkg.module.name` defined in the uploaded code."""
        parts = qual.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            prefix = ".".join(parts[:cut])
            module = self.modules.get(prefix)
            if module is None and parts[0] not in sys.stdlib_module_names:
                module = self.module_suffixes.get(prefix)
            if module is None:
                continue
            rest = parts[cut:]
            value = self._module_globals(module).get(rest[0])
            if value is None or len(rest) != 1:
                return None
            return value
        return None

    def _eval_JoinedStr(self, node, env, frame) -> Value:
        taint, pieces = None, []
        for part in node.values:
            expression = part.value if isinstance(part, ast.FormattedValue) else part
            value = self._eval(expression, env, frame)
            taint = join_taint(taint, value.deep_taint())
            pieces.append(str(value.const) if value.known and not getattr(part, "format_spec", None) else None)
        out = Value(taint)
        if taint is None and all(p is not None for p in pieces):
            out.const = "".join(pieces)[:MAX_STRING]
        return out

    def _eval_BinOp(self, node, env, frame) -> Value:
        left, right = self._eval(node.left, env, frame), self._eval(node.right, env, frame)
        if isinstance(node.op, ast.Add) and isinstance(left.items, list) and isinstance(right.items, list):
            out = Value()
            out.items = [*left.items, *right.items][:MAX_ITEMS]
            return out
        out = Value(join_taint(left.deep_taint(), right.deep_taint()))
        if isinstance(node.op, ast.Div):
            out.origin = left.origin or right.origin  # pathlib joins keep their type
        if out.taint is None and left.known and right.known:
            out.const = _fold(_BIN_OPS.get(type(node.op)), left.const, right.const)
        return out

    def _eval_BoolOp(self, node, env, frame) -> Value:
        values = []
        for expression in node.values:
            value = self._eval(expression, env, frame)
            values.append(value)
            if value.known and value.taint is None and bool(value.const) == isinstance(node.op, ast.Or):
                break  # short circuit: later parts never run
        decisive = values[-1]
        undecided = [v for v in values[:-1] if not v.known]
        if not undecided:
            return decisive
        out = decisive
        for value in undecided:
            out = join(out, value)
        return out

    def _eval_UnaryOp(self, node, env, frame) -> Value:
        value = self._eval(node.operand, env, frame)
        out = Value()
        if value.known and value.taint is None:
            try:
                if isinstance(node.op, ast.Not):
                    out.const = not value.const
                elif isinstance(node.op, ast.USub):
                    out.const = -value.const
            except Exception:  # noqa: BLE001 - folding is best effort
                pass
        return out

    def _eval_Compare(self, node, env, frame) -> Value:
        left = self._eval(node.left, env, frame)
        result, known = True, True
        for op, comparator in zip(node.ops, node.comparators):
            right = self._eval(comparator, env, frame)
            a, b = self._literal(left), self._literal(right)
            outcome = _fold(_CMP_OPS.get(type(op)), a, b) if a is not UNKNOWN and b is not UNKNOWN else UNKNOWN
            if outcome is UNKNOWN:
                known = False
            else:
                result = result and bool(outcome)
            left = right
        return Value(const=result) if known else Value()

    def _literal(self, value: Value) -> Any:
        if value.taint is not None:
            return UNKNOWN
        if value.known:
            return value.const
        if isinstance(value.items, list) and all(v.known and v.taint is None for v in value.items):
            return [v.const for v in value.items]
        return UNKNOWN

    def _eval_IfExp(self, node, env, frame) -> Value:
        test = self._eval(node.test, env, frame)
        if test.known and test.taint is None:
            return self._eval(node.body if test.const else node.orelse, env, frame)
        then_env, else_env = fork(env), fork(env)
        self._narrow(node.test, then_env, True)
        self._narrow(node.test, else_env, False)
        return join(self._eval(node.body, then_env, frame), self._eval(node.orelse, else_env, frame))

    def _eval_NamedExpr(self, node, env, frame) -> Value:
        value = self._eval(node.value, env, frame)
        self._assign(node.target, value, env, frame, node.lineno)
        return value

    def _eval_Await(self, node, env, frame) -> Value:
        return self._eval(node.value, env, frame)

    def _eval_Starred(self, node, env, frame) -> Value:
        return self._eval(node.value, env, frame)

    def _eval_List(self, node, env, frame) -> Value:
        out = Value(origin="list")
        if any(isinstance(e, ast.Starred) for e in node.elts) or len(node.elts) > MAX_ITEMS:
            for index, element in enumerate(node.elts):
                value = self._eval(element, env, frame)
                taint = value.deep_taint()
                out.taint = join_taint(out.taint, taint)
                if index == 0 and taint is not None:
                    # `[*command, x]` starts with command's own first element
                    spread = isinstance(element, ast.Starred) and value.origin == "list" and value.items is None
                    if not spread or "tainted_program" in value.flags:
                        out.flags |= {"tainted_program"}
        else:
            out.items = [self._eval(e, env, frame) for e in node.elts]
        return out

    _eval_Tuple = _eval_List
    _eval_Set = _eval_List

    def _eval_Dict(self, node, env, frame) -> Value:
        out = Value()
        out.items = {}
        for key_node, value_node in zip(node.keys, node.values):
            value = self._eval(value_node, env, frame)
            key = self._eval(key_node, env, frame) if key_node is not None else None
            if out.items is not None and key is not None and key.known and key.taint is None \
                    and _hashable(key.const) and len(out.items) < MAX_ITEMS:
                out.items[key.const] = value
            elif key_node is None and out.items is not None and isinstance(value.items, dict):
                out.items.update(value.items)  # {**other}
            else:
                out.collapse()
                out.taint = join_taint(out.taint, value.deep_taint())
        return out

    def _eval_Subscript(self, node, env, frame) -> Value:
        base = self._eval(node.value, env, frame)
        if isinstance(node.slice, ast.Slice):
            bounds = [self._eval(b, env, frame) if b is not None else Value(const=None)
                      for b in (node.slice.lower, node.slice.upper, node.slice.step)]
            if all(b.known for b in bounds):
                window = slice(*(b.const for b in bounds))
                try:
                    if base.known and base.taint is None:
                        return Value(const=base.const[window])
                    if isinstance(base.items, list):
                        out = Value()
                        out.items = base.items[window]
                        return out
                except Exception:  # noqa: BLE001
                    pass
            return Value(base.deep_taint())
        key = self._eval(node.slice, env, frame)
        if key.known and _hashable(key.const):
            if isinstance(base.items, dict) and key.const in base.items:
                return base.items[key.const]
            if isinstance(base.items, list) and isinstance(key.const, int) \
                    and -len(base.items) <= key.const < len(base.items):
                return base.items[key.const]
            if base.known and base.taint is None:
                try:
                    return Value(const=base.const[key.const])
                except Exception:  # noqa: BLE001
                    pass
        return Value(base.deep_taint(), origin=base.origin)

    def _eval_Lambda(self, node, env, frame) -> Value:
        return Value()

    def _comprehension(self, node, env, frame, elements) -> Value:
        local = fork(env)
        for generator in node.generators:
            iterated = self._eval(generator.iter, local, frame)
            self._assign(generator.target, self._element(iterated), local, frame, node.lineno)
            for condition in generator.ifs:
                self._eval(condition, local, frame)
                self._narrow(condition, local, True)
        taint = None
        for element in elements:
            taint = join_taint(taint, self._eval(element, local, frame).deep_taint())
        return Value(taint)

    def _eval_ListComp(self, node, env, frame) -> Value:
        return self._comprehension(node, env, frame, [node.elt])

    _eval_SetComp = _eval_ListComp
    _eval_GeneratorExp = _eval_ListComp

    def _eval_DictComp(self, node, env, frame) -> Value:
        return self._comprehension(node, env, frame, [node.key, node.value])

    # ------------------------------------------------------------------ calls

    def _eval_Call(self, node: ast.Call, env: Env, frame: Frame) -> Value:
        receiver: Optional[Value] = None
        if isinstance(node.func, ast.Attribute):
            receiver = self._eval(node.func.value, env, frame)
        callee = self._eval(node.func, env, frame)
        args = [self._eval(a, env, frame) for a in node.args]
        kwargs = {k.arg: self._eval(k.value, env, frame) for k in node.keywords}
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        name = callee.qual or ""

        if isinstance(callee.ref, Function):
            return self._invoke(callee.ref, None, args, kwargs, node, frame)
        if isinstance(callee.ref, Bound):
            return self._invoke(callee.ref.function, callee.ref.receiver, args, kwargs, node, frame)
        if isinstance(callee.ref, Class):
            return self._construct(callee.ref, args, kwargs, node, frame)

        inputs = None
        for value in (*args, *kwargs.values()):
            inputs = join_taint(inputs, value.deep_taint())

        if name:
            self._check_call(name, args, kwargs, node, frame)
            special = self._library_call(name, args, kwargs, node, frame, inputs)
            if special is not None:
                return special
        if method:
            special = self._method_call(method, receiver, args, kwargs, node, frame)
            if special is not None:
                return special

        taint = inputs
        if receiver is not None and not (receiver.qual and receiver.taint is None):
            taint = join_taint(taint, receiver.deep_taint())
        elif callee.taint is not None:
            taint = join_taint(taint, callee.taint)
        if receiver is not None and receiver.qual in C.REQUEST_NAMES and callee.taint is not None:
            taint = join_taint(taint, callee.taint)
        origin = name or (f"{receiver.origin}.{method}" if receiver is not None and receiver.origin else None)
        if taint is not None and (method or (name or "").split(".")[-1]) not in C.PROPAGATORS:
            taint = taint.unsure()  # what this call does with the data is not modelled
        return Value(taint, origin=origin)

    def _library_call(self, name, args, kwargs, node, frame, inputs) -> Optional[Value]:
        cleared = C.SANITIZERS.get(name)
        if cleared is not None:
            kinds = (C.ALL,) if cleared == C.ALL else cleared
            return Value(inputs.clear(kinds) if inputs else None, origin=name)
        if name in C.NORMALIZERS:
            out = Value(inputs, origin=name)
            out.flags |= {"normalized"}
            return out
        if name in ("urllib.parse.urlparse", "urllib.parse.urlsplit", "urlparse.urlparse"):
            out = Value(inputs, origin=name)
            out.source_of = args[0] if args else None
            return out
        if name in ("list", "tuple") and len(args) == 1 and args[0].items is not None:
            out = Value(args[0].taint, origin="list")
            source = args[0].items  # a mapping lists its keys
            out.items = [Value(const=k) for k in source] if isinstance(source, dict) else list(source)
            return out
        if name in ("list", "dict") and not args and not kwargs:
            out = Value(origin=name)
            out.items = [] if name == "list" else {}
            return out
        if name in ("configparser.ConfigParser", "configparser.RawConfigParser"):
            out = Value(origin=name)
            out.items = {}
            out.flags |= {"config"}
            return out
        if name == "getattr" and len(args) >= 2 and args[1].known and isinstance(args[1].const, str):
            found = args[0].attrs.get(args[1].const)
            if found is not None:
                return found
        return None

    def _method_call(self, method, receiver: Value, args, kwargs, node, frame) -> Optional[Value]:
        items = receiver.items
        if "config" in receiver.flags and isinstance(items, dict):
            keys = [a.const for a in args[:2] if a.known and _hashable(a.const)]
            if method == "set" and len(args) >= 3 and len(keys) == 2:
                items[tuple(keys)] = args[2]
                return Value(const=None)
            if method in ("get", "getint", "getboolean", "getfloat"):
                if len(keys) == 2 and tuple(keys) in items:
                    return items[tuple(keys)]
                return Value(receiver.deep_taint() if len(keys) < 2 else None)
            if method == "add_section":
                return Value(const=None)
        if isinstance(items, list):
            if method == "append" and args and len(items) < MAX_ITEMS:
                items.append(args[0])
                return Value(const=None)
            if method == "insert" and len(args) == 2 and args[0].known and isinstance(args[0].const, int):
                items.insert(args[0].const, args[1])
                return Value(const=None)
            if method == "pop" and (not args or (args[0].known and isinstance(args[0].const, int))):
                index = args[0].const if args else -1
                if items and -len(items) <= index < len(items):
                    return items.pop(index)
            if method == "extend" and args and isinstance(args[0].items, list):
                items.extend(args[0].items[:MAX_ITEMS - len(items)])
                return Value(const=None)
        if isinstance(items, dict) and method in ("get", "pop") and args and args[0].known \
                and _hashable(args[0].const) and "config" not in receiver.flags:
            if args[0].const in items:
                return items.pop(args[0].const) if method == "pop" else items[args[0].const]
            return args[1] if len(args) > 1 else Value(const=None)
        if method in ("append", "add", "extend", "insert", "update", "appendleft", "write", "setdefault",
                      "add_section", "set") and (receiver.qual is None or items is not None):
            incoming = None
            for value in (*args, *kwargs.values()):
                incoming = join_taint(incoming, value.deep_taint())
            if items is not None:
                receiver.collapse()
            receiver.taint = join_taint(receiver.taint, incoming)
        if self._is_session(receiver) and method in ("update", "setdefault", "__setitem__"):
            for value in (*args, *kwargs.values()):
                self._sink("trustbound", value.deep_taint(), node, frame)

        if method == "replace" and len(args) >= 2 and args[0].known and args[0].const == "<" \
                and receiver.taint is not None:
            return Value(receiver.taint.clear(("xss",)))
        if method == "format" and receiver.known:
            taint = None
            for value in (*args, *kwargs.values()):
                taint = join_taint(taint, value.deep_taint())
            return Value(taint)
        if method in ("resolve",) and receiver.taint is not None:
            out = Value(receiver.taint, origin=receiver.origin)
            out.flags |= {"normalized"}
            return out
        if receiver.known and receiver.taint is None and not args and not kwargs \
                and method in ("lower", "upper", "strip") and isinstance(receiver.const, str):
            return Value(const=getattr(receiver.const, method)())

        # sinks reached through a method
        origin = receiver.origin or receiver.qual or ""
        kind = C.SINK_METHODS.get(method)
        if kind:
            self._sink(kind, _argument(args, kwargs, 0, ("query", "sql", "operation", "statement",
                                                           "filterstr", "path")) if kind != "ldapi"
                       else _argument(args, kwargs, 2, ("filterstr",)), node, frame)
        typed = C.TYPED_SINK_METHODS.get(method)
        if typed and origin.startswith(typed[1]):
            self._sink(typed[0], _argument(args, kwargs, typed[2], ("search_filter", "path")), node, frame)
        if method in C.PATH_METHODS and (receiver.origin or "") in C.PATH_CONSTRUCTORS:
            self._sink("path", receiver.deep_taint(), node, frame)
        if method == "setFeature" and len(args) == 2 and args[0].qual in C.EXTERNAL_ENTITY_FEATURES \
                and args[1].known and args[1].const:
            receiver.flags |= {"external_entities"}
        if method == "set_cookie":
            secure = kwargs.get("secure")
            if secure is not None and secure.known and secure.const is False:
                self._report("cookie", node, frame)
        if method in C.DB_RESULT_METHODS:
            return Value()
        return None

    def _check_call(self, name, args, kwargs, node, frame) -> None:
        spec = C.SINK_CALLS.get(name)
        if spec:
            kind, index, keywords = spec
            self._sink(kind, _argument(args, kwargs, index, keywords), node, frame)
        if name == "yaml.load":
            loader = kwargs.get("Loader") or (args[1] if len(args) > 1 else None)
            if loader is None or "Safe" not in (loader.qual or ""):
                self._sink("deser", _argument(args, kwargs, 0, ("stream",)), node, frame)
        if name in C.SUBPROCESS_CALLS:
            self._check_subprocess(args, kwargs, node, frame)
        if name in C.EXEC_CALLS:
            for value in args[:2]:
                self._sink("cmdi", value.deep_taint(), node, frame)
        if name in C.XML_PARSE_CALLS:
            parser = kwargs.get("parser") or (args[1] if len(args) > 1 else None)
            if parser is not None and "external_entities" in parser.flags and args:
                self._sink("xxe", args[0].deep_taint(), node, frame)
        if name in C.WEAK_HASH_CALLS or (
                name == "hashlib.new" and args and args[0].known
                and str(args[0].const).lower() in C.WEAK_HASH_NAMES):
            flag = kwargs.get("usedforsecurity")
            if not (flag is not None and flag.known and flag.const is False):
                self._report("weakhash", node, frame)
        if name in C.WEAK_RANDOM_CALLS:
            # Most random.* use is jitter or sampling: shown only near security words.
            nearby = "\n".join(frame.module.lines[max(0, node.lineno - 4):node.lineno + 3])
            self._report("weakrand", node, frame,
                         confidence="high" if re.search(C.SECURITY_WORDS, nearby, re.I) else "low")

    def _check_subprocess(self, args, kwargs, node, frame) -> None:
        command = _argument_value(args, kwargs, 0, ("args",))
        if command is None:
            return
        shell = kwargs.get("shell")
        use_shell = shell is not None and not (shell.known and not shell.const)
        if use_shell:
            self._sink("cmdi", command.deep_taint(), node, frame)
        elif isinstance(command.items, list) and command.items:
            program = command.items[0]
            self._sink("cmdi", program.deep_taint(), node, frame)
            if program.known:
                shell_program = PurePosixPath(str(program.const).replace("\\", "/")).name.lower() in C.SHELLS
            else:  # which program is undecided, but it is handed a command string
                # exactly "<program> -c <text>": git and others also take -c, with more after it
                second = command.items[1] if len(command.items) == 3 else None
                shell_program = second is not None and second.known and second.const in ("-c", "/c")
            if shell_program:
                for argument in command.items[1:]:
                    self._sink("cmdi", argument.deep_taint(), node, frame)
        elif command.origin != "list" or "tainted_program" in command.flags:
            # without a shell, data inside an argument list cannot start another command
            self._sink("cmdi", command.deep_taint(), node, frame)

    def _construct(self, cls: Class, args, kwargs, node, frame) -> Value:
        instance = Value(origin=f"{cls.module.name}.{cls.node.name}", ref=cls)
        init = cls.methods.get("__init__")
        if init is not None:
            function = Function(init, cls.module, self._module_globals(cls.module), cls)
            self._invoke(function, instance, args, kwargs, node, frame)
        else:
            for name, value in kwargs.items():
                if name:
                    instance.attrs[name] = value
        return instance

    def _invoke(self, function: Function, receiver, args, kwargs, node, frame) -> Value:
        """Follow a call. Calls handed nothing untrusted behave alike, so each such
        shape is analysed once and its result reused."""
        inputs = [*args, *kwargs.values()]
        if (function.node.name == "__init__"  # sets up the instance: always run
                or (receiver is not None and _carries_input(receiver))
                or any(isinstance(v.ref, (Function, Bound)) or _carries_input(v) for v in inputs)):
            return self._follow(function, receiver, args, kwargs, node, frame)
        key = (id(function.node), tuple(repr(v.const) if v.known else v.origin for v in args),
               tuple(sorted((str(k), repr(v.const) if v.known else v.origin) for k, v in kwargs.items())))
        found = self.clean_calls.get(key)
        if found is None:
            depth = len(self.stack)
            found = self._follow(function, receiver, args, kwargs, node, frame)
            # A result cut short by recursion, or carrying data from this call site, is not reused.
            if found.deep_taint() is None and id(function.node) not in self.stack and depth < MAX_CALL_DEPTH - 1:
                self.clean_calls[key] = found.copy({})
            return found
        return found.copy({})

    def _follow(self, function: Function, receiver, args, kwargs, node, frame) -> Value:
        definition = function.node
        if id(definition) in self.stack or len(self.stack) >= MAX_CALL_DEPTH:
            taint = receiver.deep_taint() if receiver is not None else None
            for value in (*args, *kwargs.values()):
                taint = join_taint(taint, value.deep_taint())
            return Value(taint)
        # Module names are found through the frame's module; only an enclosing
        # function's variables need to be carried in.
        local: Env = {} if function.closure is function.module.globals else dict(function.closure)
        signature = definition.args
        positional = [*signature.posonlyargs, *signature.args]
        static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in definition.decorator_list)
        incoming = list(args)
        if receiver is not None and not static:
            incoming.insert(0, receiver)
        for param, default in zip(reversed(positional), reversed(signature.defaults)):
            local[param.arg] = self._default(default, function, frame)
        for param, default in zip(signature.kwonlyargs, signature.kw_defaults):
            local[param.arg] = self._default(default, function, frame) if default is not None else Value()
        for index, param in enumerate(positional):
            if index < len(incoming):
                local[param.arg] = self._entering(incoming[index], param.arg, definition, node, frame)
            elif param.arg in kwargs:
                local[param.arg] = self._entering(kwargs[param.arg], param.arg, definition, node, frame)
            else:
                local.setdefault(param.arg, Value())
        for param in signature.kwonlyargs:
            if param.arg in kwargs:
                local[param.arg] = self._entering(kwargs[param.arg], param.arg, definition, node, frame)
        if signature.vararg is not None:
            rest = Value()
            rest.items = incoming[len(positional):]
            local[signature.vararg.arg] = rest
        if signature.kwarg is not None:
            names = {p.arg for p in (*positional, *signature.kwonlyargs)}
            extra = Value()
            extra.items = {k: v for k, v in kwargs.items() if k and k not in names}
            local[signature.kwarg.arg] = extra
        inner = Frame(function.module)
        self.stack.append(id(definition))
        try:
            ends = self._block(definition.body, local, inner)
        finally:
            self.stack.pop()
        returns = inner.returns if ends else [*inner.returns, Value(const=None)]
        if not returns:
            return Value()
        out = returns[0]
        for value in returns[1:]:
            out = join(out, value)
        if out.taint is not None:
            out = self._copy_with(out, out.taint.step(
                Step(frame.module.path, node.lineno, f"returned by {definition.name}()")))
        return out

    def _default(self, expression, function: Function, frame: Frame) -> Value:
        if isinstance(expression, ast.Constant):
            return Value(const=expression.value)
        return Value()

    def _entering(self, value: Value, name: str, definition, node, frame) -> Value:
        if value.taint is None:
            return value
        return self._copy_with(value, value.taint.step(
            Step(frame.module.path, node.lineno, f"passed to {definition.name}() as '{name}'")))

    # ------------------------------------------------------------------ sinks

    def _returned_html(self, value: Value, node, frame: Frame) -> None:
        body = value.items[0] if isinstance(value.items, list) and value.items else value
        if isinstance(body.items, dict):
            return  # Flask serialises dicts as JSON
        self._sink("xss", body.deep_taint(), node, frame)

    def _sink(self, kind: str, taint: Optional[Taint], node, frame: Frame) -> None:
        if taint is None or not taint.dangerous_for(kind):
            return
        self._report(kind, node, frame, taint)

    def _report(self, kind: str, node, frame: Frame, taint: Optional[Taint] = None,
                confidence: str = "high") -> None:
        module = frame.module
        line = getattr(node, "lineno", 0)
        key = (module.path, line, kind)
        unresolved = taint is not None and taint.unresolved
        found = self.findings.get(key)
        if found is not None and (unresolved or not found.get("unresolved_hop")):
            return  # keep the first path, unless a fully resolved one turns up
        cwe, category, severity, description = C.KINDS[kind]
        finding = {
            "rule_id": f"anaveshak.python.{kind}", "cwe": cwe, "category": category, "file": module.path,
            "line": line, "language": "Python", "severity": severity, "description": description,
            "snippet": module.lines[line - 1].strip()[:300] if 0 < line <= len(module.lines) else "",
            "confidence": confidence, "engine": "taint", "has_dataflow_trace": taint is not None,
        }
        if taint is not None:
            sink = Step(module.path, line, "reaches the dangerous operation here")
            path = [s for s in taint.steps if (s.file, s.line) != (sink.file, sink.line)] + [sink]
            finding["dataflow_steps"] = [
                {"file": s.file, "line": s.line, "message": s.message,
                 "role": "taint_source" if i == 0 else "taint_sink" if i == len(path) - 1 else "taint_step"}
                for i, s in enumerate(path)]
        if unresolved:
            finding["unresolved_hop"] = True
        self.findings[key] = finding


def _carries_input(value: Value, depth: int = 0) -> bool:
    """Whether untrusted data, or the request itself, can be reached through a value."""
    if value.deep_taint() is not None or value.qual in C.REQUEST_NAMES:
        return True
    return depth < 3 and any(_carries_input(v, depth + 1) for v in value.attrs.values())


def _argument_value(args, kwargs, index: int, names) -> Optional[Value]:
    if len(args) > index:
        return args[index]
    return next((kwargs[n] for n in names if n in kwargs), None)


def _argument(args, kwargs, index: int, names) -> Optional[Taint]:
    value = _argument_value(args, kwargs, index, names)
    return value.deep_taint() if value is not None else None


def _hashable(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool, bytes, type(None)))


def _fold(function, a: Any, b: Any) -> Any:
    """Constant arithmetic and comparison, refusing anything that could blow up."""
    if function is None:
        return UNKNOWN
    if function is operator.mul and any(isinstance(x, (str, bytes, list)) for x in (a, b)):
        return UNKNOWN
    if any(isinstance(x, int) and abs(x) > 10 ** 12 for x in (a, b)):
        return UNKNOWN
    try:
        result = function(a, b)
    except Exception:  # noqa: BLE001
        return UNKNOWN
    if isinstance(result, (str, bytes)) and len(result) > MAX_STRING:
        return UNKNOWN
    return result


def analyze_python(files: Sequence[Tuple[str, str]], time_budget: float = TIME_BUDGET_SECONDS) -> Dict[str, Any]:
    """Analyse (path, source) pairs; non-Python files are ignored."""
    return TaintAnalyzer(files, time_budget=time_budget).run()
