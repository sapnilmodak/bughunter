"""
Language-neutral taint interpreter over the tree in ``ir``.

Each function is analysed on its own and again wherever project code calls it,
with the caller's values. Branches whose condition is a known constant are
followed one way only; otherwise both are analysed and merged. Uploaded code is
parsed, never compiled or executed.

What a library call means (sources, sinks, sanitisers) comes from a
``Library`` subclass per language.

Limits that bound the work (and therefore what can be missed): call depth, a
per-entry step budget and a whole-project time budget.
"""

from __future__ import annotations

import operator
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from siorf.sast.flow.ir import Class, Function, Module, Node
from siorf.sast.flow.kinds import KINDS
from siorf.sast.pytaint.values import UNKNOWN, Env, Step, Taint, Value, fork, join, join_taint, merge

MAX_CALL_DEPTH = 6
MAX_CANDIDATES = 4         # implementations followed for one dynamic call
STEP_BUDGET = 40_000       # statements + expressions per analysed entry
TIME_BUDGET_SECONDS = 120.0
MAX_ITEMS = 200
MAX_STRING = 10_000

_ARITHMETIC = {"+": operator.add, "-": operator.sub, "*": operator.mul, "%": operator.mod,
               "<<": operator.lshift, ">>": operator.rshift, "&": operator.and_, "|": operator.or_,
               "^": operator.xor}
_COMPARE = {"==": operator.eq, "===": operator.eq, "!=": operator.ne, "!==": operator.ne,
            "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}


class _Budget(Exception):
    pass


class Library:
    """What one language knows about names outside the analysed project."""

    language = ""
    integer_division = False
    source_suffixes: Tuple[str, ...] = ()
    # Unmodelled calls known to hand their input on, so a path through them stays proven.
    propagators: frozenset = frozenset()

    def visible_functions(self, module: Module, functions: List[Function]) -> List[Function]:
        """Which project functions a bare name in ``module`` can mean."""
        return [f for f in functions if f.module is module] or functions

    def entry_value(self, interp: "Interpreter", function: Function, param) -> Value:
        """The value of a parameter when a function is analysed on its own."""
        return Value(origin=param.type)

    def global_name(self, interp: "Interpreter", module: Module, name: str) -> Optional[Value]:
        return None

    def field(self, interp, frame, obj: Value, name: str, node: Node) -> Optional[Value]:
        return None

    def index(self, interp, frame, obj: Value, key: Value, node: Node) -> Optional[Value]:
        return None

    def call(self, interp, frame, receiver: Optional[Value], name: str, args: List[Value],
             node: Node) -> Optional[Value]:
        return None

    def invoke(self, interp, frame, callee: Value, args: List[Value], node: Node) -> Optional[Value]:
        return None

    def new(self, interp, frame, type_name: str, args: List[Value], node: Node) -> Optional[Value]:
        return None

    def assigned(self, interp, frame, obj: Value, name: str, value: Value, node: Node) -> None:
        """An assignment to ``obj.name`` (a sink in some languages)."""

    def returned(self, interp, frame, value: Value, node: Node) -> None:
        """A return from the function analysed as an entry (a sink in some languages)."""


class Frame:
    def __init__(self, module: Module, function: Optional[Function] = None, entry: bool = False):
        self.module, self.function, self.entry = module, function, entry
        self.returns: List[Value] = []
        self.loop_exits: List[List[Env]] = []
        self.notes: Dict[str, Any] = {}


class Interpreter:
    def __init__(self, modules: Sequence[Module], library: Library, time_budget: float = TIME_BUDGET_SECONDS):
        self.modules = list(modules)
        self.library = library
        self.classes: Dict[str, List[Class]] = {}
        self.top_functions: Dict[str, List[Function]] = {}
        for module in self.modules:
            for cls in module.classes:
                self.classes.setdefault(cls.name, []).append(cls)
            for function in module.functions:
                if function.owner is None:
                    self.top_functions.setdefault(function.name, []).append(function)
        self.subclasses: Dict[str, List[Class]] = {}
        for found in self.classes.values():
            for cls in found:
                for base in cls.bases:
                    self.subclasses.setdefault(base.split(".")[-1], []).append(cls)
        self.time_budget = time_budget
        self.deadline = 0.0
        self.steps = 0
        self.stack: List[int] = []
        self.findings: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        self.incomplete: List[str] = []
        self.globals: Dict[int, Env] = {}

    # ------------------------------------------------------------------ driver

    def run(self) -> Dict[str, Any]:
        self.deadline = time.monotonic() + self.time_budget
        for module in self.modules:
            self._guarded(module, self.module_globals, module)
        entries = [(m, f) for m in self.modules for f in m.functions]
        # Functions that receive outside input first: if time runs out, what is skipped matters least.
        entries.sort(key=lambda e: not (e[1].annotations or any(p.annotations or p.type for p in e[1].params)))
        for module, function in entries:
            self._guarded(module, self._analyse_entry, module, function)
        findings = sorted(self.findings.values(), key=lambda f: (f["file"], f["line"], f["rule_id"]))
        return {"findings": findings, "files": len(self.modules), "incomplete": sorted(set(self.incomplete))}

    def _guarded(self, module: Module, function, *args) -> None:
        if time.monotonic() > self.deadline:
            self.incomplete.append(module.path)
            return
        try:
            function(*args)
        except _Budget:
            self.incomplete.append(module.path)
        except RecursionError:
            self.incomplete.append(module.path)

    def module_globals(self, module: Module) -> Env:
        env = self.globals.get(id(module))
        if env is None:
            env = self.globals[id(module)] = {}  # set first: import cycles see a partial namespace
            saved, self.steps = self.steps, 0
            try:
                self.block(module.body, env, Frame(module))
            except _Budget:
                self.incomplete.append(module.path)
            self.steps = saved
        return env

    def _analyse_entry(self, module: Module, function: Function) -> None:
        self.steps = 0
        self.stack = [id(function)]
        env: Env = {}
        frame = Frame(module, function, entry=True)
        if function.owner is not None and not function.static:
            env["this"] = self.instance(function.owner, [], None, frame, construct=False)
        for param in function.params:
            value = self.library.entry_value(self, function, param)
            env[param.name] = value
            if param.pattern is not None:
                self.assign(param.pattern, value, env, frame, Node("name", function.line))
        self.block(function.body, env, frame)

    def tick(self) -> None:
        self.steps += 1
        if self.steps > STEP_BUDGET or (self.steps % 500 == 0 and time.monotonic() > self.deadline):
            raise _Budget()

    # ------------------------------------------------------------------ values and findings

    def source(self, frame: Frame, node: Node, description: str, origin: Optional[str] = None) -> Value:
        return Value(Taint((Step(frame.module.path, node.line, description),)), origin=origin)

    def sink(self, kind: str, values, node: Node, frame: Frame, certain: bool = True) -> None:
        """Report when any of ``values`` carries data that is dangerous for ``kind``.

        ``certain`` is False when the call was taken to be dangerous only from its name.
        """
        reached = []
        for value in values if isinstance(values, (list, tuple)) else [values]:
            if value is None:
                continue
            taint = value.deep_taint()
            if taint is not None and taint.dangerous_for(kind):
                reached.append(taint if certain else taint.unsure())
        if reached:
            self.report(kind, node, frame, next((t for t in reached if not t.unresolved), reached[0]))

    def report(self, kind: str, node: Node, frame: Frame, taint: Optional[Taint] = None,
               confidence: str = "high") -> None:
        module, line = frame.module, node.line
        key = (module.path, line, kind)
        unresolved = taint is not None and taint.unresolved
        found = self.findings.get(key)
        if found is not None and (unresolved or not found.get("unresolved_hop")):
            return  # keep the first path, unless a fully resolved one turns up
        cwe, category, severity, description = KINDS[kind]
        finding = {
            "rule_id": f"anaveshak.{self.library.language.lower()}.{kind}", "cwe": cwe, "category": category,
            "file": module.path, "line": line, "language": self.library.language, "severity": severity,
            "description": description,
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

    @staticmethod
    def derived(values: Sequence[Optional[Value]], origin: Optional[str] = None) -> Value:
        """A new value computed from others: it carries whatever they carry."""
        taint = None
        for value in values:
            if value is not None:
                taint = join_taint(taint, value.deep_taint())
        return Value(taint, origin=origin)

    @staticmethod
    def unsure(value: Value) -> Value:
        """The same value, its path no longer proven."""
        if value.taint is not None:
            value.taint = value.taint.unsure()
        return value

    def mark_checked(self, node: Optional[Node], env: Env) -> None:
        """A value handed to a call inside a condition may be validated by it."""
        stack = [(node, False)]
        while stack:
            item, inside = stack.pop()
            if isinstance(item, (list, tuple)):
                stack.extend((x, inside) for x in item)
                continue
            if not isinstance(item, Node):
                continue
            if inside and item.kind in ("name", "field"):
                value = self._held(item, env)
                if value is not None:
                    self.unsure(value)
            trivial = item.kind == "call" and item.name in ("length", "size", "isEmpty", "len")
            inner = inside or (item.kind in ("call", "invoke") and not trivial)
            stack.extend((x, inner) for x in item.f.values())

    def _held(self, node: Node, env: Env) -> Optional[Value]:
        """The stored value a name or field chain refers to, without evaluating anything."""
        if node.kind == "name":
            found = env.get(node.id)
            if found is None and "this" in env:
                found = env["this"].attrs.get(node.id)
            return found
        if node.kind == "this":
            return env.get("this")
        if node.kind == "field":
            base = self._held(node.obj, env)
            return None if base is None else base.attrs.get(node.name)
        return None

    # ------------------------------------------------------------------ project code

    def find_class(self, name: Optional[str], module: Module) -> Optional[Class]:
        if not name:
            return None
        found = self.classes.get(name.split(".")[-1])
        if not found:
            return None
        qualified = module.imports.get(name, name)
        if "." in qualified:
            for cls in found:
                full = f"{cls.module.package}.{cls.name}" if cls.module.package else cls.name
                if qualified == full:
                    return cls
            package = qualified.rsplit(".", 1)[0]
            if not any(cls.module.package.endswith(package) for cls in found):
                return None  # an imported library class that shares a simple name
        same = [c for c in found if c.module is module] or \
               [c for c in found if c.module.package == module.package]
        return (same or found)[0]

    def instance(self, cls: Class, args: List[Value], node: Optional[Node], frame: Frame,
                 construct: bool = True) -> Value:
        value = Value(origin=cls.name)
        value.ref = cls
        if len(self.stack) < MAX_CALL_DEPTH and id(cls) not in self.stack:
            self.stack.append(id(cls))
            env: Env = {"this": value}
            field_frame = Frame(cls.module)
            for statement in cls.fields:
                value.attrs[statement.name] = self.field_value(statement, env, field_frame)
            self.stack.pop()
        if construct:
            constructors = cls.methods.get("<init>", [])
            chosen = self._by_arity(constructors, len(args))
            if chosen is not None:
                self.run_function(chosen, args, value, frame, node)
            else:  # unknown base-class constructor: keep what was passed in reachable
                value.taint = self.unsure(self.derived(args)).taint
        return value

    def field_value(self, statement: Node, env: Env, frame: Frame) -> Value:
        """A field's initial value, keeping its declared type when the initialiser says less."""
        found = self.eval(statement.value, env, frame) if statement.value is not None else Value()
        if statement.type and found.origin is None:
            found = found.copy({})
            found.origin = statement.type
        return found

    @staticmethod
    def _by_arity(functions: List[Function], count: int) -> Optional[Function]:
        for function in functions:
            if len(function.params) == count:
                return function
        return next((f for f in functions if f.params and f.params[-1].variadic), None)

    def methods_for(self, cls: Class, name: str, count: int, seen: Optional[Set[int]] = None) -> List[Function]:
        """The implementations a call may reach: own, inherited, or those of subclasses of an interface."""
        seen = seen if seen is not None else set()
        if id(cls) in seen:
            return []
        seen.add(id(cls))
        own = self._by_arity(cls.methods.get(name, []), count)
        if own is not None and own.body is not None:
            return [own]
        for base in cls.bases:
            parent = self.find_class(base, cls.module)
            if parent is not None and not parent.interface:
                found = self.methods_for(parent, name, count, seen)
                if found:
                    return found
        found: List[Function] = []
        for sub in self.subclasses.get(cls.name, []):
            found.extend(self.methods_for(sub, name, count, seen))
        return found[:MAX_CANDIDATES]

    def call_methods(self, functions: List[Function], args: List[Value], receiver: Optional[Value],
                     frame: Frame, node: Node) -> Value:
        results = [self.run_function(f, args, receiver, frame, node) for f in functions]
        out = results[0]
        for other in results[1:]:
            out = join(out, other)
        return out

    def run_function(self, function: Function, args: List[Value], receiver: Optional[Value], frame: Frame,
                     node: Optional[Node], closure: Optional[Env] = None) -> Value:
        if len(self.stack) >= MAX_CALL_DEPTH or id(function) in self.stack or function.body is None:
            return self.unsure(self.derived([*args, receiver]))
        env: Env = dict(closure) if closure is not None else {}
        if receiver is not None:
            env["this"] = receiver
        for index, param in enumerate(function.params):
            if param.variadic:
                value = Value()
                value.items = list(args[index:])
            elif index < len(args):
                value = args[index]
                if value.taint is not None and node is not None:
                    copy = value.copy({})
                    copy.taint = value.taint.step(Step(function.module.path, function.line,
                                                       f"passed into {function.name}() as '{param.name}'"))
                    value = copy
                if value.origin is None and param.type:
                    value.origin = param.type
            else:
                value = Value(origin=param.type)
            env[param.name] = value
            if param.pattern is not None:
                self.assign(param.pattern, value, env, frame, node or Node("name", function.line))
        inner = Frame(function.module, function)
        self.stack.append(id(function))
        try:
            self.block(function.body, env, inner)
        finally:
            self.stack.pop()
        if not inner.returns:
            return Value()
        out = inner.returns[0]
        for other in inner.returns[1:]:
            out = join(out, other)
        if out.origin is None and function.returns:
            out.origin = function.returns
        return out

    # ------------------------------------------------------------------ statements

    def block(self, body: Optional[List[Node]], env: Env, frame: Frame) -> bool:
        """Run statements in ``env``; True when control cannot fall through."""
        for node in body or ():
            self.tick()
            if self.statement(node, env, frame):
                return True
        return False

    def statement(self, node: Node, env: Env, frame: Frame) -> bool:
        kind = node.kind
        if kind == "expr":
            self.eval(node.value, env, frame)
        elif kind == "var":
            value = self.eval(node.value, env, frame) if node.value is not None else Value(const=None)
            if node.type and value.origin is None:
                value.origin = node.type
            env[node.name] = value
        elif kind == "destructure":
            value = self.eval(node.value, env, frame)
            self.assign(node.target, value, env, frame, node)
        elif kind == "return":
            value = self.eval(node.value, env, frame) if node.value is not None else Value(const=None)
            if value.taint is not None:
                value = value.copy({})
                value.taint = value.taint.step(Step(frame.module.path, node.line, "returned from here"))
            frame.returns.append(value)
            if frame.entry:
                self.library.returned(self, frame, value, node)
            return True
        elif kind == "throw":
            if node.value is not None:
                self.eval(node.value, env, frame)
            return True
        elif kind == "fallthrough":
            return False
        elif kind in ("break", "continue"):
            if frame.loop_exits:
                frame.loop_exits[-1].append(fork(env))
            return True
        elif kind == "block":
            return self.block(node.body, env, frame)
        elif kind == "if":
            return self._if(node, env, frame)
        elif kind == "loop":
            self._loop(node, env, frame)
        elif kind == "foreach":
            self._foreach(node, env, frame)
        elif kind == "switch":
            return self._switch(node, env, frame)
        elif kind == "try":
            return self._try(node, env, frame)
        elif kind == "funcdef":
            value = Value()
            value.ref = (node.function, env)
            env[node.function.name] = value
        return False

    @staticmethod
    def replace(env: Env, new: Env) -> None:
        env.clear()
        env.update(new)

    def _if(self, node: Node, env: Env, frame: Frame) -> bool:
        test = self.eval(node.test, env, frame)
        if test.known and test.taint is None:
            return self.block(node.body if test.const else node.orelse, env, frame)
        self.mark_checked(node.test, env)
        then_env, else_env = fork(env), fork(env)
        then_ends = self.block(node.body, then_env, frame)
        else_ends = self.block(node.orelse, else_env, frame)
        live = [e for e, ends in ((then_env, then_ends), (else_env, else_ends)) if not ends]
        if not live:
            return True
        self.replace(env, merge(live))
        return False

    def _loop(self, node: Node, env: Env, frame: Frame) -> None:
        self.block(node.init, env, frame)
        before = fork(env)
        frame.loop_exits.append([])
        # A second pass carries values assigned late in the body to its start. Inner
        # loops get one, or deep nesting would double the work at every level.
        for _ in range(2 if len(frame.loop_exits) == 1 else 1):
            body_env = fork(env)
            if node.test is not None and not node.post:
                test = self.eval(node.test, body_env, frame)
                if test.known and test.taint is None and not test.const:
                    break
            ends = self.block(node.body, body_env, frame)
            if not ends:
                self.block(node.update, body_env, frame)
                self.replace(env, merge([env, body_env]))
        exits = frame.loop_exits.pop()
        self.replace(env, merge([before, env, *exits]))

    def _foreach(self, node: Node, env: Env, frame: Frame) -> None:
        iterated = self.eval(node.iterable, env, frame)
        element = self.element(iterated, keys=bool(node.keys))
        before = fork(env)
        frame.loop_exits.append([])
        for _ in range(2 if len(frame.loop_exits) == 1 else 1):
            body_env = fork(env)
            self.assign(node.target, element, body_env, frame, node)
            if not self.block(node.body, body_env, frame):
                self.replace(env, merge([env, body_env]))
        exits = frame.loop_exits.pop()
        self.replace(env, merge([before, env, *exits]))

    def element(self, value: Value, keys: bool = False) -> Value:
        """Any one element of a collection."""
        items = value.items
        if items:
            children = list(items.values()) if isinstance(items, dict) else items
            if keys and isinstance(items, dict):
                return Value(value.taint)
            out = children[0]
            for child in children[1:]:
                out = join(out, child)
            if value.taint is not None:
                out = join(out, Value(value.taint))
            return out
        return Value(value.taint, origin=None)

    def _switch(self, node: Node, env: Env, frame: Frame) -> bool:
        """cases: [(labels, body, falls_through)]; labels is None for ``default``."""
        subject = self.eval(node.subject, env, frame)
        cases = node.cases or []
        start = None
        if subject.known and subject.taint is None:
            for index, (labels, _body, _falls) in enumerate(cases):
                if labels is None:
                    continue
                values = [self.eval(label, env, frame) for label in labels]
                if not all(v.known for v in values):
                    start = None
                    break
                if any(v.const == subject.const for v in values):
                    start = index
                    break
            else:
                start = next((i for i, c in enumerate(cases) if c[0] is None), len(cases))
        frame.loop_exits.append([])
        live: List[Env] = []
        if start is not None:
            current, ended = fork(env), False
            for _labels, body, falls in cases[start:]:
                ended = self.block(body, current, frame)
                if ended or not falls:
                    break
            if not ended:
                live.append(current)
        else:
            carried: Optional[Env] = None
            for _labels, body, falls in cases:
                current = merge([fork(env), carried]) if carried is not None else fork(env)
                ended = self.block(body, current, frame)
                carried = None
                if not ended:
                    if falls:
                        carried = current
                    else:
                        live.append(current)
            if carried is not None:
                live.append(carried)
            if not any(c[0] is None for c in cases):
                live.append(fork(env))
        exits = frame.loop_exits.pop()
        live.extend(exits)  # "break" leaves the switch
        if not live:
            return True
        self.replace(env, merge(live))
        return False

    def _try(self, node: Node, env: Env, frame: Frame) -> bool:
        before = fork(env)
        body_ends = self.block(node.body, env, frame)
        live = [] if body_ends else [fork(env)]
        raised_from = merge([before, env])
        for name, body in node.handlers or []:
            handler_env = fork(raised_from)
            if name:
                handler_env[name] = Value()
            if not self.block(body, handler_env, frame):
                live.append(handler_env)
        self.replace(env, merge(live) if live else raised_from)
        final_ends = self.block(node.final, env, frame)
        return final_ends or not live

    # ------------------------------------------------------------------ assignment

    def assign(self, target: Node, value: Value, env: Env, frame: Frame, node: Node) -> None:
        kind = target.kind
        if kind == "name":
            name = target.id
            if value.taint is not None:
                value = value.copy({})
                value.taint = value.taint.step(Step(frame.module.path, node.line, f"stored in '{name}'"))
            this = env.get("this")
            if name not in env and this is not None and name in this.attrs:
                this.attrs[name] = value
            else:
                declared = env.get(name)
                if value.origin is None and declared is not None:
                    value.origin = declared.origin
                env[name] = value
        elif kind == "field":
            obj = self.eval(target.obj, env, frame)
            self.library.assigned(self, frame, obj, target.name, value, node)
            obj.attrs[target.name] = value
        elif kind == "index":
            obj = self.eval(target.obj, env, frame)
            key = self.eval(target.key, env, frame)
            if key.known and isinstance(key.const, str) and (isinstance(obj.items, dict) or obj.items is None):
                if obj.items is None:
                    obj.items = {}
                if len(obj.items) < MAX_ITEMS:
                    obj.items[key.const] = value
            elif key.known and isinstance(obj.items, list) and isinstance(key.const, int) \
                    and 0 <= key.const < len(obj.items):
                obj.items[key.const] = value
            else:
                obj.taint = join_taint(obj.taint, value.deep_taint())
        elif kind == "mapping":  # {a, b: c, ...rest} = value
            for key, sub in target.pairs or []:
                part = self.member(value, key, frame, node) if key is not None else Value(value.deep_taint())
                self.assign(sub, part, env, frame, node)
        elif kind == "seq":  # [a, b] = value
            for position, sub in enumerate(target.items or []):
                if isinstance(value.items, list) and position < len(value.items):
                    part = value.items[position]
                else:
                    part = Value(value.deep_taint())
                self.assign(sub, part, env, frame, node)

    def member(self, obj: Value, name: str, frame: Frame, node: Node) -> Value:
        found = self.library.field(self, frame, obj, name, node)
        if found is not None:
            return found
        if name in obj.attrs:
            return obj.attrs[name]
        if isinstance(obj.items, dict) and name in obj.items:
            return obj.items[name]
        if obj.ref is None and obj.qual is None and obj.origin:
            obj.ref = self.find_class(obj.origin, frame.module)
        if isinstance(obj.ref, Class):
            declared = next((s for s in obj.ref.fields if s.name == name), None)
            if declared is not None:
                found = self.field_value(declared, {"this": obj}, Frame(obj.ref.module))
                if obj.taint is not None:
                    found = found.copy({})
                    found.taint = join_taint(found.taint, obj.taint)
                obj.attrs[name] = found
                return found
        if isinstance(obj.ref, Class) and obj.ref.methods.get(name):
            bound = Value()
            bound.ref = (obj.ref.methods[name][0], None)
            bound.source_of = obj
            return bound
        out = Value(obj.taint if obj.items is None else None)
        out.qual = f"{obj.qual}.{name}" if obj.qual else None
        return out

    # ------------------------------------------------------------------ expressions

    def eval(self, node: Optional[Node], env: Env, frame: Frame) -> Value:
        if node is None:
            return Value()
        self.tick()
        return getattr(self, "_eval_" + node.kind)(node, env, frame)

    def _eval_lit(self, node, env, frame) -> Value:
        value = Value(const=node.value)
        if node.type:
            value.origin = node.type
        return value

    def _eval_name(self, node, env, frame) -> Value:
        name = node.id
        found = env.get(name)
        if found is not None:
            return found
        this = env.get("this")
        if this is not None and name in this.attrs:
            return this.attrs[name]
        if frame.function is not None and frame.function.owner is not None:
            for statement in frame.function.owner.fields:
                if statement.name == name:  # static field seen from a static method
                    return self.field_value(statement, {}, Frame(frame.module))
        module = frame.module
        namespace = self.globals.get(id(module))
        if namespace is not None and name in namespace:
            return namespace[name]
        library = self.library.global_name(self, module, name)
        if library is not None:
            return library
        functions = self.top_functions.get(name)
        functions = self.library.visible_functions(module, functions) if functions else None
        if functions:
            value = Value()
            value.ref = (functions[0], None)
            return value
        cls = self.find_class(name, module)
        value = Value()
        value.qual = module.imports.get(name, name)
        if cls is not None:
            value.ref = cls
        return value

    def _eval_this(self, node, env, frame) -> Value:
        return env.get("this") or Value()

    def _eval_field(self, node, env, frame) -> Value:
        obj = self.eval(node.obj, env, frame)
        if isinstance(obj.ref, Class) and obj.qual is not None:  # static field: Type.NAME
            for statement in obj.ref.fields:
                if statement.name == node.name:
                    return self.field_value(statement, {}, Frame(obj.ref.module))
        return self.member(obj, node.name, frame, node)

    def _eval_index(self, node, env, frame) -> Value:
        obj = self.eval(node.obj, env, frame)
        key = self.eval(node.key, env, frame)
        found = self.library.index(self, frame, obj, key, node)
        if found is not None:
            return found
        items = obj.items
        if isinstance(items, dict) and key.known and key.const in items:
            return items[key.const]
        if isinstance(items, list) and key.known and isinstance(key.const, int) and 0 <= key.const < len(items):
            return items[key.const]
        if items:
            return self.element(obj)
        if obj.known and isinstance(obj.const, str) and key.known and isinstance(key.const, int) \
                and 0 <= key.const < len(obj.const):
            return Value(const=obj.const[key.const])
        return Value(obj.taint)

    def _eval_seq(self, node, env, frame) -> Value:
        value = Value(origin=node.type)
        items = []
        spread = None
        for item in node.items or []:
            if item.kind == "unary" and item.op == "...":
                spread = join_taint(spread, self.eval(item.value, env, frame).deep_taint())
            else:
                items.append(self.eval(item, env, frame))
        value.items = items[:MAX_ITEMS]
        value.taint = spread
        return value

    def _eval_mapping(self, node, env, frame) -> Value:
        value = Value(origin=node.type)
        items: Dict[Any, Value] = {}
        for key, sub in node.pairs or []:
            part = self.eval(sub, env, frame)
            if key is None:  # spread
                value.taint = join_taint(value.taint, part.taint)
                if isinstance(part.items, dict):
                    items.update(part.items)
            elif len(items) < MAX_ITEMS:
                items[key] = part
        value.items = items
        return value

    def _eval_concat(self, node, env, frame) -> Value:
        parts = [self.eval(p, env, frame) for p in node.parts or []]
        out = self.derived(parts)
        if all(p.known and p.taint is None for p in parts):
            text = "".join(str(p.const) for p in parts)
            if len(text) <= MAX_STRING:
                out.const = text
        return out

    def _eval_binop(self, node, env, frame) -> Value:
        op = node.op
        left = self.eval(node.left, env, frame)
        if op in ("&&", "||", "??"):
            if left.known and left.taint is None:
                truth = bool(left.const) if op != "??" else left.const is not None
                if (op == "&&") != truth:
                    return left
                return self.eval(node.right, env, frame)
            right = self.eval(node.right, env, frame)
            if right.known and right.taint is None:
                if (op == "&&" and not right.const) or (op == "||" and right.const is True):
                    out = Value(const=right.const)
                    return out
            return join(left, right) if op != "&&" else self.derived([right])
        right = self.eval(node.right, env, frame)
        both = left.known and right.known and left.taint is None and right.taint is None
        if op in _COMPARE:
            if both:
                try:
                    return Value(const=_COMPARE[op](left.const, right.const))
                except TypeError:
                    return Value()
            return Value()  # a comparison result carries no attacker text
        out = self.derived([left, right])
        if both:
            a, b = left.const, right.const
            try:
                if op == "+" and (isinstance(a, str) or isinstance(b, str)):
                    text = f"{a}{b}"
                    if len(text) <= MAX_STRING:
                        out.const = text
                elif isinstance(a, (int, float)) and isinstance(b, (int, float)):
                    if op == "/" and b:
                        exact = isinstance(a, int) and isinstance(b, int) and self.library.integer_division
                        out.const = int(a / b) if exact else a / b
                    elif op in _ARITHMETIC and not (op in ("<<", ">>") and not 0 <= b < 64):
                        result = _ARITHMETIC[op](a, b)
                        if not isinstance(result, int) or abs(result) < 2 ** 64:
                            out.const = result
            except (TypeError, ValueError, ZeroDivisionError, OverflowError):
                pass
        return out

    def _eval_unary(self, node, env, frame) -> Value:
        value = self.eval(node.value, env, frame)
        if node.op == "!" and value.known and value.taint is None:
            return Value(const=not value.const)
        if node.op == "!":
            return Value()
        if node.op == "-" and value.known and isinstance(value.const, (int, float)):
            return Value(const=-value.const)
        if node.op in ("...", "await", "&", "*", "<-", "keep"):
            return value
        if node.op in ("typeof", "delete", "void", "+", "~"):
            return Value()
        if node.op in ("++", "--"):
            if node.value.kind == "name":
                env[node.value.id] = Value(origin=value.origin)
            return Value()
        return Value()

    def _eval_ternary(self, node, env, frame) -> Value:
        test = self.eval(node.test, env, frame)
        if test.known and test.taint is None:
            return self.eval(node.then if test.const else node.other, env, frame)
        return join(self.eval(node.then, env, frame), self.eval(node.other, env, frame))

    def _eval_assign(self, node, env, frame) -> Value:
        value = self.eval(node.value, env, frame)
        if node.op and node.op != "=":
            binary = Node("binop", node.line, op=node.op[:-1], left=node.target, right=Node("lit", node.line))
            current = self.eval(binary.left, env, frame)
            combined = self.derived([current, value], current.origin)
            if node.op == "+=" and current.known and value.known and isinstance(current.const, str):
                combined.const = (current.const + str(value.const))[:MAX_STRING]
            value = combined
        self.assign(node.target, value, env, frame, node)
        return value

    def _eval_seqx(self, node, env, frame) -> Value:
        out = Value()
        for item in node.items or []:
            out = self.eval(item, env, frame)
        return out

    def _eval_cast(self, node, env, frame) -> Value:
        value = self.eval(node.value, env, frame)
        if node.type and value.origin in (None, "Object"):
            value.origin = node.type
        return value

    def _eval_unknown(self, node, env, frame) -> Value:
        return self.unsure(self.derived([self.eval(c, env, frame) for c in node.children or []]))

    def _eval_lambda(self, node, env, frame) -> Value:
        value = Value()
        value.ref = (node.function, env)
        # Analyse the body here, with the surrounding variables: callbacks usually
        # run, but the code that calls them is often outside the project.
        if len(self.stack) < MAX_CALL_DEPTH:
            args = [self.library.entry_value(self, node.function, p) for p in node.function.params]
            top_level = frame.function is None  # each top-level callback gets its own budget
            saved = self.steps
            if top_level:
                self.steps = 0
            self.run_function(node.function, args, env.get("this"), frame, None, closure=fork(env))
            if top_level:
                self.steps = saved
        return value

    def arguments(self, nodes, env, frame) -> List[Value]:
        return [self.eval(a, env, frame) for a in nodes or []]

    def _eval_call(self, node, env, frame) -> Value:
        receiver = self.eval(node.func, env, frame) if node.func is not None else None
        args = self.arguments(node.args, env, frame)
        name = node.name
        if receiver is not None and receiver.ref is None and receiver.qual is None and receiver.origin:
            # Declared as a project type (an injected field, a parameter).
            receiver.ref = self.find_class(receiver.origin, frame.module)
        # A function value held in a variable, field or module.
        if receiver is None:
            local = env.get(name)
            if local is None:
                local = self.globals.get(id(frame.module), {}).get(name)
            if local is not None and isinstance(local.ref, tuple):
                return self._call_value(local, args, frame, node)
            if local is not None and local.ref is None and local.qual and local.qual != name:
                # An imported name: "exec" is really "child_process.exec".
                if "." in local.qual:
                    owner_name, name = local.qual.rsplit(".", 1)
                    receiver = Value(qual=owner_name)
                else:
                    name = local.qual
        found = self.library.call(self, frame, receiver, name, args, node)
        if found is not None:
            return found
        # Project code.
        if receiver is None:
            owner = frame.function.owner if frame.function is not None else None
            if owner is not None:
                methods = self.methods_for(owner, name, len(args))
                if methods:
                    this = env.get("this")
                    return self.call_methods(methods, args, None if methods[0].static else this, frame, node)
            candidate = self._eval_name(Node("name", node.line, id=name), env, frame)
            if isinstance(candidate.ref, tuple):
                return self._call_value(candidate, args, frame, node)
        elif isinstance(receiver.ref, Class):
            methods = self.methods_for(receiver.ref, name, len(args))
            if methods:
                static = receiver.qual is not None
                return self.call_methods(methods, args, None if static else receiver, frame, node)
        else:
            member = receiver.attrs.get(name)
            if member is None and isinstance(receiver.items, dict):
                member = receiver.items.get(name)
            if member is not None and isinstance(member.ref, tuple):
                return self._call_value(member, args, frame, node)
            project = self.project_member(receiver, name, frame)
            if project is not None:
                return self._call_value(project, args, frame, node)
        return self.unknown_call(frame, receiver, name, args, node)

    def project_member(self, receiver: Value, name: str, frame: Frame) -> Optional[Value]:
        """``alias.name`` where ``alias`` is another analysed module (set by the frontend)."""
        module = receiver.module_ref if hasattr(receiver, "module_ref") else None
        return None if module is None else self.module_globals(module).get(name)

    def _call_value(self, callee: Value, args, frame, node) -> Value:
        function, closure = callee.ref
        bound = callee.source_of
        return self.run_function(function, args, bound, frame, node,
                                 closure=None if closure is None else fork(closure))

    def _eval_invoke(self, node, env, frame) -> Value:
        callee = self.eval(node.callee, env, frame)
        args = self.arguments(node.args, env, frame)
        if isinstance(callee.ref, tuple):
            return self._call_value(callee, args, frame, node)
        found = self.library.invoke(self, frame, callee, args, node)
        if found is not None:
            return found
        return self.unsure(self.derived([callee, *args]))

    def unknown_call(self, frame, receiver: Optional[Value], name: str, args: List[Value], node: Node) -> Value:
        """A library call with no model: the result carries what went in, and
        calls that look like they store their argument taint the receiver."""
        out = self.derived([receiver, *args])
        if name not in self.library.propagators:
            self.unsure(out)
        if receiver is not None and receiver.qual is None and out.taint is not None \
                and name.lower().startswith(("add", "put", "set", "append", "push", "insert", "write", "offer")):
            receiver.taint = join_taint(receiver.taint, out.taint)
        return out

    def _eval_new(self, node, env, frame) -> Value:
        args = self.arguments(node.args, env, frame)
        cls = self.find_class(node.type, frame.module)
        if cls is not None:
            return self.instance(cls, args, node, frame)
        if node.init is not None:
            return self.eval(node.init, env, frame)
        found = self.library.new(self, frame, node.type or "", args, node)
        if found is not None:
            return found
        return self.derived(args, node.type)


__all__ = ["Interpreter", "Library", "Frame", "UNKNOWN", "Value", "Taint", "Step", "join", "join_taint"]
