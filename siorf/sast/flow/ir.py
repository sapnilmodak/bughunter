"""
The small language-neutral syntax tree the data-flow interpreter runs on.

Every language frontend lowers its parser output into ``Node`` objects. Fields
by kind (``line`` is always set; absent fields are None):

expressions
  lit(value)                 name(id)                    this()
  field(obj, name)           index(obj, key)             seq(items)   # list / array literal
  call(func, name, args)     # func: receiver expression or None; name: method or function name
  invoke(callee, args)       # calling a value: f(x)(y)
  new(type, args, init)      binop(op, left, right)      unary(op, value)
  ternary(test, then, other) assign(target, value, op)   concat(parts)
  mapping(pairs, spread)     lambda(function)            seqx(items)  # evaluate all, yield last
  cast(type, value)          unknown(children)

statements
  expr(value)    var(name, type, value)    destructure(targets, value)
  if(test, body, orelse)     loop(init, test, update, body, post)
  foreach(target, iterable, body, keys)    switch(subject, cases, default)
  try(body, handlers, final)               return(value)   throw(value)
  break()   continue()   block(body)       funcdef(function)
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class Node:
    __slots__ = ("kind", "line", "f")

    def __init__(self, kind: str, line: int, **fields: Any):
        self.kind, self.line, self.f = kind, line, fields

    def __getattr__(self, name: str) -> Any:
        if name == "f":
            raise AttributeError(name)
        return self.f.get(name)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Node({self.kind}@{self.line} {self.f})"


class Param:
    def __init__(self, name: str, type: Optional[str] = None, annotations: Optional[Dict[str, Any]] = None,
                 pattern: Any = None, variadic: bool = False):
        self.name, self.type, self.annotations = name, type, annotations or {}
        self.pattern, self.variadic = pattern, variadic


class Function:
    def __init__(self, name: str, params: List[Param], body: List[Node], line: int, module: "Module",
                 owner: Optional["Class"] = None, annotations: Optional[Dict[str, Any]] = None,
                 static: bool = False, returns: Optional[str] = None):
        self.name, self.params, self.body, self.line = name, params, body, line
        self.module, self.owner = module, owner
        self.annotations = annotations or {}
        self.static, self.returns = static, returns


class Class:
    def __init__(self, name: str, module: "Module", line: int, bases: Optional[List[str]] = None,
                 annotations: Optional[Dict[str, Any]] = None, interface: bool = False):
        self.name, self.module, self.line = name, module, line
        self.bases = bases or []
        self.annotations = annotations or {}
        self.interface = interface
        self.methods: Dict[str, List[Function]] = {}
        self.fields: List[Node] = []  # "var" statements, in source order


class Module:
    def __init__(self, path: str, source: str, language: str):
        self.path, self.language = path, language
        self.lines = source.splitlines()
        self.package = ""
        self.imports: Dict[str, str] = {}  # local name -> qualified name
        self.wildcards: List[str] = []
        self.functions: List[Function] = []  # every function, methods included
        self.classes: List[Class] = []
        self.body: List[Node] = []  # top-level statements
