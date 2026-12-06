"""
Abstract values of the Python taint engine.

A Value stands for what a variable may hold: whether untrusted data is in it
(and along which path), a literal when it is known, and enough structure
(list items, dict keys, object attributes) to keep safe and unsafe parts apart.
Containers and objects are shared by reference, as in Python.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from siorf.sast.pytaint.catalog import ALL

_UNSET = object()
UNKNOWN = _UNSET
MAX_STEPS = 12
MAX_DEPTH = 4


# Marker kept with the cleared kinds: some hop of the path was not understood (an
# unmodelled call, a possible check, a sink recognised only by name). Such a path
# is reported for review, never as confirmed.
UNRESOLVED = "?unresolved"


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    message: str


@dataclass(frozen=True)
class Taint:
    steps: Tuple[Step, ...]
    cleared: FrozenSet[str] = frozenset()  # sink kinds this data is safe for

    def dangerous_for(self, kind: str) -> bool:
        return ALL not in self.cleared and kind not in self.cleared

    def step(self, step: Step) -> "Taint":
        last = self.steps[-1] if self.steps else None
        if last and (last.file, last.line) == (step.file, step.line):
            return self
        if len(self.steps) >= MAX_STEPS:  # keep the source and the latest hops
            return Taint((self.steps[0], *self.steps[2:], step), self.cleared)
        return Taint((*self.steps, step), self.cleared)

    def clear(self, kinds) -> "Taint":
        return Taint(self.steps, self.cleared | frozenset(kinds))

    @property
    def unresolved(self) -> bool:
        return UNRESOLVED in self.cleared

    def unsure(self) -> "Taint":
        return self if self.unresolved else self.clear((UNRESOLVED,))


def join_taint(a: Optional[Taint], b: Optional[Taint]) -> Optional[Taint]:
    """Either may happen: a kind is cleared only if both sides cleared it."""
    if a is None:
        return b
    if b is None or a is b:
        return a
    if ALL in a.cleared:
        return b
    if ALL in b.cleared:
        return a
    return Taint(a.steps, (a.cleared & b.cleared) | ((a.cleared | b.cleared) & {UNRESOLVED}))


class Value:
    __slots__ = ("taint", "const", "items", "attrs", "qual", "origin", "ref", "flags", "source_of")

    def __init__(self, taint: Optional[Taint] = None, const: Any = UNKNOWN, qual: Optional[str] = None,
                 origin: Optional[str] = None, ref: Any = None):
        self.taint = taint
        self.const = const
        self.items: Any = None  # list for sequences, dict for mappings
        self.attrs: Dict[str, "Value"] = {}
        self.qual = qual        # dotted name this value *is* (module, function, class)
        self.origin = origin    # dotted name of the call or type that produced it
        self.ref = ref          # project function / class / bound method
        self.flags: FrozenSet[str] = frozenset()  # immutable, so copies can share it
        self.source_of: Optional["Value"] = None  # e.g. urlparse(x) remembers x

    @property
    def known(self) -> bool:
        return self.const is not UNKNOWN

    def deep_taint(self, depth: int = 0) -> Optional[Taint]:
        """Taint of the value itself or of anything it contains."""
        taint = self.taint
        if depth < MAX_DEPTH and self.items is not None:
            children = self.items.values() if isinstance(self.items, dict) else self.items
            for child in children:
                taint = join_taint(taint, child.deep_taint(depth + 1))
        return taint

    def copy(self, memo: Dict[int, "Value"]) -> "Value":
        found = memo.get(id(self))
        if found is not None:
            return found
        # Written without __init__: this is the hottest function of the engine.
        clone = Value.__new__(Value)
        memo[id(self)] = clone
        clone.taint, clone.const, clone.qual = self.taint, self.const, self.qual
        clone.origin, clone.ref, clone.flags, clone.source_of = self.origin, self.ref, self.flags, self.source_of
        items = self.items
        if items is None:
            clone.items = None
        elif type(items) is dict:
            clone.items = {k: v.copy(memo) for k, v in items.items()}
        else:
            clone.items = [v.copy(memo) for v in items]
        clone.attrs = {k: v.copy(memo) for k, v in self.attrs.items()} if self.attrs else {}
        return clone

    def collapse(self) -> None:
        """Forget which element is which, keeping the taint of all of them."""
        self.taint = self.deep_taint()
        self.items = None


Env = Dict[str, Value]


def join(a: Value, b: Value, depth: int = 0) -> Value:
    if a is b:
        return a
    out = Value(
        join_taint(a.taint, b.taint),
        a.const if a.known and b.known and type(a.const) is type(b.const) and a.const == b.const else UNKNOWN,
        a.qual if a.qual == b.qual else None,
        a.origin if a.origin == b.origin else (a.origin or b.origin),
        a.ref if a.ref is not None else b.ref,
    )
    out.flags = a.flags | b.flags
    out.source_of = a.source_of or b.source_of
    same_dict = isinstance(a.items, dict) and isinstance(b.items, dict)
    same_list = isinstance(a.items, list) and isinstance(b.items, list) and len(a.items) == len(b.items)
    if depth < MAX_DEPTH and same_dict:
        out.items = {}
        for key in {**a.items, **b.items}:
            left, right = a.items.get(key), b.items.get(key)
            out.items[key] = join(left, right, depth + 1) if left and right else (left or right)
    elif depth < MAX_DEPTH and same_list:
        out.items = [join(x, y, depth + 1) for x, y in zip(a.items, b.items)]
    elif a.items is not None or b.items is not None:
        out.taint = join_taint(a.deep_taint(), b.deep_taint())
    for key in {**a.attrs, **b.attrs}:
        left, right = a.attrs.get(key), b.attrs.get(key)
        if depth < MAX_DEPTH:
            out.attrs[key] = join(left, right, depth + 1) if left and right else (left or right)
    return out


def fork(env: Env) -> Env:
    memo: Dict[int, Value] = {}
    return {name: value.copy(memo) for name, value in env.items()}


def merge(envs: List[Env]) -> Env:
    out: Env = {}
    for env in envs:
        for name, value in env.items():
            out[name] = join(out[name], value) if name in out else value
    return out
