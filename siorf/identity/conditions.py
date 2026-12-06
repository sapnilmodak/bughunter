"""AWS IAM condition-block evaluation against a caller-supplied request context.

Three-valued: True (the condition holds), False (it cannot hold, so the statement does not apply), None (cannot be decided: a key the block needs is
not in the context, or an operator/value is unsupported). `None` keeps the result CONDITIONAL: unknown context is never treated as satisfied.
Supported: String*, Arn*, Numeric*, Bool, IpAddress/NotIpAddress, Null, the ForAnyValue:/ForAllValues: set modifiers and the IfExists suffix,
`${aws:...}` policy variables taken from the context. Date operators and `aws:*` service-evaluated keys that are not in the context are unresolved.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from siorf.identity.model import as_list, match_glob

_VAR = re.compile(r"\$\{([^}]+)\}")


def _norm_ctx(ctx: Dict[str, Any]) -> Dict[str, Any]:
    return {str(k).lower(): v for k, v in (ctx or {}).items()}


def _subst(v: Any, ctx: Dict[str, Any]) -> Tuple[Any, bool]:
    if not isinstance(v, str) or "${" not in v:
        return v, True
    ok = True

    def rep(m):
        nonlocal ok
        val = ctx.get(m.group(1).lower())
        if val is None or isinstance(val, (list, dict)):
            ok = False
            return m.group(0)
        return str(val)
    return _VAR.sub(rep, v), ok


def _cmp_one(op: str, actual: Any, expected: Any) -> Optional[bool]:
    a, e = str(actual), str(expected)
    if op == "stringequals":
        return a == e
    if op == "stringequalsignorecase":
        return a.lower() == e.lower()
    if op == "stringlike":
        return match_glob(e, a)
    if op in ("arnequals", "arnlike"):
        return match_glob(e, a)
    if op in ("bool",):
        return a.lower() == e.lower()
    if op.startswith("numeric"):
        try:
            x, y = float(a), float(e)
        except ValueError:
            return None
        return {"numericequals": x == y, "numericlessthan": x < y, "numericlessthanequals": x <= y, "numericgreaterthan": x > y, "numericgreaterthanequals": x >= y}.get(op)
    if op == "ipaddress":
        try:
            return ipaddress.ip_address(a) in ipaddress.ip_network(e, strict=False)
        except ValueError:
            return None
    return None


NEGATED = {"stringnotequals": "stringequals", "stringnotequalsignorecase": "stringequalsignorecase", "stringnotlike": "stringlike", "arnnotequals": "arnequals", "arnnotlike": "arnlike",
           "numericnotequals": "numericequals", "notipaddress": "ipaddress"}


def _one_key(op_raw: str, key: str, expected: List[Any], ctx: Dict[str, Any]) -> Optional[bool]:
    op = op_raw
    mod = None
    if ":" in op:
        mod, op = op.split(":", 1)
        mod = mod.lower()
    op = op.lower()
    if_exists = op.endswith("ifexists")
    if if_exists:
        op = op[:-len("ifexists")]
    present = key.lower() in ctx
    if op == "null":
        if not present:
            return None                                   # the caller's context may simply be incomplete
        want_null = str(expected[0]).lower() == "true" if expected else True
        return (ctx[key.lower()] is None) == want_null
    if not present:
        return None
    actual = ctx[key.lower()]
    exp_vals: List[Any] = []
    for v in expected:
        s, ok = _subst(v, ctx)
        if not ok:
            return None
        exp_vals.append(s)
    negated = op in NEGATED
    base = NEGATED.get(op, op)
    if base not in ("stringequals", "stringequalsignorecase", "stringlike", "arnequals", "arnlike", "bool", "ipaddress") and not base.startswith("numeric"):
        return None                                       # date and exotic operators are not evaluated
    actuals = [x for x in as_list(actual)]

    def single(a: Any) -> Optional[bool]:
        results = [_cmp_one(base, a, e) for e in exp_vals]
        if any(r is None for r in results):
            return None
        hit = any(results)
        return (not hit) if negated else hit              # negated operators require NO value to match
    if mod == "forallvalues":
        rs = [single(a) for a in actuals]
        return None if any(r is None for r in rs) else all(rs)
    rs = [single(a) for a in actuals]
    if any(r is None for r in rs):
        return None
    return any(rs) if mod == "foranyvalue" else (all(rs) if len(rs) > 1 else (rs[0] if rs else False))


_CEL_TS = re.compile(r"^request\.time\s*(<=|>=|<|>)\s*timestamp\(\s*['\"]([^'\"]+)['\"]\s*\)$")
_CEL_STARTS = re.compile(r"^resource\.(name|type|service)\.startsWith\(\s*['\"]([^'\"]*)['\"]\s*\)$")
_CEL_EQ = re.compile(r"^resource\.(name|type|service)\s*(==|!=)\s*['\"]([^'\"]*)['\"]$")


def _ts(s: str):
    import datetime as dt
    try:
        d = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def eval_cel(expr: Optional[str], context: Optional[Dict[str, Any]]) -> Tuple[Optional[bool], List[str]]:
    """GCP IAM condition (CEL) subset: clauses joined by `&&`, each one of `request.time <|<=|>|>= timestamp('…')`, `resource.name|type|service.startsWith('…')`,
    `resource.name|type|service ==|!= '…'`. A clause that needs a context key that was not supplied, or that is any other CEL construct (||, functions, access.*, …),
    makes the whole result undecided (None => CONDITIONAL). False if any decidable clause is false."""
    if not expr or not expr.strip():
        return True, []
    ctx = _norm_ctx(context or {})
    verdict: Optional[bool] = True
    unresolved: List[str] = []
    if "||" in expr:
        return None, ["expression uses || (not evaluated)"]
    for clause in [c.strip() for c in expr.split("&&")]:
        m, r = _CEL_TS.match(clause), None
        if m:
            now, lim = ctx.get("request.time"), _ts(m.group(2))
            cur = _ts(now) if now else None
            if cur is None or lim is None:
                verdict = None; unresolved.append(clause); continue
            r = {"<": cur < lim, "<=": cur <= lim, ">": cur > lim, ">=": cur >= lim}[m.group(1)]
        elif _CEL_STARTS.match(clause):
            k, v = _CEL_STARTS.match(clause).groups()
            val = ctx.get(f"resource.{k}")
            r = None if val is None else str(val).startswith(v)
        elif _CEL_EQ.match(clause):
            k, op, v = _CEL_EQ.match(clause).groups()
            val = ctx.get(f"resource.{k}")
            r = None if val is None else ((str(val) == v) == (op == "=="))
        if r is False:
            return False, []
        if r is None:
            verdict = None
            unresolved.append(clause)
    return verdict, unresolved


def eval_condition(cond: Optional[Dict[str, Any]], context: Optional[Dict[str, Any]]) -> Tuple[Optional[bool], List[str]]:
    """Returns (verdict, unresolved "operator:key" labels). No condition => (True, [])."""
    if not cond:
        return True, []
    ctx = _norm_ctx(context or {})
    unresolved: List[str] = []
    verdict: Optional[bool] = True
    for op, body in cond.items():
        for key, expected in (body or {}).items():
            r = _one_key(op, key, as_list(expected), ctx)
            if r is False:
                return False, []
            if r is None:
                verdict = None
                unresolved.append(f"{op}:{key}")
    return verdict, unresolved
