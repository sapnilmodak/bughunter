"""Deterministic prerequisite evaluation. Pure: the caller assembles a context (asset record + attributes, campaign scope verdict, environment, actor permissions, Phase 3 reasoning
preconditions, optional reachability knowledge). Every precondition returns a structured result:

  SATISFIED      the data in hand shows the prerequisite holds
  UNSATISFIED    the data shows it does NOT hold (blocks execution)
  UNKNOWN        not enough data. Never treated as satisfied and never turned into a "vulnerable" conclusion
  CONDITIONAL    holds only if something checked at run time holds (`runtime: true`) or a reviewed assumption applies
  NOT_EVALUATED  the evaluator was not given the context needed to even try

`can_proceed` is false when any precondition is UNSATISFIED, or UNKNOWN while declared `required_known`."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from siorf.campaigns.governance import in_testing_window


def _vtuple(v: Any) -> Optional[Tuple[int, ...]]:
    m = re.match(r"^\s*v?(\d+(?:\.\d+){0,3})", str(v or ""))
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _cmp(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(observed: str, rng: Dict[str, Any]) -> Optional[bool]:
    """None when the observed version cannot be parsed. Range keys: min (inclusive), max_exclusive, max (inclusive), exact."""
    o = _vtuple(observed)
    if o is None:
        return None
    if "exact" in rng:
        e = _vtuple(rng["exact"])
        return e is not None and _cmp(o, e) == 0
    if "min" in rng and (_vtuple(rng["min"]) is None or _cmp(o, _vtuple(rng["min"])) < 0):
        return False
    if "max_exclusive" in rng and (_vtuple(rng["max_exclusive"]) is None or _cmp(o, _vtuple(rng["max_exclusive"])) >= 0):
        return False
    if "max" in rng and (_vtuple(rng["max"]) is None or _cmp(o, _vtuple(rng["max"])) > 0):
        return False
    return True


def _res(pc: Dict[str, Any], outcome: str, why: str, **extra: Any) -> Dict[str, Any]:
    return {"type": pc["type"], "outcome": outcome, "explanation": why, "required_known": bool(pc.get("required_known")), **extra}


def _attrs(ctx: Dict[str, Any]) -> Dict[str, Any]:
    a = (ctx.get("asset") or {}).get("attributes")
    return a if isinstance(a, dict) else {}


def evaluate_one(pc: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    t = pc.get("type")
    asset = ctx.get("asset")
    at = _attrs(ctx)
    if t == "asset_type":
        if not asset:
            return _res(pc, "NOT_EVALUATED", "no asset was provided")
        ok = asset.get("asset_type") in pc.get("in", [])
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"asset type is '{asset.get('asset_type')}'; module supports {pc.get('in', [])}")
    if t == "operating_system":
        os_ = str(at.get("os") or at.get("operating_system") or "").lower()
        if not asset:
            return _res(pc, "NOT_EVALUATED", "no asset was provided")
        if not os_:
            return _res(pc, "UNKNOWN", "the asset record has no operating system attribute")
        ok = any(str(x).lower() in os_ for x in pc.get("in", []))
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"asset reports operating system '{os_}'; required one of {pc.get('in', [])}")
    if t == "software_version":
        if not asset:
            return _res(pc, "NOT_EVALUATED", "no asset was provided")
        name = pc.get("software")
        sw = at.get("software") if isinstance(at.get("software"), dict) else {}
        observed = sw.get(name) if name else at.get("version")
        if observed in (None, ""):
            return _res(pc, "UNKNOWN", f"no recorded version for {name or 'the asset'}: nothing can be concluded about exposure")
        r = in_range(str(observed), pc.get("range", {}))
        if r is None:
            return _res(pc, "UNKNOWN", f"recorded version '{observed}' could not be parsed")
        return _res(pc, "SATISFIED" if r else "UNSATISFIED", f"recorded {name or 'version'} {observed} is {'inside' if r else 'outside'} the affected range {pc.get('range')} (a version match is a prerequisite, not exploitation evidence)", observed=str(observed))
    if t == "service_availability":
        if not asset:
            return _res(pc, "NOT_EVALUATED", "no asset was provided")
        svcs = at.get("services")
        if not isinstance(svcs, list):
            return _res(pc, "CONDITIONAL" if pc.get("runtime") else "UNKNOWN", "no service inventory for this asset" + ("; the module checks reachability at run time" if pc.get("runtime") else ""))
        ports = {int(s.get("port")) for s in svcs if isinstance(s, dict) and str(s.get("port", "")).isdigit()}
        ok = int(pc.get("port", -1)) in ports
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"port {pc.get('port')} {'is' if ok else 'is not'} in the recorded service inventory")
    if t == "configuration":
        if not asset:
            return _res(pc, "NOT_EVALUATED", "no asset was provided")
        cfg = at.get("config") if isinstance(at.get("config"), dict) else {}
        key = pc.get("key")
        if key not in cfg:
            return _res(pc, "UNKNOWN", f"configuration key '{key}' is not recorded for this asset")
        val, op = cfg[key], pc.get("op", "eq")
        ok = (val == pc.get("value")) if op == "eq" else (val in pc.get("value", [])) if op == "in" else (val != pc.get("value")) if op == "ne" else True if op == "exists" else False
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"recorded {key}={val!r}; condition {op} {pc.get('value')!r}")
    if t == "identity_permission":
        perms = ctx.get("identity_permissions")
        if perms is None:
            return _res(pc, "UNKNOWN", "no identity permission data was supplied (Phase 2 identity intelligence not consulted)")
        ok = pc.get("permission") in perms
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"permission '{pc.get('permission')}' {'is' if ok else 'is not'} held by the identity")
    if t == "network_reachability":
        reach = ctx.get("reachability")
        if pc.get("runtime"):
            return _res(pc, "CONDITIONAL", "reachability is verified by the module when it runs, from the execution environment")
        if not isinstance(reach, dict) or ctx.get("target") not in reach:
            return _res(pc, "UNKNOWN", "no reachability observation exists for the target")
        return _res(pc, "SATISFIED" if reach[ctx["target"]] else "UNSATISFIED", f"recorded reachability of {ctx['target']}: {reach[ctx['target']]}")
    if t == "authorization":
        perm = pc.get("permission")
        perms = ctx.get("actor_permissions")
        if perms is None:
            return _res(pc, "NOT_EVALUATED", "actor permissions were not supplied")
        ok = ("system:admin" in perms) or perm in perms
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"actor {'holds' if ok else 'lacks'} '{perm}'")
    if t == "campaign_scope":
        sc = ctx.get("scope")
        if sc is None:
            return _res(pc, "NOT_EVALUATED", "no campaign scope verdict was supplied")
        return _res(pc, "SATISFIED" if sc.get("in_scope") else "UNSATISFIED", f"campaign scope: {sc.get('reason')}")
    if t == "execution_window":
        wins = ctx.get("testing_windows")
        if wins is None:
            return _res(pc, "NOT_EVALUATED", "no rules-of-engagement windows were supplied")
        if not wins:
            return _res(pc, "SATISFIED", "the approved rules of engagement define no testing window restriction")
        ok = in_testing_window(wins, ctx.get("now"))
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", "inside the approved testing window (UTC)" if ok else "outside the approved testing window (UTC)")
    if t == "environment":
        env = ctx.get("environment")
        if not env:
            return _res(pc, "NOT_EVALUATED", "no execution environment classification was supplied")
        ok = env in pc.get("in", [])
        return _res(pc, "SATISFIED" if ok else "UNSATISFIED", f"environment is '{env}'; allowed {pc.get('in', [])}")
    return _res(pc, "NOT_EVALUATED", f"unknown precondition type '{t}'")


def evaluate(preconditions: List[Dict[str, Any]], ctx: Dict[str, Any]) -> Dict[str, Any]:
    items = [evaluate_one(pc, ctx) for pc in preconditions or []]
    for ext in ctx.get("external_preconditions") or []:          # Phase 3 reasoning results, carried over verbatim with their own status
        st = str(ext.get("status", "")).upper()
        items.append({"type": f"reasoning:{ext.get('kind')}", "outcome": st if st in ("SATISFIED", "UNSATISFIED", "UNKNOWN", "CONDITIONAL") else "UNKNOWN", "explanation": str(ext.get("explanation") or ext.get("why") or "")[:300],
                      "required_known": False, "source": "phase3-reasoning"})
    outs = [i["outcome"] for i in items]
    overall = ("UNSATISFIED" if "UNSATISFIED" in outs else "UNKNOWN" if "UNKNOWN" in outs else "CONDITIONAL" if "CONDITIONAL" in outs else "NOT_EVALUATED" if "NOT_EVALUATED" in outs
               else "SATISFIED" if items else "SATISFIED")
    can = "UNSATISFIED" not in outs and not any(i["outcome"] == "UNKNOWN" and i.get("required_known") for i in items) and "NOT_EVALUATED" not in [i["outcome"] for i in items if i.get("required_known")]
    return {"overall": overall, "can_proceed": can, "items": items,
            "note": "UNKNOWN and CONDITIONAL are never converted into a conclusion that the target is vulnerable; the validation result records exactly what was observed"}
