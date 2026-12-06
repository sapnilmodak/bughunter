"""Attack-path reasoning engine (deterministic; no LLM anywhere in this module).

STATE GRAPH. A state is (kind, id): reach(asset) | exec(asset) | data_access(asset) | id(identity key) | goal(...). Transitions come only from
  * observed asset relationships (network connectivity),
  * APPROVED technique rules matched against actual findings (weakness class via CWE, or CVE with exploit intelligence),
  * workload -> identity relationships (RUNS_AS) whose credential-delivery precondition is never assumed,
  * the Phase 2 identity graph (membership, role assumption, impersonation, escalation primitives) with its own classes.
Every transition carries typed preconditions, each evaluated to SATISFIED | UNSATISFIED | CONDITIONAL | UNKNOWN | NOT_EVALUATED with an explanation and evidence.
UNKNOWN is neither true nor false: a path with unknown prerequisites is NEEDS_EVIDENCE, with conditional ones CONDITIONAL. An UNSATISFIED transition is not traversable.

A discovered path is a configuration/evidence chain, never a demonstration of compromise."""
from __future__ import annotations

import heapq
import itertools
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from siorf.identity.analysis import GraphView, edge_class
from siorf.reasoning import rules as R
from siorf.reasoning.graph import INACTIVE_FINDING, UnifiedGraph

ENGINE_VERSION = "reasoning-engine/1"
PRIORITY_VERSION = "path-priority/1"
CONFIDENCE_METHOD = "ordinal-evidence-feasibility/1"
SATISFIED, UNSATISFIED, CONDITIONAL, UNKNOWN, NOT_EVALUATED = "SATISFIED", "UNSATISFIED", "CONDITIONAL", "UNKNOWN", "NOT_EVALUATED"
STATE_CLASS_WEIGHT = {"OBSERVED": 1.0, "CONFIGURATION_VERIFIED": 1.0, "LOGICALLY_DERIVED": 1.5, "CONDITIONAL": 3.0, "HYPOTHETICAL": 4.0, "UNKNOWN": 6.0}
EVIDENCE_RANK = {"VERIFIED": 4, "PARTIALLY_VERIFIED": 3, "INFERRED": 2, "MISSING": 1, "EXPIRED": 1, "CONTRADICTED": 0, "REJECTED": 0}
FRESH_FINDING_DAYS, FRESH_IDENTITY_DAYS, FRESH_REL_DAYS = 90, 30, 90
DEFAULT_LIMITS = {"max_depth": 10, "max_nodes_visited": 200000, "max_paths": 50, "k_per_goal": 5, "timeout_s": 30.0}
HARD_LIMITS = {"max_depth": 16, "max_nodes_visited": 1000000, "max_paths": 500, "k_per_goal": 20, "timeout_s": 120.0}


class Cancelled(Exception):
    pass


@dataclass
class Precondition:
    kind: str
    status: str
    explanation: str
    subject: str = ""
    evidence: List[Dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"kind": self.kind, "status": self.status, "explanation": self.explanation, "subject": self.subject, "evidence": self.evidence}


@dataclass
class Transition:
    src: Tuple[str, str]
    dst: Tuple[str, str]
    kind: str                    # network | vuln | pivot | identity | goal
    rule_id: str
    techniques: List[str]
    state_class: str
    preconditions: List[Precondition]
    label: str
    refs: Dict[str, Any] = field(default_factory=dict)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)

    @property
    def weight(self) -> float:
        return STATE_CLASS_WEIGHT.get(self.state_class, 6.0) + (0.5 if self.kind == "vuln" else 0.0)


def classify(base: str, pres: List[Precondition]) -> str:
    st = {p.status for p in pres}
    if UNSATISFIED in st:
        return "INVALIDATED"
    if UNKNOWN in st:
        return "UNKNOWN"
    if CONDITIONAL in st:
        return "CONDITIONAL"
    return base


# ------------------------------------------------------------------------------------------------ precondition evaluators (deterministic)
def pre_finding_active(f: Dict[str, Any]) -> Precondition:
    if f["lifecycle_status"] in INACTIVE_FINDING:
        return Precondition("finding_active", UNSATISFIED, f"the finding is {f['lifecycle_status'].replace('_', ' ')}", f["finding_id"])
    return Precondition("finding_active", SATISFIED, f"the finding is {f['lifecycle_status']}", f["finding_id"])


def pre_finding_verified(f: Dict[str, Any]) -> Precondition:
    v = f["verification_status"]
    if v == "confirmed":
        return Precondition("finding_verified", SATISFIED, "the finding was confirmed (exploit/PoC verification)", f["finding_id"])
    if v == "failed_verification":
        return Precondition("finding_verified", UNSATISFIED, "verification of the finding failed", f["finding_id"])
    return Precondition("finding_verified", CONDITIONAL, "the finding is reported but not confirmed; it may be a false positive", f["finding_id"])


def pre_exploit_applicability(f: Dict[str, Any], hits: List[str]) -> Precondition:
    if f["verification_status"] == "confirmed":
        return Precondition("exploit_applicability", SATISFIED, "the finding was confirmed against this target", f["finding_id"])
    return Precondition("exploit_applicability", CONDITIONAL, f"exploit intelligence exists for {hits} but applicability to the deployed version/configuration is not verified", f["finding_id"])


def pre_workload_credentials(g: UnifiedGraph, asset: Dict[str, Any], ident_key: str) -> Precondition:
    n = g.identity.nodes.get(ident_key)
    prov = n.provider if n else "unknown"
    if prov == "kubernetes" and n.attrs.get("automount") is False:
        return Precondition("workload_credentials_accessible", UNSATISFIED, "the service account does not auto-mount its token (automountServiceAccountToken=false)", ident_key)
    why = {"kubernetes": "a mounted service-account token is typically readable by the process, but this depends on pod configuration (automount, projected token, admission policy) that is not fully collected",
           "aws": "instance-profile/role credentials are reachable through the instance metadata service only if it is reachable and not restricted (IMDS configuration is not collected)"}.get(prov, "whether the workload can obtain this identity's credentials is not collected")
    return Precondition("workload_credentials_accessible", CONDITIONAL, why, ident_key)


def pre_edge_authorised(cls: str, mechanism: str, conditions: List[str]) -> Precondition:
    if cls in ("configured", "derived"):
        return Precondition("identity_edge_authorised", SATISFIED, f"stated by (or deterministically derived from) collected configuration: {mechanism}")
    if cls == "conditional":
        return Precondition("identity_edge_authorised", CONDITIONAL, f"depends on unevaluated conditions {conditions}: {mechanism}")
    return Precondition("identity_edge_authorised", CONDITIONAL, f"enabled by a permission that lets the actor create access; the actor must perform it: {mechanism}")


# ------------------------------------------------------------------------------------------------ transitions
@dataclass
class StateGraph:
    adj: Dict[Tuple[str, str], List[Transition]] = field(default_factory=dict)
    names: Dict[Tuple[str, str], str] = field(default_factory=dict)
    goals: Dict[Tuple[str, str], Dict[str, Any]] = field(default_factory=dict)
    entries: List[Tuple[str, str]] = field(default_factory=list)
    entry_info: Dict[Tuple[str, str], Dict[str, Any]] = field(default_factory=dict)
    skipped: List[Dict[str, Any]] = field(default_factory=list)       # transitions that exist but are not traversable (UNSATISFIED), kept for explanation
    notes: List[str] = field(default_factory=list)

    def add(self, t: Transition) -> None:
        if t.state_class == "INVALIDATED":
            self.skipped.append({"from": t.src, "to": t.dst, "rule": t.rule_id, "label": t.label, "why": [p.explanation for p in t.preconditions if p.status == UNSATISFIED]})
            return
        self.adj.setdefault(t.src, []).append(t)


def _asset_name(g: UnifiedGraph, aid: str) -> str:
    a = g.assets.get(aid)
    return a["display_name"] if a else aid[:8]


def build_state_graph(g: UnifiedGraph, rules: List[R.Rule], entry: Dict[str, Any], goals: List[Dict[str, Any]], id_view: Optional[GraphView] = None) -> StateGraph:
    classes = R.load_pack()["weakness_classes"]
    intel = set(g.intel.get("cves", []))
    sg = StateGraph()
    by_id = {r.rule_id: r for r in rules}
    net_rule = by_id.get("r-network-reach")
    pivot_rule = by_id.get("r-workload-identity-pivot")
    chain_rule = by_id.get("r-identity-chain")
    asset_state = lambda k, aid: (k, aid)
    for aid, a in g.assets.items():
        sg.names[("reach", aid)] = f"{a['display_name']} (reachable)"
        sg.names[("exec", aid)] = f"code execution on {a['display_name']}"
        sg.names[("data_access", aid)] = f"data access on {a['display_name']}"
    # ---- network reach (observed connectivity only)
    if net_rule:
        allowed = set(net_rule.applies.get("relationships", []))
        for r in g.rels:
            if r["rel_type"] not in allowed or r["source_id"] not in g.assets or r["target_id"] not in g.assets:
                continue
            direct = [(r["source_id"], r["target_id"])] + ([(r["target_id"], r["source_id"])] if r["rel_type"] == "COMMUNICATES_WITH" else [])
            observed = r["status"] in ("observed", "verified")
            pre = Precondition("connectivity_observed", SATISFIED if observed else CONDITIONAL, f"relationship {r['rel_type']} is {r['status']} in the canonical graph" + ("" if observed else " (inferred, not observed)"), r["rel_id"],
                               [{"type": "relationship", "rel_id": r["rel_id"], "status": r["status"], "last_observed": r["last_observed"]}])
            for s, d in direct:
                note = ["DEPLOYED_ON/HOSTS are treated as: reaching the application/service means reaching the host that serves it; this is network presence, not access"] if r["rel_type"] in ("DEPLOYED_ON", "HOSTS") else ["reach means traffic could be attempted, not that access exists"]
                sg.add(Transition(("reach", s), ("reach", d), "network", net_rule.rule_id, net_rule.technique_ids, classify("OBSERVED" if observed else "LOGICALLY_DERIVED", [pre]), [pre],
                                  f"{_asset_name(g, s)} -[{r['rel_type']}]-> {_asset_name(g, d)}", {"rel_id": r["rel_id"]}, pre.evidence, note, net_rule.mitigation))
    # ---- vulnerability techniques (finding + approved rule)
    for f in g.findings.values():
        a = g.assets.get(f["asset_id"])
        if a is None:
            continue
        for rule in rules:
            ok, why = R.rule_matches_finding(rule, f, f["cwes"], f["cves"], intel, classes)
            if not ok:
                continue
            ev = [{"type": "finding", "finding_id": f["finding_id"], "title": f["title"], "evidence_ids": [e["evidence_id"] for e in f["evidence"]]}]
            pres = [pre_finding_active(f), pre_finding_verified(f), Precondition("asset_reachable", SATISFIED, "reachability of the asset is established by the preceding steps of the path", f["asset_id"])]
            if "exploit_applicability" in rule.prerequisites:
                pres.append(pre_exploit_applicability(f, sorted(set(f["cves"]) & intel)))
            if "metadata_service_reachable" in rule.prerequisites:
                pres.append(Precondition("metadata_service_reachable", UNKNOWN, "whether the cloud metadata service is reachable and unprotected from this workload is not collected", f["asset_id"]))
            base = "OBSERVED" if f["verification_status"] == "confirmed" else "HYPOTHETICAL"
            sc = classify(base, pres)
            if rule.to_state == "identity_context":
                for r in g.rels:
                    if r["rel_type"] == "RUNS_AS" and r["source_id"] == f["asset_id"]:
                        tgt = g.assets.get(r["target_id"])
                        key = tgt["canonical_key"] if tgt else None
                        if key in g.identity.nodes:
                            p2 = pres + [pre_workload_credentials(g, a, key)]
                            sg.add(Transition(("reach", f["asset_id"]), ("id", key), "vuln", rule.rule_id, rule.technique_ids, classify(base, p2), p2, f"{rule.name}: {f['title'][:60]} on {a['display_name']} -> identity {g.identity.nodes[key].name}",
                                              {"finding_id": f["finding_id"], "rel_id": r["rel_id"], "match": why}, ev, [f"rule match: {why}"], rule.mitigation))
                continue
            dst = (rule.to_state, f["asset_id"])
            sg.add(Transition(("reach", f["asset_id"]), dst, "vuln", rule.rule_id, rule.technique_ids, sc, pres, f"{rule.name}: {f['title'][:70]}", {"finding_id": f["finding_id"], "match": why}, ev, [f"rule match: {why}"], rule.mitigation))
            if rule.to_state == "exec":                          # code execution implies presence on the asset itself
                pass
    # ---- workload -> identity pivot (never automatic)
    if pivot_rule:
        for r in g.rels:
            if r["rel_type"] != "RUNS_AS" or r["source_id"] not in g.assets:
                continue
            tgt = g.assets.get(r["target_id"])
            key = tgt["canonical_key"] if tgt else None
            if key not in g.identity.nodes:
                continue
            pre = pre_workload_credentials(g, g.assets[r["source_id"]], key)
            sg.add(Transition(("exec", r["source_id"]), ("id", key), "pivot", pivot_rule.rule_id, pivot_rule.technique_ids, classify("LOGICALLY_DERIVED", [pre]), [pre],
                              f"{_asset_name(g, r['source_id'])} runs as {g.identity.nodes[key].name}", {"rel_id": r["rel_id"]}, [{"type": "relationship", "rel_id": r["rel_id"], "status": r["status"], "last_observed": r["last_observed"]}],
                              ["compromising the workload does NOT automatically grant the identity's permissions: the credential-delivery precondition must hold"], pivot_rule.mitigation))
    # ---- identity transitions (Phase 2 engine)
    view = id_view or GraphView(g.identity)
    for u, lst in view.adj.items():
        sg.names[("id", u)] = g.identity.nodes[u].name if u in g.identity.nodes else u
        for adj in lst:
            e = adj.edge
            mech = e.detail.get("mechanism") or e.method
            pre = pre_edge_authorised(adj.cls, mech, e.conditions)
            base = {"configured": "CONFIGURATION_VERIFIED", "derived": "LOGICALLY_DERIVED", "conditional": "CONDITIONAL", "inferred": "HYPOTHETICAL", "theoretical": "HYPOTHETICAL"}[adj.cls]
            sg.names[("id", e.dst)] = g.identity.nodes[e.dst].name if e.dst in g.identity.nodes else e.dst
            sg.add(Transition(("id", e.src), ("id", e.dst), "identity", chain_rule.rule_id if chain_rule else "r-identity-chain", chain_rule.technique_ids if chain_rule else [], classify(base, [pre]), [pre],
                              f"{sg.names[('id', e.src)]} -[{e.type}]-> {sg.names[('id', e.dst)]}", {"edge_type": e.type, "mechanism": mech}, [e.evidence.as_dict()] if e.evidence else [], [], chain_rule.mitigation if chain_rule else []))
    for e in view.self_escalations:
        goal = ("goal", f"priv:self-escalation:{e.src}")
        pre = pre_edge_authorised("inferred", e.detail.get("mechanism", ""), e.conditions)
        sg.goals[goal] = {"kind": "privileged_identity", "severity": "critical", "label": f"{g.identity.nodes[e.src].name} can grant itself administrative permissions", "capability": "self-escalation", "identity": e.src}
        sg.add(Transition(("id", e.src), goal, "goal", "r-identity-chain", [], classify("HYPOTHETICAL", [pre]), [pre], f"{g.identity.nodes[e.src].name} modifies its own permissions", {"edge_type": e.type}, [e.evidence.as_dict()] if e.evidence else [], [], []))
    # ---- goals
    want = {x.get("type") for x in goals}
    for key, caps in view.caps.items():
        for c in caps:
            if "privileged_identity" in want or any(x.get("type") == "capability" and x.get("name") == c["capability"] for x in goals):
                if any(x.get("type") == "capability" for x in goals) and not any(x.get("name") == c["capability"] for x in goals if x.get("type") == "capability") and "privileged_identity" not in want:
                    continue
                goal = ("goal", f"priv:{c['capability']}:{key}")
                sg.goals[goal] = {"kind": "privileged_identity", "severity": c["severity"], "label": f"{g.identity.nodes[key].name} holds {c['capability']}", "capability": c["capability"], "identity": key, "detail": c.get("detail")}
                sg.add(Transition(("id", key), goal, "goal", "goal", [], "CONFIGURATION_VERIFIED", [], f"holds {c['capability']}", {"capability": c["capability"]}, [], [], []))
    for aid, a in g.assets.items():
        crit = a.get("criticality")
        explicit = [x for x in goals if x.get("type") == "asset" and x.get("id") == aid]
        if ("critical_asset" in want and crit in ("critical", "high")) or explicit:
            sev = "critical" if crit == "critical" else ("high" if crit == "high" else "medium")
            comp, expo = ("goal", f"asset-compromise:{aid}"), ("goal", f"asset-exposure:{aid}")
            sg.goals[comp] = {"kind": "critical_asset", "severity": sev, "label": f"compromise-level access to {a['display_name']} ({crit or 'selected'} asset)", "asset_id": aid, "level": "compromise"}
            sg.goals[expo] = {"kind": "critical_asset", "severity": "low" if sev != "critical" else "medium", "label": f"network exposure of {a['display_name']} ({crit or 'selected'} asset)", "asset_id": aid, "level": "exposure"}
            for st in ("exec", "data_access"):
                sg.add(Transition((st, aid), comp, "goal", "goal", [], "CONFIGURATION_VERIFIED", [], f"{st.replace('_', ' ')} on the asset", {"asset_id": aid}, [], [], []))
            sg.add(Transition(("reach", aid), expo, "goal", "goal", [], "CONFIGURATION_VERIFIED", [], "network reach of the asset", {"asset_id": aid}, [], [], []))
    # ---- entries
    etype = entry.get("type", "external")
    if etype == "external":
        for aid, a in g.assets.items():
            if (a.get("attributes") or {}).get("root_target"):
                sg.entries.append(("reach", aid))
                sg.entry_info[("reach", aid)] = {"kind": "external_discovery", "label": f"{a['display_name']} (discovered from outside by attack-surface recon)", "applicability": "externally observed"}
        if not sg.entries:
            sg.notes.append("no externally discovered (ASM) assets exist, so there is no automatic entry point; choose an asset or identity as the starting point")
    elif etype == "asset":
        if entry.get("id") in g.assets:
            sg.entries.append(("reach", entry["id"]))
            sg.entry_info[("reach", entry["id"])] = {"kind": "analyst_selected_asset", "label": f"{_asset_name(g, entry['id'])} (analyst-selected starting point)", "applicability": "assumed foothold, not observed"}
    elif etype == "identity":
        if entry.get("key") in g.identity.nodes:
            st = ("id", entry["key"])
            sg.entries.append(st)
            sg.names.setdefault(st, g.identity.nodes[entry["key"]].name)
            sg.entry_info[st] = {"kind": "assumed_identity_compromise", "label": f"{g.identity.nodes[entry['key']].name} (assumed compromised identity)", "applicability": "assumed foothold, not observed"}
    return sg


# ------------------------------------------------------------------------------------------------ search (bounded Dijkstra + Yen K-shortest)
@dataclass
class Budget:
    max_depth: int
    max_nodes: int
    deadline: float
    cancel: Optional[Callable[[], bool]] = None
    visited: int = 0
    exhausted: List[str] = field(default_factory=list)

    def tick(self) -> None:
        self.visited += 1
        if self.cancel and self.visited % 256 == 0 and self.cancel():
            raise Cancelled()
        if self.visited > self.max_nodes:
            if "max_nodes_visited" not in self.exhausted:
                self.exhausted.append("max_nodes_visited")
            raise TimeoutError("node budget")
        if self.visited % 256 == 0 and time.monotonic() > self.deadline:
            if "timeout" not in self.exhausted:
                self.exhausted.append("timeout")
            raise TimeoutError("time budget")


def _dijkstra(sg: StateGraph, sources: List[Tuple[str, str]], target: Tuple[str, str], budget: Budget, banned_edges: Set[Tuple[int, int]] = frozenset(), banned_nodes: Set[Tuple[str, str]] = frozenset(),
              start_path: Optional[List[Transition]] = None) -> Optional[List[Transition]]:
    """Cheapest transition list from any source to target. Ties are broken by state names so results are deterministic."""
    cnt = itertools.count()
    dist: Dict[Tuple[str, str], float] = {}
    best: Dict[Tuple[str, str], Tuple[Optional[Tuple[str, str]], Optional[Transition]]] = {}
    depth: Dict[Tuple[str, str], int] = {}
    pq: List[Tuple[float, str, int, Tuple[str, str]]] = []
    for s in sources:
        if s in banned_nodes:
            continue
        dist[s], best[s], depth[s] = 0.0, (None, None), 0
        heapq.heappush(pq, (0.0, f"{s[0]}:{s[1]}", next(cnt), s))
    while pq:
        d, _, _, u = heapq.heappop(pq)
        if d > dist.get(u, 1e18):
            continue
        budget.tick()
        if u == target:
            path, cur = [], u
            while best[cur][1] is not None:
                path.append(best[cur][1])
                cur = best[cur][0]
            return list(reversed(path))
        if depth[u] >= budget.max_depth:
            continue
        for t in sg.adj.get(u, []):
            if id(t) in banned_edges or t.dst in banned_nodes:
                continue
            nd = d + t.weight
            if nd < dist.get(t.dst, 1e18) - 1e-12:
                dist[t.dst], best[t.dst], depth[t.dst] = nd, (u, t), depth[u] + 1
                heapq.heappush(pq, (nd, f"{t.dst[0]}:{t.dst[1]}", next(cnt), t.dst))
    return None


def _cost(p: List[Transition]) -> float:
    return sum(t.weight for t in p)


def k_shortest(sg: StateGraph, sources: List[Tuple[str, str]], target: Tuple[str, str], k: int, budget: Budget) -> List[List[Transition]]:
    """Yen's algorithm over the transition graph (simple paths only: a state is never visited twice, so cycles cannot loop)."""
    first = _dijkstra(sg, sources, target, budget)
    if first is None:
        return []
    A: List[List[Transition]] = [first]
    B: List[Tuple[float, str, List[Transition]]] = []
    seen = {tuple(id(t) for t in first)}
    while len(A) < k:
        last = A[-1]
        for i in range(len(last)):
            root = last[:i]
            spur_node = last[i].src
            banned_e: Set[int] = set()
            for p in A:
                if len(p) > i and all(p[j] is root[j] for j in range(i)):
                    banned_e.add(id(p[i]))
            banned_n = {t.src for t in root}
            spur = _dijkstra(sg, [spur_node], target, budget, banned_e, banned_n)
            if spur is None:
                continue
            cand = root + spur
            sig = tuple(id(t) for t in cand)
            if sig in seen or len(cand) > budget.max_depth:
                continue
            seen.add(sig)
            heapq.heappush(B, (_cost(cand), "|".join(f"{t.src}>{t.dst}" for t in cand), cand))
        if not B:
            break
        A.append(heapq.heappop(B)[2])
    return A


# ------------------------------------------------------------------------------------------------ evidence verification
def verify_step(t: Transition, g: UnifiedGraph, now: float) -> Dict[str, Any]:
    """Evidence state of one step, computed against the CURRENT graph content (so a later re-verification can find stale/contradicted steps)."""
    refs, details = [], []
    state = "VERIFIED"

    def worse(a: str, b: str) -> str:
        return a if EVIDENCE_RANK[a] <= EVIDENCE_RANK[b] else b
    fid = t.refs.get("finding_id")
    if fid:
        f = g.findings.get(fid)
        if f is None:
            state = worse(state, "MISSING"); details.append("the finding no longer exists in the graph")
        else:
            refs.append({"type": "finding", "id": fid})
            if f["lifecycle_status"] in INACTIVE_FINDING:
                state = worse(state, "CONTRADICTED"); details.append(f"the finding is now {f['lifecycle_status']}")
            elif f["verification_status"] == "failed_verification":
                state = worse(state, "REJECTED"); details.append("verification of the finding failed")
            else:
                if not f["evidence"]:
                    state = worse(state, "MISSING"); details.append("the finding has no stored evidence")
                if any(e["integrity"] == "failed" for e in f["evidence"]):
                    state = worse(state, "REJECTED"); details.append("stored evidence failed its integrity check")
                if f["evidence"] and all(now - e["collected_at"] > FRESH_FINDING_DAYS * 86400 for e in f["evidence"]):
                    state = worse(state, "EXPIRED"); details.append(f"evidence is older than {FRESH_FINDING_DAYS} days")
                if f["verification_status"] != "confirmed":
                    state = worse(state, "INFERRED"); details.append("the finding is reported but not confirmed")
    rid = t.refs.get("rel_id")
    if rid:
        rel = next((r for r in g.rels if r["rel_id"] == rid), None)
        if rel is None:
            state = worse(state, "MISSING"); details.append("the relationship no longer exists in the graph")
        else:
            refs.append({"type": "relationship", "id": rid})
            if now - rel["last_observed"] > FRESH_REL_DAYS * 86400:
                state = worse(state, "EXPIRED"); details.append(f"relationship last observed more than {FRESH_REL_DAYS} days ago")
            if rel["status"] not in ("observed", "verified"):
                state = worse(state, "INFERRED"); details.append(f"relationship status is {rel['status']}")
    if t.kind == "identity":
        ev = [e for e in t.evidence if isinstance(e, dict) and e.get("collected_at")]
        if not ev:
            state = worse(state, "PARTIALLY_VERIFIED"); details.append("no direct source evidence: derived from other collected facts")
        else:
            refs += [{"type": "identity_evidence", "source": e["source"], "locator": e["locator"], "collected_at": e["collected_at"]} for e in ev[:3]]
            if all(now - e["collected_at"] > FRESH_IDENTITY_DAYS * 86400 for e in ev):
                state = worse(state, "EXPIRED"); details.append(f"identity data collected more than {FRESH_IDENTITY_DAYS} days ago")
        if t.state_class in ("HYPOTHETICAL", "CONDITIONAL"):
            state = worse(state, "INFERRED"); details.append("the step is enabled by a permission/condition, not by a stated relationship")
    if t.kind in ("pivot", "vuln") and any(p.status in (CONDITIONAL, UNKNOWN) for p in t.preconditions):
        state = worse(state, "INFERRED"); details.append("a prerequisite of this step is not established by evidence")
    if t.kind == "goal":
        state = "VERIFIED"
    if not refs and t.kind != "goal":
        state = worse(state, "MISSING"); details.append("no evidence reference")
    return {"state": state, "details": details, "refs": refs}


# ------------------------------------------------------------------------------------------------ path assembly, assessment and prioritisation
def _impact(goal: Dict[str, Any], g: UnifiedGraph) -> Dict[str, Any]:
    if goal["kind"] == "privileged_identity":
        cap = goal.get("capability", "")
        txt = {"aws.admin": "administrative control of the AWS account", "k8s.cluster_admin": "administrative control of the Kubernetes cluster", "ad.privileged_group": "membership in a privileged directory group",
               "linux.root": "root on the host", "self-escalation": "the ability to grant itself administrative permissions"}.get(cap, f"holding {cap}")
        return {"objective": goal["label"], "potential": [f"potential {txt}", "potential confidentiality, integrity and availability impact within that scope"], "severity": goal["severity"],
                "note": "potential impact if every step held; nothing in this analysis shows that data was accessed or services disrupted"}
    a = g.assets.get(goal.get("asset_id", ""), {})
    lvl = goal.get("level")
    return {"objective": goal["label"], "business_asset": {"name": a.get("display_name"), "type": a.get("asset_type"), "criticality": a.get("criticality")}, "severity": goal["severity"],
            "potential": ["potential exposure of the asset to network attack"] if lvl == "exposure" else ["potential compromise-level access to the asset and what it serves"],
            "note": "potential impact only; sensitive-data classification and business-service dependencies are not collected, so they are not assumed"}


def assess_path(steps: List[Transition], goal: Dict[str, Any], entry_info: Dict[str, Any], g: UnifiedGraph, now: float, intel: Set[str]) -> Dict[str, Any]:
    ver = [verify_step(t, g, now) for t in steps]
    pres = [p for t in steps for p in t.preconditions]
    cnt = {k: sum(1 for p in pres if p.status == k) for k in (SATISFIED, UNSATISFIED, CONDITIONAL, UNKNOWN, NOT_EVALUATED)}
    worst_ev = min((EVIDENCE_RANK[v["state"]] for v in ver), default=4)
    ev_conf = {4: "high", 3: "medium", 2: "low", 1: "very_low", 0: "none"}[worst_ev]
    if cnt[UNKNOWN]:
        feas, status = "undetermined", "NEEDS_EVIDENCE"
    elif cnt[CONDITIONAL] or any(t.state_class in ("HYPOTHETICAL", "CONDITIONAL") for t in steps):
        feas, status = "conditional", "CONDITIONAL"
    else:
        feas, status = "established", "VALIDATED" if worst_ev >= 3 else "NEEDS_EVIDENCE"
    if worst_ev <= 1 and status == "VALIDATED":
        status = "NEEDS_EVIDENCE"
    if worst_ev == 0:
        status = "INVALIDATED"
    cves = sorted({c for t in steps for c in (g.findings.get(t.refs.get("finding_id", ""), {}).get("cves") or []) if c in intel})
    return {"steps_evidence": ver, "precondition_counts": cnt, "path_status": status,
            "assessment": {"method": CONFIDENCE_METHOD, "evidence_confidence": ev_conf, "logical_feasibility": feas, "environmental_applicability": entry_info.get("applicability", "unknown"),
                           "potential_impact": goal["severity"], "uncertainty": {"unknown_prerequisites": cnt[UNKNOWN], "conditional_prerequisites": cnt[CONDITIONAL], "steps_with_weak_evidence": sum(1 for v in ver if EVIDENCE_RANK[v["state"]] <= 2),
                                                                                  "assumptions": sorted({a for t in steps for a in t.assumptions})}},
            "exploit_intel_cves": cves}


def priority(path: Dict[str, Any], goal: Dict[str, Any], entry_info: Dict[str, Any], shared: Dict[str, int]) -> Dict[str, Any]:
    """Explainable additive prioritisation (path-priority/1). Kept separate from confidence on purpose: a high-impact path with weak evidence is still high priority to VALIDATE."""
    f: List[Dict[str, Any]] = []
    pts = 0

    def add(name: str, p: int, why: str) -> None:
        nonlocal pts
        pts += p
        f.append({"factor": name, "points": p, "why": why})
    add("impact", {"critical": 40, "high": 30, "medium": 18, "low": 8}.get(goal["severity"], 5), f"objective severity is {goal['severity']}")
    add("exposure", 15 if entry_info.get("kind") == "external_discovery" else 5 if entry_info.get("kind") else 0, "the entry point was discovered from outside" if entry_info.get("kind") == "external_discovery" else "the entry point is an assumed foothold")
    add("exploit_intelligence", 10 if path["exploit_intel_cves"] else 0, f"CVE(s) with exploit intelligence on the path: {path['exploit_intel_cves']}" if path["exploit_intel_cves"] else "no exploit intelligence on the path (absence of intel data is not absence of exploits)")
    n = len(path["steps"])
    add("path_complexity", max(0, 12 - 2 * (n - 1)), f"{n} step(s); fewer steps means fewer things must go right")
    add("evidence", {"high": 10, "medium": 6, "low": 2}.get(path["assessment"]["evidence_confidence"], 0), f"evidence confidence is {path['assessment']['evidence_confidence']}")
    cond = path["precondition_counts"][CONDITIONAL] + path["precondition_counts"][UNKNOWN]
    add("open_prerequisites", -min(15, 3 * cond), f"{cond} conditional/unknown prerequisite(s) reduce plausibility") if cond else None
    enables = max([shared.get(k, 1) for k in path["shared_keys"]] or [1])
    add("shared_enabler", min(15, 3 * (enables - 1)), f"a step on this path also enables {enables - 1} other path(s)") if enables > 1 else None
    level = "critical" if pts >= 70 else "high" if pts >= 50 else "medium" if pts >= 30 else "low"
    return {"version": PRIORITY_VERSION, "score": pts, "level": level, "factors": f,
            "missing_information": ["compensating controls (none are collected)", "sensitive-data classification and business-service dependencies", "network ACL/firewall rules beyond observed connectivity"]}


def discover(g: UnifiedGraph, rules: List[R.Rule], entry: Dict[str, Any], goals: Optional[List[Dict[str, Any]]] = None, limits: Optional[Dict[str, Any]] = None,
             cancel: Optional[Callable[[], bool]] = None, id_view: Optional[GraphView] = None, now: Optional[float] = None) -> Dict[str, Any]:
    lim = {**DEFAULT_LIMITS, **{k: v for k, v in (limits or {}).items() if k in DEFAULT_LIMITS and v is not None}}
    for k in lim:
        lim[k] = min(lim[k], HARD_LIMITS[k])
    goals = goals or [{"type": "privileged_identity"}, {"type": "critical_asset"}]
    now = now or time.time()
    t0 = time.monotonic()
    sg = build_state_graph(g, rules, entry, goals, id_view)
    budget = Budget(lim["max_depth"], lim["max_nodes_visited"], t0 + lim["timeout_s"], cancel)
    raw: List[Tuple[Dict[str, Any], List[Transition], Tuple[str, str]]] = []
    entries = sorted(set(sg.entries))
    try:
        for goal_state in sorted(sg.goals):
            if len(raw) >= lim["max_paths"] * 4:
                break
            goal = sg.goals[goal_state]
            srcs = [e for e in entries if not (e[0] == "id" and goal.get("identity") == e[1] and goal["kind"] == "privileged_identity")]
            for p in k_shortest(sg, srcs, goal_state, lim["k_per_goal"], budget):
                raw.append((goal, p, goal_state))
    except TimeoutError:
        pass
    truncated = list(budget.exhausted)
    intel = set(g.intel.get("cves", []))
    # how many discovered paths share each step (a finding / relationship that enables several paths is a stronger remediation target)
    shared: Dict[str, int] = {}
    for _, p, _ in raw:
        for key in {_step_key(t) for t in p if t.kind != "goal"}:
            shared[key] = shared.get(key, 0) + 1
    paths: List[Dict[str, Any]] = []
    for goal, p, gs in raw:
        steps = [t for t in p]
        entry_state = steps[0].src if steps else None
        info = sg.entry_info.get(entry_state, {"kind": None, "label": str(entry_state), "applicability": "unknown"})
        a = assess_path(steps, goal, info, g, now, intel)
        rec = {"entry": {"state": list(entry_state) if entry_state else None, **info}, "goal": {"state": list(gs), **goal}, "steps": [_step_out(i, t, sg, a["steps_evidence"][i]) for i, t in enumerate(steps)],
               "precondition_counts": a["precondition_counts"], "assessment": a["assessment"], "path_status": a["path_status"], "exploit_intel_cves": a["exploit_intel_cves"], "shared_keys": [_step_key(t) for t in steps if t.kind != "goal"],
               "impact": _impact(goal, g), "hops": len([t for t in steps if t.kind != "goal"])}
        rec["priority"] = priority(rec, goal, info, shared)
        rec["path_key"] = _path_key(steps)
        paths.append(rec)
    uniq = {p["path_key"]: p for p in paths}
    ordered = sorted(uniq.values(), key=lambda p: (-p["priority"]["score"], p["hops"], p["path_key"]))
    if len(ordered) > lim["max_paths"]:
        truncated.append("max_paths")
        ordered = ordered[:lim["max_paths"]]
    return {"paths": ordered, "limits": lim, "truncated": truncated, "nodes_visited": budget.visited, "elapsed_s": round(time.monotonic() - t0, 3), "entries": len(entries), "goals": len(sg.goals),
            "not_traversable": sg.skipped[:50], "notes": sg.notes, "engine_version": ENGINE_VERSION, "intel_sources": g.intel.get("sources", {}), "graph_truncated": g.truncated}


def _step_key(t: Transition) -> str:
    return f"{t.kind}:{t.refs.get('finding_id') or t.refs.get('rel_id') or t.refs.get('edge_type', '')}:{t.src[1]}>{t.dst[1]}"


def _path_key(steps: List[Transition]) -> str:
    import hashlib
    return hashlib.sha256("|".join(f"{t.rule_id}:{t.src}>{t.dst}" for t in steps).encode()).hexdigest()[:24]


def _step_out(i: int, t: Transition, sg: StateGraph, ev: Dict[str, Any]) -> Dict[str, Any]:
    return {"index": i, "kind": t.kind, "rule_id": t.rule_id, "techniques": t.techniques, "label": t.label, "from": {"state": list(t.src), "name": sg.names.get(t.src, t.src[1])}, "to": {"state": list(t.dst), "name": sg.names.get(t.dst, t.dst[1])},
            "state_class": t.state_class, "preconditions": [p.as_dict() for p in t.preconditions], "evidence": t.evidence, "evidence_verification": ev, "assumptions": t.assumptions, "mitigations": t.mitigations, "refs": t.refs}


def reverify(paths: List[Dict[str, Any]], g: UnifiedGraph, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """Re-check stored paths against the CURRENT graph. Returns per-path {old, new, changed steps}; callers store the change as history (nothing is deleted)."""
    now = now or time.time()
    out = []
    for p in paths:
        changes = []
        for s in p["steps"]:
            t = Transition(tuple(s["from"]["state"]), tuple(s["to"]["state"]), s["kind"], s["rule_id"], s["techniques"], s["state_class"], [Precondition(**{k: v for k, v in pp.items()}) for pp in s["preconditions"]], s["label"], s["refs"], s["evidence"], s["assumptions"], s["mitigations"])
            new = verify_step(t, g, now)
            if new["state"] != s["evidence_verification"]["state"]:
                changes.append({"step": s["index"], "from": s["evidence_verification"]["state"], "to": new["state"], "details": new["details"]})
        out.append({"path_key": p["path_key"], "changed": changes, "stale": bool(changes)})
    return out
