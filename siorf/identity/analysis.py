"""Graph analysis over an IdentityModel: derived edges, held capabilities, attack paths, centrality, blast radius, what-if, privilege findings.

Everything here describes CONFIGURATION REACHABILITY. A path means "the collected configuration permits this chain", never that anyone
used it. Edge strength (weakest edge classifies the path):
  configured   stated directly by provider configuration               VERIFIED_CONFIGURATION_PATH
  derived      deterministically derived from configured facts only     VERIFIED_CONFIGURATION_PATH
  conditional  depends on a condition this engine does not evaluate     CONDITIONAL_PATH
  inferred     enabled by a permission that LETS the actor create access (escalation primitive)   INFERRED_PATH
  theoretical  needs facts that are unknown                             THEORETICAL_PATH
"""
from __future__ import annotations

import copy
import hashlib
import heapq
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from siorf.identity import providers
from siorf.identity.engine import (ALLOWED, CONDITIONAL, DENIED, AwsEvaluator, IdentityModel, K8sEvaluator, LinuxEvaluator, PermissionEngine, aws_statements, k8s_rules)
from siorf.identity.model import Edge, Evidence, as_list, match_glob

WEIGHT = {"configured": 1.0, "derived": 1.2, "conditional": 2.5, "inferred": 3.0, "theoretical": 5.0}
STEP_CONF = {"configured": 0.9, "derived": 0.8, "conditional": 0.5, "inferred": 0.4, "theoretical": 0.2}
CLASS_ORDER = ["configured", "derived", "conditional", "inferred", "theoretical"]
PATH_CLASS = {"configured": "VERIFIED_CONFIGURATION_PATH", "derived": "VERIFIED_CONFIGURATION_PATH", "conditional": "CONDITIONAL_PATH", "inferred": "INFERRED_PATH", "theoretical": "THEORETICAL_PATH"}
SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1}
MAX_DEPTH, MAX_NODES, MAX_DERIVED = 8, 20000, 50000
TRAVERSE = {"MEMBER_OF", "CAN_ASSUME_ROLE", "CAN_IMPERSONATE", "RUNS_AS", "CAN_MODIFY", "ASSIGNED_ROLE"}
POLICY_WRITE = {"iam:AttachUserPolicy": "user", "iam:PutUserPolicy": "user", "iam:AttachGroupPolicy": "group", "iam:PutGroupPolicy": "group", "iam:AttachRolePolicy": "role",
                "iam:PutRolePolicy": "role", "iam:CreatePolicyVersion": "policy", "iam:SetDefaultPolicyVersion": "policy"}
PASS_THROUGH = {"iam:AddUserToGroup": "group", "iam:UpdateAssumeRolePolicy": "role", "iam:CreateAccessKey": "user", "iam:UpdateLoginProfile": "user", "iam:CreateLoginProfile": "user"}
WORKLOAD_RES = {"pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs", "replicasets"}


def edge_class(e: Edge) -> str:
    if e.conditions:
        return "conditional"
    return {"configuration": "configured", "builtin-semantics": "configured", "derived-rule": "derived", "escalation-primitive": "inferred", "theoretical": "theoretical"}.get(e.method, "configured")


# ------------------------------------------------------------------------------------------------ capabilities (what a node HOLDS itself)
def own_capabilities(model: IdentityModel, eng: PermissionEngine, key: str) -> List[Dict[str, Any]]:
    n = model.nodes.get(key)
    if n is None:
        return []
    if n.provider in providers.EXT:
        return providers.capabilities(model, key)
    out: List[Dict[str, Any]] = []
    if n.provider == "aws" and n.kind in ("user", "role", "group"):
        if eng.aws.holds_admin(key, inherit=False):
            out.append({"capability": "aws.admin", "severity": "critical", "detail": "Allow * on * with no condition"})
        elif all(eng.aws.evaluate(key, a, "*", False).result == ALLOWED for a in ("iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreatePolicyVersion")):
            out.append({"capability": "aws.iam_policy_write", "severity": "high", "detail": "can rewrite IAM permissions account-wide"})
    elif n.provider == "kubernetes":
        rules, _ = k8s_rules(model, key, inherit=False)
        seen: Set[str] = set()
        for r in rules:
            rule, scope = r["rule"], r["scope"]
            verbs, groups, res = set(as_list(rule.get("verbs"))), set(as_list(rule.get("apiGroups"))), set(as_list(rule.get("resources")))
            where = scope or "cluster-wide"

            def has(v: Iterable[str], rs: Iterable[str], g: Optional[Iterable[str]] = None) -> bool:
                return bool(("*" in verbs or verbs & set(v)) and ("*" in res or res & set(rs)) and (g is None or "*" in groups or groups & set(g)))
            caps: List[Tuple[str, str, str]] = []
            if not scope and "*" in verbs and "*" in res and "*" in groups:
                caps.append(("k8s.cluster_admin", "critical", "all verbs on all resources cluster-wide"))
            escalate_verbs = bool(verbs & {"escalate", "bind", "impersonate"})
            writes_rbac = has({"create", "update", "patch"}, {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}, {"rbac.authorization.k8s.io"})
            if escalate_verbs or writes_rbac:
                caps.append(("k8s.rbac_escalate", "high" if not scope else "medium", f"can change or bind RBAC ({where})"))
            if has({"get", "list", "watch"}, {"secrets"}, {"", "core"}):
                caps.append(("k8s.secrets_read", "high" if not scope else "medium", f"can read Secrets ({where})"))
            if has({"create"}, WORKLOAD_RES):
                caps.append(("k8s.workload_create", "high" if not scope else "medium", f"can create workloads ({where}); a new pod can run as any service account in scope"))
            if has({"create"}, {"pods/exec", "pods/attach"}):
                caps.append(("k8s.pod_exec", "medium", f"can exec into pods ({where})"))
            for cap, sev, det in caps:
                tag = f"{cap}|{where}"
                if tag not in seen:
                    seen.add(tag)
                    out.append({"capability": cap, "severity": sev, "detail": det, "scope": scope or None, "ref": r["ref"]})
    elif n.provider == "linux" and n.kind in ("user", "service_account", "group"):
        ev = eng.linux.evaluate(key, "sudo", "ALL", {"runas": "root"})
        # only the node's OWN rules count here: re-check that the matching rule is attached to this node
        own = {a.policy for a in model.attachments.get(key, [])}
        if ev.result in (ALLOWED, CONDITIONAL) and any(p in own for p in ev.policy_refs):
            out.append({"capability": "linux.root", "severity": "critical", "detail": "sudo to root" + ("" if ev.result == ALLOWED else " after password authentication"), "conditions": ev.conditions})
    return out


# ------------------------------------------------------------------------------------------------ derived edges
def derive_edges(model: IdentityModel, eng: PermissionEngine, stats: Optional[Dict[str, Any]] = None) -> List[Edge]:
    """Edges that follow from collected configuration by deterministic rules (trust+authorisation) or from escalation primitives.
    `stats` (optional) receives {"truncated": bool, "policy_write": {principal: {"actions": [...], "targets": n, "examples": [...]}}}: policy-write
    permissions over OTHER principals are summarised, not materialised, because they are not traversable and would otherwise create
    O(principals^2) edges. `truncated` is set if MAX_DERIVED is ever reached, so a capped result is never presented as complete."""
    out: List[Edge] = []
    stats = stats if stats is not None else {}
    stats.setdefault("truncated", False)
    stats.setdefault("policy_write", {})
    aws_principals = [k for k, n in model.nodes.items() if n.provider == "aws" and n.kind in ("user", "role")]
    roles = {k: n for k, n in model.nodes.items() if n.provider == "aws" and n.kind == "role"}
    trusts: Dict[str, List[Edge]] = defaultdict(list)
    for e in model.edges:
        if e.type == "TRUSTS" and e.src in roles:
            trusts[e.src].append(e)
    assume_cache: Dict[str, Optional[Set[str]]] = {}

    def assume_candidates(p: str) -> Optional[Set[str]]:
        """Roles p's Allow statements could possibly cover for sts:AssumeRole: a set of literal ARNs, an empty set (no such Allow at all), or None (a wildcard
        resource: no pre-filter). Only an optimisation: every surviving candidate still goes through the full evaluator (deny, boundary, conditions)."""
        if p in assume_cache:
            return assume_cache[p]
        lits: Set[str] = set()
        wild = False
        for s in eng.aws.prepare(p).allow:
            if s.actions and not any(match_glob(a, "sts:AssumeRole", True) for a in s.actions):
                continue
            if s.not_actions and any(match_glob(a, "sts:AssumeRole", True) for a in s.not_actions):
                continue
            if s.not_resources or not s.resources:
                wild = True
            for r in s.resources:
                if any(ch in r for ch in "*?$"):
                    wild = True
                else:
                    lits.add(r)
        assume_cache[p] = None if wild else lits
        return assume_cache[p]
    for rkey, tes in trusts.items():
        racc = rkey.split(":")[4] if rkey.count(":") >= 4 else ""
        for te in tes:
            target = model.nodes.get(te.dst)
            if target is None or te.detail.get("principal_type") != "AWS":
                continue
            cands: List[str] = []
            explicit = False
            if target.kind in ("user", "role") and target.provider == "aws":
                cands, explicit = [target.key], True
            elif target.kind == "account":
                acc = target.attrs.get("account_id")
                cands = [k for k in aws_principals if (acc is None or k.split(":")[4] == acc)]
            for p in cands:
                if p == rkey:
                    continue
                if not explicit:                       # identity-policy authorisation is REQUIRED here: skip principals that cannot possibly be allowed
                    ac = assume_candidates(p)
                    if ac is not None and rkey not in ac:
                        continue
                ev = eng.aws.evaluate(p, "sts:AssumeRole", rkey)
                same_acct = p.split(":")[4] == racc
                blocked = ev.result == DENIED and any("explicit Deny" in t for t in ev.trace)
                if blocked:
                    continue
                if explicit and same_acct:
                    ok, conds = True, list(te.conditions)
                else:
                    if ev.result not in (ALLOWED, CONDITIONAL):
                        continue
                    ok, conds = True, sorted(set(te.conditions + (ev.conditions if ev.result == CONDITIONAL else [])))
                if ok:
                    out.append(Edge("CAN_ASSUME_ROLE", p, rkey, "observed" if not conds else "inferred", conds, "derived-rule",
                                    te.evidence, {"mechanism": "trust policy of the role names the principal and the principal is authorised to call sts:AssumeRole" if not (explicit and same_acct) else "same-account trust policy names the principal explicitly",
                                                  "trust_evidence": te.evidence.as_dict() if te.evidence else None, "authorisation": ev.policy_refs, "authorisation_result": ev.result}))
                    if len(out) >= MAX_DERIVED:
                        stats["truncated"] = True
                        return out
    # AWS escalation primitives
    holders = {k for k in aws_principals if eng.aws.holds_admin(k, inherit=True)}
    by_kind = {kd: [k for k, n in model.nodes.items() if n.provider == "aws" and (n.kind == kd or (kd == "policy" and n.kind == "policy"))] for kd in ("user", "group", "role", "policy")}
    for p in aws_principals:
        if p in holders:
            continue
        prep = eng.aws.prepare(p)
        for action, tkind in {**{a: k for a, k in POLICY_WRITE.items()}, **PASS_THROUGH}.items():
            if not any(s.actions and any(match_glob(a, action, True) for a in s.actions) or s.not_actions for s in prep.allow):
                continue
            for t in by_kind.get(tkind, []):
                ev = eng.aws.evaluate(p, action, t)
                if ev.result not in (ALLOWED, CONDITIONAL):
                    continue
                self_target = t == p or t in model.groups_of(p) or any(a.policy == t for a in model.attachments.get(p, []) + [x for g in model.groups_of(p) for x in model.attachments.get(g, [])])
                passthrough = action in PASS_THROUGH
                etype = "CAN_IMPERSONATE" if action in ("iam:CreateAccessKey", "iam:UpdateLoginProfile", "iam:CreateLoginProfile") else "CAN_MODIFY"
                if not passthrough and not self_target:        # can rewrite someone ELSE's permissions: not traversable, so summarise rather than materialise an edge per target
                    pw = stats["policy_write"].setdefault(p, {"actions": [], "targets": 0, "examples": []})
                    if action not in pw["actions"]:
                        pw["actions"].append(action)
                    pw["targets"] += 1
                    if len(pw["examples"]) < 5:
                        pw["examples"].append(t)
                    continue
                dst = p if (self_target and not passthrough) else t
                det = {"action": action, "mechanism": f"{action} on {t} is permitted by {ev.policy_refs[:2]}", "gives_access_as_target": passthrough, "self_escalation": bool(self_target and not passthrough), "target": t}
                out.append(Edge(etype, p, dst, "inferred", list(ev.conditions), "escalation-primitive", (model.nodes[p].evidence), det))
                if len(out) >= MAX_DERIVED:
                    stats["truncated"] = True
                    return out
    # Kubernetes: a principal that can create workloads / exec can act as any service account in scope
    for p, n in model.nodes.items():
        if n.provider != "kubernetes" or n.kind not in ("user", "service_account", "group"):
            continue
        caps = [c for c in own_capabilities(model, eng, p) if c["capability"] in ("k8s.workload_create", "k8s.pod_exec")]
        for c in caps:
            for sk, sn in model.nodes.items():
                if sn.provider == "kubernetes" and sn.kind == "service_account" and sk != p and (c["scope"] is None or sn.attrs.get("namespace") == c["scope"]):
                    out.append(Edge("CAN_IMPERSONATE", p, sk, "inferred", [], "escalation-primitive", n.evidence,
                                    {"mechanism": "create a pod with serviceAccountName set to the target" if c["capability"] == "k8s.workload_create" else "exec into a pod running as the target", "capability": c["capability"], "gives_access_as_target": True}))
    out += providers.derive(model, lambda k: own_capabilities(model, eng, k))      # Entra (app-admin/owner credential add) and GCP (service-account impersonation)
    # Linux: sudo to root
    for p, n in model.nodes.items():
        if n.provider != "linux" or n.kind not in ("user", "service_account"):
            continue
        ev = eng.linux.evaluate(p, "sudo", "ALL", {"runas": "root"})
        root = next((k for k, x in model.nodes.items() if x.provider == "linux" and x.attrs.get("uid0") and k.split(":")[1] == p.split(":")[1]), None)
        if root and root != p and ev.result in (ALLOWED, CONDITIONAL):
            out.append(Edge("CAN_IMPERSONATE", p, root, "observed" if ev.result == ALLOWED else "inferred", list(ev.conditions), "derived-rule", n.evidence,
                            {"mechanism": "sudo rule allows running any command as root", "authorisation": ev.policy_refs, "gives_access_as_target": True}))
    return out


# ------------------------------------------------------------------------------------------------ paths
@dataclass
class Adj:
    edge: Edge
    cls: str


class GraphView:
    """Traversal graph = configured + derived edges, with capability holders. Built once per model/snapshot."""

    def __init__(self, model: IdentityModel, eng: Optional[PermissionEngine] = None, extra: Optional[List[Edge]] = None):
        self.model = model
        self.eng = eng or PermissionEngine(model)
        self.derive_stats: Dict[str, Any] = {"truncated": False, "policy_write": {}}
        self.derived = extra if extra is not None else derive_edges(model, self.eng, self.derive_stats)
        self.adj: Dict[str, List[Adj]] = defaultdict(list)
        for e in list(model.edges) + self.derived:
            if e.type in TRAVERSE and e.status != "rejected" and e.src in model.nodes and e.dst in model.nodes and not e.detail.get("self_escalation"):
                if e.type == "CAN_MODIFY" and not e.detail.get("gives_access_as_target"):
                    continue
                self.adj[e.src].append(Adj(e, edge_class(e)))
        self.caps: Dict[str, List[Dict[str, Any]]] = {}
        for k in model.nodes:
            if model.nodes[k].kind in ("user", "service_account", "group", "role"):
                c = own_capabilities(model, self.eng, k)
                if c:
                    self.caps[k] = c
        self.self_escalations = [e for e in self.derived if e.detail.get("self_escalation")]

    @property
    def starts(self) -> List[str]:
        return [k for k, n in self.model.nodes.items() if n.kind in ("user", "service_account", "role", "k8s_resource") and not n.attrs.get("external")]

    def _dijkstra(self, start: str, banned_edges: Set[Tuple[str, str, str]] = frozenset(), banned_nodes: Set[str] = frozenset()):
        dist = {start: 0.0}
        parent: Dict[str, Tuple[str, Adj, int]] = {}
        depth = {start: 0}
        pq = [(0.0, start)]
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, 1e18) or depth[u] >= MAX_DEPTH:
                continue
            for a in self.adj.get(u, []):
                v = a.edge.dst
                if v in banned_nodes or (a.edge.type, a.edge.src, a.edge.dst) in banned_edges:
                    continue
                nd = d + WEIGHT[a.cls]
                if nd < dist.get(v, 1e18):
                    dist[v], parent[v], depth[v] = nd, (u, a, depth[u] + 1), depth[u] + 1
                    heapq.heappush(pq, (nd, v))
        return dist, parent

    def _build(self, start: str, target: str, cap: Dict[str, Any], parent) -> Dict[str, Any]:
        steps: List[Adj] = []
        cur = target
        while cur != start:
            u, a, _ = parent[cur]
            steps.append(a)
            cur = u
        steps.reverse()
        return self._record(start, target, cap, steps)

    def _record(self, start: str, target: str, cap: Dict[str, Any], steps: List[Adj]) -> Dict[str, Any]:
        worst = max((s.cls for s in steps), key=CLASS_ORDER.index) if steps else "configured"
        nm = lambda k: self.model.nodes[k].name if k in self.model.nodes else k
        rec_steps, assumptions, unresolved, prereq = [], [], [], []
        for i, s in enumerate(steps):
            e = s.edge
            rec_steps.append({"index": i, "edge_type": e.type, "src": e.src, "dst": e.dst, "src_name": nm(e.src), "dst_name": nm(e.dst), "class": s.cls, "status": e.status,
                              "conditions": e.conditions, "mechanism": e.detail.get("mechanism") or e.method, "evidence": e.evidence.as_dict() if e.evidence else None})
            if e.conditions:
                unresolved += [f"{nm(e.src)} -> {nm(e.dst)}: {c}" for c in e.conditions]
            if e.type == "CAN_ASSUME_ROLE":
                prereq.append(f"{nm(e.src)} must call sts:AssumeRole on {nm(e.dst)} (permitted by its trust policy and the caller's own authorisation)")
            elif e.type == "MEMBER_OF":
                prereq.append(f"{nm(e.src)} inherits the permissions attached to {nm(e.dst)}")
            elif e.type in ("CAN_IMPERSONATE", "CAN_MODIFY"):
                prereq.append(f"{nm(e.src)}: {e.detail.get('mechanism')}")
                assumptions.append(f"step {i + 1} needs the actor to actually perform {e.detail.get('action') or e.detail.get('capability') or 'the escalation'}; the configuration only permits it")
        assumptions.append("reachability is derived from collected configuration only; no step was executed or tested")
        assumptions += [f"not collected: {c}" for cs in self.model.caveats.values() for c in cs[:2]][:3]
        pid = hashlib.sha256("|".join([start, target, cap["capability"]] + [f"{s.edge.type}:{s.edge.src}>{s.edge.dst}" for s in steps]).encode()).hexdigest()[:24]
        return {"path_id": pid, "start": start, "start_name": nm(start), "target": target, "target_name": nm(target), "capability": cap["capability"], "severity": cap["severity"],
                "capability_detail": cap.get("detail"), "hops": len(steps), "classification": PATH_CLASS[worst], "weakest_edge": worst,
                "confidence": round(min([STEP_CONF[s.cls] for s in steps] or [0.9]), 2), "steps": rec_steps, "prerequisites": prereq, "assumptions": assumptions,
                "unresolved_conditions": unresolved, "risk_factors": [f"reaches {cap['capability']} ({cap['severity']})", f"{len(steps)} hop(s)", f"weakest link: {worst}"],
                "remediation": self._remediation(steps, target, cap)}

    @staticmethod
    def _remediation(steps: List[Adj], target: str, cap: Dict[str, Any]) -> List[str]:
        out = []
        for s in steps:
            e = s.edge
            if e.type == "MEMBER_OF":
                out.append(f"Remove {e.src.rsplit(':', 1)[-1]} from group {e.dst.rsplit(':', 1)[-1]} if the membership is not required")
            elif e.type == "CAN_ASSUME_ROLE":
                out.append(f"Restrict the trust policy of {e.dst.rsplit('/', 1)[-1]} (name specific principals, add conditions such as MFA/ExternalId) or remove the caller's sts:AssumeRole permission")
            elif e.type in ("CAN_IMPERSONATE", "CAN_MODIFY"):
                out.append(f"Remove or scope the permission that enables it: {e.detail.get('mechanism')}")
        out.append(f"Review the permissions that make {target.rsplit(':', 1)[-1]} hold {cap['capability']}; apply least privilege")
        return list(dict.fromkeys(out))

    def paths_from(self, start: str, max_alternatives: int = 2) -> List[Dict[str, Any]]:
        dist, parent = self._dijkstra(start)
        out: List[Dict[str, Any]] = []
        for tgt, caps in self.caps.items():
            if tgt == start or tgt not in dist:
                continue
            for cap in caps:
                out.append(self._build(start, tgt, cap, parent))
            for alt in range(max_alternatives):                      # alternates: ban the first edge of the previous best path
                banned = {(parent_edge.edge.type, parent_edge.edge.src, parent_edge.edge.dst) for parent_edge in self._first_edges(start, tgt, parent)}
                if not banned:
                    break
                d2, p2 = self._dijkstra(start, banned_edges=banned)
                if tgt not in d2:
                    break
                for cap in caps:
                    out.append(self._build(start, tgt, cap, p2))
                parent = p2
        for e in self.self_escalations:
            if e.src == start:
                cap = {"capability": "aws.admin (obtainable by self-modification)", "severity": "critical", "detail": e.detail.get("mechanism")}
                st = Adj(e, edge_class(e))
                out.append(self._record(start, start, cap, [st]))
        uniq = {p["path_id"]: p for p in out}
        return sorted(uniq.values(), key=lambda p: (-SEVERITY_RANK[p["severity"]], CLASS_ORDER.index(p["weakest_edge"]), p["hops"]))

    @staticmethod
    def _first_edges(start, tgt, parent):
        cur, firsts = tgt, []
        while cur != start:
            u, a, _ = parent[cur]
            if u == start:
                firsts.append(a)
            cur = u
        return firsts

    def all_paths(self, limit: int = 2000) -> List[Dict[str, Any]]:
        """Callers that must know whether the result was cut should ask for limit+1 and compare (see `analyze` and `simulate`)."""
        out: List[Dict[str, Any]] = []
        for s in self.starts:
            if s in self.caps and any(c["severity"] == "critical" for c in self.caps[s]):
                continue                                              # already holds the capability: reported as a privileged identity, not a path
            out += self.paths_from(s, max_alternatives=1)
            if len(out) >= limit:
                break
        return out[:limit]

    # ------------------------------------------------------------------ graph algorithms
    def sccs(self) -> List[List[str]]:
        """Strongly connected components with more than one node (Kosaraju, iterative): identities that can reach each other."""
        nodes = list(self.model.nodes)
        radj: Dict[str, List[str]] = defaultdict(list)
        for u, lst in self.adj.items():
            for a in lst:
                radj[a.edge.dst].append(u)
        seen: Set[str] = set()
        order: List[str] = []
        for root in nodes:
            if root in seen:
                continue
            seen.add(root)
            stack = [(root, iter([a.edge.dst for a in self.adj.get(root, [])]))]
            while stack:
                v, it = stack[-1]
                for w in it:
                    if w not in seen:
                        seen.add(w)
                        stack.append((w, iter([a.edge.dst for a in self.adj.get(w, [])])))
                        break
                else:
                    order.append(v)
                    stack.pop()
        comps: List[List[str]] = []
        assigned: Set[str] = set()
        for root in reversed(order):
            if root in assigned:
                continue
            comp, stack = [], [root]
            assigned.add(root)
            while stack:
                v = stack.pop()
                comp.append(v)
                for w in radj.get(v, []):
                    if w not in assigned:
                        assigned.add(w)
                        stack.append(w)
            if len(comp) > 1:
                comps.append(sorted(comp))
        return comps
    def betweenness(self, limit_nodes: int = 3000) -> Optional[Dict[str, float]]:
        """Brandes' betweenness on the unweighted traversal graph. Returns None above `limit_nodes` (bounded, stated, never silently skipped)."""
        nodes = [k for k in self.model.nodes if self.adj.get(k) or any(a.edge.dst == k for lst in self.adj.values() for a in lst)]
        if len(nodes) > limit_nodes:
            return None
        cb = {v: 0.0 for v in nodes}
        for s in nodes:
            S, P, sigma, dist, Q = [], defaultdict(list), defaultdict(float), {s: 0}, deque([s])
            sigma[s] = 1.0
            while Q:
                v = Q.popleft()
                S.append(v)
                for a in self.adj.get(v, []):
                    w = a.edge.dst
                    if w not in dist:
                        dist[w] = dist[v] + 1
                        Q.append(w)
                    if dist[w] == dist[v] + 1:
                        sigma[w] += sigma[v]
                        P[w].append(v)
            delta = defaultdict(float)
            while S:
                w = S.pop()
                for v in P[w]:
                    delta[v] += sigma[v] / sigma[w] * (1 + delta[w])
                if w != s:
                    cb[w] += delta[w]
        return cb

    def choke_points(self, start: str, target: str) -> Dict[str, List[str]]:
        """Nodes/edges whose removal disconnects start from target (single points of failure on the best path): where one change cuts the path."""
        dist, parent = self._dijkstra(start)
        if target not in dist:
            return {"nodes": [], "edges": []}
        chain: List[Adj] = []
        cur = target
        while cur != start:
            u, a, _ = parent[cur]
            chain.append(a)
            cur = u
        nodes, edges = [], []
        for a in chain:
            e = a.edge
            if target not in self._dijkstra(start, banned_edges={(e.type, e.src, e.dst)})[0]:
                edges.append(f"{e.type}: {e.src} -> {e.dst}")
            if e.dst not in (target,) and target not in self._dijkstra(start, banned_nodes={e.dst})[0]:
                nodes.append(e.dst)
        return {"nodes": nodes, "edges": edges}

    # ------------------------------------------------------------------ blast radius
    def blast_radius(self, start: str) -> Dict[str, Any]:
        model, eng = self.model, self.eng
        if start not in model.nodes:
            raise KeyError(start)
        dist, parent = self._dijkstra(start)
        reach: List[Dict[str, Any]] = []
        for v in dist:
            if v == start:
                continue
            chain, cur = [], v
            while cur != start:
                u, a, _ = parent[cur]
                chain.append(a)
                cur = u
            worst = max((a.cls for a in chain), key=CLASS_ORDER.index)
            level = "direct" if all(a.edge.type == "MEMBER_OF" for a in chain) else ("conditional" if worst in ("conditional", "inferred", "theoretical") else "indirect")
            reach.append({"identity": v, "name": model.nodes[v].name, "kind": model.nodes[v].kind, "level": level, "hops": len(chain), "weakest_edge": worst,
                          "via": [f"{a.edge.type} {a.edge.dst.rsplit(':', 1)[-1]}" for a in chain]})
        scopes: List[Dict[str, Any]] = []
        unknown: List[str] = []
        for who, level in [(start, "direct")] + [(r["identity"], r["level"]) for r in reach]:
            n = model.nodes[who]
            owners = [who] + (model.groups_of(who) if level == "direct" else [])
            if n.provider == "aws":
                prep = eng.aws.prepare(who)
                unknown += prep.unresolved
                for s in prep.allow:
                    if s.resources or s.not_resources:
                        svc = sorted({a.split(":")[0] for a in s.actions} or {"(NotAction)"})
                        scopes.append({"holder": who, "level": level if not s.conditions else "conditional", "effect": "Allow", "services": svc, "actions": s.actions[:8] or ["NotAction"], "resources": s.resources[:5] or ["NotResource"], "policy": s.ref, "unbounded": "*" in s.resources})
            elif n.provider == "kubernetes":
                for r in k8s_rules(model, who)[0]:
                    scopes.append({"holder": who, "level": level, "effect": "Allow", "verbs": as_list(r["rule"].get("verbs")), "resources": as_list(r["rule"].get("resources")), "scope": r["scope"] or "cluster-wide", "policy": r["ref"], "unbounded": "*" in as_list(r["rule"].get("resources")) and not r["scope"]})
            elif n.provider == "linux":
                for c in self.caps.get(who, []):
                    scopes.append({"holder": who, "level": level, "effect": c["capability"], "detail": c["detail"], "unbounded": True})
            elif n.provider in providers.EXT:
                scopes += providers.scopes(model, who, level)
                for c in self.caps.get(who, []):
                    scopes.append({"holder": who, "level": level, "effect": c["capability"], "detail": c["detail"], "unbounded": c["severity"] == "critical"})
        counts = defaultdict(int)
        for r in reach:
            counts[r["level"]] += 1
        priv = [r for r in reach if r["identity"] in self.caps]
        return {"start": start, "start_name": model.nodes[start].name, "reachable_identities": sorted(reach, key=lambda r: (r["hops"], r["name"])), "counts": dict(counts), "privileged_reachable": priv,
                "permission_scopes": scopes[:500], "unbounded_scopes": sum(1 for s in scopes if s["unbounded"]), "unknown": sorted(set(unknown)),
                "coverage_note": "Exposure is limited to what the collectors modelled: IAM/RBAC/sudo entities and the permission scopes granted over resources. Data-plane resources (buckets, instances, secrets' contents) are not enumerated, and reachability does not mean access was exercised."}


# ------------------------------------------------------------------------------------------------ what-if
def apply_changes(model: IdentityModel, changes: List[Dict[str, Any]]) -> Tuple[IdentityModel, List[str]]:
    """Apply proposed permission changes to a COPY. The live model/provider is never touched."""
    m = model.clone()
    m.policies = {k: copy.deepcopy(v) for k, v in m.policies.items()}
    applied: List[str] = []
    for ch in changes:
        op = ch.get("op")
        if op == "remove_membership":
            before = len(m.edges)
            m.edges = [e for e in m.edges if not (e.type == "MEMBER_OF" and e.src == ch["member"] and e.dst == ch["group"])]
            applied.append(f"remove membership {ch['member']} -> {ch['group']}" + ("" if len(m.edges) < before else " (no such membership: no effect)"))
        elif op == "detach_policy":
            lst = m.attachments.get(ch["principal"], [])
            m.attachments[ch["principal"]] = [a for a in lst if a.policy != ch["policy"]]
            applied.append(f"detach {ch['policy']} from {ch['principal']}" + ("" if len(m.attachments[ch["principal"]]) < len(lst) else " (not attached: no effect)"))
        elif op == "remove_trust":
            role, who = ch["role"], ch["principal"]
            m.edges = [e for e in m.edges if not (e.type == "TRUSTS" and e.src == role and e.dst == who)]
            pol = m.policies.get(f"{role}#trust")
            if pol:
                for st in as_list(pol.document.get("Statement")):
                    p = st.get("Principal")
                    if isinstance(p, dict):
                        for t, vals in list(p.items()):
                            keep = [v for v in as_list(vals) if v not in (who, who.split("aws:account:")[-1], f"arn:aws:iam::{who.split(':')[-1]}:root")]
                            p[t] = keep if keep else []
            applied.append(f"remove trust of {who} in {role}")
        elif op == "disable_principal":
            k = ch["principal"]
            m.edges = [e for e in m.edges if e.src != k and e.dst != k]
            m.attachments.pop(k, None)
            m.nodes = {a: b for a, b in m.nodes.items() if a != k}
            applied.append(f"disable {k}")
        elif op == "remove_edge":
            m.edges = [e for e in m.edges if not (e.type == ch["type"] and e.src == ch["src"] and e.dst == ch["dst"])]
            applied.append(f"remove edge {ch['type']} {ch['src']} -> {ch['dst']}")
        elif op == "scope_policy":
            pol = m.policies.get(ch["policy"])
            if pol is None:
                applied.append(f"policy {ch['policy']} not found: no effect")
                continue
            drop = set(ch.get("remove_actions") or [])
            for st in as_list(pol.document.get("Statement")):
                if st.get("Effect") == "Allow" and "Action" in st:
                    acts = [a for a in as_list(st["Action"]) if a not in drop]
                    st["Action"] = acts
            applied.append(f"remove actions {sorted(drop)} from {ch['policy']}")
        else:
            raise ValueError(f"unknown change op {op!r}")
        m._groups_cache.clear()
        m._edge_keys = {(e.type, e.src, e.dst) for e in m.edges}
    return m, applied


def simulate(model: IdentityModel, changes: List[Dict[str, Any]]) -> Dict[str, Any]:
    cap = 20000
    before_view = GraphView(model)
    before = before_view.all_paths(cap + 1)
    after_model, applied = apply_changes(model, changes)
    after_view = GraphView(after_model)
    after = after_view.all_paths(cap + 1)
    incomplete = len(before) > cap or len(after) > cap or before_view.derive_stats["truncated"] or after_view.derive_stats["truncated"]
    before, after = before[:cap], after[:cap]
    key = lambda p: (p["start"], p["target"], p["capability"])
    b_idx, a_idx = {key(p): p for p in before}, {key(p): p for p in after}
    eliminated = [b_idx[k] for k in b_idx if k not in a_idx]
    remaining = [a_idx[k] for k in a_idx if k in b_idx]
    new = [a_idx[k] for k in a_idx if k not in b_idx]
    weakened = [{"before": b_idx[k], "after": a_idx[k]} for k in a_idx if k in b_idx and CLASS_ORDER.index(a_idx[k]["weakest_edge"]) != CLASS_ORDER.index(b_idx[k]["weakest_edge"])]
    # operational impact: statements/capabilities each identity loses
    impact: List[Dict[str, Any]] = []
    for k in model.nodes:
        if k not in after_model.nodes:
            impact.append({"principal": k, "name": model.nodes[k].name, "impact": "identity disabled in the simulation", "lost_policies": [], "lost_capabilities": []})
            continue
        pre = {s.ref for s in (before_view.eng.aws.prepare(k).allow if model.nodes[k].provider == "aws" else [])}
        post = {s.ref for s in (after_view.eng.aws.prepare(k).allow if model.nodes[k].provider == "aws" else [])}
        pc = {c["capability"] for c in before_view.caps.get(k, [])}
        qc = {c["capability"] for c in after_view.caps.get(k, [])}
        pre_g, post_g = set(model.groups_of(k)), set(after_model.groups_of(k))
        pre_att = {a.policy for a in model.attachments.get(k, [])}
        post_att = {a.policy for a in after_model.attachments.get(k, [])}
        lost = sorted(pre - post)
        if lost or pc - qc or pre_g - post_g or pre_att - post_att:
            impact.append({"principal": k, "name": model.nodes[k].name, "lost_policies": lost, "lost_capabilities": sorted(pc - qc), "lost_groups": sorted(pre_g - post_g), "detached": sorted(pre_att - post_att),
                           "impact": "this identity loses access it has today; verify nothing depends on it before applying the change in the real environment"})
    return {"applied": applied, "before_paths": len(before), "after_paths": len(after), "eliminated": eliminated, "remaining": remaining, "new": new, "weakened": weakened,
            "operational_impact": impact, "live_systems_modified": False, "comparison_incomplete": incomplete,
            "warning": ("The graph exceeded an analysis cap; eliminated/remaining sets may be incomplete." if incomplete else None),
            "note": "Simulation ran on an in-memory copy of the collected model. No directory, cloud or cluster permission was changed or contacted."}


# ------------------------------------------------------------------------------------------------ privilege intelligence
def privilege_findings(view: GraphView) -> List[Dict[str, Any]]:
    model, eng = view.model, view.eng
    out: List[Dict[str, Any]] = []
    nm = lambda k: model.nodes[k].name

    def add(rule, title, sev, principal, resource, supporting, why, fix, evidence=None):
        node = model.nodes.get(principal)
        out.append({"rule_id": rule, "title": title, "severity": sev, "principal": principal, "principal_name": nm(principal) if principal in model.nodes else principal,
                    "resource": resource, "supporting": supporting, "explanation": why, "remediation": fix,
                    "evidence": evidence or ([node.evidence.as_dict()] if node and node.evidence else []),
                    "finding_key": hashlib.sha256(f"{rule}|{principal}|{resource}".encode()).hexdigest()[:24]})
    shadow_paths = {}
    for p in view.all_paths():
        shadow_paths.setdefault(p["start"], []).append(p)
    for k, caps in view.caps.items():
        n = model.nodes[k]
        for c in caps:
            if c["severity"] == "critical":
                add("privileged_identity", f"{n.name} holds {c['capability']}", c["severity"], k, c["capability"], [c["detail"]],
                    f"{n.kind} {n.name} holds {c['capability']} directly ({c['detail']}); anything that reaches this identity inherits it.", "Confirm the identity needs this level of access; otherwise replace it with a narrowly scoped role.")
    for start, paths in shadow_paths.items():
        if start in view.caps:
            continue
        best = paths[0]
        if best["severity"] == "critical" and best["classification"] in ("VERIFIED_CONFIGURATION_PATH", "CONDITIONAL_PATH", "INFERRED_PATH"):
            add("shadow_admin", f"{nm(start)} is not an administrator but can become one", "high", start, best["target"], [f"path of {best['hops']} hop(s) ({best['classification']})"] + best["prerequisites"][:3],
                f"{nm(start)} holds no admin permission itself, yet the configuration lets it reach {best['target_name']} ({best['capability']}) in {best['hops']} step(s).", "; ".join(best["remediation"][:2]),
                [s["evidence"] for s in best["steps"] if s["evidence"]][:4])
    for e in model.edges:
        if e.type != "TRUSTS":
            continue
        t = model.nodes.get(e.dst)
        if not t or e.src not in model.nodes:
            continue
        if t.attrs.get("public") and e.status != "rejected":
            add("public_trust", f"role {nm(e.src)} trusts ANY AWS principal", "critical" if not e.conditions else "high", e.src, e.dst, [f"Principal: * ({', '.join(e.conditions) or 'no conditions'})"],
                "The trust policy names '*' as principal; every AWS principal that is also authorised in its own account may be able to assume the role." + ("" if e.conditions else " No condition limits it."), "Name explicit principals in the trust policy and add conditions (aws:PrincipalOrgID, ExternalId, MFA).", [e.evidence.as_dict()] if e.evidence else [])
        elif t.kind == "account" and t.attrs.get("external") and not t.attrs.get("service_principal"):
            add("cross_account_trust", f"role {nm(e.src)} trusts external {t.name}", "high" if not e.conditions else "medium", e.src, e.dst, [f"conditions: {', '.join(e.conditions) or 'none'}"],
                "A role trusts another AWS account's root; any principal in that account that is permitted to call sts:AssumeRole can assume it." + ("" if e.conditions else " No ExternalId/MFA/organisation condition is present."), "Restrict to specific principals and require ExternalId or aws:PrincipalOrgID.", [e.evidence.as_dict()] if e.evidence else [])
        elif t.attrs.get("service_principal") and e.src in view.caps:
            add("service_identity_privilege", f"service-assumable role {nm(e.src)} is highly privileged", "high", e.src, e.dst, [c["capability"] for c in view.caps[e.src]],
                f"{t.name} can assume {nm(e.src)}, which holds {', '.join(c['capability'] for c in view.caps[e.src])}; a compromise of that workload inherits it.", "Reduce the role to the permissions the service needs.", [e.evidence.as_dict()] if e.evidence else [])
    for k, n in model.nodes.items():
        if n.provider == "aws" and n.kind == "role" and k in view.caps and any(c["capability"] == "aws.admin" for c in view.caps[k]):
            lu = n.attrs.get("last_used")
            if not lu or lu == "None":
                add("stale_privilege", f"admin role {n.name} has no recorded use", "medium", k, k, ["RoleLastUsed is empty"], "A role with account-admin permissions has never been used (or usage is not recorded).", "Remove it if unused, or document its owner.")
            else:
                try:
                    import datetime as dt
                    d = dt.datetime.fromisoformat(str(lu).replace("Z", "+00:00"))
                    if (dt.datetime.now(d.tzinfo) - d).days > 90:
                        add("stale_privilege", f"admin role {n.name} unused for over 90 days", "medium", k, k, [f"last used {lu}"], "A role with account-admin permissions has not been used for more than 90 days.", "Remove or scope it down.")
                except ValueError:
                    pass
        if n.provider == "aws" and n.kind in ("user", "role"):
            for combo, label in ((("iam:PassRole", "ec2:RunInstances"), "PassRole + RunInstances"), (("iam:PassRole", "lambda:CreateFunction"), "PassRole + CreateFunction"), (("iam:PassRole", "cloudformation:CreateStack"), "PassRole + CreateStack")):
                if k in view.caps and view.caps[k][0]["capability"] == "aws.admin":
                    continue
                if all(eng.aws.evaluate(k, a, "*").result in (ALLOWED, CONDITIONAL) and eng.aws.evaluate(k, a, "*").result != DENIED for a in combo):
                    add("toxic_combination", f"{n.name}: {label}", "high", k, "*", list(combo), f"{n.name} can pass any role to a compute service it can also create ({label}); the new workload runs with the passed role's permissions.", "Scope iam:PassRole to specific role ARNs and add iam:PassedToService conditions.")
    for k, n in model.nodes.items():
        if n.provider == "kubernetes" and n.kind == "group" and n.attrs.get("builtin") and k in view.caps:
            add("broad_group_binding", f"built-in group {n.name} holds {view.caps[k][0]['capability']}", "critical", k, n.name, [c["capability"] for c in view.caps[k]],
                f"Every member of {n.name} (all authenticated users or all service accounts) inherits {view.caps[k][0]['capability']}.", "Remove the binding for the built-in group and bind specific subjects instead.")
        if n.provider == "kubernetes" and n.kind == "service_account" and n.attrs.get("implicit_default") and k in view.caps:
            add("default_serviceaccount_privileged", f"default service account {n.name} holds privileges", "high", k, n.name, [c["capability"] for c in view.caps[k]], "Any pod that does not set serviceAccountName runs as the default service account and inherits these permissions.", "Bind permissions to dedicated service accounts and keep 'default' unprivileged.")
        if n.provider == "kubernetes" and n.kind == "k8s_resource" and n.attrs.get("privileged"):
            sa = next((e.dst for e in model.edges if e.type == "RUNS_AS" and e.src == k), None)
            if sa and sa in view.caps:
                add("privileged_workload_privileged_sa", f"privileged workload {n.name} runs as a privileged service account", "high", sa, k, [c["capability"] for c in view.caps[sa]], "A privileged container runs under a service account that also holds Kubernetes API privileges.", "Drop privileged mode or use a minimal service account.")
    for pk, pol in model.policies.items():
        if pol.provider == "kubernetes":
            for i, r in enumerate(pol.document.get("rules") or []):
                if "*" in as_list(r.get("verbs")) and "*" in as_list(r.get("resources")) and pol.document.get("role_kind") == "ClusterRole" and pk in [a.policy for lst in model.attachments.values() for a in lst]:
                    add("wildcard_rbac_rule", f"{pol.name} grants * on *", "high", pk, "*", [f"rule {i}"], "A bound ClusterRole contains a wildcard verb/resource rule.", "Replace wildcards with the specific verbs and resources required.")
    for k, n in model.nodes.items():
        if n.provider == "linux":
            if n.attrs.get("uid0") and n.name != "root":
                add("uid0_non_root", f"account {n.name} has UID 0", "critical", k, k, ["uid 0"], f"{n.name} is a root-equivalent account that is not named root.", "Remove or renumber the account.")
            ev = eng.linux.evaluate(k, "sudo", "ALL", {"runas": "root"}) if n.kind in ("user", "service_account", "group") else None
            if ev and ev.result == ALLOWED and k in view.caps:
                add("sudo_all_nopasswd", f"{n.name} can sudo to root without a password", "high", k, "root", ev.policy_refs, "A NOPASSWD rule lets this identity run any command as root.", "Require a password or restrict the command list.")
            if ev and k in view.caps and n.kind == "service_account" and n.attrs.get("interactive_login"):
                add("service_account_interactive_sudo", f"service account {n.name} has an interactive shell and sudo", "medium", k, "root", ev.policy_refs, "A service-style account that can log in interactively holds sudo to root.", "Set a nologin shell or remove the sudo rule.")
    providers.findings(view, add)
    for p, pw in view.derive_stats["policy_write"].items():
        if p in view.caps:
            continue
        add("policy_write_exposure", f"{nm(p)} can rewrite permissions of {pw['targets']} other principal(s)", "high" if pw["targets"] >= 5 else "medium", p, "*", pw["actions"],
            f"{nm(p)} may call {', '.join(pw['actions'])} on {pw['targets']} other identity/policy object(s) (for example {', '.join(x.rsplit('/', 1)[-1] for x in pw['examples'])}); it can grant them, and via them itself or others, more access.",
            "Scope these IAM write actions to the specific resources that need them, or remove them.")
    uniq = {f["finding_key"]: f for f in out}
    return sorted(uniq.values(), key=lambda f: ({"critical": 0, "high": 1, "medium": 2}.get(f["severity"], 3), f["rule_id"], f["principal_name"]))
