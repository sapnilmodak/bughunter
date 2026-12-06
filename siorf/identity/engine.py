"""Provider-specific effective-permission evaluation over a collected identity model.

One algorithm per provider, because the authorisation semantics differ:
  AWS        explicit Deny > (permissions boundary AND identity Allow); statements with a Condition are never reported as unconditional.
  Kubernetes purely additive RBAC; namespace scoping via RoleBinding; absence of a rule is DENIED (by RBAC only: other authorizers unknown).
  Linux      sudoers rules matched by runas user and command; password-required rules are CONDITIONAL.

Results: ALLOWED | DENIED | CONDITIONAL | UNKNOWN | NOT_EVALUATED, each with a trace. ALLOWED is returned only when no unevaluated
condition and no missing policy document could change the answer. Layers the collection did not see (AWS SCPs, resource policies,
session policies; Kubernetes webhook authorizers) are listed in `unresolved_context` so a reader can see what "allowed" is relative to.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from siorf.identity.model import Attachment, Bundle, Edge, Node, Policy, as_list, match_glob

ALLOWED, DENIED, CONDITIONAL, UNKNOWN, NOT_EVALUATED = "ALLOWED", "DENIED", "CONDITIONAL", "UNKNOWN", "NOT_EVALUATED"


# ------------------------------------------------------------------------------------------------ model
class IdentityModel:
    """In-memory view of everything collected for a workspace (built from bundles or from the database)."""

    def __init__(self) -> None:
        self.nodes: Dict[str, Node] = {}
        self.policies: Dict[str, Policy] = {}
        self.attachments: Dict[str, List[Attachment]] = {}
        self.edges: List[Edge] = []
        self._edge_keys: set = set()
        self.caveats: Dict[str, List[str]] = {}
        self._groups_cache: Dict[str, List[str]] = {}

    @classmethod
    def from_bundles(cls, bundles: Iterable[Bundle]) -> "IdentityModel":
        m = cls()
        for b in bundles:
            m.caveats[f"{b.provider}:{b.scope}"] = list(b.caveats)
            for k, n in b.nodes.items():
                m.nodes.setdefault(k, n)
            m.policies.update(b.policies)
            for a in b.attachments:
                m.attachments.setdefault(a.principal, []).append(a)
            for e in b.edges:
                m.add_edge(e)
        return m

    def add_edge(self, e: Edge) -> bool:
        k = (e.type, e.src, e.dst)
        if k in self._edge_keys:
            return False
        self._edge_keys.add(k)
        self.edges.append(e)
        self._groups_cache.clear()
        return True

    def clone(self) -> "IdentityModel":
        c = IdentityModel()
        c.nodes, c.policies, c.caveats = dict(self.nodes), dict(self.policies), {k: list(v) for k, v in self.caveats.items()}
        c.attachments = {k: list(v) for k, v in self.attachments.items()}
        c.edges, c._edge_keys = list(self.edges), set(self._edge_keys)
        return c

    def groups_of(self, key: str) -> List[str]:
        """Transitive MEMBER_OF closure (cycle-safe), excluding the node itself."""
        if key in self._groups_cache:
            return self._groups_cache[key]
        seen: List[str] = []
        stack = [key]
        done = {key}
        while stack:
            cur = stack.pop()
            for e in self.edges:
                if e.type == "MEMBER_OF" and e.src == cur and e.dst not in done:
                    done.add(e.dst)
                    seen.append(e.dst)
                    stack.append(e.dst)
        self._groups_cache[key] = seen
        return seen

    def provider_of(self, key: str) -> Optional[str]:
        n = self.nodes.get(key)
        return n.provider if n else None


@dataclass
class Evaluation:
    result: str
    principal: str
    resource: str
    action: str
    provider: str
    trace: List[str] = field(default_factory=list)
    policy_refs: List[str] = field(default_factory=list)
    conditions: List[str] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)          # things that could change the answer (missing documents, unevaluated conditions)
    unresolved_context: List[str] = field(default_factory=list)  # layers the collection never saw
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    evaluation_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def as_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()


# ------------------------------------------------------------------------------------------------ AWS
@dataclass
class Stmt:
    effect: str
    actions: List[str]
    not_actions: List[str]
    resources: List[str]
    not_resources: List[str]
    conditions: List[str]
    policy: str
    ref: str
    cond_raw: Optional[Dict[str, Any]] = None


def aws_statements(pol: Policy) -> List[Stmt]:
    out: List[Stmt] = []
    for i, st in enumerate(as_list(pol.document.get("Statement"))):
        if not isinstance(st, dict) or st.get("Effect") not in ("Allow", "Deny"):
            continue
        conds = [f"{op}:{k}" for op, body in (st.get("Condition") or {}).items() for k in (body or {})]
        out.append(Stmt(st["Effect"], as_list(st.get("Action")), as_list(st.get("NotAction")), as_list(st.get("Resource")), as_list(st.get("NotResource")), conds, pol.key, f"{pol.name}[{st.get('Sid') or i}]", st.get("Condition") or None))
    return out


def _res_match(pat: str, resource: str) -> Tuple[bool, bool]:
    """(matches, uses_policy_variable). A pattern containing ${...} is matched with the variable as '*' and flagged unresolved."""
    if "${" in pat:
        import re
        return match_glob(re.sub(r"\$\{[^}]*\}", "*", pat), resource), True
    return match_glob(pat, resource), False


def stmt_matches(s: Stmt, action: str, resource: str) -> Tuple[bool, List[str]]:
    """Does the statement cover (action, resource)? Second value: extra unresolved notes (policy variables)."""
    notes: List[str] = []
    if s.actions:
        if not any(match_glob(a, action, True) for a in s.actions):
            return False, notes
    elif s.not_actions:
        if any(match_glob(a, action, True) for a in s.not_actions):
            return False, notes
    else:
        return False, notes
    if s.resources:
        hit = False
        for p in s.resources:
            ok, var = _res_match(p, resource)
            if ok:
                hit = True
                if var:
                    notes.append(f"policy variable in Resource {p!r}")
        if not hit:
            return False, notes
    elif s.not_resources:
        if any(_res_match(p, resource)[0] for p in s.not_resources):
            return False, notes
    else:
        return False, notes
    return True, notes


@dataclass
class Prepared:
    allow: List[Stmt]
    deny: List[Stmt]
    boundary: Optional[List[Stmt]]
    unresolved: List[str]
    sources: List[str]


class AwsEvaluator:
    CONTEXT = ["Organizations service control policies were not collected", "Resource-based policies were not collected", "Session policies are unknown"]

    def __init__(self, model: IdentityModel):
        self.m = model
        self._prep: Dict[str, Prepared] = {}

    def prepare(self, principal: str, inherit: bool = True) -> Prepared:
        """`inherit=False` considers only policies attached to the node itself (used to find which node HOLDS a capability)."""
        ck = (principal, inherit)
        if ck in self._prep:
            return self._prep[ck]
        allow: List[Stmt] = []
        deny: List[Stmt] = []
        boundary: Optional[List[Stmt]] = None
        unresolved: List[str] = []
        sources: List[str] = []
        owners = [principal] + ([g for g in self.m.groups_of(principal) if self.m.provider_of(g) == "aws"] if inherit else [])
        for owner in owners:
            for a in self.m.attachments.get(owner, []):
                pol = self.m.policies.get(a.policy)
                if a.role == "trust":
                    continue
                if pol is None:
                    unresolved.append(f"policy document {a.policy} attached to {owner} was not collected")
                    continue
                sts = aws_statements(pol)
                if a.role == "boundary" and owner == principal:
                    boundary = (boundary or []) + sts
                elif a.role == "identity":
                    sources.append(pol.key)
                    for s in sts:
                        (allow if s.effect == "Allow" else deny).append(s)
        for a in self.m.attachments.get(principal, []):
            if a.role == "boundary" and a.policy not in self.m.policies:
                boundary = boundary or []
        p = Prepared(allow, deny, boundary, unresolved, sources)
        self._prep[ck] = p
        return p

    def evaluate(self, principal: str, action: str, resource: str, inherit: bool = True, context: Optional[Dict[str, Any]] = None) -> Evaluation:
        """`context` is the request context (aws:SourceIp, aws:MultiFactorAuthPresent, aws:username, tags ...). A condition whose keys are in the
        context is really evaluated; a condition that needs a key that is not supplied keeps the result CONDITIONAL (never ALLOWED)."""
        from siorf.identity.conditions import eval_condition
        n = self.m.nodes.get(principal)
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "aws", unresolved_context=list(self.CONTEXT))
        if n is None or n.provider != "aws":
            ev.trace.append("principal is not an AWS identity in this model")
            return ev
        prep = self.prepare(principal, inherit)
        ev.unresolved += prep.unresolved
        ctx = dict(context or {})
        if "aws:username" not in {k.lower() for k in ctx} and n.kind == "user":
            ctx["aws:username"] = n.name                      # known from the principal itself
        cond_deny: List[Tuple[Stmt, List[str]]] = []
        for s in prep.deny:
            hit, notes = stmt_matches(s, action, resource)
            if not hit:
                continue
            cv, unres = eval_condition(s.cond_raw, ctx)
            if cv is False:
                ev.trace.append(f"Deny {s.ref} matches the action but its condition is false for the supplied context: it does not apply")
                continue
            if cv is None or notes:
                cond_deny.append((s, unres or notes))
                ev.trace.append(f"Deny {s.ref} matches but depends on unevaluated {unres or notes}: may deny")
                continue
            ev.result, ev.confidence = DENIED, 1.0
            ev.policy_refs.append(s.ref)
            ev.trace.append(f"explicit Deny in {s.ref} matches {action} on {resource}" + (" and its condition holds for the supplied context" if s.cond_raw else "") + ": explicit deny overrides every Allow")
            return ev
        unc: List[Tuple[Stmt, List[str]]] = []
        con: List[Tuple[Stmt, List[str]]] = []
        for s in prep.allow:
            hit, notes = stmt_matches(s, action, resource)
            if not hit:
                continue
            cv, unres = eval_condition(s.cond_raw, ctx)
            if cv is False:
                ev.trace.append(f"Allow {s.ref} matches but its condition is false for the supplied context: it does not apply")
                continue
            if cv is True and not notes:
                unc.append((s, []))
            else:
                con.append((s, unres + notes))
        if not unc and not con:
            ev.result, ev.confidence = (UNKNOWN, 0.4) if prep.unresolved else (DENIED, 0.9)
            ev.trace.append("no applicable Allow statement" + ("; but some attached policy documents are missing, so the answer is UNKNOWN" if prep.unresolved else ": implicit deny"))
            return ev
        if prep.boundary is not None:
            bm: List[Tuple[Stmt, List[str]]] = []
            for s in prep.boundary:
                if s.effect != "Allow":
                    continue
                hit, nt = stmt_matches(s, action, resource)
                if not hit:
                    continue
                cv, unres = eval_condition(s.cond_raw, ctx)
                if cv is False:
                    continue
                bm.append((s, [] if (cv is True and not nt) else unres + nt))
            if not bm:
                ev.result, ev.confidence = DENIED, 0.95
                ev.trace.append("an Allow exists but the permissions boundary does not allow the action: boundary limits the maximum permissions")
                ev.policy_refs += [s.ref for s, _ in unc + con]
                return ev
            if not any(not c for _, c in bm):
                con, unc = unc + con, []
                ev.trace.append("the permissions boundary allows the action only under unevaluated conditions")
            else:
                ev.trace.append("permissions boundary allows the action")
        ev.policy_refs += [s.ref for s, _ in (unc or con)]
        if unc and not cond_deny and not prep.unresolved:
            ev.result, ev.confidence = ALLOWED, 0.9       # < 1.0: SCPs / resource policies / session policies were not collected
            ev.trace.append(f"Allow in {unc[0][0].ref} applies" + (" (its condition holds for the supplied context)" if unc[0][0].cond_raw else " unconditionally") + "; no applicable Deny")
            return ev
        ev.result, ev.confidence = CONDITIONAL, 0.6
        for s, c in con:
            ev.conditions += c or s.conditions
        for s, c in cond_deny:
            ev.conditions += [f"possible Deny {s.ref}: {x}" for x in (c or ["policy variable"])]
        ev.trace.append("an Allow applies, but a conditional Deny or a missing policy document may override it" if unc else "Allow applies only under conditions that could not be decided from the supplied context")
        ev.conditions = sorted(set(ev.conditions))
        return ev
    def holds_admin(self, principal: str, inherit: bool = False) -> bool:
        """Account-admin equivalent: an unconditional Allow of '*' on '*' that survives deny/boundary for two canary actions."""
        prep = self.prepare(principal, inherit)
        if not any(s.actions and any(a == "*" for a in s.actions) and any(r == "*" for r in s.resources) and not s.conditions for s in prep.allow):
            return False
        return all(self.evaluate(principal, a, "*", inherit).result == ALLOWED for a in ("iam:CreateUser", "s3:DeleteBucket"))


# ------------------------------------------------------------------------------------------------ Kubernetes
def k8s_rules(model: IdentityModel, principal: str, inherit: bool = True) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Every RBAC rule that applies to the principal (directly or through groups), with the namespace scope it is limited to ('' = cluster)."""
    rules: List[Dict[str, Any]] = []
    unresolved: List[str] = []
    for owner in [principal] + ([g for g in model.groups_of(principal) if model.provider_of(g) == "kubernetes"] if inherit else []):
        for a in model.attachments.get(owner, []):
            pol = model.policies.get(a.policy)
            if pol is None:
                unresolved.append(f"role {a.policy} bound to {owner} was not collected")
                continue
            for i, r in enumerate(pol.document.get("rules") or []):
                rules.append({"rule": r, "scope": a.scope, "role": pol.name, "binding_subject": owner, "ref": f"{pol.name}.rules[{i}]"})
    return rules, unresolved


def _k8s_hit(rule: Dict[str, Any], verb: str, group: str, resource: str, name: Optional[str]) -> Tuple[bool, bool]:
    verbs, groups, res = as_list(rule.get("verbs")), as_list(rule.get("apiGroups")), as_list(rule.get("resources"))
    if not (("*" in verbs or verb in verbs) and ("*" in groups or group in groups)):
        return False, False
    base = resource.split("/")[0]
    if not ("*" in res or resource in res or f"{base}/*" in res or (("/" not in resource) and base in res)):
        return False, False
    names = as_list(rule.get("resourceNames"))
    if names and name is None:
        return True, True                       # restricted to named objects and the target name is unknown
    if names and name not in names:
        return False, False
    return True, False


class K8sEvaluator:
    CONTEXT = ["Webhook/ABAC authorizers and admission controllers were not collected"]

    def __init__(self, model: IdentityModel):
        self.m = model

    def evaluate(self, principal: str, action: str, resource: str, context: Optional[Dict[str, Any]] = None) -> Evaluation:
        ctx = context or {}
        ns, name = ctx.get("namespace") or "", ctx.get("name")
        # resource syntax: "<apiGroup>/<resource>[/<subresource>]", the core group written as "core" ("core/pods/exec"); no slash = core group
        if "/" in resource:
            group, res = resource.split("/", 1)
            group = "" if group == "core" else group
        else:
            group, res = "", resource
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "kubernetes", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "kubernetes":
            ev.trace.append("principal is not a Kubernetes identity in this model")
            return ev
        rules, unresolved = k8s_rules(self.m, principal)
        ev.unresolved += unresolved
        hits: List[Dict[str, Any]] = []
        cond = False
        for r in rules:
            if r["scope"] and r["scope"] != ns:
                continue                         # a RoleBinding only grants within its own namespace
            hit, restricted = _k8s_hit(r["rule"], action, group, res, name)
            if hit:
                hits.append(r)
                cond = cond or restricted
        if hits:
            ev.policy_refs = [h["ref"] for h in hits]
            ev.trace.append(f"RBAC rule {hits[0]['ref']} (role {hits[0]['role']}, via {hits[0]['binding_subject'].rsplit(':', 1)[-1]}, scope {hits[0]['scope'] or 'cluster-wide'}) allows {action} {resource}")
            if cond and all(_k8s_hit(h['rule'], action, group, res, name)[1] for h in hits):
                ev.result, ev.confidence, ev.conditions = CONDITIONAL, 0.6, ["rule is limited by resourceNames; the target object name was not given"]
            else:
                ev.result, ev.confidence = ALLOWED, 0.95
            return ev
        ev.result, ev.confidence = (UNKNOWN, 0.4) if unresolved else (DENIED, 0.85)
        ev.trace.append("no RBAC rule grants this (RBAC is additive; absence = denied by RBAC)" + ("; some bound roles are missing from the export" if unresolved else ""))
        return ev


# ------------------------------------------------------------------------------------------------ Linux sudo
def _sudo_command_matches(spec: str, requested: str) -> bool:
    """sudoers semantics: `ALL` is anything; a command without arguments allows any arguments; `""` allows none; otherwise the
    requested arguments must match the listed ones (wildcards allowed)."""
    if spec == "ALL":
        return True
    want, got = spec.split(None, 1), requested.split(None, 1)
    if not want or not got or not match_glob(want[0], got[0]):
        return False
    if len(want) == 1:
        return True
    args = " ".join(got[1].split()) if len(got) > 1 else ""
    expected = " ".join(want[1].split())
    return args == "" if expected == '""' else match_glob(expected, args)


class LinuxEvaluator:
    CONTEXT = ["PAM, LDAP/SSSD and Host_Alias restrictions were not evaluated"]

    def __init__(self, model: IdentityModel):
        self.m = model

    def evaluate(self, principal: str, action: str, resource: str, context: Optional[Dict[str, Any]] = None) -> Evaluation:
        runas = (context or {}).get("runas", "root")
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "linux", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "linux":
            ev.trace.append("principal is not a Linux identity in this model")
            return ev
        if action != "sudo":
            ev.trace.append("only the 'sudo' action is modelled for Linux")
            return ev
        hits: List[Tuple[Policy, bool]] = []
        for owner in [principal] + [g for g in self.m.groups_of(principal) if self.m.provider_of(g) == "linux"]:
            for a in self.m.attachments.get(owner, []):
                pol = self.m.policies.get(a.policy)
                if not pol or pol.kind != "sudo":
                    continue
                d = pol.document
                if not any(r in ("ALL", runas) for r in d["runas"]):
                    continue
                if any(_sudo_command_matches(c, resource) for c in d["commands"]):
                    hits.append((pol, d["nopasswd"]))
        if not hits:
            ev.result, ev.confidence = DENIED, 0.8
            ev.trace.append(f"no sudo rule lets this identity run {resource!r} as {runas}")
            return ev
        ev.policy_refs = [p.key for p, _ in hits]
        if any(nopw for _, nopw in hits):
            ev.result, ev.confidence = ALLOWED, 0.9
            ev.trace.append(f"sudo rule {hits[0][0].key} allows it without a password (NOPASSWD)")
        else:
            ev.result, ev.confidence, ev.conditions = CONDITIONAL, 0.7, ["sudo requires the invoking user's password (and a tty unless configured otherwise)"]
            ev.trace.append(f"sudo rule {hits[0][0].key} allows it after password authentication")
        return ev


# ------------------------------------------------------------------------------------------------ entry point
class PermissionEngine:
    def __init__(self, model: IdentityModel):
        self.model = model
        self.aws, self.k8s, self.linux = AwsEvaluator(model), K8sEvaluator(model), LinuxEvaluator(model)

    def evaluate(self, principal: str, action: str, resource: str, context: Optional[Dict[str, Any]] = None) -> Evaluation:
        prov = self.model.provider_of(principal)
        if prov == "aws":
            ev = self.aws.evaluate(principal, action, resource, True, context)
        elif prov == "kubernetes":
            ev = self.k8s.evaluate(principal, action, resource, context)
        elif prov == "linux":
            ev = self.linux.evaluate(principal, action, resource, context)
        elif prov in ("active_directory", "entra", "azure", "gcp"):
            from siorf.identity import providers
            ev = providers.evaluate(self.model, prov, principal, action, resource, context)
        else:
            ev = Evaluation(NOT_EVALUATED, principal, resource, action, prov or "unknown", trace=["principal not found or provider has no evaluator"])
        n = self.model.nodes.get(principal)
        if n and n.evidence:
            ev.evidence.append(n.evidence.as_dict())
        for ref in ev.policy_refs[:5]:
            pol = next((p for p in self.model.policies.values() if ref.startswith(p.name) or ref.startswith(p.key)), None)
            if pol and pol.evidence:
                ev.evidence.append(pol.evidence.as_dict())
        return ev
