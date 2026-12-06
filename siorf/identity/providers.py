"""Evaluators, held capabilities, derived edges and privilege-finding rules for Active Directory, Entra ID, Azure RBAC and GCP IAM.

Same contract as the AWS/Kubernetes/Linux code in engine.py/analysis.py: configuration reachability only, unknown context => CONDITIONAL/UNKNOWN (never ALLOWED),
every result names what the collection could not see. Hooks are called from PermissionEngine.evaluate, analysis.own_capabilities / derive_edges / privilege_findings.
"""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from siorf.identity.collectors import ad as ad_mod
from siorf.identity.engine import ALLOWED, CONDITIONAL, DENIED, UNKNOWN, Evaluation, IdentityModel, NOT_EVALUATED
from siorf.identity.model import Edge, as_list, match_glob

EXT = ("active_directory", "entra", "azure", "gcp")


def _closure(model: IdentityModel, key: str, provider: str) -> List[str]:
    return [key] + [g for g in model.groups_of(key) if model.provider_of(g) == provider]


# ================================================================================================ Active Directory
class AdEvaluator:
    CONTEXT = ["ACL inheritance/propagation flags and object-type scoping beyond the known GUIDs are not evaluated", "Kerberos runtime policy and GPO contents were not collected"]
    NEED = {"AddMember": ({"GenericAll", "GenericWrite", "WriteProperty", "Self"}, ad_mod.GUID_MEMBER), "ForceChangePassword": ({"GenericAll", "ControlAccess"}, ad_mod.GUID_FORCE_CHANGE_PW),
            "WriteDacl": ({"GenericAll", "WriteDacl"}, None), "WriteOwner": ({"GenericAll", "WriteOwner"}, None), "GenericAll": ({"GenericAll"}, None), "GenericWrite": ({"GenericAll", "GenericWrite"}, None)}

    def __init__(self, m: IdentityModel):
        self.m = m

    def evaluate(self, principal: str, action: str, resource: str, ctx: Optional[Dict[str, Any]] = None) -> Evaluation:
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "active_directory", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "active_directory":
            ev.trace.append("principal is not an Active Directory identity in this model")
            return ev
        closure = _closure(self.m, principal, "active_directory")
        target = resource if resource in self.m.nodes else next((k for k, x in self.m.nodes.items() if x.provider == "active_directory" and x.name.lower() == resource.lower()), None)
        if action == "memberOf":
            hit = target in closure and target != principal
            ev.result, ev.confidence = (ALLOWED, 0.95) if hit else (DENIED, 0.8)
            ev.trace.append(f"{n.name} is {'(transitively) a member' if hit else 'not a member'} of {resource} through the collected nesting" + ("" if hit else "; memberships outside the export are unknown"))
            return ev
        if target is None:
            ev.trace.append("target object is not in the export")
            return ev
        acl = self.m.nodes[target].attrs.get("acl")
        if acl is None:
            ev.result, ev.confidence = UNKNOWN, 0.3
            ev.trace.append("the object's security descriptor was not collected")
            return ev
        if action == "DCSync":
            sids = {self.m.nodes[c].attrs.get("sid") for c in closure} | {"S-1-1-0", "S-1-5-11"}
            got = {a["object_type"] for a in acl if a["type"] == "allow" and a["trustee"] in sids and a["object_type"] in (ad_mod.GUID_DS_REPL, ad_mod.GUID_DS_REPL_ALL)}
            ev.result, ev.confidence = (ALLOWED, 0.9) if got == {ad_mod.GUID_DS_REPL, ad_mod.GUID_DS_REPL_ALL} else (DENIED, 0.8)
            ev.trace.append("both DS-Replication-Get-Changes and Get-Changes-All are granted" if ev.result == ALLOWED else "the replication rights pair is not granted to this identity or its groups")
            return ev
        need, guid = self.NEED.get(action, ({action}, None))
        sids = {self.m.nodes[c].attrs.get("sid") for c in closure} | {"S-1-1-0", "S-1-5-11"}
        for a in acl:
            if a["trustee"] in sids and a["type"] == "deny" and set(a["rights"]) & need and (guid is None or a["object_type"] in (None, guid)):
                ev.result, ev.confidence = DENIED, 0.9
                ev.trace.append(f"an explicit deny ACE for {a['trustee']} covers {action}")
                return ev
        for a in acl:
            if a["trustee"] in sids and a["type"] == "allow" and set(a["rights"]) & need and (guid is None or a["object_type"] in (None, guid)):
                ev.result, ev.confidence = ALLOWED, 0.85
                ev.policy_refs = [f"ACE {sorted(a['rights'])} for {a['trustee']}"]
                ev.trace.append(f"an allow ACE ({sorted(a['rights'])}) for {a['trustee']} (the identity or one of its groups) covers {action} on {self.m.nodes[target].name}")
                return ev
        ev.result, ev.confidence = DENIED, 0.8
        ev.trace.append("no collected ACE grants this; ACEs for trustees outside the export are unknown")
        return ev


def ad_capabilities(model: IdentityModel, key: str) -> List[Dict[str, Any]]:
    a = model.nodes[key].attrs
    out: List[Dict[str, Any]] = []
    if a.get("privileged_group"):
        out.append({"capability": "ad.privileged_group", "severity": a.get("privileged_severity", "high"), "detail": f"is the privileged group {a['privileged_group']}"})
    if a.get("domain_acl_rights"):
        out.append({"capability": "ad.domain_control", "severity": "critical", "detail": "holds GenericAll/WriteDacl/WriteOwner on the domain object"})
    if {ad_mod.GUID_DS_REPL, ad_mod.GUID_DS_REPL_ALL} <= set(a.get("dcsync_guids", [])):
        out.append({"capability": "ad.dcsync", "severity": "critical", "detail": "holds DS-Replication-Get-Changes and Get-Changes-All on the domain (directory replication rights)"})
    return out


def _ad_priv_member(model: IdentityModel, key: str) -> Optional[str]:
    for g in model.groups_of(key):
        if model.nodes.get(g) and model.nodes[g].attrs.get("privileged_group"):
            return model.nodes[g].attrs["privileged_group"]
    return None


def ad_findings(view, add: Callable) -> None:
    m = view.model
    for k, n in m.nodes.items():
        if n.provider != "active_directory" or n.kind in ("group", "account"):
            continue
        a, priv = n.attrs, _ad_priv_member(m, k)
        if not a.get("enabled", True):
            continue
        if a.get("spn") and n.kind in ("user", "service_account") and "$" not in n.name:
            add("kerberoastable_config", f"{n.name} has an SPN and is a Kerberoasting candidate", "high" if priv else "medium", k, ", ".join(a["spn"][:2]), a["spn"][:5],
                f"User account {n.name} carries a Service Principal Name{' and is (transitively) in ' + priv if priv else ''}. Any domain user can request its service ticket and attack the account password offline." + (" The account password strength is not collected." if True else ""),
                "Use a group-managed service account, a long random password (>= 25 chars) and AES-only encryption; remove the SPN if unused.")
        if a.get("no_preauth"):
            add("asrep_roastable_config", f"{n.name} does not require Kerberos pre-authentication", "high" if priv else "medium", k, n.name, ["DONT_REQ_PREAUTH"], "Pre-authentication is disabled, so AS-REP material can be requested without credentials.", "Clear the DONT_REQ_PREAUTH flag.")
        if a.get("delegation_unconstrained") and not a.get("is_dc"):
            add("unconstrained_delegation", f"{n.name} is trusted for unconstrained delegation", "critical" if n.kind == "host" else "high", k, n.name, ["TRUSTED_FOR_DELEGATION"],
                "Any account that authenticates to this principal leaves a forwardable TGT on it; compromising it compromises those accounts.", "Replace with constrained or resource-based constrained delegation; mark sensitive accounts 'cannot be delegated'.")
        if a.get("delegation_protocol_transition") and a.get("delegation_targets"):
            add("constrained_delegation_protocol_transition", f"{n.name} may delegate to {len(a['delegation_targets'])} service(s) with protocol transition", "high", k, ", ".join(a["delegation_targets"][:2]), a["delegation_targets"][:5],
                "With protocol transition it can obtain service tickets to the listed services on behalf of any user not marked sensitive.", "Remove protocol transition or the target SPNs; prefer resource-based constrained delegation.")
        if priv and a.get("password_never_expires") and n.kind in ("user", "service_account"):
            add("privileged_password_never_expires", f"{n.name} is privileged and its password never expires", "medium", k, priv, ["DONT_EXPIRE"], "A privileged account with a non-expiring password widens the window in which a leaked password stays valid.", "Enforce rotation or move to a managed service account.")
        if a.get("admin_count") == 1 and not priv and n.kind in ("user", "service_account"):
            add("stale_admincount", f"{n.name} has adminCount=1 but is not in a privileged group", "low", k, n.name, ["adminCount=1"], "The account was once privileged; AdminSDHolder may still protect it with a locked-down ACL (a common sign of leftover privilege).", "Review the account and reset adminCount/inheritance if it is no longer privileged.")
    for e in m.edges:
        if e.type == "TRUSTS" and m.nodes.get(e.src) and m.nodes.get(e.dst) and m.nodes[e.src].provider == "active_directory" and e.detail.get("trust_direction") and any("SID filtering" in c for c in e.conditions):
            add("cross_domain_trust_risk", f"trust with {m.nodes[e.dst].name} has SID filtering disabled", "high", e.src, e.dst, e.conditions, "Without SID filtering a principal in the trusted domain can present privileged SIDs from SID history and gain rights here.", "Enable quarantine/SID filtering on the trust.", [e.evidence.as_dict()] if e.evidence else [])
    priv_objs = [k for k, n in m.nodes.items() if n.provider == "active_directory" and (n.attrs.get("privileged_group") or n.kind == "account")]
    sid_name = {n.attrs.get("sid"): k for k, n in m.nodes.items() if n.provider == "active_directory" and n.attrs.get("sid")}
    for tgt in priv_objs:
        for ace in m.nodes[tgt].attrs.get("acl", []) or []:
            if ace["type"] != "allow" or not ({"GenericAll", "WriteDacl", "WriteOwner", "GenericWrite"} & set(ace["rights"])):
                continue
            who = sid_name.get(ace["trustee"])
            if who and who != tgt and not m.nodes[who].attrs.get("privileged_group") and who not in m.groups_of(tgt) and not _ad_priv_member(m, who):
                add("dangerous_acl_on_privileged_object", f"{m.nodes[who].name} holds {sorted(ace['rights'])} on {m.nodes[tgt].name}", "critical", who, tgt, [f"ACE {sorted(ace['rights'])}"],
                    f"A non-privileged principal can modify the ACL/membership of the privileged object {m.nodes[tgt].name}, which is equivalent to controlling it.", "Remove the ACE or move the principal into a tiered administrative group.", [m.nodes[tgt].evidence.as_dict()] if m.nodes[tgt].evidence else [])


# ================================================================================================ Entra ID
ENTRA_CRITICAL = {"global administrator", "privileged role administrator", "privileged authentication administrator"}
ENTRA_APPADMIN = {"application administrator", "cloud application administrator"}
ENTRA_HIGH = {"user administrator", "authentication administrator", "groups administrator", "exchange administrator", "sharepoint administrator", "intune administrator", "security administrator"}
GRAPH_CRITICAL = {"RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All", "Application.ReadWrite.All", "Directory.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess", "User.ReadWrite.All"}
GRAPH_HIGH = {"Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Sites.FullControl.All", "Group.ReadWrite.All", "RoleManagement.Read.Directory", "Directory.Read.All"}
RISKY_SCOPES = {"Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All", "offline_access"}


class EntraEvaluator:
    CONTEXT = ["PIM eligible/time-bound assignments, Conditional Access and administrative units were not collected"]

    def __init__(self, m: IdentityModel):
        self.m = m

    def evaluate(self, principal: str, action: str, resource: str, ctx: Optional[Dict[str, Any]] = None) -> Evaluation:
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "entra", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "entra":
            ev.trace.append("principal is not an Entra ID identity in this model")
            return ev
        closure = _closure(self.m, principal, "entra")
        if action == "role":
            via = [e for e in self.m.edges if e.type == "ASSIGNED_ROLE" and e.src in closure and (self.m.nodes[e.dst].attrs.get("role_name") or "").lower() == resource.lower()]
            ev.result, ev.confidence = (ALLOWED, 0.9) if via else (DENIED, 0.75)
            ev.trace.append((f"holds directory role {resource} {'directly' if via[0].src == principal else 'through group ' + self.m.nodes[via[0].src].name} (active assignment)" if via else f"no active assignment of {resource}; PIM-eligible assignments are not collected"))
            if via and via[0].evidence:
                ev.evidence.append(via[0].evidence.as_dict())
            return ev
        if action == "graph-permission":
            has = resource in (n.attrs.get("app_permissions") or [])
            ev.result, ev.confidence = (ALLOWED, 0.9) if has else (DENIED, 0.75)
            ev.trace.append(f"application permission {resource} {'is' if has else 'is not'} granted to this service principal (admin-consented app role assignment)")
            return ev
        ev.trace.append("supported actions: 'role' (resource = directory role name) and 'graph-permission' (resource = permission name)")
        return ev


def entra_capabilities(model: IdentityModel, key: str) -> List[Dict[str, Any]]:
    n, out = model.nodes[key], []
    if n.kind == "role":
        rn = (n.attrs.get("role_name") or n.name).lower()
        if rn in ENTRA_CRITICAL:
            out.append({"capability": "entra.privileged_role", "severity": "critical", "detail": f"directory role {n.name}"})
        elif rn in ENTRA_APPADMIN:
            out.append({"capability": "entra.app_admin", "severity": "high", "detail": f"{n.name} can add credentials to any application/service principal"})
        elif rn in ENTRA_HIGH:
            out.append({"capability": "entra.admin_role", "severity": "high", "detail": f"directory role {n.name}"})
    perms = set(n.attrs.get("app_permissions") or [])
    if perms & GRAPH_CRITICAL:
        out.append({"capability": "entra.graph_privileged", "severity": "critical", "detail": f"application permissions {sorted(perms & GRAPH_CRITICAL)} allow rewriting directory/role state"})
    elif perms & GRAPH_HIGH:
        out.append({"capability": "entra.graph_high", "severity": "high", "detail": f"application permissions {sorted(perms & GRAPH_HIGH)}"})
    return out


def entra_derive(model: IdentityModel, caps: Callable[[str], List[Dict[str, Any]]]) -> List[Edge]:
    out: List[Edge] = []
    holders = [k for k, n in model.nodes.items() if n.provider == "entra" and n.kind == "service_account" and caps(k)]
    for rk, rn in model.nodes.items():
        if rn.provider == "entra" and rn.kind == "role" and (rn.attrs.get("role_name") or "").lower() in ENTRA_APPADMIN:
            for sp in holders:
                out.append(Edge("CAN_IMPERSONATE", rk, sp, "inferred", [], "escalation-primitive", rn.evidence, {"gives_access_as_target": True, "mechanism": f"{rn.name} can add a client secret/certificate to {model.nodes[sp].name} and sign in as it", "action": "AddCredential"}))
    for e in list(model.edges):
        if e.type == "MANAGES" and e.detail.get("relationship") == "owner" and e.dst in model.nodes and model.nodes[e.dst].provider == "entra":
            out.append(Edge("CAN_IMPERSONATE", e.src, e.dst, "inferred", [], "escalation-primitive", e.evidence, {"gives_access_as_target": True, "mechanism": f"owner of {model.nodes[e.dst].name} can add credentials to it and sign in as it", "action": "AddCredential"}))
    return out


def entra_findings(view, add: Callable) -> None:
    m = view.model
    crit_roles = {k for k, n in m.nodes.items() if n.provider == "entra" and n.kind == "role" and k in view.caps}
    for k, n in m.nodes.items():
        if n.provider != "entra" or n.kind not in ("user", "service_account"):
            continue
        reach = [e.dst for c in [k] + m.groups_of(k) for e in m.edges if e.type == "ASSIGNED_ROLE" and e.src == c and e.dst in crit_roles]
        if reach and n.attrs.get("guest"):
            add("external_identity_privileged", f"guest {n.name} holds a privileged directory role", "high", k, m.nodes[reach[0]].name, [m.nodes[r].name for r in reach],
                "An external (guest) identity holds a privileged directory role; its home tenant, not yours, controls its sign-in security.", "Remove the role from guests or use a dedicated, protected internal account.")
        last = n.attrs.get("last_sign_in")
        if reach and last:
            try:
                d = dt.datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if (dt.datetime.now(d.tzinfo) - d).days > 90:
                    add("stale_privileged_identity", f"{n.name} holds a privileged role but has not signed in for over 90 days", "medium", k, m.nodes[reach[0]].name, [f"last sign-in {last}"], "A dormant privileged identity is an unmonitored path to administrator access.", "Remove the assignment or disable the account.")
            except ValueError:
                pass
        for g in n.attrs.get("consent_grants") or []:
            if str(g.get("consent_type")).lower() == "allprincipals" and set(g.get("scope") or []) & RISKY_SCOPES:
                add("risky_consent_grant", f"{n.name} has tenant-wide delegated consent to {sorted(set(g['scope']) & RISKY_SCOPES)}", "high", k, n.name, g["scope"][:6],
                    "An admin consented for all users to delegated permissions that allow reading/writing mail, files or directory data.", "Revoke the consent or restrict the app with assignment-required and user-scoped consent.")


# ================================================================================================ Azure RBAC
def _lower(xs: Iterable[Any]) -> List[str]:
    return [str(x).lower() for x in xs]


def _az_covers(scope: str, resource: str) -> bool:
    scope, resource = scope.lower().rstrip("/"), resource.lower().rstrip("/")
    return scope == "" or resource == scope or resource.startswith(scope + "/")


def _az_allows(perms: List[Dict[str, Any]], action: str, plane: str) -> bool:
    keys = ("dataActions", "notDataActions") if plane == "data" else ("actions", "notActions")
    for p in perms:
        if any(match_glob(a, action, True) for a in as_list(p.get(keys[0]))) and not any(match_glob(a, action, True) for a in as_list(p.get(keys[1]))):
            return True
    return False


def _az_level(model: IdentityModel, scope: str) -> str:
    n = model.nodes.get(scope.lower())
    t = str((n.attrs.get("scope_type") if n else "") or "").lower()
    if t:
        return {"managementgroup": "mg", "subscription": "sub", "resourcegroup": "rg"}.get(t, "resource")
    s = scope.lower().strip("/").split("/")
    if "managementgroups" in s:
        return "mg"
    return "sub" if len(s) <= 2 else ("rg" if len(s) <= 4 else "resource")


class AzureEvaluator:
    CONTEXT = ["PIM eligible assignments, Entra directory roles, Azure Policy, resource locks and classic administrators were not collected"]

    def __init__(self, m: IdentityModel):
        self.m = m

    def evaluate(self, principal: str, action: str, resource: str, ctx: Optional[Dict[str, Any]] = None) -> Evaluation:
        plane = (ctx or {}).get("plane", "management")
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "azure", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "azure":
            ev.trace.append("principal is not an Azure identity in this model")
            return ev
        owners = _closure(self.m, principal, "azure")
        oid = str(n.attrs.get("object_id") or "").lower()
        for o in owners + ["*"]:
            for a in self.m.attachments.get(o, []):
                pol = self.m.policies.get(a.policy)
                if a.role != "deny" or pol is None or not _az_covers(a.scope, resource):
                    continue
                if oid in pol.document.get("excludePrincipals", []):
                    continue
                if _az_allows(pol.document.get("permissions", []), action, plane):
                    ev.result, ev.confidence, ev.policy_refs = DENIED, 1.0, [pol.name]
                    ev.trace.append(f"deny assignment {pol.name} at {a.scope} covers {action}: deny assignments override role assignments")
                    return ev
        unc, cond, miss = [], [], []
        for o in owners:
            for a in self.m.attachments.get(o, []):
                if a.role != "identity" or not _az_covers(a.scope, resource):
                    continue
                pol = self.m.policies.get(a.policy)
                if pol is None:
                    miss.append(f"role definition {a.policy[-40:]} assigned at {a.scope} was not collected")
                    continue
                if _az_allows(pol.document.get("permissions", []), action, plane):
                    (cond if a.condition else unc).append((pol.name, a))
        ev.unresolved += miss
        if unc and not miss:
            ev.result, ev.confidence, ev.policy_refs = ALLOWED, 0.9, [p for p, _ in unc]
            ev.trace.append(f"role {unc[0][0]} assigned at {unc[0][1].scope} (inherited to {resource}) allows the {plane}-plane action {action}")
        elif unc or cond:
            ev.result, ev.confidence, ev.policy_refs = CONDITIONAL, 0.6, [p for p, _ in unc + cond]
            ev.conditions = sorted({f"ABAC condition: {a.condition['expression'][:80]}" for _, a in cond} | ({"some assigned role definitions are missing"} if miss else set()))
            ev.trace.append("an assignment allows the action only under an ABAC condition that is not evaluated" if cond else "an assignment allows it but other role definitions are missing")
        else:
            ev.result, ev.confidence = (UNKNOWN, 0.4) if miss else (DENIED, 0.85)
            ev.trace.append("no role assignment covering this scope allows the action" + ("; some role definitions are missing" if miss else ""))
        return ev


def azure_capabilities(model: IdentityModel, key: str) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for a in model.attachments.get(key, []):
        pol = model.policies.get(a.policy)
        if a.role != "identity" or pol is None or a.condition:
            continue
        perms = pol.document.get("permissions", [])
        lvl = _az_level(model, a.scope)
        full = _az_allows(perms, "Microsoft.Compute/virtualMachines/delete", "management")
        rbac = _az_allows(perms, "Microsoft.Authorization/roleAssignments/write", "management")
        if lvl in ("mg", "sub"):
            cap = "azure.owner" if (full and rbac) else ("azure.rbac_admin" if rbac else ("azure.contributor" if full else None))
            sev = "critical" if cap in ("azure.owner", "azure.rbac_admin") else "high"
        else:
            cap = "azure.rbac_admin" if rbac else ("azure.contributor" if full else None)
            sev = "high" if rbac else "medium"
        if cap and (cap, a.scope) not in seen:
            seen.add((cap, a.scope))
            out.append({"capability": cap, "severity": sev, "detail": f"{pol.name} assigned at {a.scope}", "scope": a.scope})
    return out


def azure_findings(view, add: Callable) -> None:
    m = view.model
    for k, pol in m.policies.items():
        if pol.provider == "azure" and pol.kind == "role-definition" and str(pol.document.get("type")).lower() == "customrole":
            for p in pol.document.get("permissions", []):
                acts = _lower(as_list(p.get("actions")))
                if "*" in acts or any(a.startswith("microsoft.authorization/") and a.endswith("*") for a in acts):
                    add("custom_role_wildcard", f"custom role {pol.name} grants {', '.join(acts[:3])}", "high", k, pol.name, acts[:6], "A custom role with a wildcard (or Authorization/*) action is effectively an Owner/User Access Administrator role under another name.", "Replace the wildcard with the specific actions required.", [pol.evidence.as_dict()] if pol.evidence else [])
                    break
    for k, caps in view.caps.items():
        n = m.nodes[k]
        if n.provider == "azure" and n.kind == "service_account" and any(c["severity"] in ("critical", "high") and c["capability"].startswith("azure.") for c in caps):
            add("managed_identity_privileged", f"{n.name} (service principal / managed identity) holds {caps[0]['capability']}", "high", k, caps[0].get("scope") or "", [c["detail"] for c in caps], "A workload identity holds broad Azure RBAC; anything running as it inherits that access.", "Scope the assignment to the resource group/resource the workload needs.")


# ================================================================================================ GCP IAM
BASIC = {"roles/owner": ("gcp.owner", "critical"), "roles/editor": ("gcp.editor", "high")}
IMPERSONATION_ROLES = {"roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser", "roles/iam.workloadIdentityUser"}
IMPERSONATION_PERMS = {"iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.actAs", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.signJwt"}


def _gcp_ancestors(model: IdentityModel, resource: str) -> List[str]:
    out, cur = [], resource
    for _ in range(12):
        out.append(cur)
        n = model.nodes.get(f"gcp:{cur}")
        cur = (n.attrs.get("parent") if n else None)
        if not cur:
            break
    return out


class GcpEvaluator:
    CONTEXT = ["IAM Deny policies, organisation-policy constraints, Principal Access Boundaries and Google Groups membership were not collected"]

    def __init__(self, m: IdentityModel):
        self.m = m

    def evaluate(self, principal: str, action: str, resource: str, ctx: Optional[Dict[str, Any]] = None) -> Evaluation:
        ev = Evaluation(NOT_EVALUATED, principal, resource, action, "gcp", unresolved_context=list(self.CONTEXT))
        n = self.m.nodes.get(principal)
        if n is None or n.provider != "gcp":
            ev.trace.append("principal is not a GCP identity in this model")
            return ev
        anc = set(_gcp_ancestors(self.m, resource))
        owners = [principal] + [k for k in ("gcp:allUsers", "gcp:allAuthenticatedUsers") if k in self.m.nodes and k != principal]
        unc, cond, miss = [], [], []
        for o in owners:
            for a in self.m.attachments.get(o, []):
                if a.role != "identity" or a.scope not in anc:
                    continue
                pol = self.m.policies.get(a.policy)
                if pol is not None:
                    hit = action in pol.document.get("permissions", []) or any(p.endswith(".*") and action.startswith(p[:-1]) for p in pol.document.get("permissions", []))
                elif a.policy == "roles/owner":
                    hit = True                                      # roles/owner contains every permission
                else:
                    miss.append(f"permissions of {a.policy} (bound at {a.scope}) are not in the export")
                    continue
                if hit:
                    if a.condition:
                        from siorf.identity.conditions import eval_cel
                        cv, _unres = eval_cel(a.condition.get("expression"), ctx)
                        if cv is False:
                            ev.trace.append(f"binding {a.policy} at {a.scope} would grant it but its condition is false for the supplied context: it does not apply")
                            continue
                        (unc if cv is True else cond).append((a.policy, a))
                    else:
                        unc.append((a.policy, a))
        ev.unresolved += miss
        if unc and not miss:
            ev.result, ev.confidence, ev.policy_refs = ALLOWED, 0.9, [p for p, _ in unc]
            ev.trace.append(f"{unc[0][0]} bound at {unc[0][1].scope} (inherited by {resource}) includes {action}" + (" and its condition holds for the supplied context" if unc[0][1].condition else ""))
        elif unc or cond:
            ev.result, ev.confidence, ev.policy_refs = CONDITIONAL, 0.6, [p for p, _ in unc + cond]
            ev.conditions = sorted({f"binding condition: {(a.condition or {}).get('expression', '')[:80]}" for _, a in cond} | ({"some bound roles' permissions are unknown"} if miss else set()))
            ev.trace.append("a binding grants it only under a condition that could not be decided from the supplied context" if cond else "a binding grants it but other roles' permissions are unknown")
        else:
            ev.result, ev.confidence = (UNKNOWN, 0.4) if miss else (DENIED, 0.8)
            ev.trace.append("no binding on the resource or its ancestors grants it" + ("; some roles' permissions are unknown" if miss else "") + " (group-granted access is invisible without group membership)")
        return ev


def gcp_capabilities(model: IdentityModel, key: str) -> List[Dict[str, Any]]:
    out = []
    for a in model.attachments.get(key, []):
        if a.role != "identity" or a.condition:
            continue
        pol = model.policies.get(a.policy)
        perms = pol.document.get("permissions", []) if pol else []
        if a.policy in BASIC:
            cap, sev = BASIC[a.policy]
            out.append({"capability": cap, "severity": sev, "detail": f"{a.policy} bound at {a.scope}", "scope": a.scope})
        elif any(p.endswith(".setIamPolicy") for p in perms):
            out.append({"capability": "gcp.iam_admin", "severity": "critical", "detail": f"{a.policy} (includes setIamPolicy) bound at {a.scope}", "scope": a.scope})
    return out


def gcp_derive(model: IdentityModel) -> List[Edge]:
    out: List[Edge] = []
    sas = {k: n for k, n in model.nodes.items() if n.provider == "gcp" and n.kind == "service_account" and n.attrs.get("resource_name")}
    for sk, sn in sas.items():
        res = str(sn.attrs["resource_name"])
        project = "/".join(res.split("/")[:2])
        anc = set(_gcp_ancestors(model, project)) | {res}
        for pk, atts in model.attachments.items():
            if pk == sk or model.provider_of(pk) != "gcp":
                continue
            for a in atts:
                if a.role != "identity" or a.scope not in anc:
                    continue
                pol = model.policies.get(a.policy)
                perms = set(pol.document.get("permissions", [])) if pol else set()
                if a.policy in IMPERSONATION_ROLES or (perms & IMPERSONATION_PERMS):
                    out.append(Edge("CAN_IMPERSONATE", pk, sk, "observed" if not a.condition else "inferred", [f"binding condition: {a.condition.get('expression', '')[:80]}"] if a.condition else [], "derived-rule", a.evidence,
                                    {"gives_access_as_target": True, "mechanism": f"{a.policy} bound at {a.scope} lets it mint tokens for / act as {sn.name}", "authorisation": [a.policy]}))
    return out


def gcp_findings(view, add: Callable) -> None:
    m = view.model
    for pk, atts in m.attachments.items():
        n = m.nodes.get(pk)
        if not n or n.provider != "gcp":
            continue
        for a in atts:
            if n.attrs.get("public") and a.role == "identity":
                add("public_binding", f"{n.name} is granted {a.policy} on {a.scope}", "critical", pk, a.scope, [a.policy], "A role is bound to a public principal: anyone on the internet" + (" with a Google account" if n.name == "allAuthenticatedUsers" else "") + " receives those permissions.", "Remove the public member from the binding.", [a.evidence.as_dict()] if a.evidence else [])
            elif a.policy in BASIC and not a.condition and n.kind in ("user", "service_account", "group") and (m.nodes.get(f"gcp:{a.scope}") is not None):
                add("basic_role_binding", f"{n.name} holds the basic role {a.policy} on {a.scope}", "high" if a.policy == "roles/owner" else "medium", pk, a.scope, [a.policy], "Basic roles (Owner/Editor) are very broad and rarely least-privilege.", "Replace with predefined or custom roles that contain only the needed permissions.", [a.evidence.as_dict()] if a.evidence else [])


# ================================================================================================ dispatch
def evaluate(model: IdentityModel, provider: str, principal: str, action: str, resource: str, context: Optional[Dict[str, Any]]) -> Evaluation:
    return {"active_directory": AdEvaluator, "entra": EntraEvaluator, "azure": AzureEvaluator, "gcp": GcpEvaluator}[provider](model).evaluate(principal, action, resource, context)


def capabilities(model: IdentityModel, key: str) -> List[Dict[str, Any]]:
    n = model.nodes[key]
    return {"active_directory": lambda: ad_capabilities(model, key), "entra": lambda: entra_capabilities(model, key), "azure": lambda: azure_capabilities(model, key), "gcp": lambda: gcp_capabilities(model, key)}[n.provider]()


def derive(model: IdentityModel, caps: Callable[[str], List[Dict[str, Any]]]) -> List[Edge]:
    return entra_derive(model, caps) + gcp_derive(model)


def findings(view, add: Callable) -> None:
    ad_findings(view, add)
    entra_findings(view, add)
    azure_findings(view, add)
    gcp_findings(view, add)


def scopes(model: IdentityModel, who: str, level: str) -> List[Dict[str, Any]]:
    """Blast-radius permission scopes for the providers whose grants are role-at-scope assignments."""
    out = []
    for a in model.attachments.get(who, []):
        pol = model.policies.get(a.policy)
        if a.role in ("identity",):
            out.append({"holder": who, "level": level if not a.condition else "conditional", "effect": "Allow", "verbs": [pol.name if pol else a.policy], "resources": [a.scope or "tenant"], "scope": a.scope or "tenant",
                        "policy": a.policy, "unbounded": (model.nodes.get(a.scope.lower()) is not None and _az_level(model, a.scope) in ("mg", "sub")) or a.scope.startswith(("organizations/", "folders/"))})
    return out
