"""Azure RBAC collector (read-only, ARM/Graph-shaped JSON).

Input: {"scopes": [{"id", "type": managementGroup|subscription|resourceGroup|resource, "name", "parent": id|null}],
        "roleDefinitions": [{"id", "roleName", "type": BuiltInRole|CustomRole, "permissions": [{"actions", "notActions", "dataActions", "notDataActions"}], "assignableScopes"}],
        "roleAssignments": [{"id", "principalId", "principalType", "roleDefinitionId", "scope", "condition", "conditionVersion"}],
        "denyAssignments": [{"id", "scope", "denyAssignmentName", "permissions": [...], "principals": [{"id","type"}], "excludePrincipals": [...]}],
        "principals": [{"id", "displayName", "type": User|Group|ServicePrincipal|ManagedIdentity}],
        "groupMembers": {groupId: [principalId]}, "managedIdentities": [{"principalId", "resourceId"}]}
(the output of `az role definition list`, `az role assignment list --all`, `az rest` on deny assignments, and the management-group/subscription/resource-group listings).
Scope inheritance is modelled by the scope tree; management-plane (actions) and data-plane (dataActions) permissions are kept apart.
Not collected (caveats): PIM eligible assignments, Entra directory roles (see the Entra collector), Azure Policy, resource locks, classic administrators, network restrictions.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from siorf.identity.model import Attachment, Bundle, Edge, Evidence, Node, Policy, as_list, need

SOURCE = "azure:arm:authorization"
CAVEATS = ["PIM eligible assignments and Entra directory roles were not collected by this collector",
           "Azure Policy, resource locks, classic administrators and network restrictions were not collected",
           "ABAC role-assignment conditions are not evaluated: such assignments produce CONDITIONAL results"]
KIND = {"user": "user", "group": "group", "serviceprincipal": "service_account", "managedidentity": "service_account", "foreigngroup": "group", "device": "service_account"}


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    need(isinstance(payload, dict) and (payload.get("roleAssignments") is not None or payload.get("roleDefinitions") is not None), "expected {'scopes','roleDefinitions','roleAssignments',...} (Azure RBAC export)")
    ts = collected_at or time.time()
    scopes = [s for s in as_list(payload.get("scopes")) if isinstance(s, dict) and s.get("id")]
    root = next((s["id"] for s in scopes if not s.get("parent")), "azure")
    b = Bundle("azure", root.lower(), ts, caveats=list(CAVEATS))

    def ev(loc: str) -> Evidence:
        return Evidence(SOURCE, loc, ts, scope=root)
    for i, s in enumerate(scopes):
        b.add_node(Node(s["id"].lower(), "scope", s.get("name") or s["id"].rsplit("/", 1)[-1], "azure", {"scope_type": s.get("type"), "parent": (s.get("parent") or "").lower() or None}, ev(f"scopes[{i}]")))
    for i, s in enumerate(scopes):
        if s.get("parent") and s["parent"].lower() in b.nodes:
            b.add_edge(Edge("CONTAINS", s["parent"].lower(), s["id"].lower(), "observed", [], "configuration", ev(f"scopes[{i}].parent")))
    for i, d in enumerate(as_list(payload.get("roleDefinitions"))):
        key = str(d.get("id") or "").lower()
        if not key:
            b.warnings.append(f"roleDefinitions[{i}] has no id and was skipped")
            continue
        name = d.get("roleName") or key.rsplit("/", 1)[-1]
        b.policies[key] = Policy(key, name, "azure", "role-definition", {"roleName": name, "type": d.get("type"), "permissions": as_list(d.get("permissions")), "assignableScopes": as_list(d.get("assignableScopes"))}, ev(f"roleDefinitions[{i}]"))
        b.add_node(Node(key, "policy", name, "azure", {"custom": str(d.get("type")).lower() == "customrole"}, ev(f"roleDefinitions[{i}]")))
    for i, p in enumerate(as_list(payload.get("principals"))):
        pid = str(p.get("id") or "").lower()
        if pid:
            b.add_node(Node(f"azure:principal:{pid}", KIND.get(str(p.get("type")).lower(), "user"), p.get("displayName") or pid, "azure", {"principal_type": p.get("type"), "object_id": pid}, ev(f"principals[{i}]")))

    def pnode(pid: str, ptype: Any, loc: str) -> str:
        key = f"azure:principal:{pid.lower()}"
        if key not in b.nodes:
            b.add_node(Node(key, KIND.get(str(ptype).lower(), "user"), pid, "azure", {"principal_type": ptype, "referenced_by_assignment_only": True}, ev(loc)))
        return key
    for gid, members in (payload.get("groupMembers") or {}).items():
        gk = pnode(gid, "Group", f"groupMembers[{gid}]")
        for m in as_list(members):
            b.add_edge(Edge("MEMBER_OF", pnode(m, "User", f"groupMembers[{gid}]"), gk, "observed", [], "configuration", ev(f"groupMembers[{gid}]")))
    for i, a in enumerate(as_list(payload.get("roleAssignments"))):
        rd = str(a.get("roleDefinitionId") or "").lower()
        if rd not in b.policies:
            b.warnings.append(f"roleAssignments[{i}] references role definition {rd[-40:]} that is not in the export: its permissions are UNKNOWN")
            if rd:
                b.attachments.append(Attachment(pnode(str(a.get("principalId")), a.get("principalType"), f"roleAssignments[{i}]"), rd, "identity", ev(f"roleAssignments[{i}]"), str(a.get("scope") or "").lower()))
            continue
        pk = pnode(str(a.get("principalId")), a.get("principalType"), f"roleAssignments[{i}]")
        cond = {"expression": a["condition"], "version": a.get("conditionVersion")} if a.get("condition") else None
        b.attachments.append(Attachment(pk, rd, "identity", ev(f"roleAssignments[{i}]"), str(a.get("scope") or "").lower(), cond))
        b.add_edge(Edge("BOUND_TO", rd, pk, "observed", ["ABAC condition on the assignment"] if cond else [], "configuration", ev(f"roleAssignments[{i}]"), {"scope": a.get("scope"), "assignment": a.get("id")}))
    for i, d in enumerate(as_list(payload.get("denyAssignments"))):
        key = f"azure:deny:{str(d.get('id') or i).lower()}"
        b.policies[key] = Policy(key, d.get("denyAssignmentName") or key, "azure", "deny-assignment", {"scope": str(d.get("scope") or "").lower(), "permissions": as_list(d.get("permissions")),
                                                                                                         "excludePrincipals": [str(x.get("id") if isinstance(x, dict) else x).lower() for x in as_list(d.get("excludePrincipals"))]}, ev(f"denyAssignments[{i}]"))
        for pr in as_list(d.get("principals")):
            pid = str(pr.get("id") if isinstance(pr, dict) else pr).lower()
            tgt = "*" if pid in ("00000000-0000-0000-0000-000000000000", "*") else pnode(pid, pr.get("type") if isinstance(pr, dict) else "User", f"denyAssignments[{i}]")
            b.attachments.append(Attachment(tgt, key, "deny", ev(f"denyAssignments[{i}]"), str(d.get("scope") or "").lower()))
    for i, m in enumerate(as_list(payload.get("managedIdentities"))):
        rid = str(m.get("resourceId") or "").lower()
        if rid:
            b.add_node(Node(rid, "resource", rid.rsplit("/", 1)[-1], "azure", {"resource_id": rid}, ev(f"managedIdentities[{i}]")))
            b.add_edge(Edge("RUNS_AS", rid, pnode(str(m.get("principalId")), "ManagedIdentity", f"managedIdentities[{i}]"), "observed", [], "configuration", ev(f"managedIdentities[{i}]")))
    return b
