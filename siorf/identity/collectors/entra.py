"""Microsoft Entra ID collector (read-only, Microsoft Graph-shaped JSON).

Input: {"tenant": "<tenant id>", "users": [{"id","displayName","userPrincipalName","userType","accountEnabled","signInActivity":{"lastSignInDateTime"}}],
        "groups": [{"id","displayName","isAssignableToRole","members":[id]}],
        "servicePrincipals": [{"id","appId","displayName","appRoles":[{"id","value"}],"owners":[id],"servicePrincipalType"}],
        "applications": [{"id","appId","displayName","owners":[id],"federatedIdentityCredentials":[{"issuer","subject"}]}],
        "directoryRoles": [{"id","displayName","roleTemplateId","members":[id]}],
        "appRoleAssignments": [{"principalId","resourceId","appRoleId"}],
        "oauth2PermissionGrants": [{"clientId","consentType","principalId","scope"}]}
(the output of the corresponding Graph list calls; `User.Read.All`, `Group.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory`, `Directory.Read.All` are enough).
Not collected (caveats): PIM eligible/time-bound role assignments, Conditional Access policies, administrative units, sign-in risk, per-user MFA state, anything the
export did not include. An unavailable data set is reported, never assumed empty.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Optional

from siorf.identity.model import Bundle, Edge, Evidence, Node, as_list, need

SOURCE = "graph:microsoft-entra"
CAVEATS = ["PIM eligible/time-bound assignments, Conditional Access, administrative units and per-user MFA state were not collected",
           "Application permission names are resolved only when the resource service principal (for example Microsoft Graph) is in the export"]
GRAPH_APPID = "00000003-0000-0000-c000-000000000000"


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    need(isinstance(payload, dict) and any(payload.get(k) for k in ("users", "groups", "servicePrincipals", "directoryRoles")), "expected a Microsoft Graph export {'users','groups','servicePrincipals','directoryRoles',...}")
    ts = collected_at or time.time()
    tenant = str(payload.get("tenant") or "tenant")
    b = Bundle("entra", tenant, ts, caveats=list(CAVEATS))
    for k in ("users", "groups", "servicePrincipals", "directoryRoles", "appRoleAssignments", "oauth2PermissionGrants"):
        if payload.get(k) is None:
            b.warnings.append(f"data set {k!r} was not provided: findings that need it were NOT evaluated (absence is not safety)")

    def ev(loc: str) -> Evidence:
        return Evidence(SOURCE, loc, ts, scope=tenant)
    key = lambda oid: f"entra:{oid.lower()}"
    for i, u in enumerate(as_list(payload.get("users"))):
        last = (u.get("signInActivity") or {}).get("lastSignInDateTime")
        b.add_node(Node(key(u["id"]), "user", u.get("displayName") or u.get("userPrincipalName") or u["id"], "entra", {"upn": u.get("userPrincipalName"), "guest": str(u.get("userType")).lower() == "guest",
                                                                                                                      "enabled": u.get("accountEnabled", True), "last_sign_in": last, "external": str(u.get("userType")).lower() == "guest"}, ev(f"users[{i}]")))
    for i, g in enumerate(as_list(payload.get("groups"))):
        b.add_node(Node(key(g["id"]), "group", g.get("displayName") or g["id"], "entra", {"role_assignable": bool(g.get("isAssignableToRole"))}, ev(f"groups[{i}]")))
    resolver: Dict[str, str] = {}
    for i, s in enumerate(as_list(payload.get("servicePrincipals"))):
        b.add_node(Node(key(s["id"]), "service_account", s.get("displayName") or s["id"], "entra", {"app_id": s.get("appId"), "sp_type": s.get("servicePrincipalType")}, ev(f"servicePrincipals[{i}]")))
        for r in as_list(s.get("appRoles")):
            if r.get("id"):
                resolver[str(r["id"]).lower()] = str(r.get("value") or "")
    for i, a in enumerate(as_list(payload.get("applications"))):
        nid = key(a["id"])
        b.add_node(Node(nid, "service_account", a.get("displayName") or a["id"], "entra", {"app_id": a.get("appId"), "application_object": True}, ev(f"applications[{i}]")))
        for j, f in enumerate(as_list(a.get("federatedIdentityCredentials"))):
            tk = f"entra:federated:{f.get('issuer')}"
            b.add_node(Node(tk, "account", str(f.get("issuer")), "entra", {"federated": True, "external": True}, ev(f"applications[{i}].federatedIdentityCredentials[{j}]")))
            b.add_edge(Edge("TRUSTS", nid, tk, "observed", [f"subject: {f.get('subject')}"] if f.get("subject") else ["no subject restriction"], "configuration", ev(f"applications[{i}].federatedIdentityCredentials[{j}]"), {"issuer": f.get("issuer"), "subject": f.get("subject")}))
        for o in as_list(a.get("owners")):
            if key(o) in b.nodes:
                b.add_edge(Edge("MANAGES", key(o), nid, "observed", [], "configuration", ev(f"applications[{i}].owners"), {"relationship": "owner", "note": "an owner can add credentials to the application"}))
    for i, r in enumerate(as_list(payload.get("directoryRoles"))):
        rk = f"entra:role:{r['id'].lower()}"
        b.add_node(Node(rk, "role", r.get("displayName") or r["id"], "entra", {"template_id": r.get("roleTemplateId"), "role_name": r.get("displayName")}, ev(f"directoryRoles[{i}]")))
        for m in as_list(r.get("members")):
            if key(m) in b.nodes:
                b.add_edge(Edge("ASSIGNED_ROLE", key(m), rk, "observed", [], "configuration", ev(f"directoryRoles[{i}].members"), {"assignment": "active (PIM-eligible assignments are not collected)"}))
            else:
                b.warnings.append(f"directory role {r.get('displayName')} lists member {m} that is not in the export")
    for i, g in enumerate(as_list(payload.get("groups"))):
        for m in as_list(g.get("members")):
            if key(m) in b.nodes:
                b.add_edge(Edge("MEMBER_OF", key(m), key(g["id"]), "observed", [], "configuration", ev(f"groups[{i}].members")))
    for i, s in enumerate(as_list(payload.get("servicePrincipals"))):
        for o in as_list(s.get("owners")):
            if key(o) in b.nodes:
                b.add_edge(Edge("MANAGES", key(o), key(s["id"]), "observed", [], "configuration", ev(f"servicePrincipals[{i}].owners"), {"relationship": "owner", "note": "an owner can add credentials to the service principal"}))
    for i, a in enumerate(as_list(payload.get("appRoleAssignments"))):
        sp = key(str(a.get("principalId")))
        if sp in b.nodes:
            name = resolver.get(str(a.get("appRoleId")).lower())
            if name is None:
                b.warnings.append(f"appRoleAssignments[{i}]: app role id {a.get('appRoleId')} could not be resolved to a permission name (resource service principal missing from the export)")
            b.nodes[sp].attrs.setdefault("app_permissions", []).append(name or f"unresolved:{a.get('appRoleId')}")
    for i, g in enumerate(as_list(payload.get("oauth2PermissionGrants"))):
        cid = key(str(g.get("clientId")))
        if cid in b.nodes:
            b.nodes[cid].attrs.setdefault("consent_grants", []).append({"consent_type": g.get("consentType"), "scope": str(g.get("scope") or "").split(), "principal": g.get("principalId")})
    return b
