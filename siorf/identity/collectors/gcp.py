"""GCP IAM collector (read-only, Cloud Resource Manager / IAM-shaped JSON).

Input: {"resources": [{"name": "organizations/1", "type", "parent": name|null}, ...],
        "iam_policies": {"<resource name>": {"bindings": [{"role", "members": ["user:a@x", "serviceAccount:s@p.iam", "group:g@x", "allUsers", ...], "condition": {...}}]}},
        "roles": {"roles/custom": {"includedPermissions": [...]}},   (output of `gcloud iam roles describe`; predefined roles are only evaluable if listed here)
        "service_accounts": [{"email", "name": "projects/p/serviceAccounts/email", "uniqueId"}],
        "workload_identity_pools": [{"name", "providers": [{"name", "issuer", "attributeCondition"}]}]}
(from `gcloud ... get-iam-policy`, `projects/folders/organizations list`, `iam service-accounts list`).
Not collected (caveats): IAM Deny policies, organisation-policy constraints, Google Groups membership, Principal Access Boundary policies, VPC-SC perimeters.
"""
from __future__ import annotations

import time
from typing import Any, Optional

from siorf.identity.model import Attachment, Bundle, Edge, Evidence, Node, Policy, as_list, need

SOURCE = "gcp:cloudresourcemanager+iam"
CAVEATS = ["IAM Deny policies, organisation-policy constraints and Principal Access Boundaries were not collected",
           "Google Groups membership was not collected: group-granted access cannot be attributed to individual users",
           "Predefined roles are only evaluable when their permission list is in the export; binding conditions are not evaluated (CONDITIONAL)"]


def _member(m: str):
    kind, _, ident = m.partition(":")
    if m in ("allUsers", "allAuthenticatedUsers"):
        return f"gcp:{m}", "account", m, {"public": True}
    k = {"user": "user", "group": "group", "serviceAccount": "service_account", "domain": "account", "deleted": "user"}.get(kind, "user")
    return f"gcp:{kind}:{ident.lower()}", k, ident, {"member_type": kind, "external": kind == "domain"}


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    need(isinstance(payload, dict) and (payload.get("iam_policies") is not None), "expected {'resources','iam_policies','roles','service_accounts'} (GCP IAM export)")
    ts = collected_at or time.time()
    res = [r for r in as_list(payload.get("resources")) if isinstance(r, dict) and r.get("name")]
    root = next((r["name"] for r in res if not r.get("parent")), "gcp")
    b = Bundle("gcp", root, ts, caveats=list(CAVEATS))

    def ev(loc: str) -> Evidence:
        return Evidence(SOURCE, loc, ts, scope=root)
    for i, r in enumerate(res):
        b.add_node(Node(f"gcp:{r['name']}", "scope", r["name"], "gcp", {"resource_type": r.get("type"), "parent": r.get("parent")}, ev(f"resources[{i}]")))
    for i, r in enumerate(res):
        if r.get("parent") and f"gcp:{r['parent']}" in b.nodes:
            b.add_edge(Edge("CONTAINS", f"gcp:{r['parent']}", f"gcp:{r['name']}", "observed", [], "configuration", ev(f"resources[{i}].parent")))
    roles = payload.get("roles") or {}
    for rid, rd in roles.items():
        b.policies[rid] = Policy(rid, rid, "gcp", "role-definition", {"permissions": as_list((rd or {}).get("includedPermissions"))}, ev(f"roles[{rid}]"))
        b.add_node(Node(f"gcp:role:{rid}", "policy", rid, "gcp", {"custom": not rid.startswith("roles/")}, ev(f"roles[{rid}]")))
    for i, sa in enumerate(as_list(payload.get("service_accounts"))):
        email = str(sa.get("email") or "").lower()
        if email:
            b.add_node(Node(f"gcp:serviceAccount:{email}", "service_account", email, "gcp", {"resource_name": sa.get("name"), "unique_id": sa.get("uniqueId")}, ev(f"service_accounts[{i}]")))
    for i, wp in enumerate(as_list(payload.get("workload_identity_pools"))):
        for j, p in enumerate(as_list(wp.get("providers"))):
            k = f"gcp:federated:{p.get('issuer') or p.get('name')}"
            b.add_node(Node(k, "account", str(p.get("issuer") or p.get("name")), "gcp", {"federated": True, "pool": wp.get("name")}, ev(f"workload_identity_pools[{i}].providers[{j}]")))
            b.add_edge(Edge("TRUSTS", f"gcp:{root}", k, "observed", [] if p.get("attributeCondition") is None else [f"attributeCondition: {p['attributeCondition']}"], "configuration", ev(f"workload_identity_pools[{i}].providers[{j}]"), {"pool": wp.get("name")}))
    for rname, pol in (payload.get("iam_policies") or {}).items():
        for i, bd in enumerate(as_list((pol or {}).get("bindings"))):
            role = str(bd.get("role"))
            cond = bd.get("condition") or None
            loc = f"iam_policies[{rname}].bindings[{i}]"
            if role not in b.policies:
                b.warnings.append(f"binding {role} on {rname} references a role whose permissions are not in the export: UNKNOWN unless it is a well-known basic role")
            for m in as_list(bd.get("members")):
                key, kind, name, attrs = _member(str(m))
                b.add_node(Node(key, kind, name, "gcp", attrs, ev(loc)))
                b.attachments.append(Attachment(key, role, "identity", ev(loc), rname, cond))
                if f"gcp:role:{role}" in b.nodes:
                    b.add_edge(Edge("BOUND_TO", f"gcp:role:{role}", key, "observed", [f"binding condition: {cond.get('expression')}"] if cond else [], "configuration", ev(loc), {"scope": rname, "role": role}))
    return b
