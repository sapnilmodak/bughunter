"""AWS IAM collector (read-only).

Input is the response of IAM `GetAccountAuthorizationDetails` (one page or a list of pages): users, groups, roles with their
attached/inline policies, permission boundaries and trust policies, plus the managed-policy documents. `fetch_live` produces exactly
that document with boto3 using the standard credential chain and ONLY that one read call; the parser is what is unit-tested, the live
call has not been run against a real AWS account in this codebase's tests.

Not collected (recorded as caveats on every bundle, never assumed absent): Organizations SCPs, resource-based policies (S3 bucket
policies, KMS key policies, ...), session policies, service-linked-role details, IAM Access Analyzer results.
"""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from siorf.identity.model import (Attachment, Bundle, CollectorError, Edge, Evidence, Node, Policy, as_list, need)

SOURCE = "aws:iam:get-account-authorization-details"
CAVEATS = ["Organizations service control policies were not collected",
           "Resource-based policies (S3/KMS/SQS/... ) were not collected",
           "Session policies and STS session context are unknown",
           "Condition keys are not evaluated: statements with a Condition produce CONDITIONAL results"]


def _doc(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            return json.loads(urllib.parse.unquote(raw))
        except ValueError as exc:
            raise CollectorError(f"policy document is not valid JSON: {exc}") from exc
    raise CollectorError("policy document is neither an object nor a JSON string")


def _account_of(arn: str) -> str:
    parts = arn.split(":")
    return parts[4] if len(parts) > 4 else ""


def fetch_live(session: Any = None) -> List[Dict[str, Any]]:
    """Read-only: one paginated GetAccountAuthorizationDetails. Requires iam:GetAccountAuthorizationDetails only."""
    import boto3  # imported lazily: the parser and tests do not need it
    s = session or boto3.session.Session()
    pager = s.client("iam").get_paginator("get_account_authorization_details")
    return [page for page in pager.paginate()]


def collect(payload: Any, collected_at: Optional[float] = None) -> Bundle:
    pages = payload if isinstance(payload, list) else [payload]
    need(all(isinstance(p, dict) for p in pages) and pages, "expected a GetAccountAuthorizationDetails response (object) or a list of pages")
    merged: Dict[str, List[Any]] = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    for p in pages:
        for k in merged:
            merged[k] += as_list(p.get(k))
    need(any(merged.values()), "the document contains no UserDetailList/GroupDetailList/RoleDetailList/Policies: not an IAM authorization-details export")
    ts = collected_at or time.time()
    first_arn = next((x["Arn"] for k in ("RoleDetailList", "UserDetailList", "GroupDetailList") for x in merged[k] if x.get("Arn")), "")
    account = _account_of(first_arn)
    b = Bundle("aws", account, ts, caveats=list(CAVEATS))

    def ev(locator: str) -> Evidence:
        return Evidence(SOURCE, locator, ts, scope=account)

    by_name: Dict[str, str] = {}
    for i, g in enumerate(merged["GroupDetailList"]):
        b.add_node(Node(g["Arn"], "group", g["GroupName"], "aws", {"group_id": g.get("GroupId"), "path": g.get("Path")}, ev(f"GroupDetailList[{i}]")))
        by_name[f"group:{g['GroupName']}"] = g["Arn"]
    for i, u in enumerate(merged["UserDetailList"]):
        b.add_node(Node(u["Arn"], "user", u["UserName"], "aws", {"user_id": u.get("UserId"), "path": u.get("Path"), "created": str(u.get("CreateDate")), "tags": {t.get("Key"): t.get("Value") for t in as_list(u.get("Tags"))}}, ev(f"UserDetailList[{i}]")))
        by_name[f"user:{u['UserName']}"] = u["Arn"]
    for i, r in enumerate(merged["RoleDetailList"]):
        used = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
        b.add_node(Node(r["Arn"], "role", r["RoleName"], "aws", {"role_id": r.get("RoleId"), "path": r.get("Path"), "last_used": str(used) if used else None, "service_linked": r.get("Path", "").startswith("/aws-service-role/")}, ev(f"RoleDetailList[{i}]")))
        by_name[f"role:{r['RoleName']}"] = r["Arn"]

    for i, pol in enumerate(merged["Policies"]):
        versions = as_list(pol.get("PolicyVersionList"))
        default = next((v for v in versions if v.get("IsDefaultVersion")), versions[0] if versions else None)
        if default is None:
            b.warnings.append(f"managed policy {pol.get('Arn')} has no version document")
            continue
        b.policies[pol["Arn"]] = Policy(pol["Arn"], pol["PolicyName"], "aws", "managed", _doc(default.get("Document")), ev(f"Policies[{i}]"))
        b.add_node(Node(pol["Arn"], "policy", pol["PolicyName"], "aws", {"attachment_count": pol.get("AttachmentCount"), "aws_managed": pol["Arn"].split(":")[4] == "aws"}, ev(f"Policies[{i}]")))

    def attach(owner: Dict[str, Any], locator: str) -> None:
        arn = owner["Arn"]
        for j, ap in enumerate(as_list(owner.get("AttachedManagedPolicies"))):
            b.attachments.append(Attachment(arn, ap["PolicyArn"], "identity", ev(f"{locator}.AttachedManagedPolicies[{j}]")))
            if ap["PolicyArn"] in b.policies:
                b.add_edge(Edge("BOUND_TO", ap["PolicyArn"], arn, "observed", [], "configuration", ev(f"{locator}.AttachedManagedPolicies[{j}]"), {"attachment": "managed"}))
            else:
                b.warnings.append(f"{arn} has attached policy {ap['PolicyArn']} whose document was not in the export: its permissions are UNKNOWN")
        for field_name in ("UserPolicyList", "GroupPolicyList", "RolePolicyList"):
            for j, ip in enumerate(as_list(owner.get(field_name))):
                key = f"{arn}#inline/{ip['PolicyName']}"
                loc = f"{locator}.{field_name}[{j}]"
                b.policies[key] = Policy(key, ip["PolicyName"], "aws", "inline", _doc(ip.get("PolicyDocument")), ev(loc))
                b.attachments.append(Attachment(arn, key, "identity", ev(loc)))
        pb = (owner.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
        if pb:
            b.attachments.append(Attachment(arn, pb, "boundary", ev(f"{locator}.PermissionsBoundary")))
            if pb not in b.policies:
                b.warnings.append(f"{arn} has permissions boundary {pb} whose document was not in the export: effective permissions are UNKNOWN")

    for i, g in enumerate(merged["GroupDetailList"]):
        attach(g, f"GroupDetailList[{i}]")
    for i, u in enumerate(merged["UserDetailList"]):
        attach(u, f"UserDetailList[{i}]")
        for j, gname in enumerate(as_list(u.get("GroupList"))):
            garn = by_name.get(f"group:{gname}")
            if garn is None:
                b.warnings.append(f"user {u['UserName']} lists group {gname} that is not in the export")
                continue
            b.add_edge(Edge("MEMBER_OF", u["Arn"], garn, "observed", [], "configuration", ev(f"UserDetailList[{i}].GroupList[{j}]")))
    for i, r in enumerate(merged["RoleDetailList"]):
        attach(r, f"RoleDetailList[{i}]")
        _trust(b, r, f"RoleDetailList[{i}]", account, ts)
    return b


def _trust(b: Bundle, role: Dict[str, Any], locator: str, account: str, ts: float) -> None:
    doc = _doc(role.get("AssumeRolePolicyDocument"))
    key = f"{role['Arn']}#trust"
    b.policies[key] = Policy(key, f"{role['RoleName']} trust policy", "aws", "trust", doc, Evidence(SOURCE, f"{locator}.AssumeRolePolicyDocument", ts, scope=account))
    b.attachments.append(Attachment(role["Arn"], key, "trust", Evidence(SOURCE, f"{locator}.AssumeRolePolicyDocument", ts, scope=account)))
    for k, st in enumerate(as_list(doc.get("Statement"))):
        if st.get("Effect") != "Allow":
            continue
        actions = [a for a in as_list(st.get("Action"))]
        if not any(a in ("sts:AssumeRole", "sts:*", "*", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity", "sts:TagSession", "sts:SetSourceIdentity") or a.lower().startswith("sts:assumerole") for a in actions):
            continue
        conds = sorted((st.get("Condition") or {}).keys())
        flat = [f"{op}:{k2}" for op, body in (st.get("Condition") or {}).items() for k2 in (body or {})]
        principal = st.get("Principal")
        if principal == "*":
            principal = {"AWS": "*"}
        need(isinstance(principal, dict), f"{locator}: trust statement without a Principal object")
        for ptype, vals in principal.items():
            for v in as_list(vals):
                tkey, kind, name, attrs = _principal_node(v, ptype, account)
                b.add_node(Node(tkey, kind, name, "aws", attrs, Evidence(SOURCE, f"{locator}.AssumeRolePolicyDocument.Statement[{k}].Principal", ts, scope=account)))
                b.add_edge(Edge("TRUSTS", role["Arn"], tkey, "observed", flat, "configuration",
                                Evidence(SOURCE, f"{locator}.AssumeRolePolicyDocument.Statement[{k}]", ts, scope=account),
                                {"principal_type": ptype, "principal": v, "actions": actions, "condition_operators": conds, "sid": st.get("Sid")}))


def _principal_node(v: str, ptype: str, account: str):
    if ptype == "Service":
        return f"aws:service:{v}", "account", v, {"service_principal": True}
    if ptype == "Federated":
        return f"aws:federated:{v}", "account", v, {"federated": True}
    if v == "*":
        return "aws:principal:*", "account", "ANY AWS principal (*)", {"public": True}
    if v.isdigit() and len(v) == 12:
        return f"aws:account:{v}", "account", f"account {v}", {"account_id": v, "external": v != account}
    if v.endswith(":root"):
        acc = _account_of(v)
        return f"aws:account:{acc}", "account", f"account {acc}", {"account_id": acc, "external": acc != account}
    return v, ("role" if ":role/" in v else "group" if ":group/" in v else "user"), v.rsplit("/", 1)[-1], {"referenced_by_trust": True, "external": _account_of(v) != account}
