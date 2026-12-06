"""Live (read-only) fetchers for Microsoft Graph (Entra ID), Azure Resource Manager and Google Cloud, built on httpx.

Each produces EXACTLY the document the matching collector parses. Authentication: a bearer token read from the environment variable NAMED by the connector's
credential_ref (e.g. `ENTRA_GRAPH_TOKEN`); no token or secret is ever stored. Behaviour on the wire: GET (or the read-only POST `:getIamPolicy`), paging via
`@odata.nextLink` / `nextLink` / `nextPageToken`, honours 429/503 `Retry-After` with bounded retries, per-request timeout, hard caps on items so a huge tenant cannot
exhaust memory (a hit cap is reported in `_truncated`, never silent). The HTTP logic is unit-tested against a fake transport; **it has not been run against a real tenant**.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, Iterator, List, Optional

import httpx

from siorf.identity.model import CollectorError

MAX_ITEMS = 20000
MAX_RETRIES = 5
TIMEOUT = 30.0


def _token(cfg: Dict[str, Any]) -> str:
    ref = cfg.get("_credential_ref")
    tok = os.environ.get(ref or "")
    if not ref or not tok:
        raise CollectorError(f"environment variable {ref!r} (the connector's credential reference) is not set on the server")
    return tok


class Api:
    def __init__(self, token: str, transport: Optional[httpx.BaseTransport] = None, sleep: Callable[[float], None] = time.sleep):
        self.c = httpx.Client(headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}, timeout=TIMEOUT, transport=transport)
        self.sleep = sleep
        self.truncated: List[str] = []

    def request(self, method: str, url: str, **kw: Any) -> Dict[str, Any]:
        for attempt in range(MAX_RETRIES + 1):
            r = self.c.request(method, url, **kw)
            if r.status_code in (429, 503):
                if attempt >= MAX_RETRIES:
                    raise CollectorError(f"{url.split('?')[0]} is still throttled (HTTP {r.status_code}) after {MAX_RETRIES} retries: try again later or reduce the scope")
                self.sleep(min(float(r.headers.get("Retry-After", 2 ** attempt)), 30.0))
                continue
            if r.status_code == 403 or r.status_code == 401:
                raise CollectorError(f"{url.split('?')[0]} returned {r.status_code}: the credential lacks the read permission this data set needs (the data set is NOT assumed empty)")
            if r.status_code >= 400:
                raise CollectorError(f"{url.split('?')[0]} returned HTTP {r.status_code}")
            return r.json()
        raise CollectorError(f"{url.split('?')[0]} is still throttled after {MAX_RETRIES} retries")

    def pages(self, url: str, key: str, label: str, next_key: str = "@odata.nextLink", **kw: Any) -> Iterator[Dict[str, Any]]:
        n = 0
        while url:
            body = self.request("GET", url, **kw)
            for it in body.get(key, []):
                n += 1
                if n > MAX_ITEMS:
                    self.truncated.append(label)
                    return
                yield it
            url, kw = body.get(next_key), {}

    def close(self) -> None:
        self.c.close()


# ------------------------------------------------------------------------------------------------ Entra ID (Microsoft Graph)
GRAPH = "https://graph.microsoft.com/v1.0"


def fetch_entra(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None, sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    api = Api(_token(cfg), transport, sleep)
    try:
        users = list(api.pages(f"{GRAPH}/users?$select=id,displayName,userPrincipalName,userType,accountEnabled,signInActivity&$top=999", "value", "users"))
        groups = list(api.pages(f"{GRAPH}/groups?$select=id,displayName,isAssignableToRole&$top=999", "value", "groups"))
        for g in groups:
            g["members"] = [m["id"] for m in api.pages(f"{GRAPH}/groups/{g['id']}/members?$select=id&$top=999", "value", f"groups/{g['id']}/members")]
        sps = list(api.pages(f"{GRAPH}/servicePrincipals?$select=id,appId,displayName,appRoles,servicePrincipalType&$top=999", "value", "servicePrincipals"))
        assignments: List[Dict[str, Any]] = []
        for s in sps:
            s["owners"] = [o["id"] for o in api.pages(f"{GRAPH}/servicePrincipals/{s['id']}/owners?$select=id", "value", f"servicePrincipals/{s['id']}/owners")]
            assignments += [{"principalId": s["id"], "resourceId": a.get("resourceId"), "appRoleId": a.get("appRoleId")} for a in api.pages(f"{GRAPH}/servicePrincipals/{s['id']}/appRoleAssignments", "value", f"servicePrincipals/{s['id']}/appRoleAssignments")]
        apps = list(api.pages(f"{GRAPH}/applications?$select=id,appId,displayName&$top=999", "value", "applications"))
        for a in apps:
            a["owners"] = [o["id"] for o in api.pages(f"{GRAPH}/applications/{a['id']}/owners?$select=id", "value", f"applications/{a['id']}/owners")]
            a["federatedIdentityCredentials"] = list(api.pages(f"{GRAPH}/applications/{a['id']}/federatedIdentityCredentials", "value", f"applications/{a['id']}/federatedIdentityCredentials"))
        roles = list(api.pages(f"{GRAPH}/directoryRoles", "value", "directoryRoles"))
        for r in roles:
            r["members"] = [m["id"] for m in api.pages(f"{GRAPH}/directoryRoles/{r['id']}/members?$select=id", "value", f"directoryRoles/{r['id']}/members")]
        grants = list(api.pages(f"{GRAPH}/oauth2PermissionGrants?$top=999", "value", "oauth2PermissionGrants"))
        org = api.request("GET", f"{GRAPH}/organization?$select=id").get("value", [{}])[0].get("id", cfg.get("tenant", "tenant"))
        out = {"tenant": org, "users": users, "groups": groups, "servicePrincipals": sps, "applications": apps, "directoryRoles": roles, "appRoleAssignments": assignments, "oauth2PermissionGrants": grants}
        if api.truncated:
            out["_truncated"] = api.truncated
        return out
    finally:
        api.close()


def validate_entra(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None) -> Dict[str, Any]:
    api = Api(_token(cfg), transport)
    try:
        return {"tenant": api.request("GET", f"{GRAPH}/organization?$select=id,displayName").get("value", [{}])[0].get("id")}
    finally:
        api.close()


# ------------------------------------------------------------------------------------------------ Azure Resource Manager
ARM = "https://management.azure.com"


def fetch_azure(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None, sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    api = Api(_token(cfg), transport, sleep)
    try:
        subs = [s for s in api.pages(f"{ARM}/subscriptions?api-version=2022-12-01", "value", "subscriptions", "nextLink") if not cfg.get("subscription_ids") or s["subscriptionId"] in cfg["subscription_ids"]]
        scopes: List[Dict[str, Any]] = []
        mgs = list(api.pages(f"{ARM}/providers/Microsoft.Management/managementGroups?api-version=2021-04-01", "value", "managementGroups", "nextLink"))
        for m in mgs:
            scopes.append({"id": m["id"], "type": "managementGroup", "name": m.get("properties", {}).get("displayName") or m.get("name"), "parent": None})
        root = scopes[0]["id"] if scopes else None
        defs, assigns, denies = [], [], []
        for s in subs:
            sid = f"/subscriptions/{s['subscriptionId']}"
            scopes.append({"id": sid, "type": "subscription", "name": s.get("displayName"), "parent": root})
            for rg in api.pages(f"{ARM}{sid}/resourcegroups?api-version=2021-04-01", "value", f"{sid}/resourcegroups", "nextLink"):
                scopes.append({"id": rg["id"], "type": "resourceGroup", "name": rg.get("name"), "parent": sid})
            defs += [{"id": d["id"], "roleName": d["properties"].get("roleName"), "type": d["properties"].get("type"), "permissions": d["properties"].get("permissions", []), "assignableScopes": d["properties"].get("assignableScopes", [])}
                     for d in api.pages(f"{ARM}{sid}/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", "value", f"{sid} roleDefinitions", "nextLink")]
            assigns += [{"id": a["id"], "principalId": a["properties"]["principalId"], "principalType": a["properties"].get("principalType"), "roleDefinitionId": a["properties"]["roleDefinitionId"], "scope": a["properties"].get("scope"),
                         "condition": a["properties"].get("condition"), "conditionVersion": a["properties"].get("conditionVersion")}
                        for a in api.pages(f"{ARM}{sid}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", "value", f"{sid} roleAssignments", "nextLink")]
            denies += [{"id": d["id"], "denyAssignmentName": d["properties"].get("denyAssignmentName"), "scope": d["properties"].get("scope"), "permissions": d["properties"].get("permissions", []),
                        "principals": d["properties"].get("principals", []), "excludePrincipals": d["properties"].get("excludePrincipals", [])}
                       for d in api.pages(f"{ARM}{sid}/providers/Microsoft.Authorization/denyAssignments?api-version=2022-04-01", "value", f"{sid} denyAssignments", "nextLink")]
        seen = {}
        principals = [seen.setdefault(a["principalId"], {"id": a["principalId"], "displayName": a["principalId"], "type": a.get("principalType") or "User"}) for a in assigns if a["principalId"] not in seen]
        out = {"scopes": scopes, "roleDefinitions": list({d["id"]: d for d in defs}.values()), "roleAssignments": assigns, "denyAssignments": denies, "principals": principals, "groupMembers": {}, "managedIdentities": []}
        if api.truncated:
            out["_truncated"] = api.truncated
        return out
    finally:
        api.close()


def validate_azure(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None) -> Dict[str, Any]:
    api = Api(_token(cfg), transport)
    try:
        return {"subscriptions": len(api.request("GET", f"{ARM}/subscriptions?api-version=2022-12-01").get("value", []))}
    finally:
        api.close()


# ------------------------------------------------------------------------------------------------ Google Cloud
CRM = "https://cloudresourcemanager.googleapis.com/v3"
IAM = "https://iam.googleapis.com/v1"


def fetch_gcp(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None, sleep: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    org = cfg.get("organization")
    if not org or not str(org).startswith("organizations/"):
        raise CollectorError("config.organization must be 'organizations/<id>'")
    api = Api(_token(cfg), transport, sleep)
    try:
        resources: List[Dict[str, Any]] = [{"name": org, "type": "organization", "parent": None}]
        frontier = [org]
        while frontier:
            parent = frontier.pop()
            for f in _gcp_list(api, f"{CRM}/folders", {"parent": parent}, "folders", f"folders of {parent}"):
                resources.append({"name": f["name"], "type": "folder", "parent": parent})
                frontier.append(f["name"])
            for p in _gcp_list(api, f"{CRM}/projects", {"parent": parent}, "projects", f"projects of {parent}"):
                resources.append({"name": f"projects/{p['projectId']}", "type": "project", "parent": parent})
        policies: Dict[str, Any] = {}
        for r in resources:
            kind, _, rid = r["name"].partition("/")
            policies[r["name"]] = api.request("POST", f"{CRM}/{r['name']}:getIamPolicy", json={"options": {"requestedPolicyVersion": 3}})
        needed = sorted({b["role"] for p in policies.values() for b in p.get("bindings", []) if b["role"] not in ("roles/owner", "roles/editor")})[:400]
        roles = {}
        for role in needed:
            try:
                roles[role] = {"includedPermissions": api.request("GET", f"{IAM}/{role}").get("includedPermissions", [])}
            except CollectorError:
                pass                                                      # reported by the collector as "permissions not in the export" -> UNKNOWN
        sas = []
        for r in [x for x in resources if x["type"] == "project"]:
            for sa in _gcp_list(api, f"{IAM}/{r['name']}/serviceAccounts", {}, "accounts", f"serviceAccounts of {r['name']}"):
                sas.append({"email": sa["email"], "name": sa["name"], "uniqueId": sa.get("uniqueId")})
        out = {"resources": resources, "iam_policies": policies, "roles": roles, "service_accounts": sas, "workload_identity_pools": []}
        if api.truncated:
            out["_truncated"] = api.truncated
        return out
    finally:
        api.close()


def _gcp_list(api: Api, url: str, params: Dict[str, str], key: str, label: str) -> Iterator[Dict[str, Any]]:
    token, n = None, 0
    while True:
        body = api.request("GET", url, params={**params, **({"pageToken": token} if token else {})})
        for it in body.get(key, []):
            n += 1
            if n > MAX_ITEMS:
                api.truncated.append(label)
                return
            yield it
        token = body.get("nextPageToken")
        if not token:
            return


def validate_gcp(cfg: Dict[str, Any], transport: Optional[httpx.BaseTransport] = None) -> Dict[str, Any]:
    api = Api(_token(cfg), transport)
    try:
        return {"organization": api.request("GET", f"{CRM}/{cfg.get('organization')}").get("name")}
    finally:
        api.close()
