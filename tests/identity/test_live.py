"""Live fetchers (Entra/Graph, Azure ARM, GCP) against a FAKE HTTP transport: paging, throttling, permission errors, caps, and that the produced payload feeds the real collectors.
This tests the fetch logic, not any real tenant."""
import json

import httpx
import pytest

from siorf.identity import live
from siorf.identity.collectors import azure, entra, gcp
from siorf.identity.model import CollectorError
from tests.identity import fixtures_ext as fx

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("TEST_TOKEN", "tok-123")


def cfg(**kw):
    return {"_credential_ref": "TEST_TOKEN", **kw}


def routes(table, seen=None):
    """table: {(method, path-prefix): callable(request)->(status, json, headers)|json}"""
    def handler(req: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append((req.method, str(req.url), req.headers.get("authorization")))
        for (m, prefix), fn in table.items():
            if req.method == m and req.url.path.startswith(prefix):
                out = fn(req)
                if isinstance(out, tuple):
                    return httpx.Response(out[0], json=out[1], headers=out[2] if len(out) > 2 else {})
                return httpx.Response(200, json=out)
        return httpx.Response(404, json={"error": "no route " + req.url.path})
    return httpx.MockTransport(handler)


def graph_table(state):
    d = fx.entra_doc()
    pg = lambda items, nxt=None: {"value": items, **({"@odata.nextLink": nxt} if nxt else {})}

    def users(req):
        if "skip" in str(req.url):
            return pg(d["users"][3:])
        return pg(d["users"][:3], "https://graph.microsoft.com/v1.0/users?skip=1")

    def sps(req):
        state["sp_calls"] = state.get("sp_calls", 0) + 1
        if state["sp_calls"] == 1:
            return 429, {"error": "throttled"}, {"Retry-After": "1"}               # first call throttled
        return pg([{k: v for k, v in s.items() if k not in ("owners",)} for s in d["servicePrincipals"]])
    t = {("GET", "/v1.0/users"): users, ("GET", "/v1.0/groups/g-ops/members"): lambda r: pg([{"id": m} for m in d["groups"][0]["members"]]),
         ("GET", "/v1.0/groups"): lambda r: pg([{k: v for k, v in g.items() if k != "members"} for g in d["groups"]]), ("GET", "/v1.0/servicePrincipals/sp-app/owners"): lambda r: pg([{"id": "u-dev"}]),
         ("GET", "/v1.0/servicePrincipals/sp-app/appRoleAssignments"): lambda r: pg([{"resourceId": "sp-graph", "appRoleId": "r1"}]), ("GET", "/v1.0/servicePrincipals/sp-low/appRoleAssignments"): lambda r: pg([{"resourceId": "sp-graph", "appRoleId": "r2"}]),
         ("GET", "/v1.0/servicePrincipals/"): lambda r: pg([]), ("GET", "/v1.0/servicePrincipals"): sps,
         ("GET", "/v1.0/applications/app-obj/federatedIdentityCredentials"): lambda r: pg(d["applications"][0]["federatedIdentityCredentials"]), ("GET", "/v1.0/applications/app-obj/owners"): lambda r: pg([]),
         ("GET", "/v1.0/applications"): lambda r: pg([{"id": "app-obj", "appId": "app1", "displayName": "billing-app"}]),
         ("GET", "/v1.0/directoryRoles/"): lambda r: pg([{"id": m} for m in next(x["members"] for x in d["directoryRoles"] if x["id"] in r.url.path)]), ("GET", "/v1.0/directoryRoles"): lambda r: pg([{k: v for k, v in x.items() if k != "members"} for x in d["directoryRoles"]]),
         ("GET", "/v1.0/oauth2PermissionGrants"): lambda r: pg(d["oauth2PermissionGrants"]), ("GET", "/v1.0/organization"): lambda r: {"value": [{"id": "t1"}]}}
    return t


def test_entra_fetch_pages_retries_429_authenticates_and_feeds_the_collector():
    seen, slept = [], []
    payload = live.fetch_entra(cfg(), routes(graph_table({}), seen), sleep=slept.append)
    assert slept == [1.0]                                                              # honoured Retry-After exactly once
    assert {s[2] for s in seen} == {"Bearer tok-123"} and all(m == "GET" for m, _, _ in seen)    # read-only, always authenticated
    assert len(payload["users"]) == 5 and payload["tenant"] == "t1"                    # followed @odata.nextLink
    b = entra.collect(payload, 1.0)
    assert any(c for n in b.nodes.values() for c in n.attrs.get("app_permissions", []) if c == "RoleManagement.ReadWrite.Directory")        # app role ids resolved end to end
    assert any(e.type == "MANAGES" for e in b.edges)


def test_missing_token_forbidden_and_hard_failures_are_explicit(monkeypatch):
    with pytest.raises(CollectorError, match="credential reference"):
        live.fetch_entra({"_credential_ref": "NOT_SET_ANYWHERE"}, routes({}))
    with pytest.raises(CollectorError) as e:
        live.fetch_entra(cfg(), routes({("GET", "/v1.0/users"): lambda r: (403, {"error": "Forbidden"})}))
    assert "lacks the read permission" in str(e.value) and "NOT assumed empty" in str(e.value)
    with pytest.raises(CollectorError, match="still throttled"):
        live.fetch_entra(cfg(), routes({("GET", "/v1.0/users"): lambda r: (429, {}, {"Retry-After": "0"})}), sleep=lambda s: None)
    with pytest.raises(CollectorError, match="HTTP 500"):
        live.fetch_entra(cfg(), routes({("GET", "/v1.0/users"): lambda r: (500, {})}))


def test_item_cap_is_reported_not_silent(monkeypatch):
    monkeypatch.setattr(live, "MAX_ITEMS", 2)
    t = graph_table({})
    t[("GET", "/v1.0/users")] = lambda r: {"value": [{"id": f"u{i}"} for i in range(10)]}
    t[("GET", "/v1.0/servicePrincipals")] = lambda r: {"value": []}
    p = live.fetch_entra(cfg(), routes(t), sleep=lambda s: None)
    assert p["_truncated"] and "users" in p["_truncated"] and len(p["users"]) == 2


def test_azure_fetch_builds_a_payload_the_azure_collector_accepts():
    d = fx.azure_doc()
    sub = fx.SUB
    t = {("GET", "/providers/Microsoft.Management/managementGroups"): lambda r: {"value": [{"id": fx.MG, "name": "mg1", "properties": {"displayName": "root"}}]},
         ("GET", f"{sub}/resourcegroups"): lambda r: {"value": [{"id": fx.RG, "name": "rg1"}]},
         ("GET", f"{sub}/providers/Microsoft.Authorization/roleDefinitions"): lambda r: {"value": [{"id": x["id"], "properties": {"roleName": x["roleName"], "type": x["type"], "permissions": x["permissions"], "assignableScopes": []}} for x in d["roleDefinitions"]]},
         ("GET", f"{sub}/providers/Microsoft.Authorization/roleAssignments"): lambda r: {"value": [{"id": a["id"], "properties": {k: a.get(k) for k in ("principalId", "principalType", "roleDefinitionId", "scope", "condition", "conditionVersion")}} for a in d["roleAssignments"]]},
         ("GET", f"{sub}/providers/Microsoft.Authorization/denyAssignments"): lambda r: {"value": [{"id": x["id"], "properties": {"denyAssignmentName": x["denyAssignmentName"], "scope": x["scope"], "permissions": x["permissions"], "principals": x["principals"], "excludePrincipals": x["excludePrincipals"]}} for x in d["denyAssignments"]]}}
    t[("GET", "/subscriptions")] = lambda r: {"value": [{"subscriptionId": "s1", "displayName": "prod"}]} if r.url.path == "/subscriptions" else {"value": []}      # generic prefix LAST (first match wins)
    p = live.fetch_azure(cfg(subscription_ids=["s1"]), routes(t))
    b = azure.collect(p, 1.0)
    assert len(b.policies) >= 5 and len(b.attachments) >= 7 and any(a.condition for a in b.attachments)             # conditions survive the round trip
    assert any(pol.kind == "deny-assignment" for pol in b.policies.values())


def test_gcp_fetch_walks_the_hierarchy_posts_only_getiampolicy_and_feeds_the_collector():
    d = fx.gcp_doc()
    seen = []
    t = {("GET", "/v3/folders"): lambda r: {"folders": [{"name": "folders/2"}]} if r.url.params.get("parent") == "organizations/1" else {},
         ("GET", "/v3/projects"): lambda r: {"projects": [{"projectId": "p1"}, {"projectId": "p2"}]} if r.url.params.get("parent") == "folders/2" else {},
         ("POST", "/v3/"): lambda r: d["iam_policies"].get(r.url.path[len("/v3/"):].split(":")[0], {}),
         ("GET", "/v1/roles/") if False else ("GET", "/v1/projects/p2/roles/deployer"): lambda r: d["roles"]["projects/p2/roles/deployer"],
         ("GET", "/v1/roles/roles/viewer") if False else ("GET", "/v1/roles/viewer"): lambda r: d["roles"]["roles/viewer"],
         ("GET", "/v1/projects/p1/serviceAccounts"): lambda r: {"accounts": [s for s in d["service_accounts"] if "/p1/" in s["name"]]},
         ("GET", "/v1/projects/p2/serviceAccounts"): lambda r: {"accounts": [s for s in d["service_accounts"] if "/p2/" in s["name"]]}}
    p = live.fetch_gcp(cfg(organization="organizations/1"), routes(t, seen))
    assert {m for m, _, _ in seen} <= {"GET", "POST"} and all(u.endswith(":getIamPolicy") for m, u, _ in seen if m == "POST")        # the only write-verb call is the read-only getIamPolicy
    b = gcp.collect(p, 1.0)
    assert any(e.type == "CONTAINS" for e in b.edges) and any(a.condition for lst in b.attachments for a in [lst])
    with pytest.raises(CollectorError, match="organizations/"):
        live.fetch_gcp(cfg(organization="bad"), routes({}))


async def test_live_connectors_need_a_credential_reference_and_report_incomplete_fetches(db, audit):
    from siorf.identity.service import IdentityService
    from siorf.intelligence.errors import IntelligenceError
    s = IdentityService(db, audit=audit, fetchers={"entra": {"validate": lambda c: {"ok": True}, "fetch": lambda c: {**fx.entra_doc(), "_truncated": ["users"]}}})
    await s.ensure_schema()
    with pytest.raises(IntelligenceError, match="credential_ref"):
        await s.create_connector("w1", "entra", "e", "live", None, {}, None, "alice")
    c = await s.create_connector("w1", "entra", "e", "live", None, {"tenant": "t1"}, "ENTRA_GRAPH_TOKEN", "alice")
    j = await s.collect("w1", c["connector_id"], None, "alice")
    assert j["status"] == "completed" and "INCOMPLETE" in j["warnings"][0] and "users" in j["warnings"][0]
