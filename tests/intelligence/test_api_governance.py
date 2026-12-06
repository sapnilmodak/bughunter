"""HTTP tests for the governance/correlation/risk/graph router: real RBAC, real workspace enforcement."""
import time

import pytest

try:
    import siorf.api.routers.intelligence_governance  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI, Header, HTTPException  # noqa: E402
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import intelligence as ir
from siorf.api.routers import intelligence_governance as gr
from siorf.storage.database import Database
from tests.intelligence.helpers import add_asm, add_dast, add_job, add_workspace, make_sources, sqli

B = "/api/v1/intelligence"
Q = {"workspace_id": "w1"}


def H(role, user=None):
    return {"X-Test-Role": role, "X-Test-User": user or f"u-{role}"}


OP = H("operator", "op1")


@pytest.fixture
def client(tmp_path):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            d = Database(str(tmp_path / "gov.db"))
            await d.connect()
            await make_sources(d)
            await d.execute("CREATE TABLE IF NOT EXISTS workspace_members (workspace_id TEXT, user_id TEXT, role TEXT, joined_at REAL)")
            for ws in ("w1", "w2"):
                await add_workspace(d, ws)
            await d.execute("INSERT INTO workspace_members VALUES ('w1','op1','operator',1.0)")
            await d.execute("INSERT INTO workspace_members VALUES ('w1','aud1','auditor',1.0)")
            await add_job(d, "j1", "w1")
            await add_dast(d, "j1", sqli(), created=100.0)
            await add_asm(d, "domain", "example.com")
            holder["db"] = d
        return holder["db"]

    ir._services.clear()
    app = FastAPI()
    app.include_router(ir.router)
    app.include_router(gr.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        yield c


def ingest(client, adapter, body=None):
    r = client.post(f"{B}/ingestion/run", json={"adapter_id": adapter, "workspace_id": "w1", **(body or {})}, headers=OP)
    assert r.status_code == 202, r.text
    for _ in range(150):
        b = client.get(f"{B}/ingestion/jobs/{r.json()['batch_id']}", params=Q, headers=OP).json()
        if b["status"] != "running":
            return b
        time.sleep(0.1)
    raise AssertionError("batch did not finish")


def test_every_new_route_requires_auth_and_workspace_membership(client):
    paths = ["/sources", "/checkpoints", "/data-quality/issues", "/views", "/settings", "/merges", "/correlation/groups", "/risk/overview",
             "/risk/assessments", "/risk/policies", "/graph/query"]
    for p in paths:
        assert client.get(B + p, params=Q).status_code == 401, p
        assert client.get(B + p, params={"workspace_id": "w2"}, headers=OP).status_code in (403, 404) if p not in ("/risk/policies",) else True
    assert client.get(f"{B}/risk/overview", params={"workspace_id": "w2"}, headers=OP).status_code == 403     # op1 is not a member of w2
    assert client.get(f"{B}/risk/overview", params=Q, headers=H("viewer")).status_code == 403


def test_tenancy_assignment_over_http_and_admin_only_force(client):
    assert ingest(client, "asm-assets")["status"] == "failed"                                              # unowned unscoped table refused
    r = client.post(f"{B}/sources/assign", json={"workspace_id": "w1", "source_table": "asm_assets"}, headers=OP)
    assert r.status_code == 200, r.text
    assert ingest(client, "asm-assets")["status"] == "completed"
    items = {i["source_table"]: i for i in client.get(f"{B}/sources", params=Q, headers=OP).json()["items"]}
    assert items["asm_assets"]["owned_by_this_workspace"] is True and items["findings"]["scoped"] is True
    forced = client.post(f"{B}/sources/assign", json={"workspace_id": "w2", "source_table": "asm_assets", "force": True}, headers=OP)
    assert forced.status_code == 403                                                                          # operator (and non-member) cannot force
    admin = client.post(f"{B}/sources/assign", json={"workspace_id": "w2", "source_table": "asm_assets", "force": True}, headers=H("admin"))
    assert admin.status_code == 200 and admin.json()["previous_owner"] == "w1"
    assert client.get(f"{B}/checkpoints", params=Q, headers=OP).json()["items"][0]["adapter_id"] == "asm-assets"


def test_only_a_platform_admin_assigns_findings_without_a_workspace(client):
    body = {"workspace_id": "w1", "source_table": "findings"}
    refused = client.post(f"{B}/sources/assign", json=body, headers=OP)
    assert refused.status_code == 403 and "platform administrator" in refused.json()["detail"]
    assert client.post(f"{B}/sources/assign", json=body, headers=H("admin")).status_code == 200


def test_risk_flow_policy_rbac_and_explanation(client):
    assert ingest(client, "dast-findings")["status"] == "completed"
    assert client.post(f"{B}/risk/recalculate", params=Q, headers=H("auditor", "aud1")).status_code == 403   # read-only role cannot recalc
    out = client.post(f"{B}/risk/recalculate", params=Q, headers=OP).json()
    assert out["findings_scored"] == 1
    items = client.get(f"{B}/risk/assessments", params={**Q, "entity_kind": "finding"}, headers=OP).json()["items"]
    detail = client.get(f"{B}/risk/assessments/{items[0]['assessment_id']}", params=Q, headers=OP).json()
    assert detail["factors"] and "completeness" in detail["explanation"]
    asset = client.get(f"{B}/assets", params=Q, headers=OP).json()["items"][0]
    c = client.put(f"{B}/assets/{asset['asset_id']}/criticality", params=Q, json={"criticality": "critical"}, headers=OP)
    assert c.status_code == 200
    assert client.put(f"{B}/assets/{asset['asset_id']}/criticality", params=Q, json={"criticality": "nope"}, headers=OP).status_code == 422
    ov = client.get(f"{B}/risk/overview", params=Q, headers=OP).json()
    assert ov["policy_version"] == 1 and sum(ov["findings_by_level"].values()) == 1
    pol = client.get(f"{B}/risk/policies", headers=OP).json()["items"][0]["definition"]
    assert client.post(f"{B}/risk/policies", json={"description": "x", "definition": pol}, headers=OP).status_code == 403   # admin only
    assert client.post(f"{B}/risk/policies", json={"description": "x", "definition": {"factors": {}}}, headers=H("admin")).status_code == 422
    assert client.post(f"{B}/risk/policies", json={"description": "v2", "definition": pol}, headers=H("admin")).status_code == 201


def test_correlation_merge_and_graph_over_http(client):
    ingest(client, "dast-findings")
    assert client.post(f"{B}/correlation/run", params=Q, headers=OP).status_code == 200
    assert client.get(f"{B}/correlation/rules", headers=OP).json()["items"]
    assert client.post(f"{B}/merges/suggest", params=Q, headers=OP).json()["created"] == 0
    assert client.post(f"{B}/merges/does-not-exist/decision", params=Q, json={"decision": "approve", "comment": "x"}, headers=OP).status_code == 404
    assert client.post(f"{B}/merges/x/decision", params=Q, json={"decision": "approve"}, headers=OP).status_code == 422
    found = client.get(f"{B}/graph/search", params={**Q, "q": "app.example"}, headers=OP).json()["items"]
    assert found
    assert client.get(f"{B}/graph/search", params={**Q, "q": "a"}, headers=OP).status_code == 422
    q = client.get(f"{B}/graph/query", params=Q, headers=OP)
    assert q.status_code == 200 and "edges" in q.json()
    assert client.get(f"{B}/graph/path", params={**Q, "from_id": found[0]["id"], "to_id": "missing"}, headers=OP).status_code == 404
    assert client.get(f"{B}/graph/search", params={"workspace_id": "w2", "q": "app.example"}, headers=OP).status_code == 403


def test_dq_views_settings_over_http(client):
    ingest(client, "dast-findings")
    assert client.post(f"{B}/data-quality/sync", params=Q, headers=OP).status_code == 200
    v = client.post(f"{B}/views", params=Q, json={"screen": "assets", "name": "mine", "definition": {"filters": {}}}, headers=OP)
    assert v.status_code == 201
    assert len(client.get(f"{B}/views", params={**Q, "screen": "assets"}, headers=OP).json()["items"]) == 1
    assert client.delete(f"{B}/views/{v.json()['view_id']}", params=Q, headers=OP).status_code == 204
    assert client.put(f"{B}/settings", params=Q, json={"key": "stale_asset_days", "value": 10}, headers=OP).status_code == 200
    assert client.put(f"{B}/settings", params=Q, json={"key": "stale_asset_days", "value": -1}, headers=OP).status_code == 422
    assert client.get(f"{B}/settings", params=Q, headers=OP).json()["stale_asset_days"] == 10
