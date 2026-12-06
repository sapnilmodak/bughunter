"""HTTP tests for /api/v1/reasoning: real RBAC and workspace enforcement; only authentication is substituted."""
import base64
import hashlib

import pytest

try:
    import siorf.api.routers.reasoning  # noqa: F401
except ImportError as _e:
    pytest.skip(f"needs the API stack: {_e}", allow_module_level=True)
from fastapi import FastAPI, Header, HTTPException  # noqa: E402
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import reasoning as rr
from siorf.storage.database import Database
from tests.intelligence.helpers import add_workspace, make_sources
from tests.reasoning.conftest import seed

B = "/api/v1/reasoning"
Q = {"workspace_id": "w1"}
OP = {"X-Test-Role": "operator", "X-Test-User": "op1"}
AUD = {"X-Test-Role": "auditor", "X-Test-User": "aud1"}
ADM = {"X-Test-Role": "admin", "X-Test-User": "adm1"}
VIEW = {"X-Test-Role": "viewer", "X-Test-User": "v1"}


@pytest.fixture
def client(tmp_path):
    holder = {}

    async def fake_user(x_test_role: str = Header(None), x_test_user: str = Header(None)):
        if not x_test_role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": x_test_user, "role": x_test_role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(x_test_role)]]}

    async def fake_db():
        if "db" not in holder:
            d = Database(str(tmp_path / "rsapi.db"))
            await d.connect()
            await make_sources(d)
            for ws in ("w1", "w2"):
                await add_workspace(d, ws)
            for ws, u, r in (("w1", "op1", "operator"), ("w1", "aud1", "auditor"), ("w1", "adm1", "admin"), ("w1", "v1", "viewer"), ("w2", "op2", "operator")):
                await d.execute("INSERT OR IGNORE INTO workspace_members VALUES (?,?,?,1.0)", (ws, u, r))
            holder["db"] = d
        return holder["db"]

    rr._services.clear()
    rr._hits.clear()
    app = FastAPI()
    app.include_router(rr.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        async def prep():
            db = await fake_db()
            return await seed(await rr.get_service(db), db)
        c.portal.call(prep)
        yield c


def test_auth_and_permissions(client):
    assert client.get(f"{B}/overview", params=Q).status_code == 401
    assert client.get(f"{B}/overview", params=Q, headers=AUD).status_code == 200
    assert client.get(f"{B}/overview", params=Q, headers=VIEW).status_code == 403          # viewers have no reasoning access
    assert client.post(f"{B}/analyses", params=Q, json={}, headers=AUD).status_code == 403   # auditors read only
    assert client.get(f"{B}/overview", params={}, headers=OP).status_code == 422             # workspace required
    assert client.get(f"{B}/overview", params={"workspace_id": "w2"}, headers=OP).status_code in (403, 404)   # not a member of w2... op1 is not in w2


def test_analysis_flow_and_review_permissions(client):
    r = client.post(f"{B}/analyses", params=Q, json={"entry": {"type": "external"}}, headers=OP)
    assert r.status_code == 200, r.text
    aid = r.json()["analysis_id"]
    paths = client.get(f"{B}/analyses/{aid}/paths", params=Q, headers=AUD).json()
    assert paths["total"] >= 1
    pid = paths["items"][0]["path_id"]
    d = client.get(f"{B}/analyses/{aid}/paths/{pid}", params=Q, headers=AUD)
    assert d.status_code == 200 and d.json()["steps"]
    assert client.post(f"{B}/analyses/{aid}/plan", params=Q, headers=OP).json()["actions"]
    assert client.post(f"{B}/analyses/{aid}/reproduce", params=Q, headers=OP).json()["identical"] is True
    assert client.post(f"{B}/analyses/{aid}/paths/{pid}/review", params=Q, json={"status": "dismissed"}, headers=OP).status_code == 422
    assert client.post(f"{B}/analyses/{aid}/paths/{pid}/review", params=Q, json={"status": "dismissed", "comment": "compensating control"}, headers=OP).status_code == 200
    inv = client.post(f"{B}/analyses/{aid}/investigate", params=Q, headers=AUD)
    assert inv.status_code == 200 and inv.json()["remediation"] is None
    assert client.get(f"{B}/analyses/{aid}", params={"workspace_id": "w2"}, headers={"X-Test-Role": "operator", "X-Test-User": "op2"}).status_code == 404


def test_path_evidence_download(client):
    analysis = client.post(f"{B}/analyses", params=Q, json={}, headers=OP)
    assert analysis.status_code == 200
    aid = analysis.json()["analysis_id"]
    paths = client.get(f"{B}/analyses/{aid}/paths", params=Q, headers=AUD).json()
    pid = paths["items"][0]["path_id"]
    path = f"{B}/analyses/{aid}/paths/{pid}"
    for status in ("confirmed", "needs_evidence"):
        review = client.post(f"{path}/review", params=Q, json={"status": status}, headers=OP)
        assert review.status_code == 200

    url = f"{path}/evidence"
    response = client.get(url, params=Q, headers=AUD)
    assert response.status_code == 200
    digest = base64.b64encode(hashlib.sha256(response.content).digest()).decode("ascii")
    assert response.headers["Content-Digest"] == f"sha-256=:{digest}:"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.content == client.get(url, params=Q, headers=AUD).content
    evidence = response.json()
    assert evidence["analysis_id"] == aid
    assert evidence["path_id"] == pid
    assert evidence["path"]["steps"][0]["evidence_verification"]
    reviews = [event for event in evidence["timeline"] if event["event"] == "review"]
    assert [event["detail"]["status"] for event in reviews] == ["confirmed", "needs_evidence"]
    assert all(event["actor"] == "op1" for event in reviews)
    assert client.get(url, params=Q).status_code == 401
    assert client.get(url, params=Q, headers=VIEW).status_code == 403
    other_workspace = {"X-Test-Role": "operator", "X-Test-User": "op2"}
    assert client.get(url, params={"workspace_id": "w2"}, headers=other_workspace).status_code == 404


def test_bad_input_rejected(client):
    for body in ({"entry": {"type": "bogus"}}, {"limits": {"max_depth": 0}}, {"goals": [{"type": "x"}]}, {"limits": {"timeout_s": 9999}}):
        assert client.post(f"{B}/analyses", params=Q, json=body, headers=OP).status_code == 422
    assert client.post(f"{B}/analyses", params=Q, json={"entry": {"type": "asset", "id": "nope"}}, headers=OP).status_code == 404


def test_rule_review_is_admin_only_and_no_self_approval(client):
    rule = {"rule_id": "r-api-1", "version": 1, "name": "x", "technique_ids": [], "cwe_classes": ["sqli"], "from_state": "reach", "to_state": "data_access",
            "applies": {"min_severity": "high", "finding_categories": ["web_vulnerability"]}, "prerequisites": ["finding_active"], "sources": [{"name": "a", "ref": "b"}]}
    assert client.post(f"{B}/rules", params=Q, json={"definition": rule}, headers=ADM).status_code == 200
    rv = f"{B}/rules/r-api-1/versions/1/review"
    assert client.post(rv, params=Q, json={"decision": "approve", "comment": "ok"}, headers=OP).status_code == 403          # operators cannot review
    assert client.post(rv, params=Q, json={"decision": "approve", "comment": "ok"}, headers=ADM).status_code == 403          # proposer cannot approve own rule
    assert client.post(f"{B}/rules", params=Q, json={"definition": {**rule, "rule_id": "r-api-2"}}, headers=OP).status_code == 200
    assert client.post(f"{B}/rules/r-api-2/versions/1/review", params=Q, json={"decision": "approve", "comment": "reviewed"}, headers=ADM).status_code == 200


def test_tool_endpoint_enforces_contracts(client):
    assert client.post(f"{B}/tools/call", params=Q, json={"tool": "drop_tables", "args": {}}, headers=OP).status_code == 422
    assert client.post(f"{B}/tools/call", params=Q, json={"tool": "overview", "args": {}}, headers=AUD).status_code == 200
    assert client.post(f"{B}/tools/call", params=Q, json={"tool": "simulate", "args": {"analysis_id": "x", "changes": [{"op": "patch_finding", "finding_id": "x"}]}}, headers=AUD).status_code == 403


def test_background_analysis_task(client):
    import time
    t = client.post(f"{B}/analyses", params=Q, json={"entry": {"type": "external"}, "background": True}, headers=OP)
    assert t.status_code == 200, t.text
    tid = t.json()["task_id"]
    for _ in range(100):
        s = client.get(f"{B}/tasks/{tid}", params=Q, headers=OP).json()
        if s["status"] in ("completed", "failed", "dead", "cancelled"):
            break
        time.sleep(0.1)
    assert s["status"] == "completed", s
