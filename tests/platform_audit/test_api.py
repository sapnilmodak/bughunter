"""API tests: real require_permission/RBAC; only the identity provider is substituted."""
import textwrap

import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import platform_audit as pa
from siorf.platform_audit.service import PlatformAuditService
from siorf.storage.database import Database


@pytest.fixture
def client(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "siorf/api/routers").mkdir(parents=True)
    (repo / "siorf/api/routers/a.py").write_text(textwrap.dedent('''
        from fastapi import APIRouter
        router = APIRouter(prefix="/api/v1/a")
        @router.get("/x")
        async def x(): ...
    '''))
    monkeypatch.setenv("PLATFORM_AUDIT_ROOT", str(repo))   # scope is server-side config, never a client parameter
    monkeypatch.setattr(pa, "_service", None)
    holder = {}

    async def fake_user(x_test_role: str = Header(None), authorization: str = Header(None)):
        role = x_test_role or (authorization.split()[-1] if authorization else None)   # identity provider only; RBAC below is the real code
        if not role:
            raise HTTPException(401, "Not authenticated")
        return {"user_id": f"u-{role}", "role": role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role(role)]]}

    async def fake_db():  # created lazily so it lives on the TestClient's event loop
        if "db" not in holder:
            holder["db"] = Database(str(tmp_path / "api.db"))
            await holder["db"].connect()
            # One shared workspace: runs are visible to its members (test_visibility.py covers everyone else).
            await holder["db"].execute(
                "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES ('W','W','x',1)")
            for member in ("viewer", "auditor", "operator"):
                await holder["db"].execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES ('W',?,'member',1)",
                    (f"u-{member}",))
        return holder["db"]

    app = FastAPI()
    app.include_router(pa.router)

    from fastapi import Depends
    from siorf.api.auth.dependencies import require_permission
    from siorf.api.auth.rbac import Permission

    @app.get("/api/v1/a/x")                       # the endpoint the synthetic repo declares; real RBAC guards it here
    async def ax(user=Depends(require_permission(Permission.SCANS_READ))):
        return {"secret_field": "TOPSECRET-VALUE"}

    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    with TestClient(app) as c:
        yield c


H = lambda role: {"X-Test-Role": role, "X-Workspace-Id": "W"}  # noqa: E731


def test_unauthenticated_rejected_everywhere(client):
    for method, path in [("get", "/api/v1/platform-audit/summary"), ("get", "/api/v1/platform-audit/apis"), ("post", "/api/v1/platform-audit/runs"),
                         ("get", "/api/v1/platform-audit/findings"), ("get", "/api/v1/platform-audit/graph")]:
        assert getattr(client, method)(path).status_code == 401, path


def test_privilege_boundaries(client):
    base = "/api/v1/platform-audit"
    assert client.get(f"{base}/summary", headers=H("viewer")).status_code == 403          # viewer has no audit access
    assert client.get(f"{base}/summary", headers=H("auditor")).status_code == 200         # auditor: read
    assert client.post(f"{base}/runs", headers=H("auditor")).status_code == 403           # auditor cannot run
    assert client.post(f"{base}/runs", headers=H("operator")).status_code == 403          # operator not granted either
    assert client.post(f"{base}/runs", headers=H("admin")).status_code == 201
    assert client.patch(f"{base}/findings/x", json={"status": "resolved"}, headers=H("auditor")).status_code == 403


def test_run_lifecycle_over_http(client):
    base = "/api/v1/platform-audit"
    rid = client.post(f"{base}/runs", headers=H("admin")).json()["run_id"]
    assert client.post(f"{base}/runs/{rid}/start", headers=H("admin")).status_code == 202
    import time
    for _ in range(100):
        if client.get(f"{base}/runs/{rid}", headers=H("auditor")).json()["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    run = client.get(f"{base}/runs/{rid}", headers=H("auditor")).json()
    assert run["status"] == "completed", run
    apis = client.get(f"{base}/apis?run_id={rid}", headers=H("auditor")).json()
    assert apis["total"] == 1 and apis["items"][0]["path"] == "/api/v1/a/x"
    f = client.get(f"{base}/findings?run_id={rid}&kind=finding", headers=H("auditor")).json()["items"][0]
    assert client.patch(f"{base}/findings/{f['finding_id']}", json={"status": "bogus"}, headers=H("admin")).status_code == 422
    assert client.patch(f"{base}/findings/{f['finding_id']}", json={"status": "resolved"}, headers=H("admin")).json()["status"] == "resolved"
    rep = client.post(f"{base}/reports/{rid}/generate?format=json", headers=H("admin")).json()
    dl = client.get(f"{base}/reports/{rep['report_id']}?download=true", headers=H("auditor"))
    assert dl.status_code == 200 and "attachment" in dl.headers["content-disposition"]
    assert client.post(f"{base}/reports/{rid}/generate?format=docx", headers=H("admin")).status_code == 422
    assert client.post(f"{base}/reports/{rid}/generate?format=csv&inventory=passwords", headers=H("admin")).status_code == 422
    pdf = client.post(f"{base}/reports/{rid}/generate?format=pdf", headers=H("admin"))
    if pdf.status_code == 201:                                    # reportlab present
        dl_pdf = client.get(f"{base}/reports/{pdf.json()['report_id']}?download=true", headers=H("auditor"))
        assert dl_pdf.headers["content-type"] == "application/pdf" and dl_pdf.content.startswith(b"%PDF-")
    else:
        assert pdf.status_code == 501
    csvr = client.post(f"{base}/reports/{rid}/generate?format=csv&inventory=findings", headers=H("admin")).json()
    assert client.get(f"{base}/reports/{csvr['report_id']}?download=true", headers=H("auditor")).headers["content-type"].startswith("text/csv")
    cfg = client.get(f"{base}/config", headers=H("auditor")).json()
    assert cfg["client_supplied_paths_accepted"] is False and client.get(f"{base}/config", headers=H("viewer")).status_code == 403
    assert client.get(f"{base}/database/schemas?run_id={rid}", headers=H("auditor")).status_code == 200
    assert client.get(f"{base}/database/comparison?run_id={rid}", headers=H("auditor")).status_code == 200
    items = client.get(f"{base}/components?run_id={rid}", headers=H("auditor")).json()["items"]
    assert client.get(f"{base}/components/{items[0]['item_id']}", headers=H("auditor")).status_code == 200
    assert client.get(f"{base}/engines/{items[0]['item_id']}", headers=H("auditor")).status_code == 404   # wrong kind
    assert client.get(f"{base}/components/{items[0]['item_id']}", headers={}).status_code == 401
    assert client.post(f"{base}/runs/{rid}/cancel", headers=H("admin")).status_code == 409


def _completed_run(client):
    base = "/api/v1/platform-audit"
    rid = client.post(f"{base}/runs", headers=H("admin")).json()["run_id"]
    client.post(f"{base}/runs/{rid}/start", headers=H("admin"))
    import time
    for _ in range(100):
        if client.get(f"{base}/runs/{rid}", headers=H("auditor")).json()["status"] not in ("queued", "running"):
            break
        time.sleep(0.1)
    return rid


def test_api_check_is_rbac_gated_safe_and_leaks_no_values(client):
    base = "/api/v1/platform-audit"
    rid = _completed_run(client)
    api = client.get(f"{base}/apis?run_id={rid}", headers=H("auditor")).json()["items"][0]
    assert api["path"] == "/api/v1/a/x"
    assert client.post(f"{base}/apis/{api['api_id']}/check", headers=H("auditor")).status_code == 403     # read-only role cannot run checks
    assert client.post(f"{base}/apis/{api['api_id']}/check").status_code == 401
    res = client.post(f"{base}/apis/{api['api_id']}/check", headers={**H("admin"), "Authorization": "Bearer admin"})
    assert res.status_code == 200
    body = res.json()
    assert body["eligible"] and body["unauthenticated_probe"]["rejected"] is True and body["authenticated_probe"]["status"] == 200
    assert body["authenticated_probe"]["json_top_level_keys"] == ["secret_field"]
    assert "TOPSECRET-VALUE" not in res.text                                    # values never returned
    events = client.get(f"{base}/events?run_id={rid}", headers=H("auditor")).json()["items"]
    assert any(e["action"] == "api.checked" for e in events)                    # audit trail
    assert client.post(f"{base}/apis/does-not-exist/check", headers=H("admin")).status_code == 404


def test_api_check_refuses_endpoints_of_an_external_project(client, tmp_path):
    import sqlite3
    base = "/api/v1/platform-audit"
    rid = _completed_run(client)
    api = client.get(f"{base}/apis?run_id={rid}", headers=H("auditor")).json()["items"][0]
    con = sqlite3.connect(str(tmp_path / "api.db"))
    con.execute("UPDATE pa_runs SET target_type='git' WHERE run_id=?", (rid,))
    con.commit()
    con.close()
    body = client.post(f"{base}/apis/{api['api_id']}/check", headers={**H("admin"), "Authorization": "Bearer admin"}).json()
    assert body["eligible"] is False and "external project" in body["reason"] and "authenticated_probe" not in body


def test_validation_and_404(client):
    base = "/api/v1/platform-audit"
    assert client.get(f"{base}/apis?limit=100000", headers=H("auditor")).status_code == 422
    assert client.get(f"{base}/runs/does-not-exist", headers=H("auditor")).status_code == 404
    assert client.get(f"{base}/apis?run_id=does-not-exist", headers=H("auditor")).status_code == 404


def test_no_filesystem_path_accepted_from_client(client):
    # Scope is fixed server-side: a client-supplied root is ignored, not honoured.
    r = client.post("/api/v1/platform-audit/runs?root=/etc", headers=H("admin"))
    assert r.status_code == 201 and r.json()["scope_root"] == "repo"
