"""Platform audit runs are visible to the members of their workspace, else to their creator, else to
platform administrators only. Every other caller gets 404 on every route that names a run or one of
its records, and sees nothing of it in listings."""
import textwrap

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import ROLE_PERMISSIONS, Role
from siorf.api.dependencies import get_database
from siorf.api.routers import platform_audit as routes
from siorf.platform_audit.service import PlatformAuditService

pytestmark = pytest.mark.asyncio
BASE = "/api/v1/platform-audit"
JUNIT = b'<testsuite tests="1"><testcase classname="tests.test_a" name="test_ok"/></testsuite>'


def _user(user_id, role="admin"):
    """Admin *permissions* so only visibility can refuse; the role decides the administrator bypass."""
    return {"user_id": user_id, "role": role, "permissions": [p.value for p in ROLE_PERMISSIONS[Role.ADMIN]]}


OWNER, MEMBER, OUTSIDER = _user("owner", "operator"), _user("member", "operator"), _user("outsider", "operator")
ADMIN = _user("root")


async def _project(db, tmp_path):
    project = tmp_path / "proj"
    for rel, text in {
        "api/main.py": 'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/api/v1/items")\ndef items(): ...\n',
        "Dockerfile": "FROM python:3.12\nCOPY . .\n",
        "models.py": 'SQL = "CREATE TABLE IF NOT EXISTS things (id TEXT)"\n',
    }.items():
        path = project / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return PlatformAuditService(db, project)


async def _completed(service, actor, workspace=None):
    run_id = (await service.create_run(actor, workspace))["run_id"]
    await service.start_run(run_id, actor)
    await service.wait(run_id)
    return run_id


async def _records(service, run_id, actor):
    """One id of every kind of record that belongs to the run."""
    one = service.db.fetchone
    ids = {"run_id": run_id}
    for name, table, key in (("item_id", "pa_items", "item_id"), ("api_id", "pa_apis", "api_id"),
                             ("table_id", "pa_db_tables", "table_id"), ("finding_id", "pa_findings", "finding_id")):
        row = await one(f"SELECT {key} AS id FROM {table} WHERE run_id=? LIMIT 1", (run_id,))
        ids[name] = row["id"] if row else None
    ids["report_id"] = (await service.generate_report(run_id, "json", actor))["report_id"]
    ids["test_report_id"] = (await service.add_test_report(run_id, actor, None, [("r.xml", JUNIT)], []))["report_id"]
    return ids


def _paths(ids):
    """Every route that names a run or one of its records, with this run's ids filled in."""
    calls = []
    for route in routes.router.routes:
        method = next(iter(route.methods))
        path = route.path[len(BASE):]
        if "{" not in path:
            if method == "GET" and path != "/config":  # no run data
                if path != "/runs":
                    calls.append((method, f"{path}?run_id={ids['run_id']}"))
            continue
        if path.startswith("/inventory/"):
            path = path.replace("{kind}", "repository")
        if path.startswith("/test-reports/"):
            path = path.replace("{report_id}", "{test_report_id}")
        if path == "/inventory/repository":                      # a listing despite its path parameter
            path = f"{path}?run_id={ids['run_id']}"
        calls.append((method, path.format(**ids)))
    return calls


async def _client(db, service, state):
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = lambda: state["user"]
    app.dependency_overrides[get_database] = lambda: db
    routes._service = service
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _send(client, method, path, headers=None):
    kwargs = {"headers": dict(headers or {})}
    if method == "PATCH":
        kwargs["json"] = {"status": "resolved"}
    if method == "POST" and path.endswith("/test-reports"):
        kwargs["files"] = {"junit": ("r.xml", JUNIT, "application/xml")}
    return await client.request(method, BASE + path, **kwargs)


async def test_other_callers_get_404_everywhere_and_see_nothing(db, tmp_path):
    service = await _project(db, tmp_path)
    await db.execute("INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES ('A','A','x',1)")
    await db.execute("INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES ('B','B','x',1)")
    for workspace, user in (("A", "owner"), ("A", "member"), ("B", "member")):
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,'member',1)",
                         (workspace, user))
    shared = await _records(service, await _completed(service, "owner", "A"), "owner")
    private = await _records(service, await _completed(service, "owner"), "owner")
    state = {"user": OUTSIDER}
    async with await _client(db, service, state) as client:
        for ids in (shared, private):
            for method, path in _paths(ids):
                response = await _send(client, method, path)
                assert response.status_code == 404, f"outsider {method} {path}: {response.status_code} {response.text[:200]}"
        for path in ("/runs", "/events", "/reports"):
            assert (await _send(client, "GET", path)).json()["total"] == 0, path
        for path in ("/summary", "/graph"):                      # "latest run" is the caller's latest
            assert (await _send(client, "GET", path)).json()["run_id"] is None, path
        assert (await _send(client, "GET", "/findings")).json()["total"] == 0

        state["user"] = MEMBER                                    # sees the workspace's run, not the private one
        assert [r["run_id"] for r in (await _send(client, "GET", "/runs")).json()["items"]] == [shared["run_id"]]
        assert (await _send(client, "GET", "/summary")).json()["run_id"] == shared["run_id"]
        assert {r["run_id"] for r in (await _send(client, "GET", "/reports")).json()["items"]} == {shared["run_id"]}
        for method, path in _paths(shared):
            by_id = path.startswith(("/runs/", "/apis/", "/items/", "/findings/", "/database/tables/",
                                     "/reports/", "/test-reports/"))
            if method == "GET" and (by_id or "?run_id=" in path):
                response = await _send(client, method, path)
                assert response.status_code == 200, f"member {path}: {response.status_code} {response.text[:200]}"
        assert (await _send(client, "GET", f"/runs/{private['run_id']}")).status_code == 404
        # Naming another workspace narrows what is read; naming one without membership is refused.
        assert (await _send(client, "GET", f"/runs/{shared['run_id']}", {"X-Workspace-Id": "B"})).status_code == 404
        # The newer test report of the private run is not compared with one the caller cannot see.
        compared = (await _send(client, "GET", f"/test-reports/{shared['test_report_id']}")).json()["comparison"]
        assert compared is None

        state["user"] = OUTSIDER
        assert (await _send(client, "GET", "/runs", {"X-Workspace-Id": "A"})).status_code == 403

        state["user"] = OWNER
        mine = (await _send(client, "GET", "/runs")).json()
        assert {r["run_id"] for r in mine["items"]} == {shared["run_id"], private["run_id"]}

        state["user"] = ADMIN
        assert (await _send(client, "GET", "/runs")).json()["total"] == 2
        assert (await _send(client, "GET", f"/runs/{private['run_id']}")).status_code == 200


async def test_triage_notes_are_not_inherited_across_owners(db, tmp_path):
    service = await _project(db, tmp_path)
    first = await _completed(service, "owner")
    finding = (await service.list_findings(first, None, None, None, None, 1, 0, "severity_rank", False))["items"][0]
    await service.update_finding(finding["finding_id"], "false_positive", "private note", "owner")

    async def inherited(run_id):
        row = await db.fetchone("SELECT status, status_note FROM pa_findings WHERE run_id=? AND fingerprint=?",
                                (run_id, finding["fingerprint"]))
        return row["status"], row["status_note"]

    assert await inherited(await _completed(service, "owner")) == ("false_positive", "private note")
    assert await inherited(await _completed(service, "outsider")) == ("open", None)
