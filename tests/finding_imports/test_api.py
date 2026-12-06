"""HTTP tests of finding imports: real RBAC, real workspace membership, real Intelligence Core ingestion.

Runs on SQLite, or on PostgreSQL when INTELLIGENCE_TEST_PG_URL points at a disposable database.
"""
import asyncio
import json
import os
import time
import uuid

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from siorf.api.auth import dependencies as auth_deps
from siorf.api.auth.rbac import Permission
from siorf.api.dependencies import get_database
from siorf.api.routers import finding_imports as module
from siorf.storage.database import Database

PG_URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
USERS = {
    "op1": {"user_id": "op1", "role": "operator",
            "permissions": [Permission.INTELLIGENCE_READ, Permission.INTELLIGENCE_INGEST]},
    "aud1": {"user_id": "aud1", "role": "auditor", "permissions": [Permission.INTELLIGENCE_READ]},
}


@pytest.fixture(params=["sqlite"] + (["postgres"] if PG_URL else []))
def env(tmp_path, request):
    suffix = uuid.uuid4().hex[:8]
    w1, w2 = f"w1-{suffix}", f"w2-{suffix}"
    holder = {}

    async def fake_db():
        if "db" not in holder:
            if request.param == "postgres":
                from siorf.storage.postgres import PostgreSQLDatabase
                holder["db"] = PostgreSQLDatabase(PG_URL)
            else:
                holder["db"] = Database(str(tmp_path / "t.db"))
            db = holder["db"]
            # The platform's own schema creates these two tables on connect; IF NOT EXISTS covers a bare database.
            await db.execute("CREATE TABLE IF NOT EXISTS workspaces (workspace_id TEXT PRIMARY KEY, name TEXT NOT NULL, "
                             "description TEXT, purpose TEXT, created_by TEXT, created_at REAL NOT NULL)")
            await db.execute("CREATE TABLE IF NOT EXISTS workspace_members (workspace_id TEXT, user_id TEXT, role TEXT NOT NULL, "
                             "joined_at REAL NOT NULL, PRIMARY KEY (workspace_id, user_id))")
            for ws in (w1, w2):
                await db.execute("INSERT INTO workspaces (workspace_id, name, created_at) VALUES (?,?,?)", (ws, ws, 1.0))
            await db.execute("INSERT INTO workspace_members VALUES (?,?,?,?)", (w1, "op1", "operator", 1.0))
            await db.execute("INSERT INTO workspace_members VALUES (?,?,?,?)", (w1, "aud1", "auditor", 1.0))
        return holder["db"]

    async def fake_user(request: Request):
        return USERS[request.headers.get("x-user", "op1")]

    app = FastAPI()
    app.include_router(module.router)
    app.dependency_overrides[auth_deps.get_current_user_dependency] = fake_user
    app.dependency_overrides[get_database] = fake_db
    module._services.clear()
    with TestClient(app) as client:
        yield client, w1, w2, holder


BASE = "/api/v1/finding-imports"
CSV = (b"title,severity,target,rule_id,cve,cvss,location,description\n"
       b"SQL injection,high,https://app.example.com/items,R1,CVE-2024-0001,8.1,id,password=hunter2secret\n"
       b"Open port,low,10.0.0.5,R2,,,22,\n")


def upload(client, ws, data=CSV, name="report.csv", user="op1", **form):
    return client.post(f"{BASE}?workspace_id={ws}", files={"file": (name, data)}, data=form, headers={"x-user": user})


def wait_ingested(client, ws, import_id):
    for _ in range(200):
        body = client.get(f"{BASE}/{import_id}?workspace_id={ws}").json()
        if body["ingestion"] and body["ingestion"]["status"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("ingestion did not finish")


def query(client, holder, sql, params):
    return client.portal.call(holder["db"].fetchall, sql, params)


def test_upload_stores_redacts_and_feeds_intelligence_core(env):
    client, w1, _, holder = env
    response = upload(client, w1, project="shop")
    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["format_id"], body["status"], body["finding_count"], body["project"]) == ("csv", "completed", 2, "shop")
    assert body["severity_counts"]["high"] == 1 and body["severity_counts"]["low"] == 1
    done = wait_ingested(client, w1, body["import_id"])
    assert done["ingestion"]["status"] == "completed", done["ingestion"]
    assert done["ingestion"]["counts"]["findings_created"] == 2
    found = client.get(f"{BASE}/{body['import_id']}/findings?workspace_id={w1}").json()
    assert found["total"] == 2 and found["items"][0]["severity"] == "high"
    first = found["items"][0]
    assert first["assessment"]["status"] == "imported_signal"
    assert first["assessment"]["finding_ref"] == first["finding_id"]
    assert first["assessment"]["facts"]["Rule"] == "R1"
    assert first["assessment"]["facts"]["Tool"]
    assert "hunter2secret" not in json.dumps(found)
    rows = query(client, holder, "SELECT title FROM ic_findings WHERE workspace_id=?", (w1,))
    assert sorted(r["title"] for r in rows) == ["Open port", "SQL injection"]


def test_newer_report_updates_findings_instead_of_duplicating(env):
    client, w1, _, holder = env
    first = upload(client, w1).json()
    wait_ingested(client, w1, first["import_id"])
    second = upload(client, w1, data=CSV + b"New one,medium,10.0.0.6,R3,,,,\n").json()
    done = wait_ingested(client, w1, second["import_id"])
    assert done["ingestion"]["counts"]["findings_created"] == 1, done["ingestion"]
    assert len(query(client, holder, "SELECT finding_id FROM ic_findings WHERE workspace_id=?", (w1,))) == 3


def test_identical_file_is_rejected_per_project(env):
    client, w1, *_ = env
    assert upload(client, w1).status_code == 201
    assert upload(client, w1).status_code == 409
    assert upload(client, w1, project="other").status_code == 201


def test_permissions_and_tenant_isolation(env):
    client, w1, w2, _ = env
    assert upload(client, w1, user="aud1").status_code == 403
    assert upload(client, w2).status_code == 403
    import_id = upload(client, w1).json()["import_id"]
    assert client.get(f"{BASE}/{import_id}?workspace_id={w1}", headers={"x-user": "aud1"}).status_code == 200
    assert client.get(f"{BASE}?workspace_id={w2}").status_code == 403
    assert client.delete(f"{BASE}/{import_id}?workspace_id={w1}", headers={"x-user": "aud1"}).status_code == 403
    assert client.get(f"{BASE}/{import_id}?workspace_id={w2}").status_code == 403


def test_bad_uploads_are_rejected_and_store_nothing(env, monkeypatch):
    client, w1, *_ = env
    assert upload(client, w1, data=b"\x00\x01garbage", name="x.bin").status_code == 400
    assert upload(client, w1, data=b"", name="x.csv").status_code == 400
    assert upload(client, w1, format="nope").status_code == 400
    monkeypatch.setattr(module, "MAX_UPLOAD_BYTES", 10)
    assert upload(client, w1).status_code == 413
    assert client.get(f"{BASE}?workspace_id={w1}").json()["total"] == 0


def test_delete_removes_upload_but_keeps_core_findings(env):
    client, w1, _, holder = env
    import_id = upload(client, w1).json()["import_id"]
    wait_ingested(client, w1, import_id)
    assert client.delete(f"{BASE}/{import_id}?workspace_id={w1}").status_code == 200
    assert client.get(f"{BASE}/{import_id}?workspace_id={w1}").status_code == 404
    assert query(client, holder, "SELECT * FROM fi_findings WHERE import_id=?", (import_id,)) == []
    assert len(query(client, holder, "SELECT finding_id FROM ic_findings WHERE workspace_id=?", (w1,))) == 2
