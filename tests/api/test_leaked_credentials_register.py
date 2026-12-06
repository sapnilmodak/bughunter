"""Leaked-credential register: raw secrets never stored/logged/returned, isolation, workflow, retention.

Runs on SQLite; set SIORF_TEST_PG_DSN to also run against PostgreSQL.
"""
import ast
import asyncio
import json
import logging
import os
import time
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import leaked_credentials as router_module
from siorf.core import leaked_credentials_handler as lc
from siorf.storage.database import Database

PASSWORD = "Hunter2-Sup3r!pass"
API_KEY = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0"
BACKENDS = ["sqlite"] + (["postgres"] if os.getenv("SIORF_TEST_PG_DSN") else [])


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "unit-test-key-material-not-a-real-secret")


@pytest.fixture(params=BACKENDS)
def env(request, tmp_path):
    """(client, run, db, state) with a real database behind the real router."""
    if request.param == "sqlite":
        db = Database(str(tmp_path / "t.db"))
    else:
        from siorf.storage.postgres import PostgreSQLDatabase
        db = PostgreSQLDatabase(os.environ["SIORF_TEST_PG_DSN"])
    app = FastAPI()
    app.include_router(router_module.router)
    state = {"role": "operator", "user_id": "u1"}

    async def user():
        return {**state, "permissions": [p.value for p in get_permissions_for_role(state["role"])]}

    app.dependency_overrides[get_current_user_dependency] = user
    app.dependency_overrides[get_database] = lambda: db
    with TestClient(app) as client:
        run = client.portal.call
        run(db.connect)

        async def seed():
            await lc.ensure_schema(db)
            await db.execute("DELETE FROM leaked_credential_incidents")
            await db.execute("DELETE FROM leaked_credential_events")
            await db.execute("DELETE FROM workspace_members WHERE user_id IN (?, ?)", ("u1", "u2"))
            for ws, uid in (("ws-a", "u1"), ("ws-b", "u2")):
                await db.execute("DELETE FROM workspaces WHERE workspace_id = ?", (ws,))
                await db.execute(
                    "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                    (ws, ws, uid, time.time()))
                await db.execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                    (ws, uid, "member", time.time()))

        run(seed)
        yield client, run, db, state
        run(db.close)


BASE = "/api/v1/leaked-credentials/incidents"


def _body(**kw):
    body = {"source": f"paste containing {PASSWORD}", "source_url": f"https://bob:{PASSWORD}@paste.example/x?t={API_KEY}",
            "service": "billing", "credentials": [
                {"type": "password", "identifier": "alice@example.com", "secret": PASSWORD},
                {"type": "api_key", "identifier": "", "secret": API_KEY}]}
    body.update(kw)
    return body


def _dump(run, db):
    async def go():
        out = []
        for table in ("leaked_credential_incidents", "leaked_credential_events", "audits"):
            out.append(await db.fetchall(f"SELECT * FROM {table}"))
        return json.dumps(out, default=str)
    return run(go)


def _assert_clean(*blobs):
    for blob in blobs:
        for secret in (PASSWORD, API_KEY, PASSWORD.lower()):
            assert secret not in blob


def test_raw_secret_is_never_stored_logged_or_returned(env, caplog):
    client, run, db, _ = env
    caplog.set_level(logging.DEBUG)
    created = client.post(BASE, params={"workspace_id": "ws-a"}, json=_body())
    assert created.status_code == 200 and created.json()["created"] == 2
    first = created.json()["results"][0]["incident_id"]
    listed = client.get(BASE, params={"workspace_id": "ws-a"})
    detail = client.get(f"{BASE}/{first}", params={"workspace_id": "ws-a"})
    note = client.patch(f"{BASE}/{first}/status", params={"workspace_id": "ws-a"},
                        json={"status": "triaging", "note": f"saw password={PASSWORD} and '{PASSWORD}' {API_KEY}"})
    report = client.get(f"{BASE}/{first}/report", params={"workspace_id": "ws-a"})
    assert [r.status_code for r in (listed, detail, note, report)] == [200] * 4
    _assert_clean(created.text, listed.text, detail.text, note.text, report.text, _dump(run, db), caplog.text)
    assert "was not validated" in report.json()["markdown"]
    masked = {i["credential_type"]: i["masked_secret"] for i in listed.json()["items"]}
    assert masked == {"password": "********", "api_key": "sk_live_********i9J0"}


@pytest.mark.parametrize("bad", [
    {"source": ""},
    {"severity": PASSWORD},
    {"retention_days": PASSWORD},
    {"credentials": [{"type": PASSWORD, "secret": PASSWORD}]},
    {"credentials": [{"secret": PASSWORD, "identifier": {"x": PASSWORD}}]},
    {"credentials": PASSWORD},
    {"source_url": f"ftp://{PASSWORD}"},
])
def test_refusals_never_echo_or_log_input(env, caplog, bad):
    client, run, db, _ = env
    caplog.set_level(logging.DEBUG)
    response = client.post(BASE, params={"workspace_id": "ws-a"}, json=_body(**bad))
    assert response.status_code == 422
    _assert_clean(response.text, caplog.text, _dump(run, db))


def test_invalid_and_oversized_bodies(env):
    client = env[0]
    broken = client.post(BASE, params={"workspace_id": "ws-a"}, content=f'{{"secret": "{PASSWORD}"')
    assert broken.status_code == 400 and PASSWORD not in broken.text
    huge = client.post(BASE, params={"workspace_id": "ws-a"}, content=b"x" * (router_module.MAX_BODY + 1))
    assert huge.status_code == 413


def test_dedupe_is_per_workspace_and_isolation_holds(env):
    client, run, db, state = env
    a = client.post(BASE, params={"workspace_id": "ws-a"}, json=_body()).json()
    again = client.post(BASE, params={"workspace_id": "ws-a"}, json=_body(source="second paste")).json()
    assert again["duplicates"] == 2 and again["results"][0]["incident_id"] == a["results"][0]["incident_id"]
    incident = a["results"][0]["incident_id"]
    assert client.get(f"{BASE}/{incident}", params={"workspace_id": "ws-a"}).json()["incident"]["occurrence_count"] == 2
    assert client.get(BASE, params={"workspace_id": "ws-b"}).status_code == 403
    state["user_id"] = "u2"
    assert client.get(BASE, params={"workspace_id": "ws-a"}).status_code == 403
    assert client.get(BASE, params={"workspace_id": "ws-b"}).json()["total"] == 0
    for method, url in (("get", f"{BASE}/{incident}"), ("get", f"{BASE}/{incident}/report"),
                        ("delete", f"{BASE}/{incident}")):
        assert getattr(client, method)(url, params={"workspace_id": "ws-b"}).status_code == 404
    other = client.post(BASE, params={"workspace_id": "ws-b"}, json=_body()).json()
    assert other["created"] == 2

    async def prints():
        return await db.fetchall("SELECT fingerprint FROM leaked_credential_incidents")
    assert len({r["fingerprint"] for r in run(prints)}) == 4


def test_permissions(env):
    client, _, _, state = env
    state["role"] = "viewer"
    listed = client.get(BASE, params={"workspace_id": "ws-a"})
    assert listed.status_code == 200 and listed.json()["can"] == {"submit": False, "delete": False}
    assert client.post(BASE, params={"workspace_id": "ws-a"}, json=_body()).status_code == 403
    assert client.delete(f"{BASE}/x", params={"workspace_id": "ws-a"}).status_code == 403


def test_workflow_retention_and_delete(env):
    client, run, db, _ = env
    ws = {"workspace_id": "ws-a"}
    incident = client.post(BASE, params=ws, json=_body()).json()["results"][0]["incident_id"]
    url = f"{BASE}/{incident}"
    assert client.patch(f"{url}/status", params=ws, json={"status": "closed", "note": "x"}).status_code == 409
    for status in ("triaging", "owner_notified"):
        assert client.patch(f"{url}/status", params=ws, json={"status": status}).status_code == 200
    assert client.patch(f"{url}/status", params=ws, json={"status": "rotated"}).status_code == 422
    done = client.patch(f"{url}/status", params=ws, json={"status": "rotated", "note": "owner confirmed"})
    assert done.json()["allowed_transitions"] == ["closed", "owner_notified"]
    assert client.get(BASE, params={**ws, "status": "rotated", "q": "BILL"}).json()["total"] == 1
    assert client.get(BASE, params={**ws, "q": "%"}).json()["total"] == 0
    assert client.patch(f"{url}/retention", params=ws, json={"retention_days": 9999}).status_code == 422
    assert client.patch(f"{url}/retention", params=ws, json={"retention_days": 10}).json()["incident"]["retention_days"] == 10

    async def expire():
        await db.execute("UPDATE leaked_credential_incidents SET expires_at = ? WHERE incident_id = ?", (1.0, incident))
    run(expire)
    assert client.get(url, params=ws).status_code == 404
    remaining = client.get(BASE, params=ws).json()
    assert remaining["total"] == 1
    other = remaining["items"][0]["incident_id"]
    assert client.delete(f"{BASE}/{other}", params=ws).status_code == 200
    assert client.get(BASE, params=ws).json()["total"] == 0

    async def left():
        events = await db.fetchall("SELECT * FROM leaked_credential_events")
        actions = await db.fetchall("SELECT action FROM audits WHERE action LIKE 'leaked_credentials.%'")
        return events, {r["action"].split(".")[1] for r in actions}
    events, actions = run(left)
    assert events == [] and {"submit", "status", "retention", "purge", "delete"} <= actions


def test_submission_refused_without_a_fingerprint_key(env, monkeypatch):
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", "default-placeholder")
    client = env[0]
    assert client.post(BASE, params={"workspace_id": "ws-a"}, json=_body()).status_code == 503
    assert client.get(BASE, params={"workspace_id": "ws-a"}).json()["fingerprinting_available"] is False


def test_module_cannot_use_a_credential():
    tree = ast.parse(Path(lc.__file__).read_text(encoding="utf-8"))
    imported = {(n.module or "") if isinstance(n, ast.ImportFrom) else a.name
                for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert not {m for m in imported if m.split(".")[0] in
                ("socket", "http", "requests", "httpx", "aiohttp", "smtplib", "ftplib", "paramiko", "ldap3")}
    assert not any("http_client" in m for m in imported)
