"""Single-record GET routes and the access fixes for files, workspaces, users and integrations."""

import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import audits, files, payloads, rules, schedules, templates, workspaces
from siorf.api.services.audit_service import AuditService, get_audit_service
from siorf.api.services.file_service import FileService, get_file_service
from siorf.api.services.notification_service import NotificationService
from siorf.storage.database import Database


def _user(user_id="u1", role="operator"):
    return {"user_id": user_id, "role": role, "permissions": [p.value for p in get_permissions_for_role(role)]}


def _client(router, user, overrides=None):
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_current_user_dependency] = lambda: user
    app.dependency_overrides.update(overrides or {})
    return TestClient(app)


class RowDB:
    """Answers fetchone/fetchall for rows keyed by their id column and owner."""

    def __init__(self, rows):
        self.rows = rows

    async def fetchone(self, query, params=()):
        for row in self.rows:
            if row["_id"] == params[0] and row["user_id"] == params[1]:
                return row
        return None

    async def fetchall(self, query, params=()):
        return [r for r in self.rows if not params or r["user_id"] == params[0]]


OWNED = {
    "rules": (rules, {"_id": "r1", "rule_id": "r1", "user_id": "u1", "name": "n", "pattern": "a+", "priority": 1,
                      "active": 1, "created_at": 1.0, "updated_at": 2.0}),
    "templates": (templates, {"_id": "t1", "template_id": "t1", "user_id": "u1", "name": "n", "description": None,
                              "config": json.dumps({"target": "{target}"}), "created_at": 1.0, "updated_at": 2.0}),
}


@pytest.mark.parametrize("kind", sorted(OWNED))
def test_get_one_record_is_owner_scoped(kind, monkeypatch):
    module, row = OWNED[kind]
    db = RowDB([row])
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)
    url = f"/api/v1/{kind}/{row['_id']}"

    ok = _client(module.router, _user("u1")).get(url)
    assert ok.status_code == 200
    assert ok.json()["user_id"] == "u1"

    assert _client(module.router, _user("someone-else")).get(url).status_code == 404
    assert _client(module.router, _user("u1")).get(f"/api/v1/{kind}/missing").status_code == 404


def test_get_payload_is_owner_and_workspace_scoped(monkeypatch):
    """Payloads additionally require workspace membership (see custom_payloads
    tenant-isolation fix): admin role bypasses the membership check so this
    test can focus purely on the owner-scoping behaviour, same as the other
    OWNED kinds above."""
    row = {"_id": "p1", "payload_id": "p1", "user_id": "u1", "workspace_id": "ws-1", "category": "xss",
           "payload": "<x>", "description": None, "created_at": 1.0, "updated_at": 2.0}
    db = RowDB([row])
    url = f"/api/v1/payloads/{row['_id']}?workspace_id=ws-1"

    ok = _client(payloads.router, _user("u1", role="admin"), {get_database: lambda: db}).get(url)
    assert ok.status_code == 200
    assert ok.json()["user_id"] == "u1"

    assert _client(payloads.router, _user("someone-else", role="admin"), {get_database: lambda: db}).get(url).status_code == 404
    assert _client(payloads.router, _user("u1", role="admin"), {get_database: lambda: db}).get(
        "/api/v1/payloads/missing?workspace_id=ws-1"
    ).status_code == 404


def test_get_schedule_is_owner_scoped_and_loop_status_still_static():
    rows = [{"schedule_id": "s1", "user_id": "u1", "name": "n"}]

    class Service:
        async def list_schedules(self, user_id=None, active_only=False):
            return [r for r in rows if user_id is None or r["user_id"] == user_id]

    overrides = {schedules.get_schedule_service: lambda: Service()}
    mine = _client(schedules.router, _user("u1"), overrides)
    assert mine.get("/api/v1/schedules/s1").json()["schedule_id"] == "s1"
    assert "running" in mine.get("/api/v1/schedules/loop/status").json()
    assert _client(schedules.router, _user("u2"), overrides).get("/api/v1/schedules/s1").status_code == 404
    # a token without a user id must not fall through to the unfiltered list
    assert _client(schedules.router, _user(None), overrides).get("/api/v1/schedules/s1").status_code == 404


@pytest.mark.asyncio
async def test_get_audit_route_permission_order_and_real_sqlite(tmp_path):
    db = Database(db_path=str(tmp_path / "a.db"))
    await db.add_audit("alice", "users.create", {"user_id": "x"})
    first = (await db.list_audits(limit=1))[0]
    entry = await AuditService(db).get_audit(first["id"])
    assert entry.actor == "alice" and entry.detail == {"user_id": "x"} and entry.entry_hash
    assert await AuditService(db).get_audit(first["id"] + 99) is None

    service = SimpleNamespace(
        get_audit=AsyncMock(return_value=entry),
        verify_chain_integrity=AsyncMock(return_value=SimpleNamespace(
            valid=True, entries_verified=1, legacy_unverified_count=0, first_broken_at=None,
            broken_entry_id=None, total_entries=1)),
    )
    overrides = {get_audit_service: lambda: service}
    auditor = _client(audits.router, _user(role="auditor"), overrides)
    assert auditor.get(f"/api/v1/audits/{entry.id}").json()["actor"] == "alice"
    assert auditor.get("/api/v1/audits/verify").json()["valid"] is True
    assert _client(audits.router, _user(role="operator"), overrides).get("/api/v1/audits/1").status_code == 403


class _FileDB:
    def __init__(self):
        self.executed = []

    async def get_file_metadata(self, file_id):
        if file_id != "f1":
            return None
        return {"file_id": "f1", "uploaded_by": "owner", "content_type": "text/plain", "original_filename": "a.txt"}

    async def fetchall(self, query, params=()):
        return []

    async def fetchone(self, query, params=()):
        return {"file_id": "f1", "version": 1}

    async def execute(self, query, params=()):
        self.executed.append((query, params))


@pytest.mark.parametrize("method,url,body", [
    ("get", "/api/v1/files/f1/preview", None),
    ("get", "/api/v1/files/f1/versions", None),
    ("post", "/api/v1/files/f1/versions/restore?version=1", None),
    ("post", "/api/v1/files/f1/share", {"shared_with_user_id": "intruder"}),
])
def test_file_actions_are_owner_only(method, url, body):
    db = _FileDB()
    service = FileService(db)
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"secret"))
    client = _client(files.router, _user("intruder"), {get_file_service: lambda: service})

    response = client.request(method.upper(), url, json=body)

    assert response.status_code == 403
    assert db.executed == []
    service.file_storage.get_file.assert_not_awaited()


def test_owner_can_preview_and_restore_reports_not_implemented():
    service = FileService(_FileDB())
    service.file_storage = SimpleNamespace(get_file=AsyncMock(return_value=b"hello"))
    client = _client(files.router, _user("owner"), {get_file_service: lambda: service})

    assert client.get("/api/v1/files/f1/preview").json()["preview_data"] == "hello"
    restore = client.post("/api/v1/files/f1/versions/restore?version=1")
    assert restore.status_code == 501
    assert "unchanged" in restore.json()["detail"]


class _MemberDB:
    def __init__(self, roles):
        self.roles = roles
        self.executed = []

    async def fetchone(self, query, params=()):
        if "FROM workspace_members" in query:
            role = self.roles.get(params[1])
            return {"workspace_id": params[0], "user_id": params[1], "role": role} if role else None
        if "FROM users" in query:
            return {"user_id": params[0]}
        return None

    async def execute(self, query, params=()):
        self.executed.append((query, params))


@pytest.mark.asyncio
@pytest.mark.parametrize("target,role", [("caller", "owner"), ("boss", "viewer"), ("new", "owner")])
async def test_workspace_admin_cannot_grant_or_change_owner(target, role, monkeypatch):
    db = _MemberDB({"caller": "admin", "boss": "owner"})
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    with pytest.raises(HTTPException) as exc:
        await workspaces.invite_to_workspace(
            "w1", workspaces.WorkspaceInvite(user_id=target, role=role), current_user=_user("caller"))

    assert exc.value.status_code == 403
    assert db.executed == []


@pytest.mark.asyncio
async def test_shared_items_hide_other_workspaces(tmp_path, monkeypatch):
    db = Database(db_path=str(tmp_path / "w.db"))
    await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                     ("mine", "u1", "member", time.time()))
    for item_id, with_user, ws in [("a", "public", "mine"), ("b", "public", "theirs"), ("c", "public", None),
                                   ("d", "u1", "mine"), ("e", "someone", "mine")]:
        await db.execute(
            "INSERT INTO shared_items (item_id, item_type, item_reference, shared_by_user_id, shared_with_user_id,"
            " workspace_id, shared_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (item_id, "scan", item_id, "x", with_user, ws, time.time()))
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    everything = await workspaces.get_shared_items(workspace_id=None, current_user=_user("u1"))
    assert sorted(i["item_id"] for i in everything["items"]) == ["a", "c", "d"]
    scoped = await workspaces.get_shared_items(workspace_id="mine", current_user=_user("u1"))
    assert sorted(i["item_id"] for i in scoped["items"]) == ["a", "d"]


@pytest.mark.asyncio
async def test_notification_preferences_stored_as_json_come_back_as_object(tmp_path):
    db = Database(db_path=str(tmp_path / "n.db"))
    service = NotificationService(db)
    await service.update_user_preferences("u1", {"scan_complete": False})

    assert await service.get_user_preferences("u1") == {"scan_complete": False}


def test_integration_links_refusal_is_not_an_empty_list(monkeypatch):
    from siorf.api.routers import integrations

    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: _MemberDB({}))
    response = _client(integrations.router, _user("outsider", "auditor")).get(
        "/api/v1/integrations/links?workspace_id=w1")

    assert response.status_code == 403


def test_duplicate_user_is_a_conflict_not_a_server_error():
    from siorf.api.routers import users
    from siorf.api.services.user_service import UserService, get_user_service

    service = UserService(SimpleNamespace(get_user=AsyncMock(return_value={"user_id": "x"})))
    client = _client(users.router, _user("root", "admin"), {get_user_service: lambda: service})

    response = client.post("/api/v1/users", json={"user_id": "x", "username": "x"})

    assert response.status_code == 409
