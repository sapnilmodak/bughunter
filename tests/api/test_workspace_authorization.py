from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import workspaces as workspaces_router


class FakeWorkspaceDB:
    def __init__(self, membership=None, users=None, members=None):
        self.membership = membership
        self.users = users or {}
        self.members = members or []
        self.executed = []

    async def fetchone(self, query, params=()):
        if "FROM workspace_members" in query and "user_id" in query:
            return self.membership
        if "FROM users" in query:
            return self.users.get(params[0])
        return None

    async def fetchall(self, query, params=()):
        if "FROM workspace_members" in query:
            return self.members
        return []

    async def execute(self, query, params=()):
        self.executed.append((query, params))


def _operator(user_id="caller"):
    return {"user_id": user_id, "role": "operator"}


def _platform_admin(user_id="admin"):
    return {"user_id": user_id, "role": "admin"}


@pytest.mark.asyncio
async def test_workspace_members_requires_workspace_membership(monkeypatch):
    db = FakeWorkspaceDB(membership=None)
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    with pytest.raises(HTTPException) as exc_info:
        await workspaces_router.get_workspace_members("workspace-1", current_user=_operator())

    assert exc_info.value.status_code == 404


@pytest.mark.asyncio
async def test_workspace_members_allows_workspace_member(monkeypatch):
    db = FakeWorkspaceDB(
        membership={"workspace_id": "workspace-1", "user_id": "caller", "role": "member"},
        members=[{"user_id": "caller", "username": "caller", "role": "member", "joined_at": 1.0}],
    )
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    result = await workspaces_router.get_workspace_members("workspace-1", current_user=_operator())

    assert result["count"] == 1
    assert result["members"][0]["user_id"] == "caller"


@pytest.mark.asyncio
async def test_workspace_invite_requires_owner_or_admin_membership(monkeypatch):
    db = FakeWorkspaceDB(
        membership={"workspace_id": "workspace-1", "user_id": "caller", "role": "member"},
        users={"new-user": {"user_id": "new-user"}},
    )
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    with pytest.raises(HTTPException) as exc_info:
        await workspaces_router.invite_to_workspace(
            "workspace-1",
            workspaces_router.WorkspaceInvite(user_id="new-user", role="viewer"),
            current_user=_operator(),
        )

    assert exc_info.value.status_code == 403
    assert db.executed == []


@pytest.mark.asyncio
async def test_workspace_invite_allows_workspace_owner(monkeypatch):
    db = FakeWorkspaceDB(
        membership={"workspace_id": "workspace-1", "user_id": "caller", "role": "owner"},
        users={"new-user": {"user_id": "new-user"}},
    )
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    result = await workspaces_router.invite_to_workspace(
        "workspace-1",
        workspaces_router.WorkspaceInvite(user_id="new-user", role="viewer"),
        current_user=_operator(),
    )

    assert result["status"] == "success"
    assert db.executed
    assert db.executed[0][1][2] == "viewer"


@pytest.mark.asyncio
async def test_workspace_invite_rejects_invalid_role(monkeypatch):
    db = FakeWorkspaceDB(
        membership={"workspace_id": "workspace-1", "user_id": "caller", "role": "owner"},
        users={"new-user": {"user_id": "new-user"}},
    )
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    with pytest.raises(HTTPException) as exc_info:
        await workspaces_router.invite_to_workspace(
            "workspace-1",
            workspaces_router.WorkspaceInvite(user_id="new-user", role="superadmin"),
            current_user=_operator(),
        )

    assert exc_info.value.status_code == 400


@pytest.mark.asyncio
async def test_platform_admin_can_manage_any_workspace(monkeypatch):
    db = FakeWorkspaceDB(membership=None, users={"new-user": {"user_id": "new-user"}})
    monkeypatch.setattr("siorf.storage.database_factory.create_database", lambda: db)

    result = await workspaces_router.invite_to_workspace(
        "workspace-1",
        workspaces_router.WorkspaceInvite(user_id="new-user", role="member"),
        current_user=_platform_admin(),
    )

    assert result["status"] == "success"

