"""Activity feed is self-or-system:admin and ids do not collide; extension config and state are admin-only."""
import pytest
import pytest_asyncio
from fastapi import HTTPException

from siorf.api.auth.rbac import Permission
from siorf.api.routers import activity as act
from siorf.api.routers import extensions as ext
from siorf.storage.database import Database

ALICE = {"user_id": "alice", "role": "viewer", "permissions": [Permission.ACTIVITY_READ.value]}
ADMIN = {"user_id": "root", "role": "admin", "permissions": [Permission.SYSTEM_ADMIN.value]}


@pytest_asyncio.fixture
async def db(tmp_path, monkeypatch):
    database = Database(str(tmp_path / "activity.db"))
    await database.connect()
    monkeypatch.setattr(act, "shared_database", lambda: database)
    for user in ("alice", "alice", "bob"):  # same user, same second
        await act.log_activity(user, "comment", "created", "finding", "f1")
    yield database
    await database.close()


async def _feed(user, user_id=None):
    rows = await act.get_activity_feed(user_id=user_id, type=None, entity_type=None, limit=50, offset=0, current_user=user)
    return sorted(row.user_id for row in rows)


@pytest.mark.asyncio
async def test_events_in_the_same_second_are_all_kept(db):
    assert await _feed(ADMIN) == ["alice", "alice", "bob"]


@pytest.mark.asyncio
async def test_non_admin_sees_only_their_own(db):
    assert await _feed(ALICE) == ["alice", "alice"]
    assert await _feed(ALICE, "alice") == ["alice", "alice"]
    for call in (_feed(ALICE, "bob"), act.get_user_activity("bob", limit=50, offset=0, current_user=ALICE)):
        with pytest.raises(HTTPException) as err:
            await call
        assert err.value.status_code == 403


@pytest.mark.asyncio
async def test_user_route_works_for_self_and_real_admin(db):
    own = await act.get_user_activity("alice", limit=50, offset=0, current_user=ALICE)
    assert len(own) == 2
    other = await act.get_user_activity("bob", limit=50, offset=0, current_user=ADMIN)
    assert [row.user_id for row in other] == ["bob"]


def _required(router, path_suffix, method):
    route = next(r for r in router.routes if r.path.endswith(path_suffix) and method in r.methods)
    return [
        cell.cell_contents
        for dep in route.dependant.dependencies
        for cell in (dep.call.__closure__ or ())
    ]


def test_user_activity_route_requires_activity_read():
    assert Permission.ACTIVITY_READ in _required(act.router, "/activity/user/{user_id}", "GET")


@pytest.mark.parametrize("path,method", [
    ("/{extension_id}/config", "GET"),
    ("/{extension_id}/config", "PUT"),
    ("/{extension_id}/enable", "POST"),
    ("/{extension_id}/disable", "POST"),
])
def test_extension_management_is_system_admin_only(path, method):
    assert _required(ext.router, path, method) == [Permission.SYSTEM_ADMIN]
