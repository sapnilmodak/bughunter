"""Regression test for the Phase 9 audit finding: custom_payloads had no
workspace_id column/scoping, so a user in two workspaces could see the same
custom payload from either one. Verifies the fix: payloads are now scoped
per-workspace."""
import pytest
import pytest_asyncio

from siorf.api.routers import payloads as payloads_router
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def memory_db():
    db = Database(db_path=":memory:")
    await db.connect()
    yield db


ADMIN = {"user_id": "admin-1", "role": "admin"}


@pytest.mark.asyncio
async def test_payload_not_visible_from_a_different_workspace(memory_db):
    created = await payloads_router.create_payload(
        payload_data=payloads_router.PayloadCreate(category="xss", payload="<script>1</script>"),
        workspace_id="ws-a",
        current_user=ADMIN,
        db=memory_db,
    )

    same_ws = await payloads_router.list_payloads(workspace_id="ws-a", category=None, current_user=ADMIN, db=memory_db)
    assert any(p.payload_id == created.payload_id for p in same_ws)

    other_ws = await payloads_router.list_payloads(workspace_id="ws-b", category=None, current_user=ADMIN, db=memory_db)
    assert all(p.payload_id != created.payload_id for p in other_ws)


@pytest.mark.asyncio
async def test_payload_delete_scoped_to_workspace(memory_db):
    created = await payloads_router.create_payload(
        payload_data=payloads_router.PayloadCreate(category="sqli", payload="' OR 1=1"),
        workspace_id="ws-a",
        current_user=ADMIN,
        db=memory_db,
    )

    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        await payloads_router.delete_payload(
            payload_id=created.payload_id, workspace_id="ws-b", current_user=ADMIN, db=memory_db
        )
    assert exc_info.value.status_code == 404

    # Still deletable from the workspace it actually belongs to.
    result = await payloads_router.delete_payload(
        payload_id=created.payload_id, workspace_id="ws-a", current_user=ADMIN, db=memory_db
    )
    assert "deleted" in result["message"]
