"""Tests for the authorized-target governance workflow (migration 073):

register -> approve/reject, environment validation, assessment-category scope,
ownership verification, modification, and the append-only audit trail. The
approval gate must be enforced by is_authorized() (a pending target authorizes
nothing), while legacy add_target() records stay immediately usable.
"""

import time

import pytest
import pytest_asyncio

from siorf.storage.authorized_targets_repository import (
    AuthorizedTargetsRepository,
    STATUS_APPROVED,
    STATUS_PENDING,
    STATUS_REJECTED,
)
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_registered_target_is_pending_and_not_authorized(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "ciso-user",
                                     environment="staging",
                                     approved_categories=["web_scan"])
    assert rec["approval_status"] == STATUS_PENDING
    allowed, _ = await repo.is_authorized("https://example.com")
    assert allowed is False  # pending authorizes nothing


@pytest.mark.asyncio
async def test_approve_makes_target_authorized(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "op-user")
    assert (await repo.is_authorized("https://example.com"))[0] is False
    ok = await repo.approve_target(rec["target_id"], "ciso-user")
    assert ok
    allowed, row = await repo.is_authorized("https://example.com")
    assert allowed is True and row["approval_status"] == STATUS_APPROVED
    assert row["approved_by"] == "ciso-user" and row["authorized_from"]


@pytest.mark.asyncio
async def test_rejected_target_never_authorizes(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "op-user")
    await repo.reject_target(rec["target_id"], "ciso-user", "not our asset")
    assert (await repo.is_authorized("https://example.com"))[0] is False
    fetched = await repo.get_target(rec["target_id"])
    assert fetched["approval_status"] == STATUS_REJECTED
    assert fetched["rejected_reason"] == "not our asset"


@pytest.mark.asyncio
async def test_legacy_add_target_is_immediately_approved(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.add_target("example.com", "eng-1", "admin")
    assert rec["approval_status"] == STATUS_APPROVED
    assert (await repo.is_authorized("https://example.com"))[0] is True


@pytest.mark.asyncio
async def test_invalid_environment_rejected(db):
    repo = AuthorizedTargetsRepository(db)
    with pytest.raises(ValueError):
        await repo.register_target("example.com", "eng-1", "u", environment="prod-ish")


@pytest.mark.asyncio
async def test_category_scope_enforcement(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "u",
                                     approved_categories=["web_scan", "api"])
    await repo.approve_target(rec["target_id"], "ciso")
    _, row = await repo.is_authorized("https://example.com")
    assert repo.is_category_approved(row, "web_scan") is True
    assert repo.is_category_approved(row, "network_scan") is False
    # no category requested -> allowed; record with no categories -> allowed
    assert repo.is_category_approved(row, None) is True


@pytest.mark.asyncio
async def test_unconfigured_categories_default_allow(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.add_target("example.com", "eng-1", "admin")
    _, row = await repo.is_authorized("https://example.com")
    assert repo.is_category_approved(row, "anything") is True


@pytest.mark.asyncio
async def test_ownership_verification_and_modify(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "u", asset_owner="team-x")
    assert rec["ownership_verified"] is False
    await repo.set_ownership_verified(rec["target_id"], "ciso", True, reference="DNS TXT proof")
    fetched = await repo.get_target(rec["target_id"])
    assert fetched["ownership_verified"] is True
    assert fetched["ownership_reference"] == "DNS TXT proof"
    await repo.update_target(rec["target_id"], "ciso", {"environment": "production"})
    assert (await repo.get_target(rec["target_id"]))["environment"] == "production"


@pytest.mark.asyncio
async def test_audit_trail_records_lifecycle(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.register_target("example.com", "eng-1", "op")
    await repo.approve_target(rec["target_id"], "ciso")
    await repo.revoke_target(rec["target_id"], "admin")
    events = [e["event"] for e in await repo.list_audit(rec["target_id"])]
    assert "registered" in events and "approved" in events and "revoked" in events


@pytest.mark.asyncio
async def test_list_targets_status_filter(db):
    repo = AuthorizedTargetsRepository(db)
    await repo.register_target("pending.example", "eng-p", "u")
    approved = await repo.register_target("approved.example", "eng-a", "u")
    await repo.approve_target(approved["target_id"], "ciso")
    pend = await repo.list_targets(active_only=False, status=STATUS_PENDING)
    assert [t["target"] for t in pend] == ["pending.example"]
    active = await repo.list_targets(active_only=True)
    assert [t["target"] for t in active] == ["approved.example"]


@pytest.mark.asyncio
async def test_revoke_overrides_approval(db):
    repo = AuthorizedTargetsRepository(db)
    rec = await repo.add_target("example.com", "eng-1", "admin")
    assert (await repo.is_authorized("https://example.com"))[0] is True
    await repo.revoke_target(rec["target_id"], "ciso")
    assert (await repo.is_authorized("https://example.com"))[0] is False


# ---------------------------------------------------------------------------
# migration 074: tenant isolation (workspace_id) + per-target maintenance windows
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_workspace_id_round_trips_and_defaults_null(db):
    repo = AuthorizedTargetsRepository(db)
    scoped = await repo.register_target("ws.example", "eng-ws", "u", workspace_id="ws-123")
    glob = await repo.register_target("global.example", "eng-g", "u")
    assert (await repo.get_target(scoped["target_id"]))["workspace_id"] == "ws-123"
    # NULL = global/legacy scope, not an empty string.
    assert (await repo.get_target(glob["target_id"]))["workspace_id"] is None


@pytest.mark.asyncio
async def test_maintenance_windows_round_trip_and_default_empty(db):
    repo = AuthorizedTargetsRepository(db)
    now = time.time()
    win = [{"start_epoch": now, "end_epoch": now + 3600, "tz": "UTC"}]
    rec = await repo.register_target("win.example", "eng-w", "u", maintenance_windows=win)
    fetched = await repo.get_target(rec["target_id"])
    assert fetched["maintenance_windows"] == [
        {"start_epoch": now, "end_epoch": now + 3600, "tz": "UTC"}
    ]
    # Unconfigured target yields an empty list, never None (the enforcement
    # layer reads this as "no per-target restriction" -> global fallback).
    bare = await repo.register_target("nowin.example", "eng-n", "u")
    assert (await repo.get_target(bare["target_id"]))["maintenance_windows"] == []


@pytest.mark.asyncio
async def test_maintenance_window_rejects_bad_shape(db):
    repo = AuthorizedTargetsRepository(db)
    now = time.time()
    with pytest.raises(ValueError):
        await repo.register_target("bad.example", "eng-b", "u",
                                   maintenance_windows=[{"start_epoch": now, "end_epoch": now - 1}])
    with pytest.raises(ValueError):
        await repo.register_target("bad2.example", "eng-b2", "u",
                                   maintenance_windows=[{"start_epoch": now}])


@pytest.mark.asyncio
async def test_update_sets_workspace_and_windows(db):
    repo = AuthorizedTargetsRepository(db)
    now = time.time()
    rec = await repo.add_target("upd.example", "eng-u", "admin")
    ok = await repo.update_target(rec["target_id"], "ciso", {
        "workspace_id": "ws-9",
        "maintenance_windows": [{"start_epoch": now, "end_epoch": now + 60}],
    })
    assert ok
    fetched = await repo.get_target(rec["target_id"])
    assert fetched["workspace_id"] == "ws-9"
    assert fetched["maintenance_windows"][0]["end_epoch"] == now + 60
