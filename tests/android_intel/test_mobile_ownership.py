"""Scan rows keep their owner: deleted scans stay deleted, ownerless rows are
for administrators, and summaries never count other users' scans."""

import asyncio

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import Permission
from siorf.api.routers import command_center as cc
from siorf.api.routers import mobile as router
from siorf.mobile.engine import MobileParseError
from tests.android_intel.test_mobile_api import ADMIN, ALICE, BOB, TEAM, run, scope

NOBODY = {"role": "operator"}


@pytest.mark.parametrize("outcome", [
    {"findings": []}, MobileParseError("bad"), ValueError("bad"), RuntimeError("bad"), asyncio.TimeoutError(),
])
def test_a_scan_deleted_while_running_stays_deleted(tmp_path, monkeypatch, outcome):
    async def body(service, db):
        await service.save_scan("s1", "android", "a.apk", "h", {}, status="running", owner_id="alice", tenant_workspace_id=TEAM)

        async def finish_after_delete(self, data, filename, progress_callback=None):
            await router.delete_scan("s1", service, ALICE, scope(ALICE))
            if isinstance(outcome, BaseException):
                raise outcome
            return dict(outcome)

        monkeypatch.setattr(router.MobileEngine, "scan_apk", finish_after_delete)
        await router._run_scan_background("s1", "android", b"x", "a.apk", "h", service, "alice")
        assert await db.fetchall("SELECT scan_id FROM mobile_scans") == []

    run(tmp_path, body)


def test_completion_keeps_the_owner(tmp_path, monkeypatch):
    async def body(service, db):
        await service.save_scan("s1", "android", "a.apk", "h", {}, status="running", owner_id="alice", tenant_workspace_id=TEAM)

        async def done(self, data, filename, progress_callback=None):
            return {"findings": [], "platform": "android"}

        monkeypatch.setattr(router.MobileEngine, "scan_apk", done)
        await router._run_scan_background("s1", "android", b"x", "a.apk", "h", service, "alice")
        stored = await service.get_scan("s1")
        assert stored["status"] == "completed" and stored["owner_id"] == "alice"
        assert stored["results"]["platform"] == "android"
        assert (await service.list_scans())[0]["statistics"]["finding_count"] == 0

    run(tmp_path, body)


@pytest.mark.parametrize("user", [BOB, NOBODY])
def test_ownerless_rows_are_hidden_from_non_admins(tmp_path, user):
    async def body(service, db):
        await service.save_scan("old", "android", "a.apk", "h", {}, status="completed")
        for call in (router.get_scan_results, router.get_scan_progress, router.delete_scan,
                     router.export_scan_pdf):
            with pytest.raises(HTTPException) as caught:
                await call("old", service, user, scope(user))
            assert caught.value.status_code == 404
        assert await router.list_scans(None, None, 50, 0, service, user, scope(user)) == []
        assert await service.get_scan("old") is not None
        await router.delete_scan("old", service, ADMIN, scope(ADMIN))
        assert await service.get_scan("old") is None

    run(tmp_path, body)


def test_command_center_counts_only_visible_mobile_scans(tmp_path, monkeypatch):
    async def body(service, db):
        for scan_id, owner in (("a1", "alice"), ("b1", "bob"), ("b2", "bob"), ("old", None)):
            await service.save_scan(scan_id, "android", "a.apk", "h", {}, status="completed", owner_id=owner,
                                    tenant_workspace_id=TEAM if owner else None)
        for member in ("alice", "bob"):
            await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                             (TEAM, member, "member", 1.0))

        async def provide():
            return service

        monkeypatch.setattr(router, "get_mobile_service", provide)

        async def total(user):
            user = {**user, "permissions": [Permission.MOBILE_READ.value]}
            return (await cc.get_overview(user))["zones"]["mobile"]["total"]

        assert await total(ALICE) == 1
        assert await total(BOB) == 2
        assert await total(NOBODY) == 0
        assert await total(ADMIN) == 4

    run(tmp_path, body)
