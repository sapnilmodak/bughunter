"""
End to end through the mobile router, service and a real SQLite database:
upload -> background scan -> stored result, ownership and audit trail.
"""

import asyncio
from pathlib import Path

import pytest
from fastapi import HTTPException

from siorf.api.auth.rbac import TenantScope
from siorf.api.routers import mobile as router
from siorf.api.services.mobile_service import MobileService
from siorf.storage.database import Database
from tests.android_intel.builders import apk, manifest

ALICE = {"user_id": "alice", "role": "operator"}
BOB = {"user_id": "bob", "role": "operator"}
ADMIN = {"user_id": "root", "role": "admin"}
FIXTURE = Path(__file__).parent / "fixtures" / "insecure.apk"
TEAM = "team"


def scope(user):
    """The scope the route dependency yields for a member of TEAM."""
    return TenantScope(TEAM, user.get("role") == "admin")


def run(tmp_path, body):
    async def main():
        db = Database(str(tmp_path / "scans.db"))
        await db.connect()
        try:
            await body(MobileService(db), db)
        finally:
            await db.close()

    asyncio.run(main())


async def scan(service, payload, user):
    started = await router._start_scan("android", "app.apk", payload, "hash", service, user, scope(user))
    for _ in range(300):
        stored = await service.get_scan(started["scan_id"])
        if stored["status"] != "running":
            return stored
        await asyncio.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_scan_is_stored_with_stages_and_is_owner_scoped(tmp_path):
    async def body(service, db):
        stored = await scan(service, FIXTURE.read_bytes(), ALICE)
        assert stored["status"] == "completed", stored["progress"]
        results = stored["results"]
        assert results["package_identifier"] == "com.example.insecure"
        assert results["version"] == "2.5.1"
        assert results["duration_ms"] > 0
        assert {"stages", "rules", "risk", "components"} <= set(results)
        scan_id = stored["scan_id"]

        assert (await router.get_scan_results(scan_id, service, ALICE, scope(ALICE)))["scan_id"] == scan_id
        assert (await router.get_scan_results(scan_id, service, ADMIN, scope(ADMIN)))["scan_id"] == scan_id
        for call in (router.get_scan_results, router.get_scan_progress, router.delete_scan,
                     router.export_scan_pdf):
            with pytest.raises(HTTPException) as caught:
                await call(scan_id, service, BOB, scope(BOB))
            assert caught.value.status_code == 404
        assert await router.list_scans(None, None, 50, 0, service, BOB, scope(BOB)) == []
        assert len(await router.list_scans(None, None, 50, 0, service, ALICE, scope(ALICE))) == 1
        assert len(await router.list_scans(None, None, 50, 0, service, ADMIN, scope(ADMIN))) == 1

        statistics = (await router.list_scans(None, None, 50, 0, service, ALICE, scope(ALICE)))[0]["statistics"]
        assert statistics["finding_count"] == len(results["findings"]) > 0

        await router.delete_scan(scan_id, service, ALICE, scope(ALICE))
        rows = await db.fetchall("SELECT * FROM audits")
        actions = " ".join(str(dict(row)) for row in rows)
        for action in ("mobile.scan.created", "mobile.scan.completed", "mobile.scan.deleted"):
            assert action in actions

    run(tmp_path, body)


def test_parser_failure_is_stored_as_failed_with_no_clean_result(tmp_path):
    async def body(service, db):
        stored = await scan(service, apk(b"broken"), ALICE)
        assert stored["status"] == "failed"
        assert stored["results"] == {}
        assert {"manifest": "failed"}.items() <= {
            s["name"]: s["status"] for s in stored["progress"]["stages"]}.items()
        listed = (await service.list_scans())[0]["statistics"]
        assert listed["finding_count"] is None and listed["risk_score"] is None

    run(tmp_path, body)


def test_rows_without_an_owner_are_visible_to_administrators_only(tmp_path):
    async def body(service, db):
        await service.save_scan("old", "android", "a.apk", "h", {}, status="completed")
        assert (await router.get_scan_results("old", service, ADMIN, scope(ADMIN)))["scan_id"] == "old"
        assert len(await router.list_scans(None, None, 50, 0, service, ADMIN, scope(ADMIN))) == 1
        with pytest.raises(HTTPException) as caught:
            await router.get_scan_results("old", service, BOB, scope(BOB))
        assert caught.value.status_code == 404
        assert await router.list_scans(None, None, 50, 0, service, BOB, scope(BOB)) == []

    run(tmp_path, body)


def test_manifest_helper_apk_scans(tmp_path):
    async def body(service, db):
        stored = await scan(service, apk(manifest()), BOB)
        assert stored["status"] == "completed", stored["progress"]

    run(tmp_path, body)
