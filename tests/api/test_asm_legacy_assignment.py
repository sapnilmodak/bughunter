"""ASM rows recorded without an owner are for platform administrators only until one of them assigns
the rows to a workspace; monitoring and source assignment never read them. Scanner-module record
references are checked against the workspace of the request. Against SQLite, or PostgreSQL when
SIORF_TEST_PG_URL names a disposable database."""
import asyncio
import os

import asyncpg
import httpx
import pytest
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.dependencies import get_database
from siorf.api.routers import asm
from siorf.api.services.asm_service import ASMService, get_asm_service
from siorf.api.services.record_tenancy import RecordAccess
from siorf.core.realtime_intelligence import MonitorError, RealTimeIntelligence
from siorf.intelligence.adapters import ADAPTERS
from siorf.storage.database import Database


def _user(user_id, role="operator", **extra):
    return {"user_id": user_id, "username": user_id, "role": role,
            "permissions": ["asm:read", "asm:manage", "asm:create"], **extra}


ALICE, ADMIN = _user("alice"), _user("root", "admin")


def _results(*names):
    return {"subdomains": [{"name": name} for name in names]}


def run(tmp_path, body):
    async def main():
        url = os.getenv("SIORF_TEST_PG_URL")
        if url:
            from siorf.storage.postgres import PostgreSQLDatabase

            connection = await asyncpg.connect(url)
            await connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            await connection.close()
            db = PostgreSQLDatabase(url, min_pool_size=1, max_pool_size=8)
        else:
            db = Database(str(tmp_path / "asm.db"))
        await db.connect()
        try:
            for workspace in ("A", "B"):
                await db.execute(
                    "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                    (workspace, workspace, "seed", 1.0))
            for workspace, user in (("A", "alice"), ("B", "alice"), ("B", "bob")):
                await db.execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, 'member', 1)",
                    (workspace, user))
            await body(db, ASMService(db))
        finally:
            await db.close()

    asyncio.run(main())


async def _ingested(db, workspace):
    return sorted([
        rec.assets[0].display_name
        async for rec in ADAPTERS["asm-assets"].read(db, workspace, {"assign_unscoped": True})
    ])


def test_monitoring_and_source_assignment_ignore_ownerless_and_non_member_rows(tmp_path):
    async def body(db, service):
        await service.ingest_recon_result("legacy.test", "s1", _results("old.legacy.test"))
        await service.ingest_recon_result("outsider.test", "s2", _results("x.outsider.test"), created_by="mallory")
        await service.ingest_recon_result("mine.test", "s3", _results("a.mine.test"), created_by="alice")
        monitoring = RealTimeIntelligence(db, service)
        assert [r["root_target"] for r in await monitoring.list_roots("A", "alice")] == ["mine.test"]
        with pytest.raises(MonitorError) as refused:
            await monitoring.create_monitor("A", "legacy.test", None, "alice")
        assert refused.value.status_code == 409
        names = await _ingested(db, "A")
        assert names and all(name.endswith("mine.test") for name in names), names

    run(tmp_path, body)


def test_only_a_platform_admin_assigns_ownerless_rows_and_it_is_audited(tmp_path):
    async def body(db, service):
        await service.ingest_recon_result("legacy.test", "s1", _results("old.legacy.test"))
        await service.ingest_recon_result("mine.test", "s3", _results("a.mine.test"), created_by="alice")
        app = FastAPI()
        app.include_router(asm.router)
        state = {"user": ALICE}
        app.dependency_overrides.update({
            get_current_user_dependency: lambda: state["user"],
            get_database: lambda: db, get_asm_service: lambda: service})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assign = {"workspace_id": "A", "root_targets": ["legacy.test"]}
            assert (await client.get("/api/v1/asm/legacy")).status_code == 403
            assert (await client.post("/api/v1/asm/legacy/assign", json=assign)).status_code == 403
            state["user"] = _user("root", "admin", api_key_id="k")
            assert (await client.post("/api/v1/asm/legacy/assign", json=assign)).status_code == 403
            state["user"] = ADMIN
            listed = (await client.get("/api/v1/asm/legacy")).json()["items"]
            assert [item["root_target"] for item in listed] == ["legacy.test"] and listed[0]["assets"] >= 1
            assert (await client.post("/api/v1/asm/legacy/assign", json={
                "workspace_id": "none", "root_targets": ["legacy.test"]})).status_code == 404
            assert (await client.post("/api/v1/asm/legacy/assign", json={
                "workspace_id": "A", "root_targets": ["mine.test"]})).status_code == 404  # it has an owner
            done = await client.post("/api/v1/asm/legacy/assign", json=assign)
            assert done.status_code == 200, done.text
            moved = done.json()["assigned"][0]
            assert moved["assets"] == listed[0]["assets"] and moved["snapshots"] == 1 and moved["assets_left"] == 0
            assert (await client.get("/api/v1/asm/legacy")).json()["items"] == []
        assert await db.fetchone("SELECT 1 AS x FROM audits WHERE action = 'asm.legacy.assign'")
        mine = await service.list_assets(access=RecordAccess("bob", workspace_id="B"), root_target="legacy.test")
        assert mine["total"] == 0
        roots = await RealTimeIntelligence(db, service).list_roots("A", "alice")
        assert "legacy.test" in [r["root_target"] for r in roots]
        assert any(name.endswith("legacy.test") for name in await _ingested(db, "A"))
        # A later ingest in the workspace updates the assigned rows instead of duplicating them.
        again = await service.ingest_recon_result(
            "legacy.test", "s4", _results("old.legacy.test"), created_by="alice", tenant_workspace_id="A")
        assert again["diff"]["new_count"] == 0

    run(tmp_path, body)


def test_record_references_are_checked_against_the_request_workspace(tmp_path):
    async def body(db, service):
        from siorf.api.services.scanner_modules_service import ScannerModulesService
        from siorf.scanner_modules.access import ScannerAccessDenied, check_run_access

        runs = ScannerModulesService(db)
        await runs.save_run(
            run_id="run-b", module_id="sarif-hub", target="t", config={}, results={}, status="completed",
            progress={}, created_by="alice", tenant_workspace_id="B")
        config = {"scan_id": "run-b"}
        await check_run_access(db, ALICE, "sarif-hub", "t", config, workspace_id="B")
        with pytest.raises(ScannerAccessDenied) as refused:
            await check_run_access(db, ALICE, "sarif-hub", "t", config, workspace_id="A")
        assert refused.value.status_code == 404

    run(tmp_path, body)
