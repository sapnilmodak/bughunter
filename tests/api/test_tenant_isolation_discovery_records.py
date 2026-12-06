"""Tenant isolation of recon, network discovery, authz diff, scanner-module runs, login profiles, the
ASM inventory, code-audit suppression rules and scan archives, plus the features that read them.
Exercised through the real routes against SQLite, or against PostgreSQL when SIORF_TEST_PG_URL
names a disposable database."""
import asyncio
import importlib.util
import json
import os
import sqlite3
import sys
import tarfile
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import asyncpg
import httpx
import pytest
from fastapi import FastAPI

import siorf.api.dependencies as api_dependencies
import siorf.api.services.archive_service as archive_services
import siorf.api.services.asm_service as asm_services
import siorf.api.services.authenticated_dast_service as dast_services
import siorf.api.services.code_audit_service as code_audit_services
import siorf.api.services.network_discovery_service as network_services
import siorf.api.services.recon_service as recon_services
import siorf.api.services.scanner_modules_service as module_services
from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.dependencies import get_database
from siorf.api.routers import archive, asm, attack_graph, authenticated_dast, authz_diff, code_audit
from siorf.api.routers import command_center as cc
from siorf.api.routers import network_discovery, recon, scanner_modules
from siorf.attack_engine.oob_collaborator import oob_owner
from siorf.core import realtime_intelligence as ri
from siorf.intelligence.adapters import AsmAdapter, NetworkDiscoveryAdapter
from siorf.api.services.scan_tenancy import ensure_tenant_column
from siorf.scanner_modules.access import ScannerAccessDenied, check_run_access
from siorf.storage.database import Database

# Every permission, but not the admin role: only ownership and membership separate these users.
PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": PERMS}


ALICE, BOB, CAROL, ADMIN = _user("alice"), _user("bob"), _user("carol"), _user("root", "admin")
# alice and carol share workspace A; bob is alone in B.
MEMBERS = (("A", "alice"), ("A", "carol"), ("B", "bob"))
SECRET = "tenant-a-only"


class Env:
    async def call(self, user, method, path, workspace=None, **kwargs):
        self.user = user
        params = dict(kwargs.pop("params", {}))
        if workspace:
            params["workspace_id"] = workspace
        return await self.client.request(method, "/api/v1" + path, params=params, **kwargs)


def run(tmp_path, monkeypatch, body):
    async def main():
        monkeypatch.chdir(tmp_path)
        url = os.getenv("SIORF_TEST_PG_URL")
        if url:  # a disposable database: its public schema is recreated for every test
            from siorf.storage.postgres import PostgreSQLDatabase

            connection = await asyncpg.connect(url)
            await connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            await connection.close()
            db = PostgreSQLDatabase(url, min_pool_size=1, max_pool_size=4)
        else:
            db = Database(str(tmp_path / "records.db"))
        await db.connect()
        env = Env()
        env.db = db

        async def database():
            return db

        monkeypatch.setattr(api_dependencies, "get_database", database)
        monkeypatch.setattr("siorf.api.services.record_tenancy.get_database", database)
        env.recon = recon_services.ReconService(db)
        env.network = network_services.NetworkDiscoveryService(db)
        env.modules = module_services.ScannerModulesService(db)
        env.profiles = dast_services.AuthenticatedDastProfileService(db=db)
        env.asm = asm_services.ASMService(db)
        env.audits = code_audit_services.CodeAuditService(db)
        for module, name, service in (
            (recon_services, "_recon_service", env.recon),
            (network_services, "_network_discovery_service", env.network),
            (module_services, "_scanner_modules_service", env.modules),
            (dast_services, "_authenticated_dast_profile_service", env.profiles),
            (asm_services, "_asm_service", env.asm),
            (code_audit_services, "_code_audit_service", env.audits),
        ):
            monkeypatch.setattr(module, name, service)
        await db.execute(
            "CREATE TABLE IF NOT EXISTS authz_diff_runs (run_id TEXT PRIMARY KEY, scan_id TEXT, target TEXT NOT NULL, "
            "roles_json TEXT NOT NULL, endpoints_tested INTEGER NOT NULL DEFAULT 0, methods_tested TEXT, "
            "finding_count INTEGER NOT NULL DEFAULT 0, matrix_json TEXT, created_by TEXT, created_at REAL NOT NULL)")
        await db.execute(
            "CREATE TABLE IF NOT EXISTS archives (archive_id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, "
            "archive_path TEXT NOT NULL, created_at REAL NOT NULL)")
        monkeypatch.setattr(archive_services, "create_database", lambda: db)

        app = FastAPI()
        for router in (recon, network_discovery, authz_diff, scanner_modules, authenticated_dast, asm,
                       code_audit, archive, attack_graph):
            app.include_router(router.router)
        app.dependency_overrides.update({get_current_user_dependency: lambda: env.user, get_database: lambda: db})
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                env.client = client
                for workspace in ("A", "B"):
                    await db.execute(
                        "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                        (workspace, workspace, "seed", 1.0))
                for workspace, user_id in MEMBERS:
                    await db.execute(
                        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                        (workspace, user_id, "member", 1.0))
                await body(env)
        finally:
            await db.close()

    asyncio.run(main())


# record id suffix -> (workspace, creator)
RECORDS = {"ws": ("A", "alice"), "own": (None, "alice"), "legacy": (None, None)}
VISIBLE = {"alice": {"ws", "own"}, "carol": {"ws"}, "bob": set(), "root": {"ws", "own", "legacy"}}
USERS = (ALICE, CAROL, BOB, ADMIN)
PROFILE = {"name": "p", "login_url": "https://example.com/login", "username_selector": "#u",
           "password_selector": "#p", "username_secret_ref": "env:U", "password_secret_ref": "env:P"}


async def _seed(env):
    await ensure_tenant_column(env.db, "authz_diff_runs")
    for suffix, (tenant, creator) in RECORDS.items():
        await env.recon.save_scan(f"recon-{suffix}", SECRET, {}, created_by=creator, tenant_workspace_id=tenant)
        await env.network.save_scan(f"net-{suffix}", "10.0.0.0/24", {}, created_by=creator,
                                    tenant_workspace_id=tenant)
        await env.modules.save_run(
            f"run-{suffix}", "authenticated-browser-dast", SECRET, {},
            {"module": {"module_id": "authenticated-browser-dast", "name": "x"}, "findings": []}, "completed",
            created_by=creator, tenant_workspace_id=tenant)
        await env.profiles.create_profile({**PROFILE, "id": f"profile-{suffix}"}, creator, tenant)
        await env.db.execute(
            "INSERT INTO authz_diff_runs (run_id, target, roles_json, created_by, created_at, tenant_workspace_id) "
            "VALUES (?, ?, '[]', ?, 1, ?)", (f"authz-{suffix}", SECRET, creator, tenant))


# (path template, id prefix)
READS = (
    ("/recon/{}", "recon"), ("/recon/{}/report", "recon"), ("/recon/{}/export.pdf", "recon"),
    ("/recon/{}/progress", "recon"),
    ("/network-discovery/{}", "net"), ("/network-discovery/{}/progress", "net"),
    ("/authz-diff/runs/{}", "authz"),
    ("/scanner-modules/runs/{}", "run"), ("/scanner-modules/runs/{}/export.sarif", "run"),
    ("/scanner-modules/runs/{}/export.junit.xml", "run"),
    ("/scanner-modules/runs/{}/export.gitlab-sast.json", "run"),
    ("/authenticated-dast/runs/{}/replay-export", "run"),
    ("/authenticated-dast/profiles/{}", "profile"), ("/authenticated-dast/profiles/{}/replay-bundle", "profile"),
)
LISTS = (
    ("/network-discovery", "net", "scan_id"), ("/authz-diff/runs", "authz", "run_id"),
    ("/scanner-modules/runs", "run", "run_id"), ("/authenticated-dast/profiles", "profile", "id"),
)
DELETES = (("/recon/{}", "recon"), ("/network-discovery/{}", "net"), ("/scanner-modules/runs/{}", "run"),
           ("/authenticated-dast/profiles/{}", "profile"))


def test_reads_lists_and_deletes_follow_ownership(tmp_path, monkeypatch):
    async def body(env):
        await _seed(env)
        for user in USERS:
            allowed = VISIBLE[user["user_id"]]
            for path, prefix in READS:
                for suffix in RECORDS:
                    response = await env.call(user, "GET", path.format(f"{prefix}-{suffix}"))
                    expected = 200 if suffix in allowed else 404
                    assert response.status_code == expected, (user["user_id"], path, suffix, response.text)
            for path, prefix, key in LISTS:
                response = await env.call(user, "GET", path)
                assert response.status_code == 200, response.text
                assert {item[key] for item in response.json()} == {f"{prefix}-{s}" for s in allowed}, (
                    user["user_id"], path)
        # Naming a workspace narrows the result and needs membership.
        named = await env.call(ALICE, "GET", "/network-discovery", "A")
        assert {i["scan_id"] for i in named.json()} == {"net-ws", "net-own"}
        assert (await env.call(BOB, "GET", "/network-discovery", "A")).status_code == 403
        assert (await env.call(BOB, "GET", "/recon/recon-ws", "B")).status_code == 404
        for path, prefix in DELETES:
            for suffix in RECORDS:
                assert (await env.call(BOB, "DELETE", path.format(f"{prefix}-{suffix}"))).status_code == 404
            assert (await env.call(CAROL, "DELETE", path.format(f"{prefix}-own"))).status_code == 404
            assert (await env.call(CAROL, "DELETE", path.format(f"{prefix}-ws"))).status_code == 200
        # Leaving the workspace ends access to its records, creator included.
        await env.db.execute("DELETE FROM workspace_members WHERE user_id = 'alice'")
        assert (await env.call(ALICE, "GET", "/authz-diff/runs/authz-ws")).status_code == 404

    run(tmp_path, monkeypatch, body)


def test_scanner_run_references_and_pipeline_attribution(tmp_path, monkeypatch):
    async def body(env):
        await _seed(env)
        sarif = {"runs": []}
        imported = await env.call(BOB, "POST", "/scanner-modules/sarif/import", "B", json=sarif)
        assert imported.status_code == 200, imported.text
        row = await env.modules.get_run(imported.json()["run_id"])
        assert (row["created_by"], row["tenant_workspace_id"]) == ("bob", "B")
        assert (await env.call(BOB, "POST", "/scanner-modules/sarif/import", "A", json=sarif)).status_code == 403

        # A module that reads a stored run, or signs in with a stored profile, only reads the caller's.
        for config, module_id, status in (({"scan_id": "run-ws"}, "compliance-mapper", 404),
                                          ({"scan_id": "run-legacy"}, "sarif-hub", 404),
                                          ({"login_profile_id": "profile-ws"}, "compliance-mapper", 400)):
            with pytest.raises(ScannerAccessDenied) as caught:
                await check_run_access(env.db, BOB, module_id, "x", config)
            assert caught.value.status_code == status
        await check_run_access(env.db, CAROL, "compliance-mapper", "x", {"scan_id": "run-ws"})

        # Another user's idempotency key does not disclose their run.
        await env.modules.save_run("keyed", "sarif-hub", "x", {}, {}, "completed", idempotency_key="k1",
                                   created_by="alice", tenant_workspace_id="A")
        replay = await env.call(BOB, "POST", "/scanner-modules/runs", "B",
                                json={"module_id": "compliance-mapper", "target": "x"},
                                headers={"Idempotency-Key": "k1"})
        assert replay.status_code == 409 and "keyed" not in replay.text, replay.text

        # A record created without an owner (scan pipelines) takes the one named by oob_owner, once.
        from siorf.scanner_modules.engine import ScannerModuleEngine

        async def fake_run(self, module_id, target, config=None, progress_callback=None):
            return {"findings": []}

        monkeypatch.setattr(ScannerModuleEngine, "run", fake_run)
        await env.modules.save_run("piped", "sarif-hub", "x", {}, {}, "running")
        payload = scanner_modules.ScannerModuleRunCreate(module_id="sarif-hub", target="x")
        with oob_owner("bob", "B"):
            await scanner_modules._run_background("piped", payload, env.modules)
        with oob_owner("alice", "A"):
            await scanner_modules._run_background("piped", payload, env.modules)
        piped = await env.modules.get_run("piped")
        assert (piped["created_by"], piped["tenant_workspace_id"], piped["status"]) == ("bob", "B", "completed")

    run(tmp_path, monkeypatch, body)


def test_asm_inventory_is_kept_apart_per_owner(tmp_path, monkeypatch):
    async def body(env):
        async def ingest(tenant, creator, port):
            return await env.asm.ingest_recon_result(
                "example.com", f"scan-{port}", {"ports": [{"host": "example.com", "port": port}]},
                created_by=creator, tenant_workspace_id=tenant)

        await ingest(None, None, 21)
        first = await ingest("A", "alice", 22)
        other = await ingest("B", "bob", 23)
        # Neither ingest removes, or reports as changed, the other tenant's assets.
        assert other["diff"]["removed"] == [] and "example.com|service|example.com:23" in other["diff"]["new"]
        assert (await ingest("A", "alice", 22))["diff"]["new"] == []
        assert first["root_target"] == "example.com"

        def values(items):
            return {i["value"] for i in items if i["asset_type"] == "service"}

        for user, expected in ((ALICE, {22}), (CAROL, {22}), (BOB, {23}), (ADMIN, {21, 22, 23})):
            assets = (await env.call(user, "GET", "/asm/assets")).json()["items"]
            assert values(assets) == {f"example.com:{p}" for p in expected}, user["user_id"]
            overview = (await env.call(user, "GET", "/asm/overview")).json()
            assert overview["total_assets"] == len(assets)
            snapshots = (await env.call(user, "GET", "/asm/snapshots")).json()["items"]
            assert {s["tenant_workspace_id"] for s in snapshots} == {
                {21: None, 22: "A", 23: "B"}[p] for p in expected}
        alerts = (await env.call(ALICE, "GET", "/asm/alerts")).json()["items"]
        assert alerts and {a["tenant_workspace_id"] for a in alerts} == {"A"}
        alert = alerts[0]["alert_id"]
        assert (await env.call(BOB, "POST", f"/asm/alerts/{alert}/close")).status_code == 404
        assert (await env.call(CAROL, "POST", f"/asm/alerts/{alert}/close")).status_code == 200

        # Another tenant's recon scan cannot be ingested.
        await env.recon.save_scan("r-a", "example.com", {}, created_by="alice", tenant_workspace_id="A")
        denied = await env.call(BOB, "POST", "/asm/ingest/recon", json={"recon_scan_id": "r-a"})
        assert denied.status_code == 404
        kept = await env.call(CAROL, "POST", "/asm/ingest/recon", json={"recon_scan_id": "r-a"})
        assert kept.status_code == 200, kept.text

        # Monitoring compares the workspace's own data, never another workspace's.
        monitoring = ri.RealTimeIntelligence(env.db, env.asm)
        observed = await monitoring.read_observation("example.com", "B", "bob")
        assert "example.com:23" in json.dumps(observed["state"], default=str)
        assert "example.com:22" not in json.dumps(observed["state"], default=str)

        # Intelligence ingestion of the assigned source skips other workspaces' rows.
        records = [r async for r in AsmAdapter().read(env.db, "A", {"assign_unscoped": True})]
        text = " ".join(str(r) for r in records)
        assert "example.com:22" in text and "example.com:23" not in text

        # Command center counts what the caller may list.
        assert (await cc._zone_asm(BOB))["total"] < (await cc._zone_asm(ADMIN))["total"]
        assert (await cc._zone_asm(BOB, TenantScope("B")))["status"] == "ok"
        assert (await cc._zone_asm())["total"] == 0

    run(tmp_path, monkeypatch, body)


def test_other_readers_of_scan_records(tmp_path, monkeypatch):
    async def body(env):
        hosts = {"hosts": [{"ip": "10.0.0.1", "ports": [{"port": 22}]}]}
        await env.network.save_scan("net-a", "10.0.0.0/24", hosts, created_by="alice", tenant_workspace_id="A")
        for user, count in ((ALICE, 1), (BOB, 0)):
            graph = await env.call(user, "GET", "/attack-graph/cross-module", params={"target": "10.0.0.0/24"})
            assert graph.status_code == 200 and len(graph.json()["sources"]) == count, graph.text
        adapter = NetworkDiscoveryAdapter()
        assert (await adapter.available_count(env.db, "A"), await adapter.available_count(env.db, "B")) == (1, 0)
        await env.modules.save_run("run-a", "sarif-hub", "x", {}, {}, "completed", created_by="alice")
        assert (await cc._zone_scannerintel(ALICE))["total"] == 1
        assert (await cc._zone_scannerintel(BOB))["total"] == 0

    run(tmp_path, monkeypatch, body)


def test_suppression_rules_belong_to_a_workspace(tmp_path, monkeypatch):
    async def body(env):
        finding = {"rule_id": "r1", "file": "a.py", "line": 1, "confidence_tier": "confirmed"}
        for audit_id, tenant in (("audit-a", "A"), ("audit-b", "B")):
            await env.audits.save_audit(
                audit_id=audit_id, file_path="a.zip", file_hash=audit_id, status="completed",
                results={"findings": [finding]}, tenant_workspace_id=tenant)
        rule = {"scope": "rule", "rule_id": "r1", "reason": SECRET}
        assert (await env.call(BOB, "POST", "/code-audit/suppressions", json=rule)).status_code == 422
        assert (await env.call(BOB, "POST", "/code-audit/suppressions", "A", json=rule)).status_code == 403
        created = await env.call(BOB, "POST", "/code-audit/suppressions", "B", json=rule)
        assert created.status_code == 201, created.text
        rule_id = created.json()["rule"]["suppression_id"]

        async def tier(user, audit_id, workspace):
            body_ = (await env.call(user, "GET", f"/code-audit/{audit_id}", workspace)).json()
            return body_["results"]["findings"][0]["confidence_tier"]

        assert await tier(BOB, "audit-b", "B") == "suppressed"
        assert await tier(ALICE, "audit-a", "A") == "confirmed"
        assert (await env.call(ALICE, "GET", "/code-audit/suppressions", "A")).json()["rules"] == []
        assert (await env.call(ALICE, "DELETE", f"/code-audit/suppressions/{rule_id}", "A")).status_code == 404
        # A rule from before isolation is for administrators and unassigned audits only.
        await env.db.execute(
            "INSERT INTO code_audit_suppressions (suppression_id, scope, rule_id, reason, created_at) "
            "VALUES ('old', 'rule', 'r1', 'old', 1)")
        assert await tier(ALICE, "audit-a", "A") == "confirmed"
        assert (await env.call(ALICE, "DELETE", "/code-audit/suppressions/old", "A")).status_code == 404
        listed = (await env.call(ADMIN, "GET", "/code-audit/suppressions", "A")).json()["rules"]
        assert [r["suppression_id"] for r in listed] == ["old"]
        assert (await env.call(BOB, "DELETE", f"/code-audit/suppressions/{rule_id}", "B")).status_code == 200

    run(tmp_path, monkeypatch, body)


def test_archives_follow_scan_ownership(tmp_path, monkeypatch):
    async def body(env):
        # restore_archive() reinserts the scan into the live store; give it a
        # real storage backend to write to (the same `db` the archive rows live in).
        monkeypatch.setattr(archive, "scan_service", SimpleNamespace(orchestrator=SimpleNamespace(storage=env.db)))
        for suffix, owner in (("alice", "alice"), ("legacy", None)):
            config = {"_owner_user_id": owner} if owner else {}
            payload = json.dumps({"scan_id": suffix, "config": config, "findings": [SECRET]}).encode()
            path = tmp_path / f"{suffix}.tar.gz"
            with tarfile.open(path, "w:gz") as tar:
                info = tarfile.TarInfo("metadata.json")
                info.size = len(payload)
                tar.addfile(info, BytesIO(payload))
            await env.db.execute("INSERT INTO archives VALUES (?, ?, ?, 1)", (suffix, suffix, str(path)))
        for user, expected in ((ALICE, {"alice"}), (BOB, set()), (ADMIN, {"alice", "legacy"})):
            listed = (await env.call(user, "GET", "/archive")).json()
            assert {a["archive_id"] for a in listed} == expected, user["user_id"]
            for archive_id in ("alice", "legacy"):
                restored = await env.call(user, "POST", f"/archive/{archive_id}/restore")
                assert restored.status_code == (200 if archive_id in expected else 404), restored.text
                assert (SECRET in restored.text) == (archive_id in expected)
                if restored.status_code == 200:
                    # Reset so the next user's restore of the same archive_id doesn't
                    # hit the "won't clobber a live scan" guard; this test only cares
                    # about access control, not restore-then-restore-again semantics.
                    await env.db.delete_job(archive_id)

        job = SimpleNamespace(config={"_owner_user_id": "alice"})

        async def get_scan(scan_id):
            return job

        monkeypatch.setattr(archive, "scan_service", SimpleNamespace(get_scan=get_scan))
        assert (await env.call(BOB, "POST", "/archive/alice")).status_code == 404

    run(tmp_path, monkeypatch, body)


def test_migration_065_adds_and_removes_the_columns(tmp_path, monkeypatch):
    from sqlalchemy import create_engine

    root = Path(__file__).resolve().parents[2]
    # The repository's own ``alembic`` folder must not shadow the installed library.
    for name in [n for n in sys.modules if n == "alembic" or n.startswith("alembic.")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(sys, "path", [p for p in sys.path if Path(p or ".").resolve() != root])
    monkeypatch.chdir(tmp_path)
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext

    path = root / "alembic" / "versions" / "065_tenant_isolation_discovery_records.py"
    spec = importlib.util.spec_from_file_location("migration_065", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    database = tmp_path / "m.db"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE recon_scans (scan_id TEXT PRIMARY KEY, created_by TEXT)")
        connection.execute("CREATE TABLE asm_assets (asset_id TEXT PRIMARY KEY)")
        connection.execute("INSERT INTO recon_scans VALUES ('old', 'u')")
    engine = create_engine(f"sqlite:///{database}")

    def columns(table):
        with sqlite3.connect(database) as connection:
            return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}

    for step, present in (("upgrade", True), ("upgrade", True), ("downgrade", False), ("upgrade", True)):
        with engine.begin() as connection, Operations.context(MigrationContext.configure(connection)):
            getattr(migration, step)()
        assert ("tenant_workspace_id" in columns("recon_scans")) is present
        assert ("owner_user_id" in columns("asm_assets")) is present
        assert "created_by" in columns("recon_scans")
    assert (migration.revision, migration.down_revision) == ("065", "064")
    engine.dispose()
