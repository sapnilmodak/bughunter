"""Plan entitlement enforcement: off by default; when on, module packs and quotas gate scan creation,
failing closed, with platform administrators exempt. Against SQLite, or PostgreSQL when
SIORF_TEST_PG_URL names a disposable database."""
import asyncio
import importlib
import json
import os

import asyncpg
import httpx
import pytest
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.dependencies import get_database
from siorf.api.routers import billing
from siorf.billing import entitlements
from siorf.billing.entitlements import require_entitlement
from siorf.storage.database import Database


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": []}


ALICE, BOB, ADMIN = _user("alice"), _user("bob"), _user("root", "admin")
FLAG = "SIORF_BILLING_ENFORCEMENT_ENABLED"


class Body(BaseModel):
    workspace_id: str = ""
    deep_scan: bool = False
    fail: bool = False
    number: int = 0


def run(tmp_path, monkeypatch, body, enabled=True):
    async def main():
        if enabled:
            monkeypatch.setenv(FLAG, "true")
        else:
            monkeypatch.delenv(FLAG, raising=False)
        monkeypatch.delenv("SIORF_BILLING_DEFAULT_MAX_SCANS", raising=False)
        url = os.getenv("SIORF_TEST_PG_URL")
        if url:
            from siorf.storage.postgres import PostgreSQLDatabase

            connection = await asyncpg.connect(url)
            await connection.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            await connection.close()
            db = PostgreSQLDatabase(url, min_pool_size=1, max_pool_size=8)
        else:
            db = Database(str(tmp_path / "billing.db"))
        await db.connect()
        app = FastAPI()
        app.include_router(billing.router)
        state = {"user": ALICE, "created": 0, "app": app}

        for module in ("sast", "recon"):
            @app.post(f"/{module}", dependencies=[Depends(require_entitlement(module))])
            async def create(payload: Body):
                if payload.fail:
                    raise HTTPException(status_code=400, detail="bad input")
                state["created"] += 1
                return {"ok": True}

        app.dependency_overrides.update(
            {get_current_user_dependency: lambda: state["user"], get_database: lambda: db})
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                for workspace in ("A", "B"):
                    await db.execute(
                        "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                        (workspace, workspace, "seed", 1.0))
                await db.execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES ('A', 'alice', 'owner', 1)")

                async def call(user, method, path, workspace=None, **kwargs):
                    state["user"] = user
                    headers = {"X-Workspace-Id": workspace} if workspace else {}
                    return await client.request(method, path, headers=headers, **kwargs)

                async def grant(packs, max_scans=None, max_users=None, workspace="A"):
                    response = await call(ADMIN, "PUT", f"/api/v1/billing/entitlements/{workspace}", json={
                        "module_packs": packs, "max_scans": max_scans, "max_users": max_users})
                    assert response.status_code == 200, response.text
                    return response.json()

                async def used(workspace="A"):
                    return (await entitlements.get_limits(db, workspace))["usage"]["scans"]

                await body(db, call, grant, used, state)
        finally:
            await db.close()

    asyncio.run(main())


def test_disabled_by_default_nothing_is_refused_or_counted(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        assert entitlements.enforcement_enabled() is False
        assert (await call(BOB, "POST", "/sast", json={})).status_code == 200
        assert state["created"] == 1 and await used() == 0
        status = await call(BOB, "GET", "/api/v1/billing/status")
        assert status.json()["enforcement_enabled"] is False

    run(tmp_path, monkeypatch, body, enabled=False)


def test_module_packs_and_quota_gate_scan_creation(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        refused = await call(ALICE, "POST", "/sast", "A", json={})
        assert refused.status_code == 402 and "'sast' module pack" in refused.json()["detail"]
        assert (await call(ALICE, "POST", "/sast", "B", json={})).status_code == 403
        assert (await call(BOB, "POST", "/sast", json={})).status_code == 422  # no workspace to charge
        assert (await call(ALICE, "POST", "/sast", "A", json={"workspace_id": "B"})).status_code == 400

        await grant(["sast"], max_scans=2)
        # A failed or invalid request creates no scan and uses no quota.
        assert (await call(ALICE, "POST", "/sast", "A", json={"fail": True})).status_code == 400
        assert (await call(ALICE, "POST", "/sast", "A", json={"number": "x"})).status_code == 422
        assert await used() == 0
        # The only membership is used when the request names no workspace.
        assert (await call(ALICE, "POST", "/sast", json={})).status_code == 200
        assert (await call(ALICE, "POST", "/sast", "A", json={})).status_code == 200
        over = await call(ALICE, "POST", "/sast", "A", json={})
        assert over.status_code == 402 and "used up (2 of 2)" in over.json()["detail"]
        assert state["created"] == 2 and await used() == 2

        # Administrators are exempt and use nothing.
        assert (await call(ADMIN, "POST", "/sast", "A", json={})).status_code == 200
        assert await used() == 2

        # A request that also launches a second module needs both packs.
        await grant(["asm"], max_scans=None)
        assert (await call(ALICE, "POST", "/recon", "A", json={})).status_code == 200
        deep = await call(ALICE, "POST", "/recon", "A", json={"deep_scan": True})
        assert deep.status_code == 402 and "core_scans" in deep.json()["detail"]

    run(tmp_path, monkeypatch, body)


def test_concurrent_requests_cannot_exceed_the_quota(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["sast"], max_scans=3)
        state["user"] = ALICE
        results = await asyncio.gather(
            *(entitlements.reserve(db, ALICE, ("A",), "sast") for _ in range(10)), return_exceptions=True)
        assert sum(isinstance(r, str) for r in results) == 3, results
        assert {r.status_code for r in results if isinstance(r, HTTPException)} == {402}
        assert await used() == 3

    run(tmp_path, monkeypatch, body)


def test_subscription_grants_packs_and_gets_a_quota_row(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        async def subscribe(status):
            await db.execute("DELETE FROM subscriptions WHERE workspace_id = 'A'")
            await db.execute(
                "INSERT INTO subscriptions (workspace_id, status, module_packs_json, created_at, updated_at) "
                "VALUES ('A', ?, ?, 1, 1)", (status, json.dumps({"sast": True})))

        await subscribe("past_due")
        assert (await call(ALICE, "POST", "/sast", "A", json={})).status_code == 402
        await subscribe("active")
        assert (await call(ALICE, "POST", "/sast", "A", json={})).status_code == 200
        row = await db.fetchone("SELECT max_scans FROM workspace_quotas WHERE workspace_id = 'A'")
        assert row["max_scans"] == 100

    run(tmp_path, monkeypatch, body)


def test_grant_without_a_quota_and_unreadable_state_fail_closed(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["sast"])
        await db.execute("DELETE FROM workspace_quotas WHERE workspace_id = 'A'")
        refused = await call(ALICE, "POST", "/sast", "A", json={})
        assert refused.status_code == 402 and "no quota" in refused.json()["detail"]
        await db.execute("DROP TABLE subscriptions")
        assert (await call(ALICE, "POST", "/sast", "A", json={})).status_code == 503
        assert state["created"] == 0

    run(tmp_path, monkeypatch, body)


def test_only_platform_admins_manage_limits_and_members_can_read_them(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        denied = await call(ALICE, "PUT", "/api/v1/billing/entitlements/A", json={"module_packs": ["sast"]})
        assert denied.status_code == 403
        assert (await call(ADMIN, "PUT", "/api/v1/billing/entitlements/none", json={})).status_code == 404
        bad = await call(ADMIN, "PUT", "/api/v1/billing/entitlements/A", json={"module_packs": ["all"]})
        assert bad.status_code == 422
        await grant(["sca"], max_scans=5, max_users=1)
        shown = await call(ALICE, "GET", "/api/v1/billing/entitlements/A")
        assert shown.status_code == 200, shown.text
        assert shown.json()["quota"] == {"max_scans": 5, "max_users": 1}
        assert [p["pack"] for p in shown.json()["module_packs"] if p["included"]] == ["sca"]
        assert (await call(BOB, "GET", "/api/v1/billing/entitlements/A")).status_code == 403
        audit = await db.fetchone("SELECT action FROM audits WHERE action = 'billing.entitlement.set'")
        assert audit
        # Member quota: a new member is refused, a role change is not.
        with pytest.raises(HTTPException) as caught:
            await entitlements.add_member(db, ALICE, "A", "carol", "member")
        assert caught.value.status_code == 402
        await entitlements.add_member(db, ALICE, "A", "alice", "admin")
        await entitlements.add_member(db, ADMIN, "A", "carol", "member")
        members = await db.fetchall("SELECT user_id, role FROM workspace_members WHERE workspace_id = 'A'")
        assert {m["user_id"]: m["role"] for m in members} == {"alice": "admin", "carol": "member"}

    run(tmp_path, monkeypatch, body)


def test_a_due_schedule_is_charged_and_refused_without_a_plan(tmp_path, monkeypatch):
    from siorf.api.services import schedule_service as schedules

    async def body(db, call, grant, used, state):
        service = schedules.ScheduleService(None)

        async def owner(schedule_type, user_id):
            return ALICE

        async def authorized(*_):
            return None

        started = []

        async def fire(schedule_type, config, user_id):
            started.append(schedule_type)
            return "run-1"

        monkeypatch.setattr(service, "_load_owner", owner)
        monkeypatch.setattr(service, "_authorize_schedule", authorized)
        monkeypatch.setattr(service, "_run_schedule", fire)

        async def database():
            return db

        monkeypatch.setattr("siorf.api.dependencies.get_database", database)
        config = {"workspace_id": "A"}
        with pytest.raises(schedules.ScheduleDenied):
            await service._dispatch_schedule(schedules.SCHEDULE_TYPE_SCANNER_MODULE, config, "alice")
        assert not started
        await grant(["advanced_dast"], max_scans=1)
        assert await service._dispatch_schedule(schedules.SCHEDULE_TYPE_SCANNER_MODULE, config, "alice") == "run-1"
        assert await used() == 1

    run(tmp_path, monkeypatch, body)


def test_pack_only_conditional_replayed_and_fanned_out_operations(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["sast"], max_scans=3)

        async def refused(module, **kwargs):
            with pytest.raises(HTTPException) as caught:
                async with entitlements.entitled(db, ALICE, ("A",), module, **kwargs):
                    pytest.fail("ran without a plan")
            return caught.value.status_code

        # Pack only: refused without the pack, free with it, no quota row needed.
        assert await refused("redteam", charge=False) == 402
        await db.execute("DELETE FROM workspace_quotas WHERE workspace_id = 'A'")
        async with entitlements.entitled(db, ALICE, ("A",), "sast", charge=False):
            assert entitlements.current_billing() is None
        assert await used() == 0
        await grant(["sast"], max_scans=3)

        # An existing scan costs nothing, and a background task cannot give a unit back later.
        async with entitlements.entitled(db, ALICE, ("A",), "sast"):
            await entitlements.release_current()
        assert await used() == 0
        later = asyncio.Event()

        async def inherited():
            await later.wait()
            await entitlements.release_current()

        async with entitlements.entitled(db, ALICE, ("A",), "sast"):
            task = asyncio.create_task(inherited())
            billing = entitlements.current_billing()
        later.set()
        await task
        assert await used() == 1 and billing == {"workspace_id": "A", "user_id": "alice", "role": "operator"}

        # Fan-out: each chained scan is counted, a reused one is not, and the quota stops the rest.
        async with entitlements.child_scan(db, billing, "sast"):
            await entitlements.release_current()
        assert await used() == 1
        for _ in range(2):
            async with entitlements.child_scan(db, billing, "sast"):
                pass
        assert await used() == 3
        with pytest.raises(HTTPException):
            async with entitlements.child_scan(db, billing, "sast"):
                pytest.fail("ran over quota")

        # Several runs from one request: all of them or none.
        await grant(["sast"], max_scans=5)
        with pytest.raises(HTTPException):
            async with entitlements.entitled(db, ALICE, ("A",), "sast"):
                await entitlements.charge_additional(2)
        assert await used() == 3
        async with entitlements.entitled(db, ALICE, ("A",), "sast"):
            await entitlements.charge_additional(1)
        assert await used() == 5

    run(tmp_path, monkeypatch, body)


def test_route_dependency_carries_the_charge_and_honours_conditions(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        await grant(["sast"], max_scans=10)
        app = state["app"]
        seen = []

        @app.post("/replay", dependencies=[Depends(require_entitlement("sast"))])
        async def replay(payload: Body):
            seen.append(entitlements.current_billing())
            if payload.deep_scan:
                await entitlements.release_current()
            return {}

        @app.post("/conditional", dependencies=[
            Depends(require_entitlement("redteam", when=lambda b: b.get("number") == 1))])
        async def conditional(payload: Body):
            return {}

        assert (await call(ALICE, "POST", "/replay", "A", json={})).status_code == 200
        assert (await call(ALICE, "POST", "/replay", "A", json={"deep_scan": True})).status_code == 200
        assert await used() == 1 and seen[0]["workspace_id"] == "A"
        assert (await call(ALICE, "POST", "/conditional", "A", json={"number": 2})).status_code == 200
        assert (await call(ALICE, "POST", "/conditional", "A", json={"number": 1})).status_code == 402

    run(tmp_path, monkeypatch, body)


def test_identity_provider_sign_in_respects_max_users(tmp_path, monkeypatch):
    async def body(db, call, grant, used, state):
        from siorf.campaigns.service import service_for

        await grant(["sast"], max_users=1)
        await db.execute(
            "INSERT INTO users (user_id, username, password_hash, role, active, created_at, metadata) "
            "VALUES ('carol', 'carol', 'x', 'operator', ?, 1, ?)", (True, json.dumps({"auth_provider": "oidc"})))
        user = await db.fetchone("SELECT * FROM users WHERE user_id = 'carol'")
        decision = {"groups": ["g"], "platform_role": None, "mfa": {"amr": [], "satisfied": True},
                    "memberships": [{"workspace_id": "A", "role": "member"}, {"workspace_id": "B", "role": "member"}]}
        await grant(["sast"], max_users=5, workspace="B")
        service = service_for(db)
        await service.ensure_schema()
        result = await service.apply_oidc_login(user, decision, {"sub": "s"})
        assert result["workspaces_granted"] == ["B"] and result["workspaces_over_quota"] == ["A"]
        rows = await db.fetchall("SELECT workspace_id FROM workspace_members WHERE user_id = 'carol'")
        assert [r["workspace_id"] for r in rows] == ["B"]

    run(tmp_path, monkeypatch, body)


# Every route that must carry the dependency: router module -> handler names.
GATED = {
    "scans": {"create_scan", "clone_scan"}, "templates": {"create_scan_from_template"},
    "findings": {"request_finding_retest", "verify_finding"}, "sast": {"analyze_codebase", "analyze_git_repository"},
    "sca": {"analyze_dependencies"}, "secrets": {"analyze_repository", "analyze_git_repository"},
    "container": {"analyze_dockerfile", "analyze_k8s_manifest", "analyze_compose", "analyze_sshd_config",
                  "analyze_nginx", "analyze_image", "analyze_git_repository"},
    "cspm": {"analyze_terraform", "analyze_cloudformation", "analyze_helm", "analyze_git_repository"},
    "code_audit": {"analyze_codebase", "import_audit_workbook", "analyze_git_repository"},
    "mobile": {"analyze_apk", "analyze_ipa", "attach_mobile_dynamic"},
    "binary_analysis": {"analyze_binary", "clone_analysis", "start_sandbox_fuzz", "start_fuzzing",
                        "run_symbolic_execution", "run_external_adapter_for_analysis",
                        "debugger_inspect_for_analysis", "disassemble_binary", "disassemble_range",
                        "internal_rule_scan", "generate_exploit"},
    "recon": {"start_recon"}, "asm": {"start_asm_scan", "passive_asm_enrichment"}, "network_discovery": {"start_network_discovery"},
    "authz_diff": {"run_authz_diff"}, "scanner_modules": {"start_run", "import_sarif"},
    "saas_intake_discovery": {"start_url_discovery", "start_zip_discovery"},
    "ssdlc": {"analyze_ai_codebase", "pipeline"},
    "purple_team": {"execute_run_phase", "generate_phase_exploit", "admin_generate_shellcode", "deep_analysis_source"},
    "workbench": {"run_fuzz", "run_full_pipeline", "secret_probe", "secret_probe_from_finding",
                  "android_intent", "android_deeplink"},
    "platform_audit": {"create_run", "create_upload_run", "start_run", "check_api"},
    "identity": {"collect", "submit_task", "validate_connector"}, "validation": {"execute_plan"},
    "redteam_ops": {"run_controller_check", "start_controller", "run_endpoint_check", "queue_task"},
    "agent_fleet": {"create_diagnostic"},
    "purple_ops": {"test_connector", "query", "validate_query", "fields", "sync", "validate_rule", "verify"},
    "exploitdb": {"execute_poc"}, "tools": {"create_attack", "send_request", "start_proxy"},
    "repo_review": {"analyze_git_repository", "compare_git_repositories"},
    "finding_imports": {"create_import", "retry_ingestion"},
}


@pytest.mark.parametrize("name", sorted(GATED))
def test_scan_creating_routes_carry_the_dependency(name):
    router = importlib.import_module(f"siorf.api.routers.{name}").router
    gated = {
        route.endpoint.__name__
        for route in router.routes
        if any(hasattr(d.dependency, "billing") for d in getattr(route, "dependencies", []))
    }
    assert gated == GATED[name]
