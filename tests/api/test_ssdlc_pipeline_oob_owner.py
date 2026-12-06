"""OOB canaries minted by SSDLC pipeline runs belong to the caller and the verified tenant."""
import asyncio

import httpx
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.dependencies import get_database
from siorf.api.routers import scanner_modules, ssdlc
from siorf.api.services import saas_intake_service, scanner_modules_service
from siorf.api.services.saas_intake_service import SaaSIntakeService
from siorf.api.services.ssdlc_service import SSDLCService, get_ssdlc_service
from siorf.attack_engine.oob_collaborator import AirgappedCollaborator
from siorf.storage.database import Database

PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]
TARGET = "app.example.com"
READY = {
    "name": "ready", "domains": [TARGET], "environments": [{"name": "prod"}], "tenants": [{"name": "t"}],
    "tenant_roles": [{"name": "admin"}], "auth_methods": {"password": True},
    "testing_boundaries": {"in_scope": [TARGET]}, "rate_limits": {"max_requests_per_second": 1},
    "approval_gates": {"written_authorization": True}, "tech_stack": {"languages": ["python"]},
}


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": PERMS}


class _ScannerService:
    async def save_run(self, **kwargs):
        pass


def test_pipeline_canaries_carry_caller_and_verified_tenant(tmp_path, monkeypatch):
    collaborator = AirgappedCollaborator(str(tmp_path / "oob.jsonl"))
    minted = []

    async def background(run_id, payload, service):
        await asyncio.sleep(0)  # mint after the request's oob_owner block has exited
        minted.append(collaborator.create_canary(run_id, "ssrf", payload.target))

    async def scanner_service():
        return _ScannerService()

    async def allow(*args, **kwargs):
        return None

    monkeypatch.setattr(scanner_modules, "_run_background", background)
    monkeypatch.setattr(scanner_modules_service, "get_scanner_modules_service", scanner_service)
    monkeypatch.setattr(ssdlc, "check_run_access", allow)

    async def main():
        db = Database(str(tmp_path / "pipeline.db"))
        await db.connect()
        try:
            service, intakes = SSDLCService(db), SaaSIntakeService(db)
            monkeypatch.setattr(saas_intake_service, "_saas_intake_service", intakes)
            for workspace, user_id in (("A", "alice"), ("B", "bob")):
                await db.execute(
                    "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                    (workspace, user_id, "member", 1.0))
            releases = {}
            for tag, scope in (("A", TenantScope("A")), ("B", TenantScope("B")), ("legacy", None)):
                intake = await intakes.create_profile(dict(READY), "seed", scope=scope)
                releases[tag] = (await service.create({"name": f"r-{tag}", "intake_id": intake["id"]}, "seed", scope))["id"]

            current = {}
            app = FastAPI()
            app.include_router(ssdlc.router)
            app.dependency_overrides.update({
                get_current_user_dependency: lambda: current["user"],
                get_database: lambda: db,
                get_ssdlc_service: lambda: service,
            })
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                async def start(user, release, workspace):
                    current["user"] = user
                    return await client.post(
                        f"/api/v1/ssdlc/{releases[release]}/pipeline", headers={"X-Workspace-Id": workspace},
                        json={"target": TARGET, "modules": ["security-headers"],
                              # Caller-supplied identity must not influence attribution.
                              "config": {"owner_user_id": "mallory", "workspace_id": "B"}})

                expected = []
                for user, release, workspace, owner in (
                        (_user("alice"), "A", "A", ("alice", "A")),
                        (_user("bob"), "B", "B", ("bob", "B")),
                        # A legacy release has no tenant: the workspace an administrator names is not it.
                        (_user("root", "admin"), "legacy", "A", ("root", None))):
                    response = await start(user, release, workspace)
                    assert response.status_code == 200, response.text
                    expected.append((response.json()["runs"][0]["run_id"], owner))
                assert (await start(_user("bob"), "A", "A")).status_code == 403
                for _ in range(5):
                    await asyncio.sleep(0)
            got = {c["scan_id"]: (c["owner_user_id"], c["workspace_id"]) for c in minted}
            assert got == dict(expected)
            # The attribution does not leak into code running after the pipeline call.
            after = collaborator.create_canary("later", "ssrf", TARGET)
            assert (after["owner_user_id"], after["workspace_id"]) == (None, None)
            # A direct service call (as the pipeline makes it) attributes the same way.
            minted.clear()
            await service.pipeline_plan(releases["A"], TARGET, ["security-headers"], {}, "alice", TenantScope("A"))
            for _ in range(5):
                await asyncio.sleep(0)
            assert [(c["owner_user_id"], c["workspace_id"]) for c in minted] == [("alice", "A")]
        finally:
            await db.close()

    asyncio.run(main())
