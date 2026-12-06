"""Tenant (workspace) isolation of SaaS threat models, through the real routes against SQLite."""
import asyncio

import httpx
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import Permission, TenantScope
from siorf.api.dependencies import get_database
from siorf.api.routers import saas_threat_model
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service
from siorf.api.services.saas_threat_model_service import SaaSThreatModelService, get_saas_threat_model_service
from siorf.storage.database import Database

# Every permission, but not the admin role: only workspace membership separates these users.
PERMS = [p.value for p in Permission if p is not Permission.SYSTEM_ADMIN]
BASE = "/api/v1/saas-threat-models"


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role, "permissions": PERMS}


ALICE, BOB, ADMIN = _user("alice"), _user("bob"), _user("root", "admin")


class Env:
    async def call(self, user, method, path="", workspace="A", header=False, **kwargs):
        self.user = user
        params = dict(kwargs.pop("params", {}))
        headers = {}
        if workspace and header:
            headers["X-Workspace-Id"] = workspace
        elif workspace:
            params["workspace_id"] = workspace
        return await self.client.request(method, BASE + path, params=params, headers=headers, **kwargs)

    async def rows(self):
        return [dict(r) for r in await self.db.fetchall("SELECT * FROM saas_threat_models ORDER BY model_id")]


async def make_db(tmp_path):
    db = Database(str(tmp_path / "models.db"))
    await db.connect()
    return db


def run(tmp_path, body):
    async def main():
        db = await make_db(tmp_path)
        env = Env()
        env.db, env.intakes, env.models = db, SaaSIntakeService(db), SaaSThreatModelService(db)
        app = FastAPI()
        app.include_router(saas_threat_model.router)
        app.dependency_overrides.update({
            get_current_user_dependency: lambda: env.user,
            get_database: lambda: db,
            get_saas_intake_service: lambda: env.intakes,
            get_saas_threat_model_service: lambda: env.models,
        })
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                env.client = client
                for workspace, user_id in (("A", "alice"), ("B", "bob")):
                    await db.execute(
                        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                        (workspace, user_id, "member", 1.0))
                env.intake = (await env.intakes.create_profile({"name": "intake-a"}, "alice", scope=TenantScope("A")))["id"]
                env.legacy_intake = (await env.intakes.create_profile({"name": "intake-legacy"}, "alice"))["id"]
                env.model = (await env.models.generate_from_intake(env.intakes, env.intake, user_id="alice", scope=TenantScope("A")))["id"]
                env.legacy = (await env.models.generate_from_intake(env.intakes, env.legacy_intake, user_id="alice"))["id"]
                await body(env)
        finally:
            await db.close()

    asyncio.run(main())


ID_ROUTES = (("GET", "/{id}"), ("GET", "/{id}/history"), ("GET", "/{id}/freshness"), ("DELETE", "/{id}"))
# Scoped routes that also need a threat id (status update needs a body; live validate does not).
STATUS_ROUTE = ("POST", "/{id}/threats/x/status", {"json": {"status": "validated"}})
VALIDATE_ROUTE = ("POST", "/{id}/threats/x/validate", {})
# Global ATT&CK catalog: holds no tenant data.
UNSCOPED = {"/mitre-catalog/status", "/mitre-catalog/sync"}


def _requests(env, model_id):
    yield "GET", "", {}
    yield "POST", "/generate", {"json": {"intake_id": env.intake}}
    for method, template in ID_ROUTES:
        yield method, template.replace("{id}", model_id), {}
    yield STATUS_ROUTE[0], STATUS_ROUTE[1].replace("{id}", model_id), STATUS_ROUTE[2]
    yield VALIDATE_ROUTE[0], VALIDATE_ROUTE[1].replace("{id}", model_id), VALIDATE_ROUTE[2]


def test_every_route_is_scoped():
    """A route added without a tenant check must be added here, and then pass the tests below."""
    registered = {
        (method, route.path.removeprefix(BASE))
        for route in saas_threat_model.router.routes
        for method in route.methods
        if route.path.removeprefix(BASE) not in UNSCOPED
    }
    assert registered == {("GET", ""), ("POST", "/generate"),
                          ("POST", "/{model_id}/threats/{threat_id}/status"),
                          ("POST", "/{model_id}/threats/{threat_id}/validate"),
                          *((m, t.replace("{id}", "{model_id}")) for m, t in ID_ROUTES)}


def test_non_members_and_unnamed_workspaces_are_refused(tmp_path):
    async def body(env):
        before = await env.rows()
        for method, path, arguments in _requests(env, env.model):
            for header in (False, True):
                response = await env.call(BOB, method, path, "A", header, **arguments)
                assert response.status_code == 403, (method, path, response.text)
            response = await env.call(ALICE, method, path, None, **arguments)
            assert response.status_code == 422, (method, path, response.text)
        assert await env.rows() == before

    run(tmp_path, body)


def test_another_tenant_cannot_generate_list_read_or_delete(tmp_path):
    async def body(env):
        before = await env.rows()
        for intake in (env.intake, env.legacy_intake):
            response = await env.call(BOB, "POST", "/generate", "B", json={"intake_id": intake})
            assert response.status_code == 404, response.text
        for model_id in (env.model, env.legacy):
            for method, template in ID_ROUTES:
                response = await env.call(BOB, method, template.replace("{id}", model_id), "B")
                assert response.status_code == 404, (method, template, response.text)
            response = await env.call(BOB, STATUS_ROUTE[0], STATUS_ROUTE[1].replace("{id}", model_id), "B", **STATUS_ROUTE[2])
            assert response.status_code == 404, (STATUS_ROUTE[0], STATUS_ROUTE[1], response.text)
            response = await env.call(BOB, VALIDATE_ROUTE[0], VALIDATE_ROUTE[1].replace("{id}", model_id), "B", **VALIDATE_ROUTE[2])
            assert response.status_code == 404, (VALIDATE_ROUTE[0], VALIDATE_ROUTE[1], response.text)
        for params in ({}, {"intake_id": env.intake}, {"intake_id": env.legacy_intake}):
            assert (await env.call(BOB, "GET", "", "B", params=params)).json() == []
        assert await env.rows() == before

    run(tmp_path, body)


def test_members_work_in_their_own_tenant(tmp_path):
    async def body(env):
        created = await env.call(ALICE, "POST", "/generate", header=True, json={"intake_id": env.intake})
        assert created.status_code == 200, created.text
        model = created.json()
        assert model["tenant_workspace_id"] == "A"
        assert (model["version"], model["previous_model_id"]) == (2, env.model)
        listed = {m["id"] for m in (await env.call(ALICE, "GET")).json()}
        assert listed == {env.model, model["id"]}
        assert (await env.call(ALICE, "GET", f"/{model['id']}")).status_code == 200
        history = (await env.call(ALICE, "GET", f"/{model['id']}/history")).json()
        assert [m["id"] for m in history] == [model["id"], env.model]
        assert (await env.call(ALICE, "DELETE", f"/{model['id']}")).status_code == 200
        assert await env.models.get_model(model["id"]) is None

    run(tmp_path, body)


def test_legacy_models_are_for_administrators_only(tmp_path):
    async def body(env):
        # A model of tenant A's intake written before models carried a tenant.
        old = (await env.models.generate_from_intake(env.intakes, env.intake, scope=TenantScope("A")))["id"]
        await env.db.execute("UPDATE saas_threat_models SET tenant_workspace_id = NULL WHERE model_id = ?", (old,))
        for model_id in (env.legacy, old):
            for method, template in ID_ROUTES:
                response = await env.call(ALICE, method, template.replace("{id}", model_id))
                assert response.status_code == 404, (method, template, response.text)
        assert [m["id"] for m in (await env.call(ALICE, "GET")).json()] == [env.model]
        assert [m["id"] for m in (await env.call(ALICE, "GET", f"/{env.model}/history")).json()] == [env.model]
        # Neither the version chain nor previous_model_id reaches into the legacy row.
        new = (await env.call(ALICE, "POST", "/generate", json={"intake_id": env.intake})).json()
        assert new["previous_model_id"] == env.model
        assert {m["id"] for m in (await env.call(ADMIN, "GET")).json()} == {env.model, new["id"], old, env.legacy}
        # An administrator acting in another workspace does not see tenant A's models there.
        assert {m["id"] for m in (await env.call(ADMIN, "GET", "", "B")).json()} == {old, env.legacy}
        assert (await env.call(ADMIN, "GET", f"/{env.model}", "B")).status_code == 404
        assert (await env.call(ADMIN, "GET", f"/{env.legacy}")).status_code == 200

    run(tmp_path, body)


def test_administrator_generation_never_moves_data_between_tenants(tmp_path):
    async def body(env):
        legacy = (await env.call(ADMIN, "POST", "/generate", "A", json={"intake_id": env.legacy_intake})).json()
        assert legacy["tenant_workspace_id"] is None
        assert (await env.call(ALICE, "GET", f"/{legacy['id']}")).status_code == 404
        # Tenant A's intake is not reachable from workspace B, even for an administrator.
        assert (await env.call(ADMIN, "POST", "/generate", "B", json={"intake_id": env.intake})).status_code == 404
        own = (await env.call(ADMIN, "POST", "/generate", "A", json={"intake_id": env.intake})).json()
        assert own["tenant_workspace_id"] == "A"

    run(tmp_path, body)
