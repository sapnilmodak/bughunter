"""Assigning records that have no workspace: who may do it, linked records, audit, atomicity."""
import asyncio

import httpx
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import TenantScope, get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import mobile, saas_intake, saas_threat_model, ssdlc, tenant_assignment, workspaces
from siorf.api.services import saas_intake_service
from siorf.api.services.mobile_service import MobileService, get_mobile_service
from siorf.api.services.saas_intake_discovery_service import SaaSIntakeDiscoveryService
from siorf.api.services.saas_intake_service import SaaSIntakeService, get_saas_intake_service
from siorf.api.services.saas_threat_model_service import SaaSThreatModelService, get_saas_threat_model_service
from siorf.api.services.ssdlc_service import SSDLCService, get_ssdlc_service
from siorf.api.services.tenant_assignment_service import (
    MANAGE_ROLES,
    TYPES,
    TenantAssignmentService,
    get_tenant_assignment_service,
)
from siorf.storage.database import Database
from siorf.utils.audit_chain import verify_chain


def _user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}


# Workspace roles: alice/amy are plain members of A, owen owns A, mia administers A, vic views A,
# bob is in B only, dual is in A and B, nobody is in none.
MEMBERS = (("A", "alice", "member"), ("A", "amy", "member"), ("A", "owen", "owner"), ("A", "mia", "admin"),
           ("A", "vic", "viewer"), ("B", "bob", "owner"), ("A", "dual", "member"), ("B", "dual", "member"))
ALICE, AMY, OWEN, MIA, VIC, BOB, DUAL = (_user(n) for n in ("alice", "amy", "owen", "mia", "vic", "bob", "dual"))
ROOT = _user("root", "admin")


async def make_db(tmp_path):
    db = Database(str(tmp_path / "assign.db"))
    await db.connect()
    return db


class Env:
    async def call(self, user, method, path, workspace="A", **kwargs):
        self.user = user
        params = dict(kwargs.pop("params", {}))
        if workspace:
            params["workspace_id"] = workspace
        return await self.client.request(method, "/api/v1" + path, params=params, **kwargs)

    async def assign(self, user, *refs, workspace="A"):
        body = {"records": [{"type": t, "id": i} for t, i in refs]}
        return await self.call(user, "POST", "/tenant-assignments", workspace, json=body)

    async def listed(self, user, workspace="A"):
        response = await self.call(user, "GET", "/tenant-assignments", workspace)
        assert response.status_code == 200, response.text
        return {(r["type"], r["id"]) for r in response.json()["records"]}

    async def tenant(self, ref):
        kind, record_id = ref
        t = TYPES[kind]
        row = await self.db.fetchone(f"SELECT {t.tenant} AS tenant FROM {t.table} WHERE {t.key} = ?", (record_id,))
        return row["tenant"]

    async def tenants(self, *refs):
        return [await self.tenant(ref) for ref in refs]

    async def audits(self):
        return await self.db.list_audits(limit=100, action="tenant.assign")

    async def snapshot(self):
        out = {}
        for kind, t in TYPES.items():
            rows = await self.db.fetchall(f"SELECT {t.key} AS id, {t.tenant} AS tenant FROM {t.table}")
            out[kind] = sorted((r["id"], r["tenant"] or "") for r in rows)
        return out

    async def intake(self, creator, tag=None, scope=None):
        item = await self.intakes.create_profile({"name": f"intake-{tag or creator}"}, creator, scope=scope)
        return ("intake", item["id"])

    async def release(self, creator, intake=None):
        item = await self.ssdlc.create({"name": f"release-{creator}", "intake_id": intake and intake[1]}, creator)
        return ("ssdlc", item["id"])

    async def job(self, creator, intake=None, job_id=None):
        job_id = job_id or f"job-{creator}"
        await self.jobs.save_job(job_id, intake and intake[1], "codebase_zip", f"{job_id}.zip", "completed", created_by=creator)
        return ("discovery_job", job_id)

    async def model(self, creator, intake):
        item = await self.models.generate_from_intake(self.intakes, intake[1], user_id=creator)
        return ("threat_model", item["id"])

    async def scan(self, creator, scan_id=None):
        scan_id = scan_id or f"scan-{creator}"
        await self.mobile.save_scan(scan_id, "android", f"/srv/uploads/{scan_id}.apk", "h", {"findings": []}, owner_id=creator)
        return ("mobile_scan", scan_id)

    async def native(self, creator, workspace="A"):
        """A record the user created in the workspace themselves: the proof a manager needs."""
        await self.mobile.save_scan(f"native-{creator}-{workspace}", "android", "n.apk", "h", {"findings": []},
                                    owner_id=creator, tenant_workspace_id=workspace)

    async def standalone(self, creator):
        """One unlinked record of every type."""
        intake = await self.intake(creator, f"solo-{creator}")
        return [intake, await self.release(creator), await self.job(creator), await self.scan(creator)]


def run(tmp_path, monkeypatch, body):
    async def main():
        db = await make_db(tmp_path)
        env = Env()
        env.db = db
        env.ssdlc, env.intakes = SSDLCService(db), SaaSIntakeService(db)
        env.jobs, env.mobile = SaaSIntakeDiscoveryService(db), MobileService(db)
        env.models, env.assignments = SaaSThreatModelService(db), TenantAssignmentService(db)
        monkeypatch.setattr(saas_intake_service, "_saas_intake_service", env.intakes)
        app = FastAPI()
        monkeypatch.setattr(workspaces, "shared_database", lambda: db)
        for module in (ssdlc, saas_intake, saas_threat_model, mobile, tenant_assignment, workspaces):
            app.include_router(module.router)
        app.dependency_overrides.update({
            get_current_user_dependency: lambda: env.user,
            get_database: lambda: db,
            get_ssdlc_service: lambda: env.ssdlc,
            get_saas_intake_service: lambda: env.intakes,
            get_saas_threat_model_service: lambda: env.models,
            get_mobile_service: lambda: env.mobile,
            get_tenant_assignment_service: lambda: env.assignments,
        })
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                env.client = client
                for workspace in ("A", "B"):
                    await db.execute(
                        "INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                        (workspace, workspace, "seed", 1.0))
                for workspace, user_id, role in MEMBERS:
                    await db.execute(
                        "INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                        (workspace, user_id, role, 1.0))
                await env.assignments._ready()
                await body(env)
        finally:
            await db.close()

    asyncio.run(main())


def test_manager_roles_match_the_workspaces_router():
    assert MANAGE_ROLES == workspaces.WORKSPACE_MANAGE_ROLES


def test_api_keys_non_members_and_bad_targets_are_refused(tmp_path, monkeypatch):
    async def body(env):
        ref = await env.intake("alice")
        before = await env.snapshot()
        keys = [{**ALICE, "role": "api_key", "api_key_id": "k"}, {**ALICE, "api_key_id": "k"}, {**ROOT, "role": "api_key"}]
        for key in keys:
            assert (await env.assign(key, ref)).status_code == 403
            assert (await env.call(key, "GET", "/tenant-assignments")).status_code == 403
        assert (await env.assign(BOB, ref)).status_code == 403  # not a member of A
        assert (await env.call(BOB, "GET", "/tenant-assignments")).status_code == 403
        assert (await env.assign(ALICE, ref, workspace="B")).status_code == 403  # own record, foreign workspace
        assert (await env.assign(ALICE, ref, workspace=None)).status_code == 422
        assert (await env.assign(ROOT, ref, workspace="ghost")).status_code == 404
        assert (await env.assign(ROOT, ("intake", "missing"))).status_code == 404
        assert (await env.assign(ROOT, ("users", "root"))).status_code == 422
        assert (await env.assign(ROOT)).status_code == 422
        assert await env.snapshot() == before
        assert await env.audits() == []

    run(tmp_path, monkeypatch, body)


def test_creator_assigns_own_records_of_every_type(tmp_path, monkeypatch):
    async def body(env):
        mine = await env.standalone("alice")
        theirs = await env.standalone("amy")
        assert await env.listed(ALICE) == set(mine)
        for ref in theirs:  # a plain member (or workspace viewer) cannot touch another's record
            for user in (ALICE, VIC):
                assert (await env.assign(user, ref)).status_code == 404, ref
        assert (await env.assign(ALICE, mine[0], mine[1])).status_code == 403  # bulk is for administrators
        assert await env.tenants(*mine, *theirs) == [None] * 8
        for ref in mine:
            response = await env.assign(ALICE, ref)
            assert response.status_code == 200, (ref, response.text)
        assert await env.tenants(*mine) == ["A"] * 4
        assert await env.listed(ALICE) == set()
        details = [a["detail"] for a in await env.audits()]
        assert sorted((d["record_type"], d["record_id"]) for d in details) == sorted(mine)
        assert {(d["rule"], d["creator"], d["tenant_workspace_id"]) for d in details} == {("creator", "alice", "A")}
        assert {a["actor"] for a in await env.audits()} == {"alice"}
        if isinstance(env.db, Database):  # PostgreSQLDatabase's own schema stores created_at as float4
            assert verify_chain(await env.db.get_all_audits_for_verification()).valid

    run(tmp_path, monkeypatch, body)


def test_creator_needs_the_write_permission_of_the_type(tmp_path, monkeypatch):
    async def body(env):
        refs = await env.standalone("alice")
        viewer = _user("alice", "viewer")
        assert await env.listed(viewer) == set()
        for ref in refs:
            assert (await env.assign(viewer, ref)).status_code == 404
        assert await env.tenants(*refs) == [None] * 4

    run(tmp_path, monkeypatch, body)


def test_workspace_manager_only_for_creators_exclusive_to_that_workspace(tmp_path, monkeypatch):
    async def body(env):
        amys = await env.standalone("amy")  # member of A only
        outsiders = [await env.scan("bob"), await env.scan("dual"), await env.scan("nobody")]
        # Everyone has used A (and bob and dual also B), so only membership separates the cases below.
        for creator, workspace in (("amy", "A"), ("bob", "A"), ("bob", "B"), ("dual", "A"), ("dual", "B"),
                                   ("nobody", "A")):
            await env.native(creator, workspace)
        assert await env.listed(OWEN) == set(amys)
        for manager in (OWEN, MIA):
            for ref in outsiders:
                assert (await env.assign(manager, ref)).status_code == 404, (manager["user_id"], ref)
        # Bob owns B, but amy does not belong to B.
        for ref in amys:
            assert (await env.assign(BOB, ref, workspace="B")).status_code == 404
        # Dual belongs to two workspaces, so B's owner cannot take dual's record either.
        assert (await env.assign(BOB, outsiders[1], workspace="B")).status_code == 404
        assert await env.tenants(*amys, *outsiders) == [None] * 7
        for index, ref in enumerate(amys):
            response = await env.assign(OWEN if index % 2 else MIA, ref)
            assert response.status_code == 200, (ref, response.text)
        assert (await env.assign(BOB, outsiders[0], workspace="B")).status_code == 200
        assert await env.tenants(*amys, outsiders[0]) == ["A"] * 4 + ["B"]
        assert {a["detail"]["rule"] for a in await env.audits()} == {"workspace_manager", "creator"}
        # Dual may still assign dual's own record, into either membership.
        assert (await env.assign(DUAL, outsiders[1], workspace="B")).status_code == 200

    run(tmp_path, monkeypatch, body)


def test_inviting_a_user_does_not_give_away_their_records(tmp_path, monkeypatch):
    """Exploit: create a workspace, invite someone who belongs to none, take their records."""
    async def body(env):
        mallory, victim = _user("mallory"), _user("victim")
        await env.db.execute(
            "INSERT INTO users (user_id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            ("victim", "victim", "x", "operator", 1.0))
        records = await env.standalone("victim")
        created = await env.call(mallory, "POST", "/workspaces", None, json={"name": "trap"})
        assert created.status_code == 200, created.text
        trap = created.json()["workspace_id"]
        invited = await env.call(mallory, "POST", f"/workspaces/{trap}/invite", None, json={"user_id": "victim"})
        assert invited.status_code == 200, invited.text

        async def refused(targets):
            assert await env.listed(mallory, trap) == set()
            for ref in targets:
                response = await env.assign(mallory, ref, workspace=trap)
                assert response.status_code == 403, (ref, response.text)
            assert await env.tenants(*targets) == [None] * len(targets)

        await refused(records)
        assert await env.audits() == []
        # Records placed in the workspace by the assign flow are no proof, whoever placed them.
        assert (await env.assign(ROOT, records[3], workspace=trap)).status_code == 200
        await refused(records[:3])
        assert (await env.assign(victim, records[2], workspace=trap)).status_code == 200
        await refused(records[:2])
        # Another user's record there, or the victim's own record elsewhere, is no proof either.
        await env.native("mallory", trap)
        await env.native("victim", "B")
        await refused(records[:2])
        # Once the victim creates something there, the manager rule applies. (The record in B above
        # is only a database row: the victim is still a member of the trap workspace alone.)
        await env.native("victim", trap)
        assert await env.listed(mallory, trap) == set(records[:2])
        response = await env.assign(mallory, records[0], workspace=trap)
        assert response.status_code == 200, response.text
        assert await env.tenant(records[0]) == trap

    run(tmp_path, monkeypatch, body)


def test_records_without_a_creator_are_for_administrators(tmp_path, monkeypatch):
    async def body(env):
        refs = [await env.intake(None, "orphan"), await env.job("unknown"), await env.scan(None, "orphan")]
        for user in (ALICE, OWEN, MIA, DUAL):
            assert await env.listed(user) == set()
            for ref in refs:
                assert (await env.assign(user, ref)).status_code == 404
        assert await env.listed(ROOT) == set(refs)
        response = await env.assign(ROOT, *refs)
        assert response.status_code == 200, response.text
        assert await env.tenants(*refs) == ["A"] * 3
        assert {a["detail"]["rule"] for a in await env.audits()} == {"platform_admin"}

    run(tmp_path, monkeypatch, body)


def test_assigned_records_are_never_moved(tmp_path, monkeypatch):
    async def body(env):
        refs = await env.standalone("dual")
        for ref in refs:
            assert (await env.assign(DUAL, ref)).status_code == 200
        before, audits = await env.snapshot(), len(await env.audits())
        for ref in refs:
            for target in ("A", "B"):
                assert (await env.assign(ROOT, ref, workspace=target)).status_code == 409
            assert (await env.assign(DUAL, ref, workspace="B")).status_code == 404
            assert (await env.assign(DUAL, ref)).status_code == 409
            assert (await env.assign(BOB, ref, workspace="B")).status_code == 404
        assert await env.listed(ROOT, "B") == set()
        assert await env.snapshot() == before and len(await env.audits()) == audits

    run(tmp_path, monkeypatch, body)


def test_linked_group_moves_together_or_not_at_all(tmp_path, monkeypatch):
    async def body(env):
        await env.native("alice")
        intake = await env.intake("alice")
        group = [intake, await env.release("alice", intake), await env.job("alice", intake),
                 await env.model("alice", intake)]
        for selected in group:
            response = await env.call(ALICE, "GET", "/tenant-assignments")
            entry = next(r for r in response.json()["records"] if r["id"] == selected[1])
            assert {(m["type"], m["id"]) for m in entry["linked"]} == set(group) - {selected}
        # One linked record of somebody else: the creator of the rest cannot move any of it.
        foreign = await env.job("bob", intake)
        assert await env.listed(ALICE) == set()
        for selected in group:
            assert (await env.assign(ALICE, selected)).status_code == 403
        assert (await env.assign(OWEN, intake)).status_code == 403
        assert await env.tenants(*group, foreign) == [None] * 5
        assert await env.audits() == []
        # Selecting a dependent moves the intake and every sibling.
        response = await env.assign(ROOT, group[2])
        assert response.status_code == 200, response.text
        assert {(r["type"], r["id"]) for r in response.json()["assigned"]} == set(group) | {foreign}
        assert await env.tenants(*group, foreign) == ["A"] * 5
        assert len(await env.audits()) == 5

    run(tmp_path, monkeypatch, body)


def test_manager_moves_a_whole_group_of_an_exclusive_member(tmp_path, monkeypatch):
    async def body(env):
        await env.native("alice")
        intake = await env.intake("amy")
        release = await env.release("alice", intake)
        # Every creator in the group needs the proof: amy has none yet.
        assert (await env.assign(OWEN, release)).status_code == 403
        assert await env.tenants(intake, release) == [None, None]
        await env.native("amy")
        assert (await env.assign(OWEN, release)).status_code == 200
        assert await env.tenants(intake, release) == ["A", "A"]

    run(tmp_path, monkeypatch, body)


def test_mismatched_links_are_refused(tmp_path, monkeypatch):
    async def body(env):
        # Unassigned intake with a release already in A: the pair can only end up in A.
        intake = await env.intake("alice", "one")
        placed = await env.release("amy", intake)
        await env.db.execute("UPDATE ssdlc_workspaces SET tenant_workspace_id = 'A' WHERE workspace_id = ?", (placed[1],))
        job = await env.job("alice", intake, "job-one")
        for selected in (intake, job):
            assert (await env.assign(ROOT, selected, workspace="B")).status_code == 409
        assert await env.listed(ROOT, "B") == set()
        assert await env.tenants(intake, job) == [None, None]
        assert (await env.assign(ALICE, job)).status_code == 200
        assert await env.tenants(intake, job, placed) == ["A"] * 3

        # Intake already in A: its dependents follow it there and nowhere else, one at a time.
        owned = await env.intake("alice", "two", scope=TenantScope("A"))
        mine = await env.job("alice", owned, "job-mine")
        other = await env.job("amy", owned, "job-other")
        assert (await env.assign(ROOT, mine, workspace="B")).status_code == 409
        assert (await env.assign(ROOT, owned, workspace="B")).status_code == 409
        assert await env.tenants(mine, other) == [None, None]
        assert (await env.assign(ALICE, mine)).status_code == 200
        assert await env.tenants(mine, other) == ["A", None]

    run(tmp_path, monkeypatch, body)


def test_bulk_and_audit_failures_change_nothing(tmp_path, monkeypatch):
    async def body(env):
        refs = await env.standalone("alice")
        done = await env.scan("amy")
        assert (await env.assign(ROOT, done, workspace="B")).status_code == 200
        before, audits = await env.snapshot(), len(await env.audits())
        for bad in (done, ("mobile_scan", "missing")):
            assert (await env.assign(ROOT, *refs, bad)).status_code in (404, 409)
            assert await env.snapshot() == before
        original = env.db.add_audit

        async def broken(*args):
            raise RuntimeError("audit store unavailable")

        monkeypatch.setattr(env.db, "add_audit", broken)
        try:
            await env.assignments.assign(ROOT, "A", refs)
        except RuntimeError:
            pass
        else:
            raise AssertionError("expected the audit failure to surface")
        monkeypatch.setattr(env.db, "add_audit", original)
        assert await env.snapshot() == before and len(await env.audits()) == audits
        assert (await env.assign(ROOT, *refs, refs[0])).status_code == 200
        assert len(await env.audits()) == audits + len(refs)

    run(tmp_path, monkeypatch, body)


def test_concurrent_assignments_have_one_winner(tmp_path, monkeypatch):
    async def body(env):
        ref = await env.scan("dual")
        results = await asyncio.gather(env.assignments.assign(DUAL, "A", [ref]),
                                       env.assignments.assign(DUAL, "B", [ref]), return_exceptions=True)
        winners = [r for r in results if isinstance(r, dict)]
        assert len(winners) == 1, results
        assert await env.tenant(ref) == winners[0]["workspace_id"]
        assert len(await env.audits()) == 1

    run(tmp_path, monkeypatch, body)


def test_normal_visibility_applies_after_assignment(tmp_path, monkeypatch):
    async def body(env):
        intake = await env.intake("alice")
        release = await env.release("alice", intake)
        model = await env.model("alice", intake)
        scan, stray = await env.scan("alice"), await env.scan("bob", "stray")
        paths = (f"/ssdlc/{release[1]}", f"/saas-intake/{intake[1]}", f"/saas-threat-models/{model[1]}")
        for path in (*paths, f"/mobile/{scan[1]}"):
            assert (await env.call(ALICE, "GET", path)).status_code == 404, path
        response = await env.call(ALICE, "GET", "/tenant-assignments")
        assert next(r for r in response.json()["records"] if r["type"] == "mobile_scan")["name"] == "scan-alice.apk"
        assert (await env.assign(ALICE, release)).status_code == 200
        assert (await env.assign(ALICE, scan)).status_code == 200
        for path in paths:
            assert (await env.call(AMY, "GET", path)).status_code == 200, path
            assert (await env.call(BOB, "GET", path, "B")).status_code == 404, path
        # Mobile still needs the uploader and the workspace.
        assert (await env.call(ALICE, "GET", f"/mobile/{scan[1]}")).status_code == 200
        assert (await env.call(AMY, "GET", f"/mobile/{scan[1]}")).status_code == 404
        # An administrator may place a scan where its uploader is not a member; the uploader gains nothing.
        assert (await env.assign(ROOT, stray)).status_code == 200
        assert (await env.call(BOB, "GET", f"/mobile/{stray[1]}")).status_code == 403
        assert (await env.call(BOB, "GET", f"/mobile/{stray[1]}", "B")).status_code == 404

    run(tmp_path, monkeypatch, body)
