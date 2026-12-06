"""Purple-team runs are visible to their creator, members of their workspace and administrators only (they used to be visible to anyone with scans:read). Old rows without owner or workspace are
visible to administrators only; the tenancy columns are added to an existing table in place."""
import pytest
import pytest_asyncio
from fastapi import HTTPException

from siorf.api.routers import purple_team as pt
from siorf.api.services.purple_team_service import PurpleTeamService
from siorf.storage.database import Database

pytestmark = pytest.mark.asyncio
ALICE, BOB, CAROL, ROOT = ({"user_id": u, "role": r} for u, r in (("alice", "operator"), ("bob", "operator"), ("carol", "operator"), ("root", "admin")))


@pytest_asyncio.fixture
async def svc(tmp_path):
    db = Database(str(tmp_path / "p.db"))
    await db.connect()
    # an installation created before the tenancy columns existed, with one legacy run
    await db.execute("CREATE TABLE purple_team_runs (run_id TEXT PRIMARY KEY, scenario_id TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL, phases_state_json TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL)")
    await db.execute("INSERT INTO purple_team_runs VALUES ('legacy','x','Legacy','active','[]',1.0,1.0)")
    await db.execute("CREATE TABLE IF NOT EXISTS workspace_members (workspace_id TEXT, user_id TEXT, role TEXT, joined_at REAL)")
    for ws, u in (("w1", "alice"), ("w1", "bob"), ("w2", "carol")):
        await db.execute("INSERT INTO workspace_members (workspace_id,user_id,role,joined_at) VALUES (?,?,?,?)", (ws, u, "analyst", 1.0))
    s = PurpleTeamService(db)
    yield s
    await db.close()


async def make(svc, user, ws=None):
    scenario = (await svc.list_scenarios())[0]["scenario_id"]
    return (await pt.create_run(pt.CreateRunRequest(scenario_id=scenario, title=f"{user['user_id']}-{ws}", workspace_id=ws), svc=svc, current_user=user))["run"]


async def titles(svc, user):
    return {r["title"] for r in (await pt.list_runs(limit=50, svc=svc, current_user=user))["items"]}


async def test_visibility_by_creator_workspace_and_admin(svc):
    private = await make(svc, ALICE)
    shared = await make(svc, ALICE, "w1")
    assert await titles(svc, ALICE) == {"alice-None", "alice-w1"}
    assert await titles(svc, BOB) == {"alice-w1"}, "a workspace colleague sees only what was shared"
    assert await titles(svc, CAROL) == set()
    assert await titles(svc, ROOT) == {"alice-None", "alice-w1", "Legacy"}
    assert (await pt.get_run(shared["run_id"], svc=svc, current_user=BOB))["run"]["workspace_id"] == "w1"
    for rid, who in ((private["run_id"], BOB), (shared["run_id"], CAROL), ("legacy", ALICE)):
        for call in (pt.get_run(rid, svc=svc, current_user=who), pt.patch_run_status(rid, pt.RunStatusRequest(status="cancelled"), svc=svc, current_user=who),
                     pt.get_phase_execution(rid, "p", svc=svc, current_user=who), pt.patch_phase(rid, "p", pt.PhaseUpdateRequest(status="completed"), svc=svc, analysis_service=None, current_user=who),
                     pt.execute_run_phase(rid, "p", pt.PhaseExecuteRequest(target="x.example"), svc=svc, current_user=who, db=None)):
            with pytest.raises(HTTPException) as e:
                await call
            assert e.value.status_code == 404
    assert (await svc.get_run(private["run_id"]))["status"] == "active", "nothing was changed by the refused calls"


async def test_a_user_cannot_put_a_run_into_a_foreign_workspace(svc):
    with pytest.raises(HTTPException) as e:
        await make(svc, CAROL, "w1")
    assert e.value.status_code == 403
    assert (await make(svc, ROOT, "w1"))["workspace_id"] == "w1"
