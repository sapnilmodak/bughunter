"""Change monitoring over recorded ASM data: diff, anomalies, alerts, tenancy and scheduling.

SQLite always runs. Set SIORF_TEST_PG_URL to a disposable PostgreSQL database to run there too.
"""

import os
import time

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import get_permissions_for_role
from siorf.api.dependencies import get_database
from siorf.api.routers import asm_monitoring
from siorf.api.services.asm_service import ASMService
from siorf.api.services.schedule_service import ScheduleService
from siorf.core import realtime_intelligence as ri

BACKENDS = ["sqlite"] + (["postgresql"] if os.getenv("SIORF_TEST_PG_URL") else [])
BASE = "/api/v1/asm/monitoring"
ROOT_TARGET = "mon.example"


# ---------------------------------------------------------------- pure logic
def asset(kind, value, severity="info", risk=5, **evidence):
    return {"asset_type": kind, "value": value, "severity": severity, "risk_score": risk, "evidence": evidence,
            "metadata": {}, "updated_at": 1.0, "source_scan_id": "ignored"}


def test_diff_reports_added_removed_changed_and_ignores_volatile_fields():
    before = ri.build_state([asset("ip", "1.1.1.1"), asset("endpoint", "http://a/x", status_code=403),
                             asset("subdomain", "old.a")])
    moved = asset("ip", "1.1.1.1")
    moved.update(updated_at=999.0, source_scan_id="other")
    after = ri.build_state([moved, asset("endpoint", "http://a/x", status_code=200),
                            asset("service", "a:6379", "critical", 90)])
    diff = ri.diff_states(before, after)
    assert [e["value"] for e in diff["added"]] == ["a:6379"]
    assert [e["value"] for e in diff["removed"]] == ["old.a"]
    assert [(e["value"], e["changes"]) for e in diff["changed"]] == [
        ("http://a/x", {"status_code": {"previous": 403, "current": 200}})]


def metrics(total, high=0, services=0, risk=10):
    return {"total_assets": total, "high_risk_assets": high, "services": services, "max_risk": risk}


def test_anomaly_detection():
    short = ri.detect_anomalies(metrics(500), [metrics(10)] * 4)
    assert (short["status"], short["findings"]) == ("insufficient_history", [])

    flat = ri.detect_anomalies(metrics(40), [metrics(10)] * 6)
    assert [(f["metric"], f["z_score"]) for f in flat["findings"]] == [("total_assets", None)]
    assert ri.detect_anomalies(metrics(11), [metrics(10)] * 6)["findings"] == []  # below the minimum delta

    noisy = [metrics(v) for v in (10, 30, 12, 28, 11, 29)]
    assert ri.detect_anomalies(metrics(32), noisy)["findings"] == []  # within normal spread
    spike = ri.detect_anomalies(metrics(200), noisy)["findings"]
    assert spike[0]["metric"] == "total_assets" and spike[0]["z_score"] >= ri.ANOMALY_Z


def test_alerts_are_capped_and_summarised():
    current = ri.build_state([asset("service", f"h:{i}", "high", 70) for i in range(80)])
    alerts = ri.build_alerts(ri.diff_states({}, current), {"findings": []})
    assert len(alerts) == ri.MAX_ALERTS_PER_RUN
    assert alerts[0]["alert_type"] == "surface_changed" and "31 further" in alerts[0]["detail"]
    assert ri.build_alerts({"added": [], "removed": [], "changed": []}, {"findings": []}) == []


# ---------------------------------------------------------------- API + persistence
def user(user_id, role="operator"):
    return {"user_id": user_id, "username": user_id, "role": role,
            "permissions": [p.value for p in get_permissions_for_role(role)]}


ALICE, BOB, VIEWER = user("mon-alice"), user("mon-bob"), user("mon-view", "viewer")
ASM_DDL = (
    """CREATE TABLE IF NOT EXISTS asm_assets (asset_id TEXT PRIMARY KEY, asset_key TEXT NOT NULL UNIQUE,
       root_target TEXT NOT NULL, asset_type TEXT NOT NULL, value TEXT NOT NULL, status TEXT NOT NULL,
       severity TEXT NOT NULL, risk_score INTEGER NOT NULL, evidence TEXT, metadata TEXT, source_scan_id TEXT,
       first_seen DOUBLE PRECISION NOT NULL, last_seen DOUBLE PRECISION NOT NULL, updated_at DOUBLE PRECISION NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS asm_snapshots (snapshot_id TEXT PRIMARY KEY, root_target TEXT NOT NULL,
       recon_scan_id TEXT, summary TEXT, diff TEXT, created_by TEXT, created_at DOUBLE PRECISION NOT NULL)""",
)


@pytest_asyncio.fixture(params=BACKENDS)
async def env(request, tmp_path, monkeypatch):
    if request.param == "sqlite":
        from siorf.storage.database import Database

        db = Database(db_path=str(tmp_path / "mon.db"))
    else:
        from siorf.storage.postgres import PostgreSQLDatabase

        db = PostgreSQLDatabase(os.environ["SIORF_TEST_PG_URL"], min_pool_size=1, max_pool_size=4)
    await db.connect()
    for table in ("ri_monitors", "ri_snapshots", "ri_alerts", "asm_assets", "asm_snapshots", "asm_alerts",
                  "ic_source_assignments"):
        await db.execute(f"DROP TABLE IF EXISTS {table}")
    for statement in ASM_DDL:  # column types as alembic revision 018 creates them
        await db.execute(statement)
    for ws, member in (("mon-ws1", ALICE), ("mon-ws2", BOB)):
        await db.execute("DELETE FROM workspaces WHERE workspace_id = ?", (ws,))
        await db.execute("DELETE FROM workspace_members WHERE workspace_id = ?", (ws,))
        await db.execute("INSERT INTO workspaces (workspace_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                         (ws, ws, member["user_id"], 1.0))
        for who in (member, VIEWER):
            await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) "
                             "VALUES (?, ?, ?, ?)", (ws, who["user_id"], "member", 1.0))
    for person in (ALICE, BOB, VIEWER):
        await db.execute("DELETE FROM users WHERE user_id = ?", (person["user_id"],))
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, created_at, updated_at) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)",
                         (person["user_id"], person["user_id"], "x", person["role"], 1, 1.0, 1.0))
    monkeypatch.setattr("siorf.api.services.schedule_service.shared_database", lambda: db)
    asm_monitoring._services.clear()
    current = {"user": ALICE}
    app = FastAPI()
    app.include_router(asm_monitoring.router)
    app.dependency_overrides[get_current_user_dependency] = lambda: current["user"]
    app.dependency_overrides[get_database] = lambda: db
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        client.current, client.db, client.asm = current, db, ASMService(db)
        yield client
    await db.close()


async def ingest(env, ports=(80,), subdomains=(), root=ROOT_TARGET):
    return await env.asm.ingest_recon_result(root, f"recon-{time.time()}", {
        "ports": [{"host": root, "port": p} for p in ports],
        "subdomains": [{"name": s} for s in subdomains],
    }, tenant_workspace_id="mon-ws1")  # rows without an owner are not monitored


WS1 = {"workspace_id": "mon-ws1"}


async def make_monitor(env, **body):
    r = await env.post(f"{BASE}/monitors", params=WS1, json={"root_target": ROOT_TARGET, **body})
    assert r.status_code == 201, r.text
    return r.json()["monitor_id"]


async def run(env, monitor_id):
    r = await env.post(f"{BASE}/monitors/{monitor_id}/run", params=WS1)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_monitor_requires_recorded_data(env):
    r = await env.post(f"{BASE}/monitors", params=WS1, json={"root_target": ROOT_TARGET})
    assert r.status_code == 409 and "no recorded data" in r.json()["detail"]


@pytest.mark.asyncio
async def test_baseline_diff_alerts_and_acknowledge(env):
    await ingest(env, ports=(80,), subdomains=("old.mon.example",))
    roots = (await env.get(f"{BASE}/roots", params=WS1)).json()["items"]
    assert [r["root_target"] for r in roots] == [ROOT_TARGET]
    monitor_id = await make_monitor(env)
    duplicate = await env.post(f"{BASE}/monitors", params=WS1, json={"root_target": f"https://{ROOT_TARGET}/x"})
    assert duplicate.status_code == 409

    first = await run(env, monitor_id)
    assert (first["outcome"], first["alerts_created"]) == ("baseline", 0)
    assert (await run(env, monitor_id))["outcome"] == "no_new_data"

    await ingest(env, ports=(80, 6379))
    second = await run(env, monitor_id)
    assert second["outcome"] == "compared"
    assert second["counts"] == {"added": 1, "removed": 1, "changed": 0}
    assert second["anomalies"]["status"] == "insufficient_history"

    snapshot = (await env.get(f"{BASE}/monitors/{monitor_id}/snapshots/{second['snapshot_id']}", params=WS1)).json()
    assert snapshot["diff"]["added"][0]["value"] == f"{ROOT_TARGET}:6379"
    assert snapshot["diff"]["removed"][0]["value"] == "old.mon.example"
    assert "state" not in snapshot
    history = (await env.get(f"{BASE}/monitors/{monitor_id}/snapshots", params=WS1)).json()["items"]
    assert [s["seq"] for s in history] == [2, 1]

    alerts = (await env.get(f"{BASE}/alerts", params={**WS1, "status": "open"})).json()
    assert sorted(a["alert_type"] for a in alerts["items"]) == ["new_exposure", "surface_changed"]
    alert_id = alerts["items"][0]["alert_id"]
    assert (await env.post(f"{BASE}/alerts/{alert_id}/acknowledge", params=WS1)).status_code == 200
    assert (await env.post(f"{BASE}/alerts/{alert_id}/acknowledge", params=WS1)).status_code == 404
    assert (await env.get(f"{BASE}/alerts", params={**WS1, "status": "open"})).json()["total"] == 1


@pytest.mark.asyncio
async def test_anomaly_alert_from_persisted_history(env):
    await ingest(env)
    monitor_id = await make_monitor(env)
    await run(env, monitor_id)
    for _ in range(ri.ANOMALY_MIN_HISTORY - 1):
        await ingest(env)
        assert (await run(env, monitor_id))["alerts_created"] == 0
    await ingest(env, ports=(80,), subdomains=tuple(f"s{i}.mon.example" for i in range(12)))
    result = await run(env, monitor_id)
    assert [f["metric"] for f in result["anomalies"]["findings"]] == ["total_assets"]
    alerts = (await env.get(f"{BASE}/alerts", params=WS1)).json()["items"]
    assert "anomaly" in {a["alert_type"] for a in alerts}


@pytest.mark.asyncio
async def test_unfinished_ingest_is_not_compared(env):
    await ingest(env)
    monitor_id = await make_monitor(env)
    await env.db.execute("UPDATE asm_assets SET updated_at = updated_at + 5")
    r = await env.post(f"{BASE}/monitors/{monitor_id}/run", params=WS1)
    assert r.status_code == 409 and "in progress" in r.json()["detail"]


@pytest.mark.asyncio
async def test_tenancy_and_permissions(env):
    await ingest(env)
    monitor_id = await make_monitor(env)
    snapshot_id = (await run(env, monitor_id))["snapshot_id"]

    env.current["user"] = BOB
    assert (await env.get(f"{BASE}/monitors", params=WS1)).status_code == 403
    ws2 = {"workspace_id": "mon-ws2"}
    assert (await env.get(f"{BASE}/monitors", params=ws2)).json()["items"] == []
    for call in (
        env.post(f"{BASE}/monitors/{monitor_id}/run", params=ws2),
        env.get(f"{BASE}/monitors/{monitor_id}/snapshots", params=ws2),
        env.get(f"{BASE}/monitors/{monitor_id}/snapshots/{snapshot_id}", params=ws2),
        env.put(f"{BASE}/monitors/{monitor_id}/schedule", params=ws2, json={"interval_seconds": 600}),
        env.delete(f"{BASE}/monitors/{monitor_id}", params=ws2),
    ):
        assert (await call).status_code == 404

    env.current["user"] = VIEWER
    assert (await env.get(f"{BASE}/monitors", params=WS1)).status_code == 200
    for call in (
        env.post(f"{BASE}/monitors", params=WS1, json={"root_target": ROOT_TARGET}),
        env.post(f"{BASE}/monitors/{monitor_id}/run", params=WS1),
        env.delete(f"{BASE}/monitors/{monitor_id}", params=WS1),
    ):
        assert (await call).status_code == 403

    env.current["user"] = user("mon-admin", "admin")
    r = await env.post(f"{BASE}/monitors", params={"workspace_id": "nope"}, json={"root_target": ROOT_TARGET})
    assert r.status_code == 404

    # once ASM data is assigned to another workspace this one may no longer read it
    await env.db.execute("CREATE TABLE ic_source_assignments (source_table TEXT PRIMARY KEY, workspace_id TEXT, "
                         "assigned_by TEXT, assigned_at DOUBLE PRECISION, note TEXT)")
    await env.db.execute("INSERT INTO ic_source_assignments VALUES (?, ?, ?, ?, ?)",
                         ("asm_assets", "mon-ws2", "x", 1.0, None))
    env.current["user"] = ALICE
    assert (await env.get(f"{BASE}/roots", params=WS1)).status_code == 403
    assert (await env.post(f"{BASE}/monitors/{monitor_id}/run", params=WS1)).status_code == 403
    env.current["user"] = BOB
    assert (await env.get(f"{BASE}/roots", params=ws2)).status_code == 200


@pytest.mark.asyncio
async def test_schedule_runs_through_the_existing_schedule_service(env):
    await ingest(env)
    bad = await env.post(f"{BASE}/monitors", params=WS1, json={"root_target": ROOT_TARGET, "interval_seconds": 10})
    assert bad.status_code == 422
    monitor_id = await make_monitor(env, interval_seconds=600)

    executed = await ScheduleService(None).execute_due_schedules()
    assert [(e["schedule_type"], e["status"]) for e in executed] == [("asm_monitor", "baseline")]
    assert await ScheduleService(None).execute_due_schedules() == []  # advanced to the next slot

    later = time.time() + 700
    assert [e["status"] for e in await ri.execute_due_monitors(env.db, later)] == ["no_new_data"]

    await env.db.execute("DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?",
                         ("mon-ws1", ALICE["user_id"]))
    await ingest(env, ports=(80, 22))
    assert [e["status"] for e in await ri.execute_due_monitors(env.db, later + 700)] == ["denied"]
    row = await env.db.fetchone("SELECT COUNT(*) AS c FROM ri_snapshots WHERE monitor_id = ?", (monitor_id,))
    assert row["c"] == 1

    await env.db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                         ("mon-ws1", ALICE["user_id"], "member", 1.0))
    r = await env.put(f"{BASE}/monitors/{monitor_id}/schedule", params=WS1, json={"interval_seconds": None})
    assert r.json()["next_run"] is None
    assert await ri.execute_due_monitors(env.db, later + 10_000) == []

    assert (await env.delete(f"{BASE}/monitors/{monitor_id}", params=WS1)).status_code == 200
    assert (await env.db.fetchone("SELECT COUNT(*) AS c FROM ri_snapshots"))["c"] == 0
