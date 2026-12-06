"""
Tests for schedule_type dispatch in siorf.api.services.schedule_service.
ScheduleService - the mechanism behind periodic re-scanning ("Shadow IT
discovery every 2-4 hours") for Network Discovery and the scanner_modules
handlers (router posture, credentialed infrastructure, AD, cloud snapshot),
none of which have their own bespoke scheduler.

Boundaries mocked: NetworkDiscoveryEngine.run_discovery / ScannerModuleEngine.run
- each already has its own dedicated test coverage; here we only verify this
service's own dispatch/persistence/error-handling wiring.

Important: each dispatch helper fires its actual work as a background
asyncio task and returns immediately (must never block a schedule tick on a
full scan). That means any mock patching the engine call must stay active
for the *entire* wait-for-completion poll below, not just around the
dispatch call itself - exiting the `with patch(...)` block before the
background task has actually run restores the real (unmocked) method, and
the real method then runs instead.
"""
import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from siorf.api.services.schedule_service import (
    SCHEDULE_TYPE_NETWORK_DISCOVERY,
    SCHEDULE_TYPE_SCANNER_MODULE,
    SCHEDULE_TYPE_WEB_SCAN,
    ScheduleService,
)
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    # A schedule only runs while its owner exists, is active and may start scans.
    await database.execute(
        "INSERT INTO users (user_id, username, password_hash, role, active, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("u1", "u1", "x", "operator", 1, 1.0, 1.0),
    )
    yield database
    await database.close()


@pytest.fixture(autouse=True)
def _patch_create_database(db):
    """ScheduleService uses the process-wide shared_database() handle for
    its own schedules-table reads/writes, and the dispatch helpers below
    separately use the async get_database() singleton (the same one
    routers use via DI) to construct NetworkDiscoveryService/
    ScannerModulesService - both must point at this test's in-memory db, or
    get_database() tries to connect to whatever DATABASE_URL is configured
    in the environment (a real Postgres in this repo's .env) and hangs."""
    with patch("siorf.api.services.schedule_service.shared_database", return_value=db):
        with patch("siorf.api.dependencies.get_database", new=AsyncMock(return_value=db)):
            yield


async def _wait_for(coro_fn, predicate, attempts=40, delay=0.05):
    """Polls coro_fn() until predicate(result) is true, or gives up and
    returns the last result. Caller asserts on the returned value."""
    result = None
    for _ in range(attempts):
        result = await coro_fn()
        if result and predicate(result):
            return result
        await asyncio.sleep(delay)
    return result


@pytest.mark.asyncio
async def test_create_schedule_defaults_to_web_scan_type(db):
    service = ScheduleService()

    created = await service.create_schedule(
        user_id="u1", name="daily", cron_expression="0 0 * * *", scan_config={"target": "https://example.com"},
    )

    assert created["schedule_type"] == SCHEDULE_TYPE_WEB_SCAN


@pytest.mark.asyncio
async def test_create_schedule_rejects_unknown_schedule_type(db):
    service = ScheduleService()

    with pytest.raises(ValueError, match="Invalid schedule_type"):
        await service.create_schedule(
            user_id="u1", name="bad", cron_expression="0 0 * * *", scan_config={}, schedule_type="not-real",
        )


@pytest.mark.asyncio
async def test_dispatch_network_discovery_launches_scan_and_returns_scan_id(db):
    service = ScheduleService()
    from siorf.api.services.network_discovery_service import NetworkDiscoveryService
    nd_service = NetworkDiscoveryService(db)

    with patch(
        "siorf.network_discovery.NetworkDiscoveryEngine.run_discovery",
        new=AsyncMock(return_value={"target": "10.0.1.0/24", "hosts": [], "counts": {}, "summary": "ok"}),
    ):
        scan_id = await service._run_network_discovery_schedule({"target": "10.0.1.0/24"}, user_id="u1")
        assert scan_id is not None
        row = await _wait_for(lambda: nd_service.get_scan(scan_id), lambda r: r["status"] != "running")

    assert row["status"] == "completed"
    assert row["target"] == "10.0.1.0/24"


@pytest.mark.asyncio
async def test_dispatch_network_discovery_skips_when_no_target(db):
    service = ScheduleService()

    scan_id = await service._run_network_discovery_schedule({}, user_id="u1")

    assert scan_id is None


@pytest.mark.asyncio
async def test_dispatch_network_discovery_records_failure(db):
    service = ScheduleService()
    from siorf.api.services.network_discovery_service import NetworkDiscoveryService
    from siorf.network_discovery import NetworkDiscoveryError
    nd_service = NetworkDiscoveryService(db)

    with patch(
        "siorf.network_discovery.NetworkDiscoveryEngine.run_discovery",
        new=AsyncMock(side_effect=NetworkDiscoveryError("target_not_authorized", "not authorized")),
    ):
        scan_id = await service._run_network_discovery_schedule({"target": "10.0.1.0/24"}, user_id="u1")
        row = await _wait_for(lambda: nd_service.get_scan(scan_id), lambda r: r["status"] != "running")

    assert row["status"] == "failed"


@pytest.mark.asyncio
async def test_dispatch_scanner_module_launches_run_and_returns_run_id(db):
    service = ScheduleService()
    from siorf.api.services.scanner_modules_service import ScannerModulesService
    from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
    sm_service = ScannerModulesService(db)
    # Every network module needs the target on the Authorized Targets list, scheduled runs included.
    await AuthorizedTargetsRepository(db).add_target("10.0.1.0/24", "test", "u1")

    with patch(
        "siorf.scanner_modules.ScannerModuleEngine.run",
        new=AsyncMock(return_value={"findings": [], "statistics": {}, "execution_summary": {}}),
    ):
        run_id = await service._run_scanner_module_schedule(
            {"module_id": "network-device-posture", "target": "10.0.1.1", "config": {}}, user_id="u1",
        )
        assert run_id is not None
        row = await _wait_for(lambda: sm_service.get_run(run_id), lambda r: r["status"] != "running")

    assert row["status"] == "completed"
    assert row["module_id"] == "network-device-posture"


@pytest.mark.asyncio
async def test_dispatch_scanner_module_skips_when_missing_module_id_or_target(db):
    service = ScheduleService()

    assert await service._run_scanner_module_schedule({"target": "10.0.1.1"}, user_id="u1") is None
    assert await service._run_scanner_module_schedule({"module_id": "network-device-posture"}, user_id="u1") is None


@pytest.mark.asyncio
async def test_execute_due_schedules_dispatches_by_schedule_type(db):
    service = ScheduleService()
    from siorf.api.services.network_discovery_service import NetworkDiscoveryService
    nd_service = NetworkDiscoveryService(db)

    await service.create_schedule(
        user_id="u1", name="net sweep", cron_expression="* * * * *",
        scan_config={"target": "10.0.1.0/24"}, schedule_type=SCHEDULE_TYPE_NETWORK_DISCOVERY,
    )
    # Force it due now
    await db.execute("UPDATE schedules SET next_run = ?", (time.time() - 10,))

    with patch(
        "siorf.network_discovery.NetworkDiscoveryEngine.run_discovery",
        new=AsyncMock(return_value={"target": "10.0.1.0/24", "hosts": [], "counts": {}, "summary": "ok"}),
    ):
        executed = await service.execute_due_schedules()
        assert len(executed) == 1
        assert executed[0]["schedule_type"] == SCHEDULE_TYPE_NETWORK_DISCOVERY
        assert executed[0]["run_id"] is not None
        row = await _wait_for(
            lambda: nd_service.get_scan(executed[0]["run_id"]), lambda r: r["status"] != "running"
        )

    assert row["status"] == "completed"


@pytest.mark.asyncio
async def test_trigger_schedule_runs_immediately_without_altering_next_run(db):
    service = ScheduleService()
    from siorf.api.services.network_discovery_service import NetworkDiscoveryService
    nd_service = NetworkDiscoveryService(db)

    created = await service.create_schedule(
        user_id="u1", name="net sweep", cron_expression="0 0 * * *",
        scan_config={"target": "10.0.1.0/24"}, schedule_type=SCHEDULE_TYPE_NETWORK_DISCOVERY,
    )
    before = await db.fetchone(
        "SELECT next_run, last_run FROM schedules WHERE schedule_id = ?", (created["schedule_id"],)
    )

    with patch(
        "siorf.network_discovery.NetworkDiscoveryEngine.run_discovery",
        new=AsyncMock(return_value={"target": "10.0.1.0/24", "hosts": [], "counts": {}, "summary": "ok"}),
    ):
        result = await service.trigger_schedule(created["schedule_id"])
        assert result["run_id"] is not None
        row = await _wait_for(lambda: nd_service.get_scan(result["run_id"]), lambda r: r["status"] != "running")

    assert row["status"] == "completed"
    after = await db.fetchone(
        "SELECT next_run, last_run FROM schedules WHERE schedule_id = ?", (created["schedule_id"],)
    )
    assert after["next_run"] == before["next_run"]
    assert after["last_run"] == before["last_run"]


@pytest.mark.asyncio
async def test_trigger_schedule_raises_for_unknown_schedule(db):
    service = ScheduleService()

    with pytest.raises(ValueError, match="not found"):
        await service.trigger_schedule("does-not-exist")


@pytest.mark.asyncio
async def test_execute_due_schedules_advances_next_run_even_when_dispatch_returns_none(db):
    """A schedule with a bad/incomplete scan_config (e.g. missing target) must
    still have its next_run advanced, not get stuck re-triggering every tick."""
    service = ScheduleService()
    await service.create_schedule(
        user_id="u1", name="broken", cron_expression="* * * * *",
        scan_config={}, schedule_type=SCHEDULE_TYPE_NETWORK_DISCOVERY,
    )
    await db.execute("UPDATE schedules SET next_run = ?", (time.time() - 10,))
    before = await db.fetchone("SELECT next_run FROM schedules")

    executed = await service.execute_due_schedules()

    after = await db.fetchone("SELECT next_run FROM schedules")
    assert executed[0]["run_id"] is None
    assert after["next_run"] > before["next_run"]
