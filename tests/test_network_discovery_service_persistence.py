"""
Regression test: NetworkDiscoveryService must be able to persist a scan
against a *fresh* SQLite DB with no prior `alembic upgrade head` run.

network_discovery_scans has an alembic migration
(022_add_network_discovery_scans.py) for Postgres/production, but unlike
recon_scans it was never added to siorf/storage/database.py's/postgres.py's
hardcoded _init_schema() - the SQLite-dev bootstrap path Database.connect()
runs automatically. Without NetworkDiscoveryService._ensure_table_exists()
creating its own table (mirroring ScannerModulesService's self-sufficient
pattern), every save_scan() call failed with "no such table:
network_discovery_scans" on any DB that hadn't separately run alembic -
which is exactly what a plain `Database(db_path=":memory:").connect()`
(used by every other DB-backed test in this suite) produces.
"""
import pytest
import pytest_asyncio

from siorf.api.services.network_discovery_service import NetworkDiscoveryService
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest.mark.asyncio
async def test_save_and_get_scan_works_against_a_fresh_database(db):
    service = NetworkDiscoveryService(db)

    await service.save_scan(
        scan_id="scan-1", target="10.0.0.0/24",
        results={"counts": {"hosts_alive": 2, "open_ports": 3}}, status="completed",
    )

    row = await service.get_scan("scan-1")

    assert row is not None
    assert row["target"] == "10.0.0.0/24"
    assert row["status"] == "completed"
    assert row["results"]["counts"]["hosts_alive"] == 2


@pytest.mark.asyncio
async def test_list_scans_filters_by_target(db):
    service = NetworkDiscoveryService(db)
    await service.save_scan(scan_id="a", target="10.0.0.0/24", results={}, status="completed")
    await service.save_scan(scan_id="b", target="192.168.1.0/24", results={}, status="completed")

    rows = await service.list_scans(target="10.0.0.0/24")

    assert [r["scan_id"] for r in rows] == ["a"]


@pytest.mark.asyncio
async def test_update_scan_status_and_delete_scan_work_against_a_fresh_database(db):
    service = NetworkDiscoveryService(db)
    await service.save_scan(scan_id="x", target="10.0.0.0/24", results={}, status="running")

    await service.update_scan_status("x", "completed", {"stage": "complete", "progress": 1.0})
    row = await service.get_scan("x")
    assert row["status"] == "completed"

    await service.delete_scan("x")
    assert await service.get_scan("x") is None
