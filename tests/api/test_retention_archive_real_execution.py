"""Regression tests for the Phase 9 audit fixes: retention.execute_policies() and
archive.restore_archive() must actually delete/restore data, not just fabricate
counters/flags while leaving the underlying scan untouched."""
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio

from siorf.api.services import archive_service as archive_service_module
from siorf.api.services import retention_service as retention_service_module
from siorf.api.services.archive_service import ArchiveService
from siorf.api.services.retention_service import RetentionService
from siorf.api.services.scan_service import ScanService
from siorf.controller.models import ScanJob, ScanState
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def memory_db():
    db = Database(db_path=":memory:")
    await db.connect()
    yield db


def _job(scan_id: str, created_at: float, owner: str = "user-a") -> ScanJob:
    return ScanJob(
        job_id=scan_id,
        target="https://example.com",
        state=ScanState.COMPLETED,
        config={"_owner_user_id": owner},
        created_at=created_at,
        updated_at=created_at,
    )


def _service_for(jobs):
    by_id = {j.job_id: j for j in jobs}
    store = {}

    async def _get_job_status(scan_id):
        return by_id.get(scan_id)

    async def _delete_job(job_id):
        if job_id in by_id:
            del by_id[job_id]
            return True
        return False

    async def _upsert_job(job):
        store[job["job_id"]] = job

    async def _get_job(job_id):
        return store.get(job_id)

    storage = SimpleNamespace(
        delete_job=AsyncMock(side_effect=_delete_job),
        upsert_job=AsyncMock(side_effect=_upsert_job),
        get_job=AsyncMock(side_effect=_get_job),
    )
    orchestrator = SimpleNamespace(storage=storage, get_job_status=AsyncMock(side_effect=_get_job_status))
    service = ScanService(orchestrator)
    service.list_scans = AsyncMock(return_value=(jobs, len(jobs)))
    return service, by_id


@pytest.mark.asyncio
async def test_retention_execute_policies_actually_deletes_scan(memory_db, monkeypatch):
    monkeypatch.setattr(retention_service_module, "create_database", lambda: memory_db)

    old_job = _job("scan-old", created_at=1.0)
    scan_service, by_id = _service_for([old_job])
    retention = RetentionService(scan_service=scan_service, archive_service=None)

    await memory_db.execute(
        "INSERT INTO retention_policies (policy_id, name, retention_days, scan_type, archive_before_delete, active, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("p1", "old-scans", 1, None, False, True, time.time(), time.time()),
    )

    results = await retention.execute_policies(requesting_user={"user_id": "user-a", "role": "admin"})

    assert results["scans_deleted"] == 1
    assert "scan-old" not in by_id, "retention must actually delete the scan record, not just report a count"
    assert results["errors"] == []


@pytest.mark.asyncio
async def test_retention_requires_scan_service():
    retention = RetentionService(scan_service=None, archive_service=None)
    with pytest.raises(RuntimeError):
        await retention.execute_policies()


@pytest.mark.asyncio
async def test_archive_restore_reinserts_scan_record(memory_db, monkeypatch, tmp_path):
    monkeypatch.setattr(archive_service_module, "create_database", lambda: memory_db)

    job = _job("scan-to-archive", created_at=5.0)
    scan_service, by_id = _service_for([job])
    archive = ArchiveService(scan_service=scan_service, archive_dir=str(tmp_path))

    archived = await archive.archive_scan("scan-to-archive", requesting_user={"user_id": "user-a", "role": "admin"})
    archive_id = archived["archive_id"]

    # Simulate the scan being deleted by retention after archiving.
    await scan_service.orchestrator.storage.delete_job("scan-to-archive")

    result = await archive.restore_archive(archive_id, requesting_user={"user_id": "user-a", "role": "admin"})

    assert result["restored"] is True
    restored_record = await scan_service.orchestrator.storage.get_job("scan-to-archive")
    assert restored_record is not None, "restore must reinsert the scan record, not just return metadata"
    assert restored_record["job_id"] == "scan-to-archive"


@pytest.mark.asyncio
async def test_archive_restore_refuses_to_clobber_existing_scan(memory_db, monkeypatch, tmp_path):
    monkeypatch.setattr(archive_service_module, "create_database", lambda: memory_db)

    job = _job("scan-live", created_at=5.0)
    scan_service, by_id = _service_for([job])
    archive = ArchiveService(scan_service=scan_service, archive_dir=str(tmp_path))

    archived = await archive.archive_scan("scan-live", requesting_user={"user_id": "user-a", "role": "admin"})
    await scan_service.orchestrator.storage.upsert_job({
        "job_id": "scan-live", "target": "x", "state": "running", "config": {}, "progress": {}, "stats": {},
        "findings": [], "report": None, "created_at": 1, "updated_at": 1, "workspace_id": None,
    })

    with pytest.raises(ValueError):
        await archive.restore_archive(archived["archive_id"], requesting_user={"user_id": "user-a", "role": "admin"})
