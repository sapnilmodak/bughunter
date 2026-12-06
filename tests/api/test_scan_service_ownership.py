from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from siorf.api.services.scan_service import ScanService
from siorf.controller.models import ScanJob, ScanState


def _owned_job(owner_user_id: str, scan_id: str = "scan-1") -> ScanJob:
    job = ScanJob(
        job_id=scan_id,
        target="https://example.com",
        state=ScanState.COMPLETED,
        config={"_owner_user_id": owner_user_id},
        created_at=1.0,
        updated_at=1.0,
    )
    job.findings = [
        {
            "endpoint": "/a",
            "parameter": "id",
            "vulnerability": "xss",
            "method": "GET",
            "payload": "1",
            "severity": "high",
        }
    ]
    job.poc_results = {"pocs": []}
    return job


def _service_for(job):
    storage = SimpleNamespace(list_findings=AsyncMock(return_value=[]))
    orchestrator = SimpleNamespace(
        storage=storage,
        get_job_status=AsyncMock(return_value=job),
        pause_scan=AsyncMock(),
        resume_scan=AsyncMock(),
        cancel_scan=AsyncMock(),
    )
    return ScanService(orchestrator)


@pytest.mark.asyncio
async def test_owner_can_view_own_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    result = await service.get_scan("scan-1", requesting_user={"user_id": "user-a", "role": "operator"})

    assert result is job


@pytest.mark.asyncio
async def test_other_user_cannot_view_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    result = await service.get_scan("scan-1", requesting_user={"user_id": "user-b", "role": "operator"})

    assert result is None


@pytest.mark.asyncio
async def test_admin_can_view_any_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    result = await service.get_scan("scan-1", requesting_user={"user_id": "user-b", "role": "admin"})

    assert result is job


@pytest.mark.asyncio
async def test_auditor_can_view_any_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    result = await service.get_scan("scan-1", requesting_user={"user_id": "user-b", "role": "auditor"})

    assert result is job


@pytest.mark.asyncio
async def test_legacy_scan_without_owner_is_visible_to_everyone():
    legacy_job = ScanJob(
        job_id="scan-legacy",
        target="https://example.com",
        state=ScanState.COMPLETED,
        config={},
        created_at=1.0,
        updated_at=1.0,
    )
    service = _service_for(legacy_job)

    result = await service.get_scan("scan-legacy", requesting_user={"user_id": "user-b", "role": "viewer"})

    assert result is legacy_job


@pytest.mark.asyncio
async def test_other_user_cannot_pause_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    with pytest.raises(ValueError):
        await service.pause_scan("scan-1", requesting_user={"user_id": "user-b", "role": "operator"})

    service.orchestrator.pause_scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_owner_can_pause_own_scan():
    job = _owned_job("user-a")
    job.state = ScanState.RUNNING
    service = _service_for(job)

    await service.pause_scan("scan-1", requesting_user={"user_id": "user-a", "role": "operator"})

    service.orchestrator.pause_scan.assert_awaited_once_with("scan-1")


@pytest.mark.asyncio
async def test_other_user_cannot_cancel_scan():
    job = _owned_job("user-a")
    service = _service_for(job)

    with pytest.raises(ValueError):
        await service.cancel_scan("scan-1", requesting_user={"user_id": "user-b", "role": "viewer"})

    service.orchestrator.cancel_scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_findings_returns_empty_for_non_owner():
    job = _owned_job("user-a")
    service = _service_for(job)

    findings = await service.get_findings("scan-1", requesting_user={"user_id": "user-b", "role": "operator"})

    assert findings == []


@pytest.mark.asyncio
async def test_get_findings_returns_data_for_owner():
    job = _owned_job("user-a")
    service = _service_for(job)

    findings = await service.get_findings("scan-1", requesting_user={"user_id": "user-a", "role": "operator"})

    assert len(findings) == 1
    assert findings[0]["endpoint"] == "/a"


@pytest.mark.asyncio
async def test_create_scan_stamps_owner(monkeypatch):
    created_job = _owned_job("user-a")

    async def fake_validate(*args, **kwargs):
        return True, []

    orchestrator = SimpleNamespace(
        storage=SimpleNamespace(),
        _ensure_storage=AsyncMock(),
        count_active_scans_for_target=AsyncMock(return_value=0),
        create_scan_job=AsyncMock(return_value=created_job),
        start_scan=AsyncMock(),
    )
    service = ScanService(orchestrator)
    service.validate_scan_config = fake_validate

    class FakeAuthorizedTargetsRepository:
        def __init__(self, storage):
            pass

        async def is_authorized(self, target):
            return True, None

    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository",
        FakeAuthorizedTargetsRepository,
    )

    await service.create_scan(
        target="https://example.com",
        requesting_user={"user_id": "user-a", "role": "operator"},
    )

    _, kwargs = orchestrator.create_scan_job.call_args
    assert kwargs["config"]["_owner_user_id"] == "user-a"
