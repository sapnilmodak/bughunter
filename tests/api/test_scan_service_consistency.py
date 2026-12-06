from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from siorf.api.services.scan_service import ScanService
from siorf.controller.models import ScanJob, ScanState


def _job(scan_id: str = "scan-1") -> ScanJob:
    job = ScanJob(
        job_id=scan_id,
        target="https://example.com",
        state=ScanState.COMPLETED,
        config={},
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


@pytest.mark.asyncio
async def test_get_finding_uses_merged_findings_index():
    job = _job()
    storage = SimpleNamespace(list_findings=AsyncMock(return_value=[
        {
            "endpoint": "/b",
            "parameter": "q",
            "vulnerability": "sqli",
            "method": "POST",
            "payload": "'",
            "severity": "critical",
        }
    ]))
    orchestrator = SimpleNamespace(storage=storage)
    service = ScanService(orchestrator)
    service.get_scan = AsyncMock(return_value=job)

    finding = await service.get_finding("scan-1", 1)

    assert finding is not None
    assert finding["endpoint"] == "/b"
    assert finding["vulnerability"] == "sqli"


@pytest.mark.asyncio
async def test_generate_report_uses_merged_findings(monkeypatch):
    job = _job()
    storage = SimpleNamespace(list_findings=AsyncMock(return_value=[
        {
            "endpoint": "/b",
            "parameter": "q",
            "vulnerability": "sqli",
            "method": "POST",
            "payload": "'",
            "severity": "critical",
        }
    ]))
    orchestrator = SimpleNamespace(
        storage=storage,
        config={},
    )
    service = ScanService(orchestrator)
    service.get_scan = AsyncMock(return_value=job)

    captured = {}

    class FakeReportGenerator:
        def __init__(self, config):
            self.config = config

        def generate(self, findings, pocs, scan_info, format_type):
            captured["findings"] = findings
            captured["format_type"] = format_type
            return "ok"

    monkeypatch.setattr("siorf.reporting.ReportGenerator", FakeReportGenerator)

    report = await service.generate_report("scan-1", format_type="json")

    assert report == "ok"
    assert captured["format_type"] == "json"
    assert len(captured["findings"]) == 2
    assert any(f["endpoint"] == "/b" for f in captured["findings"])


@pytest.mark.asyncio
async def test_replace_findings_persists_job_and_storage():
    job = _job()
    storage = SimpleNamespace(
        execute=AsyncMock(),
        add_finding=AsyncMock(),
        list_findings=AsyncMock(return_value=[]),
    )
    orchestrator = SimpleNamespace(
        storage=storage,
        _persist_job=AsyncMock(),
    )
    service = ScanService(orchestrator)
    service.get_scan = AsyncMock(return_value=job)

    findings = [
        {
            "endpoint": "/patched",
            "parameter": "id",
            "vulnerability": "xss",
            "method": "GET",
            "payload": "2",
            "severity": "medium",
        }
    ]

    updated = await service.replace_findings("scan-1", findings)

    assert updated is True
    assert job.findings == findings
    assert job.stats["findings_count"] == 1
    assert job.progress["detection"]["findings_count"] == 1
    orchestrator._persist_job.assert_awaited_once()
    storage.execute.assert_awaited_once()
    storage.add_finding.assert_awaited_once_with("scan-1", findings[0])


@pytest.mark.asyncio
async def test_get_system_status_counts_merged_findings():
    job = _job()
    storage = SimpleNamespace(list_findings=AsyncMock(return_value=[
        {
            "endpoint": "/b",
            "parameter": "q",
            "vulnerability": "sqli",
            "method": "POST",
            "payload": "'",
            "severity": "critical",
        }
    ]))
    orchestrator = SimpleNamespace(
        storage=storage,
        worker_pool=None,
        job_queue=SimpleNamespace(jobs=[]),
        get_all_jobs=AsyncMock(return_value=[job]),
    )
    service = ScanService(orchestrator)

    status = await service.get_system_status()

    assert status["total_findings"] == 2
