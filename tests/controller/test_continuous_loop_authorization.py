"""The continuous loop must only scan targets on the Authorized Targets list."""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from siorf.controller.continuous_loop import ContinuousScanLoop

REPOSITORY = "siorf.controller.continuous_loop.AuthorizedTargetsRepository.is_authorized"


def _loop():
    orchestrator = SimpleNamespace(
        storage=object(),
        _ensure_storage=AsyncMock(),
        create_scan_job=AsyncMock(return_value=SimpleNamespace(job_id="scan_1")),
        start_scan=AsyncMock(),
    )
    return ContinuousScanLoop(orchestrator, {"enabled": True}), orchestrator


@pytest.mark.asyncio
async def test_unauthorized_target_is_never_scanned(monkeypatch):
    monkeypatch.setattr(REPOSITORY, AsyncMock(return_value=(False, None)))
    loop, orchestrator = _loop()

    await loop.trigger_now("unapproved.example.com")

    orchestrator.create_scan_job.assert_not_called()
    orchestrator.start_scan.assert_not_called()
    assert loop.status()["last_run"] == {}


@pytest.mark.asyncio
async def test_authorized_target_is_scanned(monkeypatch):
    monkeypatch.setattr(REPOSITORY, AsyncMock(return_value=(True, {"target": "example.com"})))
    loop, orchestrator = _loop()

    await loop.trigger_now("example.com")

    orchestrator.start_scan.assert_awaited_once_with("scan_1")
    assert "example.com" in loop.status()["last_run"]


@pytest.mark.asyncio
async def test_failed_authorization_check_blocks_the_scan(monkeypatch):
    monkeypatch.setattr(REPOSITORY, AsyncMock(side_effect=RuntimeError("database down")))
    loop, orchestrator = _loop()

    await loop.trigger_now("example.com")

    orchestrator.create_scan_job.assert_not_called()


@pytest.mark.asyncio
async def test_revoked_target_stops_being_scanned(monkeypatch):
    check = AsyncMock(side_effect=[(True, {}), (False, None)])
    monkeypatch.setattr(REPOSITORY, check)
    loop, orchestrator = _loop()

    await loop.trigger_now("example.com")
    await loop.trigger_now("example.com")

    orchestrator.start_scan.assert_awaited_once()
