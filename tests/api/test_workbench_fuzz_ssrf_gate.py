from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import workbench


class _FakeRepo:
    def __init__(self, storage):
        pass

    async def is_authorized(self, url):
        return ("allowed.example.com" in url), None


@pytest.fixture(autouse=True)
def _patch_scan_service(monkeypatch):
    fake_scan_service = SimpleNamespace(
        orchestrator=SimpleNamespace(
            _ensure_storage=AsyncMock(),
            storage=SimpleNamespace(),
        )
    )
    monkeypatch.setattr(workbench, "scan_service", fake_scan_service)
    monkeypatch.setattr(
        "siorf.storage.authorized_targets_repository.AuthorizedTargetsRepository",
        _FakeRepo,
    )
    yield


@pytest.mark.asyncio
async def test_unauthorized_target_is_rejected():
    with pytest.raises(HTTPException) as exc_info:
        await workbench._require_authorized_target("http://169.254.169.254/latest/meta-data/")
    assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_authorized_target_is_allowed():
    # Should not raise.
    await workbench._require_authorized_target("http://allowed.example.com/api/thing")


@pytest.mark.asyncio
async def test_scan_service_unavailable_fails_closed(monkeypatch):
    monkeypatch.setattr(workbench, "scan_service", None)
    with pytest.raises(HTTPException) as exc_info:
        await workbench._require_authorized_target("http://allowed.example.com/api/thing")
    assert exc_info.value.status_code == 503


@pytest.mark.asyncio
async def test_run_fuzz_rejects_unauthorized_url():
    req = workbench.FuzzRequest(url="http://internal.evil.example/admin")
    with pytest.raises(HTTPException) as exc_info:
        await workbench.run_fuzz(req, current_user={"user_id": "u1", "role": "operator"})
    assert exc_info.value.status_code == 403
