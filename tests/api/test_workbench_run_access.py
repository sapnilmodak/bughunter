from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from siorf.api.routers import workbench
from siorf.secret_probe import validator

USER = {"user_id": "u2", "role": "operator"}


@pytest.fixture
def _stored_run(monkeypatch):
    monkeypatch.setattr(
        workbench, "get_workbench_run", AsyncMock(return_value={"run_id": "r1", "scan_id": "s1"})
    )


@pytest.mark.asyncio
async def test_run_detail_hidden_when_caller_cannot_see_the_scan(monkeypatch, _stored_run):
    get_scan = AsyncMock(return_value=None)
    monkeypatch.setattr(workbench, "scan_service", SimpleNamespace(get_scan=get_scan))

    with pytest.raises(HTTPException) as exc_info:
        await workbench.get_workbench_run_detail("r1", current_user=USER)

    assert exc_info.value.status_code == 404
    get_scan.assert_awaited_once_with("s1", requesting_user=USER)


@pytest.mark.asyncio
async def test_run_detail_returned_to_a_caller_who_can_see_the_scan(monkeypatch, _stored_run):
    monkeypatch.setattr(
        workbench, "scan_service", SimpleNamespace(get_scan=AsyncMock(return_value=object()))
    )

    body = await workbench.get_workbench_run_detail("r1", current_user=USER)

    assert body["run"]["scan_id"] == "s1"


@pytest.mark.asyncio
async def test_secret_probe_does_not_follow_redirects(monkeypatch):
    get = AsyncMock(return_value=SimpleNamespace(status_code=302, body=b""))
    monkeypatch.setattr(validator, "HTTPClient", lambda config: SimpleNamespace(get=get))
    monkeypatch.setenv("SIORF_SECRET_PROBE_HOSTS", "allowed.example.com")

    result = await validator.probe_authorization("https://allowed.example.com/me", "Bearer abcdefgh")

    assert result["valid"] is False and result["status_code"] == 302
    assert get.await_args.kwargs["allow_redirects"] is False
