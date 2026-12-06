"""Purple-team phase execution goes through the same campaign gate as scans, recon and network discovery (it previously checked only the kill switch, authorized targets and scope)."""
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from siorf.api.routers import purple_team as pt

pytestmark = pytest.mark.asyncio
USER = {"user_id": "u1", "role": "operator"}
RUN = {"created_by": "u1", "workspace_id": None, "scenario": {"phases": [{"phase_id": "p1", "execution_kind": "recon"}]}}


class Repo:
    async def is_authorized(self, target):
        return True, {"target": "authorized.example"}


async def call(body, svc):
    with patch.object(pt, "_get_authorized_targets_repo", AsyncMock(return_value=Repo())), patch.object(pt, "_run_phase_execution_background", AsyncMock()):
        return await pt.execute_run_phase("r1", "p1", body, svc=svc, current_user=USER, db=object())


def service():
    s = AsyncMock()
    s.get_run.return_value = RUN
    s.start_phase_execution.return_value = {"run_id": "r1"}
    return s


async def test_execution_without_a_campaign_is_refused_when_campaigns_are_mandatory(monkeypatch):
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    svc = service()
    with pytest.raises(HTTPException) as e:
        await call(pt.PhaseExecuteRequest(target="authorized.example"), svc)
    assert e.value.status_code == 422
    svc.start_phase_execution.assert_not_called()


async def test_a_campaign_that_refuses_the_target_stops_the_execution(monkeypatch):
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS", raising=False)
    svc = service()
    gate = AsyncMock(side_effect=HTTPException(status_code=403, detail="target out of campaign scope"))
    with patch.object(pt, "enforce_campaign_gate", gate):
        with pytest.raises(HTTPException) as e:
            await call(pt.PhaseExecuteRequest(target="authorized.example", workspace_id="w1", campaign_id="c1"), svc)
    assert e.value.status_code == 403
    assert gate.await_args.args[2:] == ("w1", "c1", "authorized.example", "purple_team")
    svc.start_phase_execution.assert_not_called()


async def test_existing_behaviour_is_unchanged_when_no_campaign_is_required(monkeypatch):
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS", raising=False)
    svc = service()
    res = await call(pt.PhaseExecuteRequest(target="authorized.example"), svc)
    assert res["status"] == "started"
    svc.start_phase_execution.assert_awaited_once()
