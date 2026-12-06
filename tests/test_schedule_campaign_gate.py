"""Scheduled and manually triggered runs go through campaign governance when they fire (they used to call the engines directly)."""
from unittest.mock import AsyncMock, patch

import pytest

from siorf.api.services.schedule_service import ScheduleDenied, ScheduleService
from siorf.intelligence.errors import IntelligenceError

pytestmark = pytest.mark.asyncio


class DB:
    def __init__(self, user={"role": "operator", "active": 1}, member=True):
        self.user, self.member = user, member

    async def fetchone(self, sql, params=()):
        return self.user if "FROM users" in sql else ({"x": 1} if self.member else None)


def service():
    s = ScheduleService()
    for name in ("_run_web_scan_schedule", "_run_network_discovery_schedule", "_run_scanner_module_schedule"):
        setattr(s, name, AsyncMock(return_value="run-1"))
    return s


async def dispatch(s, cfg, db=None, gate=None):
    gov = AsyncMock()
    gov.authorize_execution = gate or AsyncMock(return_value={})
    with patch("siorf.api.dependencies.get_database", AsyncMock(return_value=db or DB())), patch("siorf.campaigns.service.service_for", lambda d: gov):
        return await s._dispatch_schedule("network_discovery", cfg, "u1"), gov


CFG = {"target": "10.0.0.5", "workspace_id": "w1", "campaign_id": "c1"}


async def test_unchanged_when_no_campaign_is_named_or_required(monkeypatch):
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS", raising=False)
    s = service()
    run, gov = await dispatch(s, {"target": "10.0.0.5"})
    assert run == "run-1"
    gov.authorize_execution.assert_not_called()


async def test_a_campaign_is_mandatory_when_configured(monkeypatch):
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    s = service()
    for cfg in ({"target": "x"}, {"target": "x", "campaign_id": "c1"}):
        with pytest.raises(ScheduleDenied):
            await dispatch(s, cfg)
    s._run_network_discovery_schedule.assert_not_called()


async def test_the_campaign_decides_at_fire_time(monkeypatch):
    s = service()
    run, gov = await dispatch(s, CFG)
    assert run == "run-1" and gov.authorize_execution.await_args.args[0] == "w1" and gov.authorize_execution.await_args.args[2:4] == ("c1", "10.0.0.5")
    s = service()
    with pytest.raises(ScheduleDenied, match="suspended"):
        await dispatch(s, CFG, gate=AsyncMock(side_effect=IntelligenceError("campaign is suspended", 409)))
    for db, why in ((DB(member=False), "member"), (DB(user={"role": "operator", "active": 0}), "disabled"), (DB(user=None), "disabled")):
        with pytest.raises(ScheduleDenied, match=why):
            await dispatch(s, CFG, db=db)
    s._run_network_discovery_schedule.assert_not_called()
    assert (await dispatch(service(), CFG, db=DB(user={"role": "admin", "active": 1}, member=False)))[0] == "run-1"
