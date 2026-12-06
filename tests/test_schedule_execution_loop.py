import asyncio

import pytest

from siorf.api.routers.schedules import ScheduleCreate, create_schedule
from siorf.controller.schedule_loop import ScheduleExecutionLoop


class _ScheduleService:
    def __init__(self):
        self.ticks = 0

    async def execute_due_schedules(self):
        self.ticks += 1
        return [{"schedule_id": "network-refresh"}]


@pytest.mark.asyncio
async def test_schedule_execution_loop_runs_due_schedules_and_stops():
    service = _ScheduleService()
    loop = ScheduleExecutionLoop(service, {"enabled": True, "interval_seconds": 0.01})

    assert loop.start() is True
    await asyncio.sleep(0.03)
    await loop.stop()

    assert service.ticks >= 1
    assert loop.status()["running"] is False
    assert loop.status()["last_executed_count"] == 1


@pytest.mark.asyncio
async def test_network_discovery_schedule_type_is_forwarded_by_api():
    class _RecordingScheduleService:
        async def create_schedule(self, **kwargs):
            return kwargs

    payload = ScheduleCreate(
        name="Rescan internal range",
        cron_expression="0 */4 * * *",
        scan_config={"target": "10.0.0.0/24"},
        schedule_type="network_discovery",
    )

    created = await create_schedule(
        schedule_data=payload,
        current_user={"user_id": "user-1"},
        schedule_service=_RecordingScheduleService(),
    )

    assert created["schedule_type"] == "network_discovery"
    assert created["scan_config"] == {"target": "10.0.0.0/24"}
