import pytest

from siorf.api.services.scanner_modules_service import ScannerModulesService
from siorf.storage.database import Database


@pytest.mark.asyncio
async def test_scanner_module_run_idempotency_lookup_and_queue_claim(tmp_path):
    db = Database(str(tmp_path / "scanner-modules.db"))
    await db.connect()
    service = ScannerModulesService(db)

    await service.save_run(
        run_id="run-1",
        module_id="authenticated-browser-dast",
        target="https://app.example.test",
        config={},
        results={},
        status="running",
        progress={"stage": "queued"},
        idempotency_key="idem-1",
    )

    same = await service.find_by_idempotency_key("idem-1")
    assert same is not None
    assert same["run_id"] == "run-1"

    await service.claim_run("run-1", "worker-a")
    claimed = await service.get_run("run-1")
    assert claimed["queue_attempts"] == 1
    assert claimed["locked_by"] == "worker-a"

    await service.save_run(
        run_id="run-1",
        module_id="authenticated-browser-dast",
        target="https://app.example.test",
        config={},
        results={"statistics": {"finding_count": 0}},
        status="completed",
        progress={"stage": "complete"},
    )
    completed = await service.get_run("run-1")
    assert completed["queue_attempts"] == 1
    assert completed["idempotency_key"] == "idem-1"

    await db.close()
