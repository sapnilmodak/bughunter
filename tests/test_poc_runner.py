import os
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from siorf.exploitation.poc_runner import PoCExecutionError, PoCRunner
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database
from siorf.storage.exploitdb_repository import ExploitDBRepository


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


@pytest_asyncio.fixture
async def seeded_entry(db):
    repo = ExploitDBRepository(db)
    await repo.upsert_entries([{
        "edb_id": "12345",
        "title": "Fake RCE",
        "cve_ids": ["CVE-2024-0001"],
        "type": "webapps",
        "platform": "php",
        "script_content": "print('hello')",
        "script_language": "python",
    }])
    return "12345"


@pytest.mark.asyncio
async def test_execute_denies_target_not_in_allowlist_without_spawning_subprocess(db, seeded_entry, monkeypatch):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    runner = PoCRunner(db=db)
    preview = await runner.preview(seeded_entry)

    with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_spawn:
        with pytest.raises(PoCExecutionError) as exc_info:
            await runner.execute(
                edb_id=seeded_entry,
                target_url="https://not-authorized.example",
                executed_by="tester",
                confirm_token=preview.confirm_token,
            )

    assert exc_info.value.code == "target_not_authorized"
    mock_spawn.assert_not_called()

    logged = await db.fetchall("SELECT * FROM poc_execution_log")
    assert len(logged) == 1
    assert "not_in_authorized_targets" in (logged[0]["stderr"] or "")


@pytest.mark.asyncio
async def test_execute_short_circuits_when_execution_disabled(db, seeded_entry, monkeypatch):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "false")
    authorized_repo = AuthorizedTargetsRepository(db)
    await authorized_repo.add_target("authorized.example", "eng-1", "tester")

    runner = PoCRunner(db=db, authorized_targets_repo=authorized_repo)
    preview = await runner.preview(seeded_entry)

    with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_spawn:
        with pytest.raises(PoCExecutionError) as exc_info:
            await runner.execute(
                edb_id=seeded_entry,
                target_url="https://authorized.example",
                executed_by="tester",
                confirm_token=preview.confirm_token,
            )

    assert exc_info.value.code == "execution_disabled"
    mock_spawn.assert_not_called()


@pytest.mark.asyncio
async def test_execute_rejects_invalid_confirm_token(db, seeded_entry, monkeypatch):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    authorized_repo = AuthorizedTargetsRepository(db)
    await authorized_repo.add_target("authorized.example", "eng-1", "tester")
    runner = PoCRunner(db=db, authorized_targets_repo=authorized_repo)

    with pytest.raises(PoCExecutionError) as exc_info:
        await runner.execute(
            edb_id=seeded_entry,
            target_url="https://authorized.example",
            executed_by="tester",
            confirm_token="not-a-real-token",
        )

    assert exc_info.value.code == "invalid_confirmation"


@pytest.mark.asyncio
async def test_execute_rejects_expired_confirm_token(db, seeded_entry, monkeypatch):
    monkeypatch.setenv("POC_EXECUTION_ENABLED", "true")
    monkeypatch.setenv("POC_CONFIRM_TOKEN_TTL_SECONDS", "0")
    authorized_repo = AuthorizedTargetsRepository(db)
    await authorized_repo.add_target("authorized.example", "eng-1", "tester")
    runner = PoCRunner(db=db, authorized_targets_repo=authorized_repo)
    preview = await runner.preview(seeded_entry)

    with pytest.raises(PoCExecutionError) as exc_info:
        await runner.execute(
            edb_id=seeded_entry,
            target_url="https://authorized.example",
            executed_by="tester",
            confirm_token=preview.confirm_token,
        )

    assert exc_info.value.code == "confirmation_expired"


@pytest.mark.asyncio
async def test_preview_unknown_edb_id_raises_not_found(db):
    runner = PoCRunner(db=db)
    with pytest.raises(PoCExecutionError) as exc_info:
        await runner.preview("does-not-exist")
    assert exc_info.value.code == "not_found"
