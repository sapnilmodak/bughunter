"""Two integrations can hold the same ticket key / thread id; neither may overwrite the other's link."""
from unittest.mock import patch

import pytest
import pytest_asyncio

from siorf.api.routers import integrations as ir
from siorf.integrations.sync import upsert_integration_link
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db(tmp_path):
    database = Database(str(tmp_path / "links.db"))
    await database.connect()
    yield database
    await database.close()


async def _links(db):
    rows = await db.fetchall("SELECT * FROM integration_links ORDER BY integration_id")
    return [(r["integration_id"], r["scan_id"], r["finding_fingerprint"], r["external_status"]) for r in rows]


@pytest.mark.asyncio
async def test_same_external_id_stays_separate_per_integration(db):
    for provider, external_id in (("jira", "SEC-1"), ("slack", "1700000000.000100")):
        await db.execute("DELETE FROM integration_links")
        first = await upsert_integration_link(db, provider=provider, external_id=external_id, integration_id="i-w1",
                                              scan_id="scan-w1", finding_fingerprint="fp1", external_status="Open")
        second = await upsert_integration_link(db, provider=provider, external_id=external_id, integration_id="i-w2",
                                               scan_id="scan-w2", finding_fingerprint="fp2", external_status="Done")
        assert first != second
        again = await upsert_integration_link(db, provider=provider, external_id=external_id, integration_id="i-w1",
                                              external_status="In Progress")
        assert again == first
        assert await _links(db) == [("i-w1", "scan-w1", "fp1", "In Progress"), ("i-w2", "scan-w2", "fp2", "Done")]


@pytest.mark.asyncio
async def test_jira_webhook_cannot_touch_or_copy_another_workspaces_link(db):
    for integration_id, ws, secret in (("jira-w1", "w1", "secret-w1"), ("jira-w2", "w2", "secret-w2")):
        await db.execute(
            "INSERT INTO integrations (integration_id,name,type,config,enabled,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?)",
            (integration_id, ws, "jira", '{"url": "https://%s.example", "webhook_secret": "%s"}' % (ws, secret), 1, 1.0, 1.0, ws),
        )
    await upsert_integration_link(db, provider="jira", external_id="SEC-42", integration_id="jira-w1",
                                  scan_id="scan-w1", finding_fingerprint="fp1", external_status="Open")
    payload = {"issue": {"key": "SEC-42", "fields": {"status": {"name": "Done"}}}}
    with patch("siorf.storage.database_factory.create_database", return_value=db):
        await ir.jira_inbound_webhook(payload=payload, secret="secret-w2", workspace_id=None, x_anaveshak_webhook_secret=None)
    assert await _links(db) == [("jira-w1", "scan-w1", "fp1", "Open"), ("jira-w2", None, None, "Done")]
