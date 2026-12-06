"""POST /scans/from-template enforces the same workspace and campaign gate as POST /scans."""
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from siorf.api.routers import templates as tr

USER = {"user_id": "u1", "role": "operator"}


@pytest.fixture
def env(monkeypatch):
    template = {"user_id": "u1", "config": json.dumps({"profile": "quick", "_workspace_id": "forged", "_owner_user_id": "other"})}
    created = []

    class DB:
        async def fetchone(self, query, params=()):
            return template if "FROM templates" in query else None  # no membership, no quota

        async def execute(self, *args):
            return None

    async def create_scan(**kwargs):
        created.append(kwargs)
        return SimpleNamespace(job_id="scan_1", target=kwargs["target"], created_at=1.0,
                               state=SimpleNamespace(value="running")), False

    monkeypatch.setattr(tr, "shared_database", DB)
    monkeypatch.setattr(tr, "scan_service", SimpleNamespace(create_scan=create_scan))
    monkeypatch.delenv("CAMPAIGN_REQUIRED_FOR_SCANS", raising=False)
    return DB(), created


async def _run(db, workspace=None, variables=None, user=USER):
    return await tr.create_scan_from_template(
        "tpl", variables or {"target": "https://t.test"}, current_user=user,
        x_workspace_id=workspace, workspace_id=None, scoped_db=db,
    )


@pytest.mark.asyncio
async def test_campaign_is_mandatory_when_the_server_requires_one(env, monkeypatch):
    db, created = env
    monkeypatch.setenv("CAMPAIGN_REQUIRED_FOR_SCANS", "true")
    with pytest.raises(HTTPException) as err:
        await _run(db)
    assert err.value.status_code == 422 and created == []


@pytest.mark.asyncio
async def test_non_member_workspace_is_refused(env):
    db, created = env
    with pytest.raises(HTTPException) as err:
        await _run(db, workspace="ws-other")
    assert err.value.status_code == 403 and created == []


@pytest.mark.asyncio
async def test_named_campaign_is_authorized_before_the_scan_starts(env, monkeypatch):
    db, created = env
    calls = []

    async def gate(db_, user, workspace, campaign, target, engine):
        calls.append((workspace, campaign, target, engine))
        raise HTTPException(status_code=403, detail="out of scope")

    monkeypatch.setattr(tr, "enforce_campaign_gate", gate)
    with pytest.raises(HTTPException):
        await _run(db, workspace="ws1", variables={"target": "https://t.test", "campaign_id": "c1"},
                   user={"user_id": "u1", "role": "admin"})
    assert calls == [("ws1", "c1", "https://t.test", "scan")] and created == []


@pytest.mark.asyncio
async def test_server_owned_config_fields_come_from_the_server_only(env):
    db, created = env
    await _run(db)
    assert "_workspace_id" not in created[0]["config"] and "_owner_user_id" not in created[0]["config"]
    await _run(db, workspace="ws1", user={"user_id": "u1", "role": "admin"})
    assert created[1]["config"]["_workspace_id"] == "ws1"
