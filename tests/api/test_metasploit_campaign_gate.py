"""POST /metasploit/run is campaign-gated: besides poc:execute + the redteam
entitlement + an active authorized_targets row, every live Metasploit run must
be authorised by an ACTIVE campaign (scope / rules of engagement / testing
window / rate limit) via the shared execution gate. Unlike scans, a campaign is
mandatory unconditionally - it never falls back to CAMPAIGN_REQUIRED_FOR_SCANS.
"""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from siorf.api.routers import metasploit as mr

USER = {"user_id": "op1", "role": "admin"}


def _body(**over):
    base = dict(host="127.0.0.1", password="pw", module_type="auxiliary",
                module_name="scanner/smb/smb_version", target="127.0.0.1",
                campaign_id="camp-1")
    base.update(over)
    return mr.MsfRunBody(**base)


@pytest.fixture
def env(monkeypatch):
    state = {"gate_calls": [], "msf_calls": [], "authorized": True}

    class FakeRepo:
        def __init__(self, db):
            self.db = db

        async def is_authorized(self, target):
            return (state["authorized"], {"engagement_name": "eng-x"}) if state["authorized"] else (False, None)

        async def is_network_authorized(self, target):
            return (False, None)

    async def gate(db, user, workspace, campaign, target, engine):
        state["gate_calls"].append((workspace, campaign, target, engine))
        return {"campaign_id": campaign, "in_scope": True}

    async def msf_run_module(conn, module_type, module_name, options, rhosts, read_timeout):
        state["msf_calls"].append((module_type, module_name, rhosts))
        return {"available": True, "ran": True, "module": module_name, "session_count": 0}

    monkeypatch.setattr(mr, "AuthorizedTargetsRepository", FakeRepo)
    monkeypatch.setattr(mr, "enforce_campaign_gate", gate)
    monkeypatch.setattr(mr, "msf_run_module", msf_run_module)
    return state


async def _run(workspace="ws-1", body=None, user=USER):
    return await mr.metasploit_run(body or _body(), current_user=user, x_workspace_id=workspace, db=object())


@pytest.mark.asyncio
async def test_missing_workspace_is_refused_before_running(env):
    with pytest.raises(HTTPException) as err:
        await _run(workspace=None)
    assert err.value.status_code == 422
    assert env["gate_calls"] == [] and env["msf_calls"] == []


@pytest.mark.asyncio
async def test_unauthorized_target_is_refused_before_the_campaign_gate(env):
    env["authorized"] = False
    with pytest.raises(HTTPException) as err:
        await _run()
    assert err.value.status_code == 403
    assert env["gate_calls"] == [] and env["msf_calls"] == []


@pytest.mark.asyncio
async def test_campaign_gate_runs_with_purple_team_engine_before_msf(env, monkeypatch):
    """The shared gate is consulted (engine 'purple_team') and a refusal stops the run."""
    async def refusing_gate(db, user, workspace, campaign, target, engine):
        env["gate_calls"].append((workspace, campaign, target, engine))
        raise HTTPException(status_code=403, detail="campaign refuses this scan: out of scope")

    monkeypatch.setattr(mr, "enforce_campaign_gate", refusing_gate)
    with pytest.raises(HTTPException) as err:
        await _run(workspace="ws-9")
    assert err.value.status_code == 403
    assert env["gate_calls"] == [("ws-9", "camp-1", "127.0.0.1", "purple_team")]
    assert env["msf_calls"] == []


@pytest.mark.asyncio
async def test_happy_path_runs_and_echoes_campaign(env):
    out = await _run(workspace="ws-1")
    assert env["gate_calls"] == [("ws-1", "camp-1", "127.0.0.1", "purple_team")]
    assert env["msf_calls"] == [("auxiliary", "scanner/smb/smb_version", "127.0.0.1")]
    assert out["campaign_id"] == "camp-1"
    assert out["target"] == "127.0.0.1"
    assert out["ran"] is True


@pytest.mark.asyncio
async def test_gate_returning_none_is_refused(env, monkeypatch):
    async def none_gate(db, user, workspace, campaign, target, engine):
        return None

    monkeypatch.setattr(mr, "enforce_campaign_gate", none_gate)
    with pytest.raises(HTTPException) as err:
        await _run()
    assert err.value.status_code == 422
    assert env["msf_calls"] == []
