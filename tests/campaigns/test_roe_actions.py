"""ROE `allowed_actions`: a fixed vocabulary, enforced for documents written under it; older stored documents keep their behaviour. Also all-or-nothing legal hold release."""
import json

import pytest

from siorf.campaigns.governance import ACTION_VOCABULARY_KEY, ACTIONS, ENGINE_ACTIONS, validate_roe
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, ADMIN2, OP, ROE, make_active

pytestmark = pytest.mark.asyncio

TARGET = "https://shop.example.com"


async def test_new_roe_input_must_use_the_vocabulary_and_is_marked():
    for bad in ("passive_recon", "a", "WEB_SCAN"):
        with pytest.raises(IntelligenceError, match="unknown allowed_actions"):
            validate_roe({"allowed_actions": [bad]})
    out = validate_roe({"allowed_actions": ["recon"], "forbidden_actions": ["denial_of_service"], ACTION_VOCABULARY_KEY: 999})
    assert out[ACTION_VOCABULARY_KEY] == 1                      # stamped by the server, whatever the caller sent
    assert set(ENGINE_ACTIONS.values()) == set(ACTIONS)         # every action maps to something that passes the gate


async def test_gate_enforces_allowed_actions_for_marked_documents(svc, clock):
    cid = (await make_active(svc, clock, roe={**ROE, "allowed_actions": ["recon"]}))["campaign_id"]
    await svc.authorize_execution("w1", OP, cid, TARGET, engine="recon")
    for engine in ("scan", "schedule:web_scan", "scanner_module", "network_discovery", "purple_team", "validation", "fleet-diagnostic", "an-unmapped-engine"):
        with pytest.raises(IntelligenceError, match="do not allow the action") as e:
            await svc.authorize_execution("w1", OP, cid, TARGET, engine=engine)
        assert e.value.status_code == 403
    assert (await svc.replay("w1", cid))["valid"]


async def test_roe_stored_before_the_vocabulary_keeps_its_behaviour(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    legacy = {"allowed_actions": ["passive_recon"], "required_approvals": 1}
    await svc.db.execute("UPDATE cg_roe SET rules=? WHERE campaign_id=?", (json.dumps(legacy), cid))
    for engine in ("scan", "recon", "an-unmapped-engine"):
        assert (await svc.authorize_execution("w1", OP, cid, TARGET, engine=engine))["in_scope"]


async def test_extra_targets_must_all_be_in_scope_and_count_once(svc, clock):
    cid = (await make_active(svc, clock, roe={**ROE, "max_rate_per_min": 1}))["campaign_id"]
    with pytest.raises(IntelligenceError, match="excluded"):
        await svc.authorize_execution("w1", OP, cid, TARGET, extra_targets=("https://pay.example.com",))
    await svc.authorize_execution("w1", OP, cid, TARGET, extra_targets=("https://api.example.com",))
    with pytest.raises(IntelligenceError, match="at most 1"):
        await svc.authorize_execution("w1", OP, cid, TARGET)


async def test_releasing_several_holds_is_all_or_nothing_and_records_the_reason(svc):
    art = (await svc.store_artifact("w1", ADMIN, "e", "log", b"data"))["artifact_id"]
    theirs = (await svc.place_hold("w1", ADMIN2, "case 1", art))["hold_id"]
    own = (await svc.place_hold("w1", ADMIN, "case 2", art))["hold_id"]
    with pytest.raises(IntelligenceError) as e:
        await svc.release_holds("w1", ADMIN, [theirs, own])
    assert e.value.status_code == 403
    assert (await svc.db.fetchone("SELECT COUNT(*) AS n FROM cg_legal_holds WHERE released_at IS NULL"))["n"] == 2
    await svc.release_holds("w1", ADMIN, [theirs], reason="case closed")
    events = (await svc.custody_trail("w1", art))["events"]
    released = [x for x in events if x["action"] == "legal_hold_released"]
    assert len(released) == 1 and "case closed" in json.dumps(released[0])
