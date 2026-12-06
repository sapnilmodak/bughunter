"""Agent enrollment payload generation: a stricter, hard-gated wrapper around create_enrollment (platform agents:admin permission AND an approved,
currently-in-window rules of engagement document), unlike the advisory governance checks on already-dispatched diagnostic tasks."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.redteam_ops.conftest import ADMIN, LEAD, build_world

pytestmark = pytest.mark.asyncio


async def err(coro, code=None, match=None):
    with pytest.raises(IntelligenceError, match=match) as e:
        await coro
    if code:
        assert e.value.status_code == code, (e.value.status_code, str(e.value))
    return e.value


async def test_payload_generation_requires_admin_and_returns_a_usable_bundle(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    await err(ops.generate_agent_payload(w.ws, LEAD, w.cid, w.ctl["controller_id"], "a1", "payload-agent", w.ep["endpoint_id"]), 403, "agents:admin")
    p = await ops.generate_agent_payload(w.ws, ADMIN, w.cid, w.ctl["controller_id"], "a1", "payload-agent", w.ep["endpoint_id"])
    assert p["format"] == "anaveshak-agent-enrollment/1"
    assert p["enrollment_token"].startswith("anv_") and "BEGIN CERTIFICATE" in p["ca_pem"]
    assert p["controller_endpoint"] == f"https://{w.ep['hostname']}:{w.ep['port']}"
    events = [x["event_type"] for x in (await ops.audit(w.ws, ADMIN, limit=200))["items"]]
    assert "payload.generated" in events and "enrollment.created" in events


async def test_payload_generation_needs_an_approved_roe(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    await svc.db.execute("UPDATE cg_roe SET status='pending' WHERE campaign_id=? AND status='approved'", (w.cid,))
    await err(ops.generate_agent_payload(w.ws, ADMIN, w.cid, w.ctl["controller_id"], "a1", "payload-agent", w.ep["endpoint_id"]), 403, "rules of engagement")


async def test_payload_generation_respects_the_testing_window(svc, ops, clock):
    w = await build_world(svc, ops, clock)
    row = await svc.db.fetchone("SELECT roe_id, rules FROM cg_roe WHERE campaign_id=? AND status='approved'", (w.cid,))
    import json as _json
    rules = _json.loads(row["rules"])
    rules["testing_windows"] = [{"start": "00:00", "end": "00:01", "days": []}]      # empty days: never matches, whatever "now" is
    await svc.db.execute("UPDATE cg_roe SET rules=? WHERE roe_id=?", (_json.dumps(rules), row["roe_id"]))
    await err(ops.generate_agent_payload(w.ws, ADMIN, w.cid, w.ctl["controller_id"], "a1", "payload-agent", w.ep["endpoint_id"]), 403, "testing window")
