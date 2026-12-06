"""Changing a detection gap needs the campaign 'write' role or being its current owner (platform admins pass)."""
import pytest

from tests.campaigns.conftest import ADMIN, OBS, OP, OUT
from tests.purpleops.test_workflow import env, event, provider, refused, run, scenario, send  # noqa: F401  (fixtures + helpers)

pytestmark = pytest.mark.asyncio


async def test_gap_changes_need_campaign_write_or_ownership(env):  # noqa: F811
    e = env
    v = await run(e, await scenario(e))
    await send(e, event(e))
    await e.p.validations.evaluate("w1", OP, v["validation_id"], close_window=True)
    gid = next(g for g in (await e.p.gaps.list("w1"))["items"] if g["status"] == "open")["gap_id"]
    until = e.clock() + 86400
    for actor in (OBS, OUT):                       # read-only member and non-member
        await refused(e.p.gaps.transition("w1", actor, gid, "triaged"), 403)
        await refused(e.p.gaps.transition("w1", actor, gid, "assigned", owner=actor.user_id), 403)
        await refused(e.p.gaps.request_exception("w1", actor, gid, "accept", until), 403)
        await refused(e.p.gaps.reopen("w1", actor, gid, "again"), 403)
    assert (await e.p.gaps.get("w1", gid))["status"] == "open"
    await e.p.gaps.transition("w1", ADMIN, gid, "triaged")
    await e.p.gaps.transition("w1", OP, gid, "assigned", owner="obs")
    # the owner may work the gap without a campaign write role; others still may not
    await refused(e.p.gaps.transition("w1", OUT, gid, "remediation_in_progress"), 403)
    await e.p.gaps.request_exception("w1", OBS, gid, "accept", until)
    assert (await e.p.gaps.transition("w1", OBS, gid, "remediation_in_progress"))["status"] == "remediation_in_progress"
