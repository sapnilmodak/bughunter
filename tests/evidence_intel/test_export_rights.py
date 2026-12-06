"""Regression tests: export jobs run with the requester's current rights, downloads are re-authorised, bad derived_from references store nothing."""
import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import make_active
from tests.evidence_intel.conftest import ADMIN, OP

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def export_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))


@pytest.fixture
def op_actor():
    from siorf.campaigns.governance import Actor
    return Actor(OP.user_id, False, frozenset({"evidence:read", "evidence:write", "evidence:export"}))


async def setup(ei, svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    await ei.ingest("w1", ADMIN, "e", "log", b"campaign bytes", campaign_id=cid)
    return cid


@pytest.mark.parametrize("revoke", ["membership", "role", "disabled", "workspace"])
async def test_a_queued_export_is_refused_once_the_requester_lost_access(svc, ei, clock, op_actor, revoke):
    cid = await setup(ei, svc, clock)
    e = await ei.request_export("w1", op_actor, campaign_id=cid)
    if revoke == "membership":
        await svc.remove_member("w1", ADMIN, cid, "op")
    elif revoke == "role":
        await svc.db.execute("UPDATE users SET role='viewer' WHERE user_id='op'")
    elif revoke == "disabled":
        await svc.db.execute("UPDATE users SET active=0 WHERE user_id='op'")
    else:
        await svc.db.execute("DELETE FROM workspace_members WHERE workspace_id='w1' AND user_id='op'")
    out = await ei.run_export("w1", e["export_id"])
    assert out["status"] == "failed" and out["file_sha256"] is None, out


async def test_a_finished_export_cannot_be_downloaded_after_removal_from_the_campaign(svc, ei, clock, op_actor):
    cid = await setup(ei, svc, clock)
    e = await ei.request_export("w1", op_actor, campaign_id=cid)
    assert (await ei.run_export("w1", e["export_id"]))["status"] == "done"
    assert (await ei.export_download("w1", op_actor, e["export_id"]))["sha256"]
    await svc.remove_member("w1", ADMIN, cid, "op")
    with pytest.raises(IntelligenceError) as x:
        await ei.export_download("w1", op_actor, e["export_id"])
    assert x.value.status_code == 403


async def test_bad_or_unreadable_derived_from_stores_nothing(svc, ei, clock, op_actor):
    cid = await setup(ei, svc, clock)
    original = (await svc.list_artifacts("w1", campaign_id=cid))[0]["artifact_id"]
    await svc.remove_member("w1", ADMIN, cid, "op")
    before = len(await svc.list_artifacts("w1"))
    for ref, code in (("nope", 404), (original, 403)):
        with pytest.raises(IntelligenceError) as x:
            await ei.ingest("w1", op_actor, "copy", "log", b"redacted", derived_from=ref)
        assert x.value.status_code == code
    assert len(await svc.list_artifacts("w1")) == before
