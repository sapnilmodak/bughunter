import datetime as dt
import json
import time

import pytest

from siorf.campaigns.governance import Actor, evaluate_scope, in_testing_window, validate_roe
from siorf.campaigns.maintenance import pause_campaign_scans, run_once
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, APPR1, LEAD, OBS, OP, OUT, ROE, make_active

pytestmark = pytest.mark.asyncio


def ts(h, m=0, weekday=0):
    d = dt.datetime(2030, 1, 7, h, m, tzinfo=dt.timezone.utc) + dt.timedelta(days=weekday)      # 2030-01-07 is a Monday
    return d.timestamp()


def test_testing_windows_including_overnight_and_days():
    day = [{"start": "09:00", "end": "17:00", "days": [0, 1, 2, 3, 4]}]
    assert in_testing_window(day, ts(9)) and in_testing_window(day, ts(16, 59)) and not in_testing_window(day, ts(17)) and not in_testing_window(day, ts(8, 59))
    assert not in_testing_window(day, ts(12, 0, weekday=5))                                     # Saturday
    night = [{"start": "22:00", "end": "04:00", "days": [4]}]                                   # Friday night window
    assert in_testing_window(night, ts(23, 0, weekday=4)) and in_testing_window(night, ts(3, 0, weekday=5))      # ...runs into Saturday 03:00
    assert not in_testing_window(night, ts(3, 0, weekday=4)) and not in_testing_window(night, ts(23, 0, weekday=5))
    assert in_testing_window([{"start": "00:00", "end": "23:59"}], ts(12))                       # no days = every day


def test_roe_window_validation():
    base = {"allowed_actions": ["recon"]}
    for bad in ({"start": "25:00", "end": "02:00"}, {"start": "09:00", "end": "09:00"}, {"start": "09:00", "end": "10:00", "days": [7]}, {"start": "09:00", "end": "10:00", "days": []}):
        with pytest.raises(IntelligenceError):
            validate_roe({**base, "testing_windows": [bad]})
    validate_roe({**base, "testing_windows": [{"start": "09:00", "end": "10:00", "days": [0]}]})


def test_cidr_targets_need_full_containment_and_exclusions_overlap():
    items = [{"scope_id": "1", "kind": "include", "target_type": "cidr", "value": "10.0.0.0/16"}, {"scope_id": "2", "kind": "exclude", "target_type": "cidr", "value": "10.0.5.0/24"},
             {"scope_id": "3", "kind": "include", "target_type": "domain", "value": "example.com"}]
    assert evaluate_scope(items, "10.0.1.0/24")["in_scope"]
    assert not evaluate_scope(items, "10.0.0.0/15")["in_scope"]                                  # bigger than the include
    assert not evaluate_scope(items, "10.0.4.0/22")["in_scope"]                                  # overlaps the excluded /24
    assert not evaluate_scope(items, "192.168.0.0/24")["in_scope"]
    assert evaluate_scope(items, "10.0.1.7")["in_scope"] and not evaluate_scope(items, "10.0.5.7")["in_scope"]
    assert evaluate_scope(items, "www.example.com")["in_scope"]


async def test_gate_enforces_window_and_rate_and_records_engine(svc, clock):
    cid = (await make_active(svc, clock, roe={**ROE, "max_rate_per_min": 2}))["campaign_id"]
    for _ in range(2):
        r = await svc.authorize_execution("w1", OP, cid, "https://shop.example.com", engine="recon")
    with pytest.raises(IntelligenceError, match="at most 2"):
        await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")
    clock.advance(61)                                                                          # the window slides
    await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")
    ev = [e for e in (await svc.audit_trail("w1", cid))["events"] if e["event_type"] == "scan.authorized"]
    assert ev[0]["payload"]["engine"] == "recon"
    assert (await svc.replay("w1", cid))["valid"]


async def test_gate_refuses_outside_window(svc, clock):
    now = dt.datetime.fromtimestamp(clock(), tz=dt.timezone.utc)
    off = (now + dt.timedelta(hours=3)).strftime("%H:%M"), (now + dt.timedelta(hours=4)).strftime("%H:%M")
    cid = (await make_active(svc, clock, roe={**ROE, "testing_windows": [{"start": off[0], "end": off[1]}]}))["campaign_id"]
    with pytest.raises(IntelligenceError, match="testing window"):
        await svc.authorize_execution("w1", OP, cid, "https://shop.example.com")


# ---------------------------------------------------------------- maintenance
async def add_job(db, job_id, ws, cid, state="running"):
    await db.execute("INSERT INTO scan_jobs (job_id,target,state,config,progress,stats,findings,report,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (job_id, "t", state, json.dumps({"campaign_id": cid, "_workspace_id": ws}), "{}", "{}", "[]", "{}", 1.0, 1.0, ws))


class Pauser:
    def __init__(self, fail=()):
        self.paused, self.fail = [], set(fail)

    async def __call__(self, job_id):
        if job_id in self.fail:
            raise RuntimeError("already finished")
        self.paused.append(job_id)


async def test_maintenance_pauses_scans_of_non_active_campaigns_only(svc, db, clock):
    a = (await make_active(svc, clock))["campaign_id"]
    b = (await make_active(svc, clock))["campaign_id"]
    await add_job(db, "j-active", "w1", a)
    await add_job(db, "j-susp", "w1", b)
    await add_job(db, "j-done", "w1", b, state="completed")
    await db.execute("INSERT INTO scan_jobs (job_id,target,state,config,progress,stats,findings,report,created_at,updated_at,workspace_id) VALUES ('j-plain','t','running','{}','{}','{}','[]','{}',1,1,'w1')")
    p = Pauser()
    assert await pause_campaign_scans(db, p, svc=svc) == []                                              # everything is active -> nothing paused
    await svc.suspend("w1", ADMIN, b, "stop")
    out = await pause_campaign_scans(db, p, svc=svc)
    assert p.paused == ["j-susp"] and out[0]["paused"]                                          # not the active campaign's, not the finished one, not the plain scan
    ev = [e for e in (await svc.audit_trail("w1", b))["events"] if e["event_type"] == "scan.paused"]
    assert ev and ev[0]["payload"]["job_id"] == "j-susp" and ev[0]["actor"] == "system:scheduler"
    assert (await svc.replay("w1", b))["valid"]
    p2 = Pauser(fail={"j-susp"})
    out = await pause_campaign_scans(db, p2, svc=svc)
    assert out[0]["paused"] is False and "already finished" in out[0]["error"]
    assert any(e["event_type"] == "scan.pause_failed" for e in (await svc.audit_trail("w1", b))["events"])


async def test_maintenance_expires_campaigns_and_pauses_their_scans(svc, db, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    await add_job(db, "j1", "w1", cid)
    clock.advance(86400 * 31)
    p = Pauser()
    res = await run_once(db, p, svc=svc)
    assert res["expired"] >= 1 and p.paused == ["j1"]
    assert (await svc.get_campaign("w1", cid))["status"] == "expired"


async def test_maintenance_schedules_integrity_runs(svc, db, clock):
    await svc.store_artifact("w1", ADMIN, "e", "log", b"data")
    r1 = await run_once(db, Pauser(), integrity_every_hours=24, svc=svc)
    assert [i["workspace_id"] for i in r1["integrity"]] == ["w1"] and r1["integrity"][0]["status"] == "passed"
    r2 = await run_once(db, Pauser(), integrity_every_hours=24, svc=svc)
    assert r2["integrity"] == []                                                                # not due again yet
    assert len(await svc.list_integrity_runs("w1")) == 1
    r3 = await run_once(db, Pauser(), integrity_every_hours=0.0000001, svc=svc)
    assert len(r3["integrity"]) == 1 and len(await svc.list_integrity_runs("w1")) == 2


async def test_maintenance_integrity_failure_is_recorded_and_audited(svc, db, clock, audit):
    import os, stat
    a = await svc.store_artifact("w1", ADMIN, "e", "log", b"data")
    from siorf.campaigns.store import scope_tag
    p = svc.store._path(f"{scope_tag('w1')}:{a['versions'][0]['sha256']}")
    os.chmod(p, stat.S_IWUSR | stat.S_IRUSR)
    open(p, "wb").write(b"forged")
    res = await run_once(db, Pauser(), svc=svc)
    assert res["integrity"][0]["status"] == "FAILED"
    assert any(e[1] == "evidence.integrity_failed" for e in audit.entries)


# ---------------------------------------------------------------- per-campaign evidence read ACL
AUDITOR = Actor("aud", False, frozenset({"audits:read", "evidence:read"}))


async def test_campaign_evidence_is_readable_only_by_members_admins_and_auditors(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    camp_art = await svc.store_artifact("w1", OP, "secret-proof", "log", b"campaign data", campaign_id=cid)
    free_art = await svc.store_artifact("w1", ADMIN, "general", "log", b"workspace data")
    aid, fid = camp_art["artifact_id"], free_art["artifact_id"]
    for actor in (OP, OBS, LEAD, ADMIN, AUDITOR):                                                 # members (any role), admin, auditor
        assert (await svc.read_artifact("w1", actor, aid))["data"] == b"campaign data"
    for call in (svc.read_artifact("w1", OUT, aid), svc.get_artifact("w1", aid, OUT), svc.verify_artifact("w1", OUT, aid), svc.transfer("w1", OUT, aid, "x", "y"),
                 svc.custody_trail("w1", aid, 100, OUT), svc.export_bundle("w1", OUT, campaign_id=cid), svc.export_bundle("w1", OUT, artifact_ids=[aid]), svc.executive_report("w1", cid, OUT)):
        with pytest.raises(IntelligenceError) as e:
            await call
        assert e.value.status_code == 403
    assert (await svc.read_artifact("w1", OUT, fid))["data"] == b"workspace data"                  # campaign-less evidence stays workspace-readable
    assert [x["artifact_id"] for x in await svc.list_artifacts("w1", actor=OUT)] == [fid]
    assert {x["artifact_id"] for x in await svc.list_artifacts("w1", actor=OP)} == {aid, fid}
    t = await svc.custody_trail("w1", None, 1000, OUT)
    assert t["integrity"]["ok"] and aid not in {e["artifact_id"] for e in t["events"]} and fid in {e["artifact_id"] for e in t["events"]}
    assert aid in {e["artifact_id"] for e in (await svc.custody_trail("w1", None, 1000, AUDITOR))["events"]}
    denied = [e for e in (await svc.custody_trail("w1"))["events"] if e["action"] == "accessed" and e["actor"] == "outsider" and e["artifact_id"] == aid]
    assert denied == []                                                                            # a refused read leaves no 'accessed' event
