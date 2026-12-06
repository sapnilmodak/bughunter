import pytest

from siorf.campaigns import schema as sch
from siorf.campaigns.replay import apply_event, diff_states, fold, initial_state, state_digest
from siorf.intelligence.errors import IntelligenceError
from tests.campaigns.conftest import ADMIN, APPR1, LEAD, OP, make_active

pytestmark = pytest.mark.asyncio


async def counts(db):
    out = {}
    for t in sch.TABLES + ["audits", "ic_findings", "scan_jobs"]:
        out[t] = (await db.fetchone(f"SELECT COUNT(*) AS c FROM {t}"))["c"]
    return out


async def busy_campaign(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    await svc.record_event("w1", OP, cid, "op.note", {"t": "recon started"})
    await svc.store_artifact("w1", OP, "e", "log", b"proof", campaign_id=cid)
    await svc.check_scope("w1", OP, cid, "www.example.com")
    await svc.suspend("w1", APPR1, cid, "pause")
    return cid


async def test_replay_never_writes_or_executes_anything(svc, db, clock):
    cid = await busy_campaign(svc, clock)
    before = await counts(db)
    r = await svc.replay("w1", cid)
    await svc.snapshot("w1", cid, seq=5)
    await svc.compare("w1", cid, 3, 9)
    assert await counts(db) == before                                  # no custody 'accessed' events, no audit rows, nothing
    assert r["re_executed_nothing"] and r["valid"]


async def test_timeline_ordering_state_reconstruction_and_evidence_association(svc, clock):
    cid = await busy_campaign(svc, clock)
    r = await svc.replay("w1", cid)
    seqs = [e["seq"] for e in r["timeline"]]
    assert seqs == list(range(1, len(seqs) + 1))
    assert r["state"]["status"] == "suspended" and r["state"]["members"]["appr1"] == "approver" and r["state"]["notes"] == 1
    assert len(r["state"]["evidence"]) == 1 and r["timeline"][[e["type"] for e in r["timeline"]].index("evidence.attached")]["evidence"][0]["sha256"]
    assert r["evidence_association"] == {"ok": True, "checked": 1, "mismatched": []}
    assert r["state"]["scope_checks"] == {"in": 1, "out": 0}


async def test_historical_snapshots_and_comparison(svc, clock):
    cid = await busy_campaign(svc, clock)
    full = await svc.replay("w1", cid)
    activated_seq = next(e["seq"] for e in full["timeline"] if e["type"] == "status.changed" and "activated" in e["summary"])
    snap = await svc.snapshot("w1", cid, seq=activated_seq)
    assert snap["state"]["status"] == "active" and snap["events_replayed"] == activated_seq and snap["state"]["evidence"] == []
    t_activated = next(e["at"] for e in full["timeline"] if e["seq"] == activated_seq)
    assert (await svc.snapshot("w1", cid, at=t_activated))["state_digest"] == snap["state_digest"]
    early = await svc.snapshot("w1", cid, seq=1)
    assert early["state"]["status"] == "draft" and early["state"]["scope"] == {}
    cmp = await svc.compare("w1", cid, activated_seq, full["events_total"])
    paths = {d["path"] for d in cmp["differences"]}
    assert "/status" in paths and "/evidence" in paths and not cmp["identical"] and cmp["events_between"][0]["seq"] == activated_seq + 1
    same = await svc.compare("w1", cid, 3, 3)
    assert same["identical"] and same["differences"] == []
    with pytest.raises(IntelligenceError):
        await svc.snapshot("w1", cid)


async def test_replay_is_deterministic_and_order_defined_by_chain_not_wall_clock(svc, clock):
    cid = await busy_campaign(svc, clock)
    a, b = await svc.replay("w1", cid), await svc.replay("w1", cid)
    assert a["state_digest"] == b["state_digest"] and a["deterministic"]
    events = svc._parsed(await svc._events("w1", cid))
    assert state_digest(fold(events)) == a["state_digest"]
    shuffled_times = [dict(e, occurred_at=1.0 / (i + 1)) for i, e in enumerate(events)]
    assert state_digest(fold(shuffled_times)) == a["state_digest"]


async def test_replay_integrity_failure_is_reported(svc, db, clock):
    cid = await busy_campaign(svc, clock)
    await db.execute("DROP TRIGGER cg_events_no_update")
    await db.execute("UPDATE cg_events SET actor='forged' WHERE campaign_id=? AND seq=4", (cid,))
    r = await svc.replay("w1", cid)
    assert r["integrity"]["ok"] is False and r["integrity"]["first_bad_seq"] == 4 and r["valid"] is False
    assert (await svc.run_integrity_job("w1", ADMIN))["status"] == "FAILED"


async def test_deleted_event_detected_as_gap(svc, db, clock):
    cid = await busy_campaign(svc, clock)
    await db.execute("DROP TRIGGER cg_events_no_delete")
    await db.execute("DELETE FROM cg_events WHERE campaign_id=? AND seq=3", (cid,))
    r = await svc.replay("w1", cid)
    assert not r["integrity"]["ok"] and "gap" in r["integrity"]["reason"]


async def test_drift_between_log_and_projection_is_detected(svc, db, clock):
    cid = await busy_campaign(svc, clock)
    assert (await svc.replay("w1", cid))["consistent_with_live"]
    await db.execute("UPDATE cg_campaigns SET status='active' WHERE campaign_id=?", (cid,))          # someone flips the table directly, bypassing the event log
    r = await svc.replay("w1", cid)
    assert not r["consistent_with_live"] and r["drift_vs_live"][0]["path"] == "/status" and r["drift_vs_live"][0]["from"] == "suspended" and not r["valid"]


async def test_evidence_association_mismatch_detected(svc, db, clock):
    cid = await busy_campaign(svc, clock)
    await db.execute("DROP TRIGGER cg_artifact_versions_no_update")
    await db.execute("UPDATE cg_artifact_versions SET sha256='ab' || substr(sha256, 3) WHERE artifact_id IN (SELECT artifact_id FROM cg_artifacts WHERE campaign_id=?)", (cid,))
    r = await svc.replay("w1", cid)
    assert not r["evidence_association"]["ok"] and not r["valid"]


def test_fold_ignores_unknown_event_types_and_diff_helper():
    st = initial_state()
    apply_event(st, {"event_type": "future.thing", "payload": {}})
    assert st["events_applied"] == 1 and st["status"] is None
    assert diff_states({"a": 1, "b": {"c": 2}}, {"a": 1, "b": {"c": 3}, "d": 4}) == [{"path": "/b/c", "change": "changed", "from": 2, "to": 3}, {"path": "/d", "change": "added", "to": 4}]


async def test_replay_unknown_campaign(svc):
    with pytest.raises(IntelligenceError) as e:
        await svc.replay("w1", "nope")
    assert e.value.status_code == 404
