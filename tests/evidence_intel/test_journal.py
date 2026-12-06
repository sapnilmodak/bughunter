"""Unified journal + deterministic replay: order, state, integrity failures, snapshots, isolation, and that replay writes nothing."""
import json
import time

import pytest
import pytest_asyncio

from siorf.redteam_ops.service import OpsService
from siorf.validation.service import ValidationService
from tests.campaigns.conftest import make_active
from tests.evidence_intel.conftest import ADMIN, OBS, OUT, drop_triggers

pytestmark = pytest.mark.asyncio

WATCHED = ["cg_campaigns", "cg_events", "cg_custody", "cg_artifacts", "cg_artifact_versions", "cg_scope", "cg_roe", "cg_members", "cg_approvals", "vm_events", "vm_plans", "vm_results", "ro_events",
           "ro_controllers", "ei_checkpoints", "ei_manifests", "ei_verifications", "ei_graph_links", "ic_findings", "ic_assets"]


@pytest_asyncio.fixture
async def world(svc, clock, ei):
    vs = ValidationService(svc)
    await vs.ensure_schema()
    ops = OpsService(svc)
    await ops.ensure_schema()
    camp = await make_active(svc, clock, "w1")
    cid = camp["campaign_id"]
    w = type("W", (), {})()
    w.cid, w.vs, w.ops = cid, vs, ops
    # validation + operations history for this campaign (written through the services' own audit chains)
    await vs._event("w1", cid, "lead", "plan.created", "plan", "plan-1", "success", {"items": 1, "risk": "low", "version": 1})
    await vs._event("w1", cid, "lead", "plan.validated", "plan", "plan-1", "success", {"ok": True})
    await vs._event("w1", cid, "lead", "plan.submitted", "plan", "plan-1", "success", {})
    await vs._event("w1", cid, "appr1", "plan.approved", "plan", "plan-1", "success", {})
    await vs._event("w1", cid, "op", "result.recorded", "result", "res-1", "success", {"module": "tls-check", "version": "1.0.0", "status": "VALIDATED", "level": "verified_non_destructive", "asset_id": "h1", "finding_id": "f1"})
    await vs._event("w1", cid, "lead", "plan.created", "plan", "plan-2", "success", {"items": 2, "risk": "medium", "version": 1})
    await ops._event("w1", cid, "lead", "controller.registered", "controller", "ctl-1", "success", {"name": "c1"})
    await ops._event("w1", cid, "lead", "controller.status_changed", "controller", "ctl-1", "success", {"from": "REGISTERED", "to": "READY"})
    await ops._event("w1", cid, "agent:a1", "session.connected", "session", "s-1", "success", {"agent_id": "a1"})
    other = await make_active(svc, clock, "w1", roe=None)
    w.other_cid = other["campaign_id"]
    await vs._event("w1", w.other_cid, "lead", "plan.created", "plan", "plan-other", "success", {"items": 1})
    return w


async def counts(db):
    out = {}
    for t in WATCHED:
        try:
            out[t] = (await db.fetchone(f"SELECT COUNT(*) AS n FROM {t}"))["n"]
        except Exception:
            out[t] = None
    return out


async def test_journal_merges_three_sources_deterministically_and_keeps_each_sources_order(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    assert j["trusted"] and set(j["integrity"]) == {"campaign", "validation", "operations"} and all(i["ok"] for i in j["integrity"].values())
    srcs = {e["source"] for e in j["entries"]}
    assert srcs == {"campaign", "validation", "operations"}
    for s in srcs:                                                                        # inside one source the chain order is preserved
        seqs = [e["seq"] for e in j["entries"] if e["source"] == s]
        assert seqs == sorted(seqs)
    assert [e["position"] for e in j["entries"]] == list(range(1, len(j["entries"]) + 1))
    assert all(e["payload"].get("items") != 1 or e["resource_id"] != "plan-other" for e in j["entries"])      # the other campaign's validation events are not in this journal
    again = await ei.journal("w1", ADMIN, world.cid)
    assert [e["event_id"] for e in again["entries"]] == [e["event_id"] for e in j["entries"]]


async def test_state_reconstruction_step_back_forward_and_compare(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    n = len(j["entries"])
    full = await ei.state_at("w1", ADMIN, world.cid, n)
    st = full["state"]
    assert st["validation"]["plans"]["plan-1"]["status"] == "approved" and st["validation"]["plans"]["plan-2"]["status"] == "draft"
    assert st["validation"]["results"]["res-1"]["status"] == "VALIDATED"
    assert st["operations"]["controllers"]["ctl-1"]["status"] == "READY" and st["operations"]["sessions"]["s-1"] == "connected"
    assert st["campaign"]["status"] == "active" and st["position"] == n and full["deterministic"] and full["re_executed_nothing"]
    empty = await ei.state_at("w1", ADMIN, world.cid, 0)
    assert empty["state"]["campaign"]["exists"] is False and empty["state"]["position"] == 0
    # step back across the approval of plan-1
    pos_app = next(e["position"] for e in j["entries"] if e["event_type"] == "plan.approved")
    before = await ei.state_at("w1", ADMIN, world.cid, pos_app - 1)
    after = await ei.state_at("w1", ADMIN, world.cid, pos_app)
    assert before["state"]["validation"]["plans"]["plan-1"]["status"] == "submitted" and after["state"]["validation"]["plans"]["plan-1"]["status"] == "approved"
    r = await ei.start_replay("w1", ADMIN, world.cid)
    cmp = await ei.replay_compare("w1", ADMIN, r["replay_id"], pos_app - 1, pos_app)
    assert cmp["identical"] is False and any(d["path"] == "/validation/plans/plan-1/status" and d["to"] == "approved" for d in cmp["differences"])
    assert [e["type"] for e in cmp["events_between"]] == ["plan.approved"]
    same = await ei.replay_compare("w1", ADMIN, r["replay_id"], n, n)
    assert same["identical"] is True and same["differences"] == []


async def test_replay_session_cursor_step_jump_and_bounds(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    n = len(j["entries"])
    r = await ei.start_replay("w1", ADMIN, world.cid)
    rid = r["replay_id"]
    assert r["position"] == 0 and r["total_events"] == n and r["re_executed_nothing"]
    assert (await ei.replay_move("w1", ADMIN, rid, step=3))["position"] == 3
    assert (await ei.replay_move("w1", ADMIN, rid, step=-1))["position"] == 2
    assert (await ei.replay_move("w1", ADMIN, rid, step=-99))["position"] == 0                    # clamps, never negative
    assert (await ei.replay_move("w1", ADMIN, rid, step=10 ** 6))["position"] == n
    ev = j["entries"][5]
    m = await ei.replay_move("w1", ADMIN, rid, event_id=ev["event_id"])
    assert m["position"] == ev["position"] and m["current_event"]["type"] == ev["event_type"]
    mid = j["entries"][n // 2]["occurred_at"]
    assert (await ei.replay_move("w1", ADMIN, rid, timestamp=mid))["position"] >= n // 2
    assert (await ei.replay_move("w1", ADMIN, rid, position=0))["position"] == 0
    for bad in ({"position": n + 1}, {"position": -1}, {"event_id": "nope"}, {"step": 1, "position": 2}, {}):
        with pytest.raises(Exception):
            await ei.replay_move("w1", ADMIN, rid, **bad)
    st = await ei.replay_state("w1", ADMIN, rid)
    assert st["position"] == 0


async def test_filters_narrow_the_timeline_but_not_the_reconstructed_state(svc, ei, world):
    r = await ei.start_replay("w1", ADMIN, world.cid)
    rid = r["replay_id"]
    by_actor = await ei.replay_timeline("w1", ADMIN, rid, {"actor": "appr1"})
    assert by_actor["total"] >= 1 and all(i["actor"] == "appr1" for i in by_actor["items"])
    by_plan = await ei.replay_timeline("w1", ADMIN, rid, {"plan_id": "plan-1"})
    assert {i["type"] for i in by_plan["items"]} >= {"plan.created", "plan.approved"} and by_plan["total"] >= 4
    by_find = await ei.replay_timeline("w1", ADMIN, rid, {"finding_id": "f1"})
    assert by_find["total"] >= 1
    by_asset = await ei.replay_timeline("w1", ADMIN, rid, {"asset_id": "h1"})
    assert by_asset["total"] >= 1
    by_src = await ei.replay_timeline("w1", ADMIN, rid, {"source": "operations"})
    assert by_src["total"] == 3 and "filters narrow this list only" in by_src["note"]
    full = await ei.replay_state("w1", ADMIN, rid, position=by_src["total"])
    assert full["position"] == 3                                                           # state is by position, not by filter
    ev = await ei.list_events("w1", ADMIN, world.cid, {"event_type": "plan."})
    assert ev["total"] >= 5 and all(i["event_type"].startswith("plan.") for i in ev["items"])


async def test_replay_and_snapshots_write_nothing_to_the_evidence_or_event_tables(svc, ei, world):
    before = await counts(svc.db)
    r = await ei.start_replay("w1", ADMIN, world.cid)
    await ei.replay_move("w1", ADMIN, r["replay_id"], step=4)
    await ei.replay_state("w1", ADMIN, r["replay_id"])
    await ei.replay_timeline("w1", ADMIN, r["replay_id"])
    await ei.replay_compare("w1", ADMIN, r["replay_id"], 2, 9)
    await ei.journal_consistency("w1", ADMIN, world.cid)
    await ei.create_snapshot("w1", ADMIN, world.cid)
    assert await counts(svc.db) == before                                                 # only ei_replays / ei_snapshots (not watched) gained rows


async def test_tampered_validation_event_is_reported_and_only_the_trusted_prefix_is_used(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    target = next(e for e in j["entries"] if e["event_type"] == "plan.submitted")
    await drop_triggers(svc.db, "vm_events")
    await svc.db.execute("UPDATE vm_events SET payload=? WHERE workspace_id='w1' AND seq=?", (json.dumps({"forged": True}), target["seq"]))
    j2 = await ei.journal("w1", ADMIN, world.cid)
    assert j2["trusted"] is False and j2["integrity"]["validation"]["ok"] is False and j2["integrity"]["validation"]["first_bad_seq"] == target["seq"]
    assert j2["integrity"]["validation"]["trusted_prefix_only"] is True
    st = await ei.state_at("w1", ADMIN, world.cid, len(j2["entries"]))
    assert st["trusted"] is False
    assert st["state"]["validation"]["plans"]["plan-1"]["status"] == "validated"           # reconstruction stops BEFORE the first bad event: approval is not believed
    assert st["state"]["campaign"]["status"] == "active"                                    # the other, intact sources are still replayed
    c = await ei.journal_consistency("w1", ADMIN, world.cid)
    assert c["ok"] is False and any("validation" in p for p in c["problems"])
    with pytest.raises(Exception) as e:
        await ei.create_snapshot("w1", ADMIN, world.cid)                                    # no snapshot is made from an unverified journal
    assert e.value.status_code == 409


async def test_deleted_and_tampered_campaign_events_are_detected(svc, ei, world):
    await drop_triggers(svc.db, "cg_events")
    await svc.db.execute("DELETE FROM cg_events WHERE campaign_id=? AND seq=3", (world.cid,))
    j = await ei.journal("w1", ADMIN, world.cid)
    assert j["integrity"]["campaign"]["ok"] is False and "gap" in j["integrity"]["campaign"]["reason"] and j["trusted"] is False
    c = await ei.journal_consistency("w1", ADMIN, world.cid)
    assert c["ok"] is False


async def test_snapshot_speeds_up_reconstruction_without_changing_the_result(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    n = len(j["entries"])
    s = await ei.create_snapshot("w1", ADMIN, world.cid, n // 2)
    assert (await ei.list_snapshots("w1", ADMIN, world.cid))[0]["digest"] == s["digest"]
    with_snap = await ei.state_at("w1", ADMIN, world.cid, n)
    without = await ei.state_at("w1", ADMIN, world.cid, n, use_snapshots=False)
    assert with_snap["snapshot_used"] == s["snapshot_id"] and without["snapshot_used"] is None
    assert with_snap["state_digest"] == without["state_digest"]                              # same state either way
    with pytest.raises(Exception) as e:
        await ei.create_snapshot("w1", ADMIN, world.cid, n // 2)
    assert e.value.status_code == 409
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE ei_snapshots SET digest='x'")


async def test_corrupted_snapshot_falls_back_to_events_and_says_so(svc, ei, world):
    j = await ei.journal("w1", ADMIN, world.cid)
    n = len(j["entries"])
    s = await ei.create_snapshot("w1", ADMIN, world.cid, n // 2)
    good = (await ei.state_at("w1", ADMIN, world.cid, n, use_snapshots=False))["state_digest"]
    await drop_triggers(svc.db, "ei_snapshots")
    row = await svc.db.fetchone("SELECT state FROM ei_snapshots WHERE snapshot_id=?", (s["snapshot_id"],))
    await svc.db.execute("UPDATE ei_snapshots SET state=? WHERE snapshot_id=?", (row["state"].replace("approved", "rejected"), s["snapshot_id"]))
    r = await ei.state_at("w1", ADMIN, world.cid, n)
    assert r["snapshot_used"] is None and "failed its digest check" in r["snapshot_problem"] and r["state_digest"] == good
    # a snapshot whose recorded cursors no longer match the events is not trusted either
    await svc.db.execute("UPDATE ei_snapshots SET state=?, cursors=? WHERE snapshot_id=?", (row["state"], json.dumps({"campaign": {"seq": 1, "entry_hash": "0" * 64}}), s["snapshot_id"]))
    r2 = await ei.state_at("w1", ADMIN, world.cid, n)
    assert r2["snapshot_used"] is None and r2["state_digest"] == good


async def test_graph_state_is_reconstructed_by_time(svc, ei, world):
    t0 = time.time()
    await svc.db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,preconditions,cleanup_status,executed_by,correlation_id) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", ("rg", "w1", world.cid, "h1", "m", "1", "0" * 64, "lab", t0, t0, "VALIDATED", "verified_non_destructive", "high", "{}", "not_required", "op", "c"))
    await svc.db.execute("INSERT INTO ei_graph_links (link_id,workspace_id,analysis_id,path_id,element_kind,element_id,result_id,state,created_at,linked_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         ("gl1", "w1", "an", "p", "edge", "p#0", "rg", "VALIDATED", svc._now() + 1000, "t"))
    n = len((await ei.journal("w1", ADMIN, world.cid))["entries"])
    now = await ei.state_at("w1", ADMIN, world.cid, n)
    assert now["state"]["graph"]["links"] == 0                                              # the link was created after the last recorded event
    assert now["state"]["graph"]["by_state"] == {}


async def test_isolation_between_tenants_campaigns_and_users(svc, ei, world):
    for who in (OUT,):
        with pytest.raises(Exception) as e:
            await ei.journal("w1", who, world.cid)                                           # not a member of the campaign
        assert e.value.status_code == 404
    with pytest.raises(Exception) as e2:
        await ei.journal("w2", ADMIN, world.cid)                                             # another workspace
    assert e2.value.status_code == 404
    r = await ei.start_replay("w1", ADMIN, world.cid)
    with pytest.raises(Exception) as e3:
        await ei.get_replay("w2", ADMIN, r["replay_id"])
    assert e3.value.status_code == 404
    with pytest.raises(Exception) as e4:
        await ei.replay_state("w1", OUT, r["replay_id"])
    assert e4.value.status_code == 404
    other = await ei.start_replay("w1", ADMIN, world.other_cid)
    st = await ei.replay_state("w1", ADMIN, other["replay_id"], position=1)
    assert st["campaign_id"] == world.other_cid
    assert "plan-1" not in st["state"]["validation"]["plans"]                                # a replay never mixes in another campaign's events
    from tests.campaigns.conftest import LEAD
    mine = await ei.start_replay("w1", LEAD, world.cid)
    with pytest.raises(Exception):
        await ei.replay_state("w1", OBS, mine["replay_id"])                                  # another member cannot drive someone else's session


async def test_unknown_future_event_types_degrade_instead_of_failing(svc, ei, world):
    await world.vs._event("w1", world.cid, "lead", "plan.future_thing", "plan", "plan-1", "success", {"x": 1})
    await world.ops._event("w1", world.cid, "lead", "brand.new_event", "widget", "w1", "success", {})
    n = len((await ei.journal("w1", ADMIN, world.cid))["entries"])
    st = await ei.state_at("w1", ADMIN, world.cid, n)
    assert st["deterministic"] and st["state"]["validation"]["plans"]["plan-1"]["status"] == "approved"
