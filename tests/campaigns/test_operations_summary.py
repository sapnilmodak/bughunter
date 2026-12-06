"""Phase 7 addition: the campaign executive report joins the campaign-scoped execution record of Phase 4B (C2
operations administration), 4C (validation modules), 5 (agent fleet tasking) and 6 (purple-team detection
validation). Each block is read straight from that module's own tables; this test checks both the "module never
initialised" path (honest unavailability, no invented zeroes) and the real-data path once those tables exist."""
import time

import pytest

from siorf.agentfleet import schema as af_sch
from siorf.purpleops import schema as px_sch
from siorf.redteam_ops import schema as ro_sch
from siorf.validation import schema as vm_sch
from tests.campaigns.conftest import LEAD
from tests.campaigns.conftest import make_active

pytestmark = pytest.mark.asyncio


async def test_operations_summary_unavailable_when_modules_not_initialised(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    rep = await svc.executive_report("w1", cid, LEAD)
    ops = rep["operations_and_detection"]
    for key, needle in (("c2_operations", "redteam_ops"), ("module_validation", "validation"), ("agent_fleet_execution", "agentfleet"), ("detection_validation", "purpleops")):
        assert ops[key]["available"] is False
        assert needle in ops[key]["reason"]


async def test_operations_summary_joins_real_cross_module_data(svc, db, clock, monkeypatch):
    cid = (await make_active(svc, clock))["campaign_id"]
    now = time.time()

    for stmt in ro_sch.DDL:
        await db.execute(stmt)
    for stmt in vm_sch.DDL:
        await db.execute(stmt)
    for stmt in af_sch.TABLES:
        await db.execute(stmt)
    for stmt in px_sch.TABLES:
        await db.execute(stmt)

    await db.execute("INSERT INTO ro_controllers (controller_id,workspace_id,campaign_id,controller_name,controller_type,deployment_environment,status,observed_state,health_status,created_by,created_at,updated_at) "
                     "VALUES ('ctl1','w1',?, 'ctl-a','internal','lab','REGISTERED','unknown','unknown','lead',?,?)", (cid, now, now))
    await db.execute("INSERT INTO ro_agents (agent_id,workspace_id,campaign_id,asset_id,controller_id,enrollment_id,enrollment_status,registered_at) VALUES ('ag1','w1',?, 'a1','ctl1','enr1','ACTIVE',?)", (cid, now))
    await db.execute("INSERT INTO ro_events (workspace_id,seq,event_id,campaign_id,event_type,actor,result,occurred_at,correlation_id,payload,entry_hash) VALUES ('w1',1,'e1',?, 'controller.registered','lead','success',?, 'c1','{}','h1')", (cid, now))
    await db.execute("INSERT INTO ro_events (workspace_id,seq,event_id,campaign_id,event_type,actor,result,occurred_at,correlation_id,payload,entry_hash) VALUES ('w1',2,'e2',?, 'fleet.task.created','lead','success',?, 'c2','{}','h2')", (cid, now))

    await db.execute("INSERT INTO vm_plans (plan_id,workspace_id,campaign_id,name,status,risk,environment,created_by,created_at,updated_at) VALUES ('p1','w1',?, 'plan-a','approved','low','lab','lead',?,?)", (cid, now, now))
    await db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,"
                     "preconditions,cleanup_status,executed_by,correlation_id) VALUES ('r1','w1',?, 'a1','mod1','1.0','x','lab',?,?, 'completed','high','high','{}','clean','lead','c3')", (cid, now, now))

    await db.execute("INSERT INTO af_tasks (task_id,workspace_id,campaign_id,agent_id,asset_id,capability_id,capability_version,capability_sha256,params,status,requested_by,auth_context,not_after,created_at,correlation_id) "
                     "VALUES ('t1','w1',?, 'ag1','a1','cap1','1.0','x','{}','completed','lead','{}', ?, ?, 'c4')", (cid, now + 3600, now))
    await db.execute("INSERT INTO af_publishers (publisher_id,workspace_id,name,purpose,public_key_pem,key_fingerprint,status,created_by,created_at) VALUES ('pub1','w1','pub-a','capability','pem','fp1','trusted','lead',?)", (now,))
    await db.execute("INSERT INTO af_releases (release_id,workspace_id,version,channel,platform,artifact_sha256,artifact_size,artifact_key,manifest,manifest_sha256,signature,publisher_id,status,created_by,created_at) "
                     "VALUES ('rel1','w1','1.0','stable','linux','x',1,'k','{}','x','sig','pub1','active','lead',?)", (now,))
    await db.execute("INSERT INTO af_deployments (deployment_id,workspace_id,release_id,campaign_id,name,strategy,status,stage,created_by,created_at,updated_at) "
                     "VALUES ('d1','w1','rel1',?, 'dep-a','canary','active',1,'lead',?,?)", (cid, now, now))

    await db.execute("INSERT INTO px_scenarios (scenario_id,workspace_id,scenario_key,version,name,category,objective,definition,definition_sha256,status,created_by,created_at) "
                     "VALUES ('sc1','w1','scen-a',1,'scenario a','detection','test','{}','x','approved','lead',?)", (now,))
    await db.execute("INSERT INTO px_validations (validation_id,workspace_id,campaign_id,scenario_id,scenario_key,scenario_version,definition,definition_sha256,control_ids,target,context,marker,technique_ids,"
                     "execution_status,telemetry_status,detection_status,prevention_status,response_status,clock_uncertainty_s,created_by,created_at) "
                     "VALUES ('v1','w1',?, 'sc1','scen-a',1,'{}','x','[]','host','{}','m1','[]','completed','ok','detected','n/a','n/a',0,'lead',?)", (cid, now))
    await db.execute("INSERT INTO px_gaps (gap_id,workspace_id,dedup_key,category,campaign_id,control_ids,scenario_key,expected,observed,severity,confidence,status,recommendation,first_validation_id,last_validation_id,"
                     "occurrences,created_at,updated_at) VALUES ('g1','w1','dk1','detection',?, '[]','scen-a','alert','no alert','high','high','open','tune the rule','v1','v1',1,?,?)", (cid, now, now))

    for i, finished in enumerate(("verified_fixed", "dismissed", "closed")):          # resolved gaps are not open risks
        await db.execute("INSERT INTO px_gaps (gap_id,workspace_id,dedup_key,category,campaign_id,control_ids,scenario_key,expected,observed,severity,confidence,status,recommendation,first_validation_id,last_validation_id,"
                         "occurrences,created_at,updated_at) VALUES (?,'w1',?,'detection',?, '[]','scen-a','alert','no alert','critical','high',?,'-','v1','v1',1,?,?)", (f"done{i}", f"dk-done{i}", cid, finished, now, now))

    rep = await svc.executive_report("w1", cid, LEAD)
    ops = rep["operations_and_detection"]

    c2 = ops["c2_operations"]
    assert c2["available"] and c2["controllers_by_status"] == {"REGISTERED": 1} and c2["agents_by_enrollment_status"] == {"ACTIVE": 1}
    assert c2["operations_events_recorded"] == 1          # the fleet.* event must not be double-counted here

    mv = ops["module_validation"]
    assert mv["available"] and mv["plans_by_status"] == {"approved": 1} and mv["results_by_status"] == {"completed": 1}

    af = ops["agent_fleet_execution"]
    assert af["available"] and af["tasks_by_status"] == {"completed": 1} and af["distinct_agents_tasked"] == 1 and af["deployments_by_status"] == {"active": 1}

    dv = ops["detection_validation"]
    assert dv["available"] and dv["validations_by_detection_status"] == {"detected": 1}
    assert dv["open_gaps"] == [{"status": "open", "severity": "high", "count": 1}]

    kinds = {o["kind"] for o in rep["outstanding_risks"]}
    assert "detection_gap" in kinds

    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    from siorf.campaigns.reporting import render_pdf
    pdf = render_pdf(rep)
    text = pdf.decode("latin-1")
    assert pdf[:5] == b"%PDF-"
    for needle in ("Operations and detection", "C2 operations administration", "Validation module runs", "Agent fleet task execution", "Purple-team detection validation"):
        assert needle in text, needle


# ---------------------------------------------------------------- report history (persisted reports: DB + API service methods)
async def test_report_history_is_persisted_listable_and_refetchable(svc, clock):
    cid = (await make_active(svc, clock))["campaign_id"]
    r1 = await svc.executive_report("w1", cid, LEAD)
    r2 = await svc.executive_report("w1", cid, LEAD)

    hist = await svc.list_reports("w1", cid, LEAD)
    assert hist["total"] == 2 and len(hist["items"]) == 2
    ids = {h["report_id"] for h in hist["items"]}
    assert len(ids) == 2                                            # two distinct stored generations
    # each generation on an active campaign also appends a "report.generated" event, so r1 and r2 legitimately
    # differ (their own event count differs) - the campaign must be completed for repeat reports to be byte-identical
    # (covered by test_identity_agents_report.test_executive_report_uses_only_real_linked_data). Here we only check
    # that history stores exactly what each call actually produced.
    digests = {h["digest_sha256"] for h in hist["items"]}
    assert digests == {r1["digest_sha256"], r2["digest_sha256"]}
    for h in hist["items"]:
        assert h["generated_by"] == "lead"

    newest_id = hist["items"][0]["report_id"]                        # DESC by generated_at
    fetched = await svc.get_stored_report("w1", cid, LEAD, newest_id)
    assert fetched["digest_sha256"] == r2["digest_sha256"]
    assert fetched["operations_and_detection"]["c2_operations"]["available"] is False   # stored exactly as produced, not recomputed

    from siorf.intelligence.errors import IntelligenceError
    with pytest.raises(IntelligenceError) as e:
        await svc.get_stored_report("w1", cid, LEAD, "no-such-report")
    assert e.value.status_code == 404

    from tests.campaigns.conftest import OUT
    with pytest.raises(IntelligenceError) as e2:
        await svc.list_reports("w1", cid, OUT)                       # not a campaign member
    assert e2.value.status_code == 403

    # cross-workspace isolation: w2 cannot see or fetch w1's stored reports
    with pytest.raises(IntelligenceError):
        await svc.get_stored_report("w2", cid, LEAD, newest_id)
