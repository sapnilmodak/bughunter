"""Attack-path evidence: derived element states, no false 'proven', traceable impact, tenant/campaign visibility."""
import json
import time
import uuid

import pytest
import pytest_asyncio

from siorf.evidence_intel.graph import derive_state, phase3_state
from siorf.validation.service import ValidationService
from tests.campaigns.conftest import LEAD, make_active
from tests.evidence_intel.conftest import ADMIN, OBS, OUT, drop_triggers
from tests.reasoning.conftest import put_asset, put_finding

pytestmark = pytest.mark.asyncio


def step(i, label, kind="vuln", ev="VERIFIED", sc="OBSERVED", pre=None, frm=("reach", "a1"), to=("reach", "a2"), refs=None):
    return {"index": i, "kind": kind, "rule_id": "r", "label": label, "techniques": [], "from": {"state": list(frm), "name": frm[1]}, "to": {"state": list(to), "name": to[1]}, "state_class": sc,
            "preconditions": pre or [], "evidence": [], "evidence_verification": {"state": ev, "details": []}, "assumptions": [], "mitigations": [], "refs": refs or {}}


async def put_path(db, ws, analysis, pid, steps, goal_asset=None):
    t = time.time()
    await db.execute("INSERT INTO rs_graphs (graph_id,workspace_id,digest,data,created_by,created_at) VALUES (?,?,?,?,?,?)", (f"g-{analysis}", ws, f"d-{analysis}", "{}", "t", t))
    await db.execute("INSERT INTO rs_analyses (analysis_id,workspace_id,graph_id,entry,ruleset_digest,engine_version,status,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)", (analysis, ws, f"g-{analysis}", "e", "r", "1", "done", "t", t))
    data = {"steps": steps, "entry": {"kind": "external_discovery", "label": "internet", "applicability": "observed"}, "goal": {"label": "compromise app", **({"asset_id": goal_asset} if goal_asset else {})}}
    await db.execute("INSERT INTO rs_paths (workspace_id,analysis_id,path_id,status,level,score,goal_kind,hops,data,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)", (ws, analysis, pid, "plausible", "medium", 50, "x", len(steps), json.dumps(data), t))


async def put_result(db, ws, cid, status, level, conf, finding=None, asset="h1", artifact=None):
    rid = str(uuid.uuid4())
    t = time.time()
    await db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,finding_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,preconditions,cleanup_status,"
                     "evidence_artifact_id,executed_by,correlation_id,summary) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (rid, ws, cid, asset, finding, "tls-check", "1.0.0", "0" * 64, "lab", t, t, status, level, conf, "{}", "not_required", artifact, "op", "c", "s"))
    return rid


@pytest_asyncio.fixture
async def world(svc, clock, ei):
    vs = ValidationService(svc)
    await vs.ensure_schema()
    camp = await make_active(svc, clock, "w1")
    await put_asset(svc.db, "w1", "a1", "host", "a1.example.com", "a1.example.com", "high")
    await put_asset(svc.db, "w1", "a2", "host", "a2.example.com", "a2.example.com", "critical", attrs="{}")
    await put_finding(svc.db, "w1", "f1", "a1", "old nginx", 1, verification="confirmed")
    w = type("W", (), {})()
    w.cid = camp["campaign_id"]
    return w


def test_state_derivation_rules():
    d = lambda s, l, c: derive_state({"status": s, "verification_level": l, "confidence": c})
    assert d("VALIDATED", "verified_non_destructive", "high") == "VALIDATED"
    assert d("INCONCLUSIVE", "potentially_vulnerable", "low") == "INFERRED"             # a version match is inferred, NEVER validated
    assert d("NOT_REPRODUCED", "not_reproduced", "high") == "DISPROVEN"
    assert d("NOT_REPRODUCED", "not_reproduced", "low") == "INCONCLUSIVE"               # "could not reproduce" with no confidence is not a disproof
    assert d("EXECUTION_FAILED", "inconclusive", "none") == "INCONCLUSIVE" and d("BLOCKED_BY_POLICY", "inconclusive", "none") == "INCONCLUSIVE"
    assert phase3_state({"evidence_verification": {"state": "VERIFIED"}}) == "OBSERVED"
    assert phase3_state({"evidence_verification": {"state": "MISSING"}, "state_class": "HYPOTHETICAL"}) == "HYPOTHETICAL"
    assert phase3_state({"state_class": "INVALIDATED"}) == "DISPROVEN"


async def test_path_evidence_marks_steps_but_never_the_chain(svc, ei, world):
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "exploit nginx", ev="INFERRED", sc="HYPOTHETICAL"), step(1, "pivot", ev="MISSING", sc="HYPOTHETICAL", frm=("reach", "a2"), to=("reach", "a3"))], goal_asset="a2")
    r1 = await put_result(svc.db, "w1", world.cid, "INCONCLUSIVE", "potentially_vulnerable", "low", finding="f1")
    r2 = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high", finding="f1")
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", r1, step_index=0)
    ev = await ei.path_evidence("w1", ADMIN, "p1", "an1")
    assert ev["steps"][0]["state"] == "INFERRED" and ev["steps"][1]["state"] == "HYPOTHETICAL"
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", r2, step_index=0)
    ev = await ei.path_evidence("w1", ADMIN, "p1", "an1")
    assert ev["steps"][0]["state"] == "VALIDATED"
    assert ev["chain_proven"] is False and "does not prove the path" in ev["note"]
    assert any(m["step"] == 1 for m in ev["missing_evidence"]) and ev["summary"]["steps_with_validation"] == 1
    # even when EVERY step is validated the path is still not proven
    r3 = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high")
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", r3, step_index=1)
    ev = await ei.path_evidence("w1", ADMIN, "p1")
    assert [s["state"] for s in ev["steps"]] == ["VALIDATED", "VALIDATED"] and ev["chain_proven"] is False


async def test_disproven_outweighs_and_is_reported(svc, ei, world):
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0")])
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high"), step_index=0)
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", await put_result(svc.db, "w1", world.cid, "NOT_REPRODUCED", "not_reproduced", "high"), step_index=0)
    ev = await ei.path_evidence("w1", ADMIN, "p1")
    assert ev["steps"][0]["state"] == "DISPROVEN" and ev["summary"]["has_disproven_step"] is True


async def test_link_validation_and_idempotency(svc, ei, world):
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0")])
    rid = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high")
    a = await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", rid, step_index=0)
    b = await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", rid, step_index=0)
    assert a["link_id"] == b["link_id"]
    with pytest.raises(Exception) as e1:
        await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", rid, step_index=9)
    assert e1.value.status_code == 422
    with pytest.raises(Exception) as e2:
        await ei.link_result("w1", ADMIN, "an1", "p1", "node", "reach:zzz", rid)
    assert e2.value.status_code == 422
    n = await ei.link_result("w1", ADMIN, "an1", "p1", "node", "reach:a1", rid)
    assert (await ei.element_evidence("w1", ADMIN, "node", "reach:a1"))["state"] == "VALIDATED"
    assert (await ei.element_evidence("w1", ADMIN, "node", "reach:nothing"))["state"] == "HYPOTHETICAL"
    with pytest.raises(Exception):
        await svc.db.execute("UPDATE ei_graph_links SET state='VALIDATED'")
    with pytest.raises(Exception) as e3:
        await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", "no-such-result", step_index=0)
    assert e3.value.status_code == 404


async def test_tenant_and_campaign_isolation(svc, ei, world):
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0")])
    rid = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high")
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", rid, step_index=0)
    with pytest.raises(Exception) as e:
        await ei.path_evidence("w2", ADMIN, "p1", "an1")                                # another tenant cannot see the path
    assert e.value.status_code == 404
    with pytest.raises(Exception):
        await ei.link_result("w2", ADMIN, "an1", "p1", "edge", "", rid, step_index=0)   # nor attach results to it
    ev = await ei.path_evidence("w1", OUT, "p1", "an1")                                  # a non-member of the result's campaign sees the path but not that campaign's evidence
    assert ev["steps"][0]["links"] == [] and ev["steps"][0]["state"] != "VALIDATED"


async def test_sync_from_4c_edge_validations_is_idempotent(svc, ei, world):
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0"), step(1, "s1")])
    rid = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high")
    await svc.db.execute("INSERT INTO vm_edge_validations (link_id,workspace_id,analysis_id,path_id,step_index,result_id,outcome,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)", ("l1", "w1", "an1", "p1", 1, rid, "validated", "t", time.time()))
    assert await ei.sync_from_validation("w1", ADMIN, "an1", "p1") == {"linked": 1, "already_linked": 0}
    assert await ei.sync_from_validation("w1", ADMIN, "an1", "p1") == {"linked": 0, "already_linked": 1}
    assert (await ei.path_evidence("w1", ADMIN, "p1"))["steps"][1]["state"] == "VALIDATED"


async def test_business_impact_shows_formula_inputs_and_unknowns(svc, ei, world):
    await svc.db.execute("UPDATE ic_assets SET classification='pii' WHERE asset_id='a1'")
    i = await ei.asset_impact("w1", "a1")                                              # high + pii -> critical (capped)
    assert i["level"] == "critical" and i["inputs"]["criticality"] == "high" and "raised one level" in i["calculation"][1]
    assert "no monetary value" in i["formula"] and "exposure" in i["missing_inputs"]
    i2 = await ei.asset_impact("w1", "a2")                                             # critical stays critical
    assert i2["level"] == "critical"
    await put_asset(svc.db, "w1", "a9", "host", "a9.example.com", "a9.example.com", None)
    u = await ei.asset_impact("w1", "a9")
    assert u["level"] == "UNKNOWN" and "no recorded criticality" in u["reason"]
    await put_asset(svc.db, "w1", "a8", "host", "a8.example.com", "a8.example.com", "low")
    assert (await ei.asset_impact("w1", "a8"))["level"] == "low"                       # internal classification does not raise it
    rid = await put_result(svc.db, "w1", world.cid, "VALIDATED", "verified_non_destructive", "high", finding="f1", asset="a1")
    await put_path(svc.db, "w1", "an1", "p1", [step(0, "s0")], goal_asset="a1")
    await ei.link_result("w1", ADMIN, "an1", "p1", "edge", "", rid, step_index=0)
    assert (await ei.asset_impact("w1", "a1"))["evidence_strength"]["findings_with_validated_result"] == 1
    assert (await ei.path_evidence("w1", ADMIN, "p1"))["business_impact"]["level"] == "critical"
    with pytest.raises(Exception) as e:
        await ei.asset_impact("w2", "a1")
    assert e.value.status_code == 404
