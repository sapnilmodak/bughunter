import asyncio
import hashlib
import json

import pytest

from siorf.intelligence.errors import IntelligenceError
from siorf.reasoning import rules as R
from siorf.utils.audit_chain import verify_chain
from tests.reasoning.conftest import seed
from tests.reasoning.fixtures import ROLE_ADMIN

ENTRY = {"type": "external"}
pytestmark = pytest.mark.asyncio


def admin(paths_resp):
    return [p for p in paths_resp["items"] if "aws.admin" in p["goal"] or "administrative" in p["goal"].lower() or "holds aws.admin" in p["goal"]]


async def test_analyze_persists_and_is_reproducible(svc, db):
    await seed(svc, db)
    r = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    assert r["paths"] >= 1 and not r["truncated"]
    paths = await svc.list_paths("w1", r["analysis_id"])
    assert any(ROLE_ADMIN.rsplit("/", 1)[-1] in p["goal"] for p in paths["items"])
    top = await svc.get_path("w1", r["analysis_id"], paths["items"][0]["path_id"])
    assert top["steps"] and top["assessment"]["method"]
    rep = await svc.reproduce("w1", r["analysis_id"], "alice")
    assert rep["identical"], rep
    a = await svc.get_analysis("w1", r["analysis_id"])
    assert a["ruleset_digest"] and a["engine_version"]


async def test_path_evidence_uses_recorded_timeline_and_workspace(svc, db):
    await seed(svc, db)
    analysis = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    aid = analysis["analysis_id"]
    paths = await svc.list_paths("w1", aid)
    pid = paths["items"][0]["path_id"]
    await svc.review_path("w1", aid, pid, "confirmed", None, "alice")
    await svc.review_path("w1", aid, pid, "needs_evidence", "Collect policy logs", "bob")

    evidence = await svc.path_evidence("w1", aid, pid)
    assert evidence["graph_id"] == analysis["graph_id"]
    assert evidence["path"]["steps"][0]["evidence_verification"]
    reviews = [event for event in evidence["timeline"] if event["event"] == "review"]
    assert [event["actor"] for event in reviews] == ["alice", "bob"]
    assert reviews[-1]["detail"]["comment"] == "Collect policy logs"
    assert await svc.path_evidence("w1", aid, pid) == evidence
    with pytest.raises(IntelligenceError) as error:
        await svc.path_evidence("w2", aid, pid)
    assert error.value.status_code == 404


async def test_path_report_preserves_assessment_and_evidence(svc, db):
    await seed(svc, db)
    analysis = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    aid = analysis["analysis_id"]
    pid = (await svc.list_paths("w1", aid))["items"][0]["path_id"]
    evidence = await svc.path_evidence("w1", aid, pid)
    report = await svc.path_report("w1", aid, pid)

    assert report["executive_summary"]["potential_impact"] == evidence["path"]["impact"]
    assert report["executive_summary"]["assessment_status"] == evidence["path"]["path_status"]
    assert report["technical_findings"]["steps"] == evidence["path"]["steps"]
    assert report["technical_findings"]["timeline"] == evidence["timeline"]
    assert report["evidence_path"].endswith(f"/{pid}/evidence?workspace_id=w1")
    with pytest.raises(IntelligenceError) as error:
        await svc.path_report("w2", aid, pid)
    assert error.value.status_code == 404


async def test_path_exports_record_exact_bytes_in_audit_chain(svc, db):
    await seed(svc, db)
    analysis = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    aid = analysis["analysis_id"]
    pid = (await svc.list_paths("w1", aid))["items"][0]["path_id"]

    exports = await asyncio.gather(
        svc.export_path("w1", aid, pid, "alice", "evidence"),
        svc.export_path("w1", aid, pid, "bob", "report"),
    )
    with pytest.raises(IntelligenceError) as error:
        await svc.export_path("w2", aid, pid, "eve", "evidence")
    assert error.value.status_code == 404

    entries = await db.get_all_audits_for_verification()
    assert len(entries) == 2
    assert verify_chain(entries).valid
    by_actor = {entry["actor"]: entry for entry in entries}
    for actor, kind, (content, digest) in zip(("alice", "bob"), ("evidence", "report"), exports):
        assert digest == hashlib.sha256(content).digest()
        assert by_actor[actor]["action"] == "reasoning.path.export"
        assert by_actor[actor]["detail"] == {
            "workspace_id": "w1", "analysis_id": aid, "path_id": pid, "kind": kind,
            "sha256": digest.hex(), "size_bytes": len(content),
        }

    await db.execute("UPDATE audits SET detail=? WHERE id=?", ("{}", entries[0]["id"]))
    assert not verify_chain(await db.get_all_audits_for_verification()).valid


async def test_path_export_fails_if_audit_write_fails(svc, db, monkeypatch):
    await seed(svc, db)
    analysis = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    aid = analysis["analysis_id"]
    pid = (await svc.list_paths("w1", aid))["items"][0]["path_id"]

    async def unavailable(*args):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(db, "add_audit", unavailable)
    with pytest.raises(RuntimeError, match="audit write failed"):
        await svc.export_path("w1", aid, pid, "alice", "evidence")


async def test_graph_snapshot_reused_when_unchanged(svc, db):
    await seed(svc, db)
    a = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    b = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    assert a["graph_id"] == b["graph_id"] and a["analysis_id"] != b["analysis_id"]


async def test_tenant_isolation(svc, db):
    await seed(svc, db, "w1")
    r = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    for call in (svc.get_analysis("w2", r["analysis_id"]), svc.list_paths("w2", r["analysis_id"]), svc.reproduce("w2", r["analysis_id"], "bob"),
                 svc.remediation_plan("w2", r["analysis_id"], "bob"), svc.simulate_whatif("w2", r["analysis_id"], [{"op": "patch_finding", "finding_id": "x"}], "bob")):
        with pytest.raises(IntelligenceError) as e:
            await call
        assert e.value.status_code == 404
    assert (await svc.list_analyses("w2")) == []
    with pytest.raises(IntelligenceError):                      # w2 has no data at all
        await svc.analyze_attack_paths("w2", ENTRY, None, None, "bob")
    with pytest.raises(IntelligenceError) as e:                 # an entry id from another tenant does not exist in w2's graph
        await seed(svc, db, "w2")
        await svc.analyze_attack_paths("w2", {"type": "asset", "id": "w1-web"}, None, None, "bob")
    assert e.value.status_code == 404


async def test_validation(svc, db):
    await seed(svc, db)
    for entry, goals, limits in (({"type": "bogus"}, None, None), ({"type": "asset"}, None, None), (ENTRY, [{"type": "x"}], None), (ENTRY, None, {"max_depth": -1}), (ENTRY, None, {"evil": 1})):
        with pytest.raises(IntelligenceError) as e:
            await svc.analyze_attack_paths("w1", entry, goals, limits, "alice")
        assert e.value.status_code == 422


async def test_plan_is_verified_by_simulation(svc, db):
    ids = await seed(svc, db)
    r = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    plan = await svc.remediation_plan("w1", r["analysis_id"], "alice")
    assert plan["actions"] and plan["simulation"]
    assert plan["simulation"]["paths_after"] < plan["simulation"]["paths_before"]
    assert all(a["verified_effective"] for a in plan["actions"])
    sim = await svc.simulate_whatif("w1", r["analysis_id"], [{"op": "patch_finding", "finding_id": ids["finding"]}], "alice")
    assert sim["eliminated"]
    live = await db.fetchone("SELECT lifecycle_status FROM ic_findings WHERE finding_id=?", (ids["finding"],))
    assert live["lifecycle_status"] == "open"                    # simulation never touches live data
    with pytest.raises(IntelligenceError):
        await svc.simulate_whatif("w1", r["analysis_id"], [{"op": "drop_database"}], "alice")


async def test_reverify_records_history_when_data_changes(svc, db):
    ids = await seed(svc, db)
    r = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    await db.execute("UPDATE ic_findings SET lifecycle_status='false_positive' WHERE finding_id=?", (ids["finding"],))
    out = await svc.reverify("w1", r["analysis_id"], "alice")
    assert out["stale"] >= 1
    assert out["changes"][0]["changed"][0]["to"] == "CONTRADICTED"
    pid = out["changes"][0]["path_key"]
    h = (await svc.get_path("w1", r["analysis_id"], pid))["history"]
    assert h and h[-1]["event"] == "reverified_changed"


async def test_path_review_requires_comment_to_dismiss(svc, db):
    await seed(svc, db)
    r = await svc.analyze_attack_paths("w1", ENTRY, None, None, "alice")
    pid = (await svc.list_paths("w1", r["analysis_id"]))["items"][0]["path_id"]
    with pytest.raises(IntelligenceError):
        await svc.review_path("w1", r["analysis_id"], pid, "dismissed", "", "alice")
    await svc.review_path("w1", r["analysis_id"], pid, "dismissed", "compensating control verified", "alice")
    assert (await svc.get_path("w1", r["analysis_id"], pid))["review_status"] == "dismissed"


def rule_def(rid="r-custom-1", **over):
    d = {"rule_id": rid, "version": 1, "name": "custom", "technique_ids": ["T1190"], "cwe_classes": ["sqli"], "from_state": "reach", "to_state": "exec",
         "applies": {"min_severity": "high", "finding_categories": ["web_vulnerability"]}, "prerequisites": ["finding_active"], "sources": [{"name": "analyst", "ref": "note"}]}
    d.update(over)
    return d


async def test_rule_governance(svc, db):
    p = await svc.propose_rule("w1", rule_def(), "ai", "ai:assistant")
    assert p["status"] == "draft" and len(await svc.active_rules("w1")) == len(R.baseline_rules())      # a draft is never used
    with pytest.raises(IntelligenceError) as e:
        await svc.review_rule("w1", "r-custom-1", 1, "approve", "ok", "ai:assistant")                    # no self-approval
    assert e.value.status_code == 403
    with pytest.raises(IntelligenceError):
        await svc.review_rule("w1", "r-custom-1", 1, "approve", "", "alice")                             # comment mandatory
    await svc.review_rule("w1", "r-custom-1", 1, "approve", "reviewed against CWE-89 guidance", "alice")
    assert len(await svc.active_rules("w1")) == len(R.baseline_rules()) + 1
    assert len(await svc.active_rules("w2")) == len(R.baseline_rules())                                    # tenant scoped
    with pytest.raises(IntelligenceError):
        await svc.propose_rule("w1", rule_def(to_state="root_shell"), "human", "alice")                    # unknown state rejected
    with pytest.raises(IntelligenceError):
        await svc.propose_rule("w1", rule_def(rid="r-vuln-rce-exec"), "human", "alice")                    # cannot shadow baseline
    with pytest.raises(IntelligenceError):
        await svc.propose_rule("w1", rule_def(rid="r-x", extra_code="__import__('os')"), "human", "alice")  # unknown field rejected


async def test_background_task(svc, db):
    await seed(svc, db)
    t = await svc.submit_task("w1", "reason_analyze", {"entry": ENTRY}, "alice")
    await svc.wait_idle(60)
    t = await svc.get_task("w1", t["task_id"])
    assert t["status"] == "completed", t
    assert t["result"]["paths"] >= 1
    with pytest.raises(IntelligenceError):
        await svc.submit_task("w1", "nope", {}, "alice")
