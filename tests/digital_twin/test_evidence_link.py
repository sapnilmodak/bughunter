import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset, seed
from tests.reasoning.fixtures import ROLE_ADMIN


@pytest.mark.asyncio
async def test_link_to_real_snapshot_succeeds(plat, actor, db):
    await put_asset(db, "w1", "w1-a1", "server", "a1", "a1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Snap scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="baseline")

    link = await plat.knowledge.evidence.link(
        "w1", actor, t["twin_id"], "snapshot", snap["dt_snapshot_id"], "evidence_intel:checkpoint-1", False, label="baseline capture")
    assert link["artifact_kind"] == "snapshot"
    assert link["is_analytical_output"] is False
    assert link["evidence_ref"] == "evidence_intel:checkpoint-1"
    assert link["label"] == "baseline capture"

    listed = await plat.knowledge.evidence.list_links("w1", t["twin_id"])
    assert len(listed) == 1
    assert listed[0]["link_id"] == link["link_id"]


@pytest.mark.asyncio
async def test_link_to_fabricated_artifact_id_rejected(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Fake scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError) as e:
        await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "snapshot", "does-not-exist", "evidence_intel:x", False)
    assert e.value.status_code == 422
    assert "fabricated id" in str(e.value)


@pytest.mark.asyncio
async def test_link_requires_real_twin(plat, actor):
    with pytest.raises(IntelligenceError) as e:
        await plat.knowledge.evidence.link("w1", actor, "does-not-exist", "snapshot", "x", "evidence_intel:x", False)
    assert e.value.status_code == 404


@pytest.mark.asyncio
async def test_is_analytical_output_mismatch_is_rejected(plat, actor, db):
    await put_asset(db, "w1", "w1-b1", "server", "b1", "b1")
    t = await plat.registry.create_twin("w1", actor, "Mismatch scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])

    # a snapshot is observation-backed: labeling it as an analytical/modeled output is rejected
    with pytest.raises(IntelligenceError) as e:
        await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "snapshot", snap["dt_snapshot_id"], "ref", True)
    assert e.value.status_code == 422
    assert "is_analytical_output" in str(e.value)

    exp = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-b1", "high", "high", ["ic_findings:fake"])
    with pytest.raises(IntelligenceError):
        await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "exposure", exp["exposure_id"], "ref", True)


@pytest.mark.asyncio
async def test_link_to_exposure_is_not_analytical(plat, actor, db):
    await put_asset(db, "w1", "w1-c1", "server", "c1", "c1")
    t = await plat.registry.create_twin("w1", actor, "Exposure scope", None, "enterprise", {}, [])
    exp = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-c1", "high", "high", ["ic_findings:fake"])

    link = await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "exposure", exp["exposure_id"], "evidence_intel:manifest-2", False)
    assert link["is_analytical_output"] is False


@pytest.mark.asyncio
async def test_link_to_risk_assessment_is_analytical(plat, actor, db):
    await put_asset(db, "w1", "w1-d1", "server", "d1", "d1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Risk scope", None, "enterprise", {"asset_ids": ["w1-d1"]}, [])
    risk = await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "w1-d1")

    link = await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "risk_assessment", risk["risk_id"], "evidence_intel:manifest-3", True)
    assert link["is_analytical_output"] is True
    assert link["artifact_id"] == risk["risk_id"]


@pytest.mark.asyncio
async def test_link_to_blast_radius_assessment_is_analytical(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Blast scope", None, "identity_environment", {}, [])
    out = await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "identity", ROLE_ADMIN)

    link = await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "blast_radius_assessment", out["assessment_id"], "evidence_intel:manifest-4", True)
    assert link["is_analytical_output"] is True


@pytest.mark.asyncio
async def test_link_to_simulation_result_is_analytical(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Sim scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    job = await plat.sim_stage.jobs.create_job(
        "w1", actor, t["twin_id"], "vulnerability_remediation", [{"op": "patch_finding", "finding_id": ids["finding"]}], snap["dt_snapshot_id"])
    ran = await plat.sim_stage.jobs.run_job("w1", actor, job["job_id"])
    assert ran["status"] == "completed"

    link = await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "simulation_result", ran["job_id"], "evidence_intel:manifest-5", True)
    assert link["is_analytical_output"] is True
    assert link["artifact_id"] == ran["job_id"]


@pytest.mark.asyncio
async def test_list_links_filters_by_artifact_kind(plat, actor, db):
    await put_asset(db, "w1", "w1-e1", "server", "e1", "e1")
    t = await plat.registry.create_twin("w1", actor, "Filter scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    exp = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-e1", "high", "high", ["ic_findings:fake"])
    await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "snapshot", snap["dt_snapshot_id"], "ref-a", False)
    await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "exposure", exp["exposure_id"], "ref-b", False)

    only_snapshots = await plat.knowledge.evidence.list_links("w1", t["twin_id"], artifact_kind="snapshot")
    assert len(only_snapshots) == 1 and only_snapshots[0]["artifact_kind"] == "snapshot"

    everything = await plat.knowledge.evidence.list_links("w1", t["twin_id"])
    assert len(everything) == 2


@pytest.mark.asyncio
async def test_missing_evidence_ref_rejected(plat, actor, db):
    await put_asset(db, "w1", "w1-f1", "server", "f1", "f1")
    t = await plat.registry.create_twin("w1", actor, "No ref scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    with pytest.raises(IntelligenceError):
        await plat.knowledge.evidence.link("w1", actor, t["twin_id"], "snapshot", snap["dt_snapshot_id"], "", False)
