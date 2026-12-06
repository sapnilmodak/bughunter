import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import seed


@pytest.mark.asyncio
async def test_simulation_job_lifecycle_and_baseline_isolation(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Sim scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="baseline")

    before_row = await db.fetchone("SELECT data FROM rs_graphs WHERE workspace_id=? AND graph_id=?", ("w1", snap["rs_graph_id"]))
    assert before_row is not None

    job = await plat.sim_stage.jobs.create_job(
        "w1", actor, t["twin_id"], "vulnerability_remediation", [{"op": "patch_finding", "finding_id": ids["finding"]}], snap["dt_snapshot_id"])
    assert job["status"] == "draft"
    assert job["baseline_rs_graph_id"] == snap["rs_graph_id"]

    ran = await plat.sim_stage.jobs.run_job("w1", actor, job["job_id"])
    assert ran["status"] == "completed"
    assert ran["result_rs_analysis_id"]
    assert ran["finished_at"] is not None

    results = await plat.sim_stage.jobs.results("w1", job["job_id"])
    assert results["available"] is True
    assert results["result"]["paths_after"] < results["result"]["paths_before"]
    assert results["result"]["eliminated"]

    comparison = await plat.sim_stage.jobs.compare("w1", job["job_id"])
    assert comparison["disclaimer"] == "All results are hypothetical until actual remediation and retest."
    assert comparison["before_after"]["result"]["paths_after"] < comparison["before_after"]["result"]["paths_before"]

    # the live finding is untouched (simulation ran on a clone of the stored snapshot)
    live = await db.fetchone("SELECT lifecycle_status FROM ic_findings WHERE finding_id=?", (ids["finding"],))
    assert live["lifecycle_status"] == "open"

    # the baseline dt_snapshot's own rs_graphs row is provably byte-identical after the simulation ran
    after_row = await db.fetchone("SELECT data FROM rs_graphs WHERE workspace_id=? AND graph_id=?", ("w1", snap["rs_graph_id"]))
    assert after_row["data"] == before_row["data"]


@pytest.mark.asyncio
async def test_unsupported_scenario_type_is_rejected_at_create(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Blocked scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.jobs.create_job(
            "w1", actor, t["twin_id"], "mfa_enforcement", [{"op": "remove_trust", "role": "x", "principal": "y"}], snap["dt_snapshot_id"])
    assert e.value.status_code == 422


@pytest.mark.asyncio
async def test_op_not_whitelisted_for_scenario_type_is_rejected(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Whitelist scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    with pytest.raises(IntelligenceError) as e:
        # remove_relationship is not in vulnerability_remediation's op whitelist (only patch_finding is)
        await plat.sim_stage.jobs.create_job(
            "w1", actor, t["twin_id"], "vulnerability_remediation", [{"op": "remove_relationship", "rel_type": "DEPLOYED_ON", "src": "a", "dst": "b"}], snap["dt_snapshot_id"])
    assert e.value.status_code == 422


@pytest.mark.asyncio
async def test_cancel_draft_job_prevents_run(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Cancel scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])

    job = await plat.sim_stage.jobs.create_job(
        "w1", actor, t["twin_id"], "network_segmentation_improvement",
        [{"op": "remove_relationship", "rel_type": "DEPLOYED_ON", "src": "w1-url", "dst": ids["web"]}], snap["dt_snapshot_id"])
    assert job["status"] == "draft"

    cancelled = await plat.sim_stage.jobs.cancel_job("w1", actor, job["job_id"])
    assert cancelled["status"] == "cancelled"
    assert cancelled["finished_at"] is not None

    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.jobs.run_job("w1", actor, job["job_id"])
    assert e.value.status_code == 409

    # the job does not silently continue: it stays cancelled, not completed
    still = await plat.sim_stage.jobs.get_job("w1", job["job_id"])
    assert still["status"] == "cancelled"


@pytest.mark.asyncio
async def test_cancel_completed_job_is_rejected(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Cancel completed scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"])
    job = await plat.sim_stage.jobs.create_job(
        "w1", actor, t["twin_id"], "vulnerability_remediation", [{"op": "patch_finding", "finding_id": ids["finding"]}], snap["dt_snapshot_id"])
    await plat.sim_stage.jobs.run_job("w1", actor, job["job_id"])
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.jobs.cancel_job("w1", actor, job["job_id"])
    assert e.value.status_code == 409


@pytest.mark.asyncio
async def test_baseline_snapshot_must_belong_to_the_twin(plat, actor, db):
    await seed(plat.reasoning, db)
    t1 = await plat.registry.create_twin("w1", actor, "Twin one", None, "enterprise", {}, [])
    t2 = await plat.registry.create_twin("w1", actor, "Twin two", None, "enterprise", {}, [])
    snap1 = await plat.snapshots.create_snapshot("w1", actor, t1["twin_id"])
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.jobs.create_job(
            "w1", actor, t2["twin_id"], "vulnerability_remediation", [{"op": "patch_finding", "finding_id": "whatever"}], snap1["dt_snapshot_id"])
    assert e.value.status_code == 422


def test_list_scenario_types_marks_supported_and_unsupported(plat):
    items = plat.sim_stage.jobs.list_scenario_types()
    by_type = {i["scenario_type"]: i for i in items}
    assert len(by_type) == 12
    assert by_type["vulnerability_remediation"]["supported"] is True
    assert by_type["network_segmentation_improvement"]["supported"] is True
    assert by_type["permission_reduction"]["supported"] is True
    assert by_type["identity_policy_improvement"]["supported"] is True
    assert by_type["public_exposure_removal"]["supported"] is True
    assert by_type["firewall_policy_improvement"]["supported"] is True
    assert by_type["mfa_enforcement"]["supported"] is False
    assert by_type["security_control_deployment"]["supported"] is False
    assert by_type["detection_rule_improvement"]["supported"] is False
    assert by_type["cloud_configuration_remediation"]["supported"] is False
    assert by_type["container_security_improvement"]["supported"] is False
    assert by_type["business_dependency_isolation"]["supported"] is False
    for item in items:
        assert item["reason"]
