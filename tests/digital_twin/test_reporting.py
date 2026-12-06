import pytest

from siorf.digital_twin import sim_schema as ssch
from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset, put_finding, seed
from tests.reasoning.fixtures import ROLE_ADMIN


@pytest.mark.asyncio
async def test_build_requires_real_twin(plat, actor):
    with pytest.raises(IntelligenceError) as e:
        await plat.knowledge.reporting.build("w1", actor, "does-not-exist", "enterprise_posture", "Report")
    assert e.value.status_code == 404


@pytest.mark.asyncio
async def test_build_rejects_unknown_kind(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Bad kind scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "not_a_kind", "Report")


@pytest.mark.asyncio
async def test_enterprise_posture_report_pulls_real_quality_exposure_and_business_data(plat, actor, db):
    await put_asset(db, "w1", "w1-a1", "server", "a1", "a1", crit="high")
    await put_finding(db, "w1", "w1-af1", "w1-a1", "Critical RCE", 94, sev="critical")
    t = await plat.registry.create_twin("w1", actor, "Posture scope", None, "enterprise", {"asset_ids": ["w1-a1"]}, [])
    await plat.business.create_service("w1", actor, t["twin_id"], "Payments", criticality="critical")
    await plat.exposure.analyze("w1", actor, t["twin_id"])

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "enterprise_posture", "Enterprise posture")
    assert r["kind"] == "enterprise_posture"
    assert r["integrity_ok"] is True
    data = r["data"]
    assert data["quality"]["methodology_version"] == "dt-quality-v1"
    assert data["exposure_summary"]["total"] >= 1
    assert data["business_services"]["by_criticality"]["critical"] == 1


@pytest.mark.asyncio
async def test_exposure_assessment_report_lists_real_exposures(plat, actor, db):
    await put_asset(db, "w1", "w1-b1", "server", "b1", "b1")
    t = await plat.registry.create_twin("w1", actor, "Exposure report scope", None, "enterprise", {}, [])
    await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-b1", "high", "high", ["ic_findings:fake"])

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "exposure_assessment", "Exposure assessment")
    assert r["data"]["total"] == 1
    assert r["data"]["exposures"][0]["affected_entity_id"] == "w1-b1"


@pytest.mark.asyncio
async def test_critical_asset_protection_report(plat, actor, db):
    await put_asset(db, "w1", "w1-c1", "server", "c1", "c1", crit="critical")
    t = await plat.registry.create_twin("w1", actor, "Crown jewel scope", None, "enterprise", {}, [])
    await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-c1", "analyst_designated", rationale="manual pick")

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "critical_asset_protection", "Crown jewels")
    assert r["data"]["total"] == 1
    assert r["data"]["critical_assets"][0]["target_id"] == "w1-c1"


@pytest.mark.asyncio
async def test_security_control_coverage_report(plat, actor, db):
    await put_asset(db, "w1", "w1-d1", "server", "d1", "d1")
    t = await plat.registry.create_twin("w1", actor, "Coverage scope", None, "enterprise", {"asset_ids": ["w1-d1"]}, [])
    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "security_control_coverage", "Control coverage")
    assert r["data"]["scope_asset_count"] == 1
    assert r["data"]["control_coverage_pct"] is None   # px_controls never bootstrapped in this fresh db


@pytest.mark.asyncio
async def test_remediation_impact_report_ranks_real_candidates(plat, actor, db):
    for stmt in ssch.TABLES:
        await db.execute(stmt)
    await put_asset(db, "w1", "w1-e1", "server", "e1", "e1")
    t = await plat.registry.create_twin("w1", actor, "Remediation scope", None, "enterprise", {}, [])
    await db.execute(
        "INSERT INTO dt_remediation_impacts (impact_id,workspace_id,twin_id,job_id,candidate_description,affected_asset_ids,addressed_finding_ids,reduced_exposure_summary,confidence,created_by,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("imp-rep-1", "w1", t["twin_id"], None, "Patch thing", "[]", "[]", '{"paths_before": 5, "paths_after": 1, "eliminated": 4, "introduced": 0}', 0.8, "alice", 1700000000.0))

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "remediation_impact", "Remediation impact")
    assert r["data"]["ranking"]["status"] == "ok"
    assert r["data"]["candidates"][0]["impact_id"] == "imp-rep-1"


@pytest.mark.asyncio
async def test_blast_radius_report_requires_assessment_id_and_matching_twin(plat, actor, db):
    await seed(plat.reasoning, db)
    t1 = await plat.registry.create_twin("w1", actor, "Blast report scope 1", None, "identity_environment", {}, [])
    t2 = await plat.registry.create_twin("w1", actor, "Blast report scope 2", None, "identity_environment", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.knowledge.reporting.build("w1", actor, t1["twin_id"], "blast_radius", "Blast report")

    out = await plat.sim_stage.blast_radius.assess("w1", actor, t1["twin_id"], "identity", ROLE_ADMIN)
    with pytest.raises(IntelligenceError):
        await plat.knowledge.reporting.build("w1", actor, t2["twin_id"], "blast_radius", "Wrong twin", params={"assessment_id": out["assessment_id"]})

    r = await plat.knowledge.reporting.build("w1", actor, t1["twin_id"], "blast_radius", "Blast report", params={"assessment_id": out["assessment_id"]})
    assert r["data"]["assessment"]["assessment_id"] == out["assessment_id"]


@pytest.mark.asyncio
async def test_historical_comparison_report_wraps_compare_snapshots(plat, actor, db):
    await put_asset(db, "w1", "w1-f1", "server", "f1", "f1")
    t = await plat.registry.create_twin("w1", actor, "History scope", None, "enterprise", {}, [])
    before = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="before")
    await put_asset(db, "w1", "w1-f2", "server", "f2", "f2")
    after = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="after")

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "historical_comparison", "History",
                                              params={"snapshot_a": before["dt_snapshot_id"], "snapshot_b": after["dt_snapshot_id"]})
    assert r["data"]["assets_added"]["total"] == 1


@pytest.mark.asyncio
async def test_predictive_risk_report(plat, actor, db):
    await put_asset(db, "w1", "w1-g1", "server", "g1", "g1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Predictive scope", None, "enterprise", {"asset_ids": ["w1-g1"]}, [])
    await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "w1-g1")

    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "predictive_risk", "Predictive risk")
    assert r["data"]["risk_trend"]["sample_count"] == 1
    assert isinstance(r["data"]["forecasts"], list)


@pytest.mark.asyncio
async def test_get_and_list_reports_scoped_by_twin(plat, actor, db):
    await put_asset(db, "w1", "w1-h1", "server", "h1", "h1")
    t1 = await plat.registry.create_twin("w1", actor, "List scope 1", None, "enterprise", {}, [])
    t2 = await plat.registry.create_twin("w1", actor, "List scope 2", None, "enterprise", {}, [])
    r1 = await plat.knowledge.reporting.build("w1", actor, t1["twin_id"], "exposure_assessment", "R1")
    await plat.knowledge.reporting.build("w1", actor, t2["twin_id"], "exposure_assessment", "R2")

    fetched = await plat.knowledge.reporting.get("w1", r1["report_id"])
    assert fetched["report_id"] == r1["report_id"]

    listed_t1 = await plat.knowledge.reporting.list("w1", twin_id=t1["twin_id"])
    assert listed_t1["total"] == 1
    listed_all = await plat.knowledge.reporting.list("w1")
    assert listed_all["total"] == 2


@pytest.mark.asyncio
async def test_export_json_csv_and_pdf_reuse_purpleops_renderers(plat, actor, db):
    await put_asset(db, "w1", "w1-i1", "server", "i1", "i1")
    t = await plat.registry.create_twin("w1", actor, "Export scope", None, "enterprise", {}, [])
    await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-i1", "high", "high", ["ic_findings:fake"])
    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "exposure_assessment", "Export test")

    data, media = await plat.knowledge.reporting.export("w1", r["report_id"], "json")
    assert media == "application/json" and b"Export test" in data

    data, media = await plat.knowledge.reporting.export("w1", r["report_id"], "csv")
    assert media == "text/csv" and len(data) > 0

    data, media = await plat.knowledge.reporting.export("w1", r["report_id"], "pdf")
    assert media == "application/pdf" and data[:4] == b"%PDF"


@pytest.mark.asyncio
async def test_export_rejects_bad_format(plat, actor, db):
    await put_asset(db, "w1", "w1-j1", "server", "j1", "j1")
    t = await plat.registry.create_twin("w1", actor, "Bad fmt scope", None, "enterprise", {}, [])
    r = await plat.knowledge.reporting.build("w1", actor, t["twin_id"], "exposure_assessment", "Bad fmt")
    with pytest.raises(IntelligenceError):
        await plat.knowledge.reporting.export("w1", r["report_id"], "xml")
