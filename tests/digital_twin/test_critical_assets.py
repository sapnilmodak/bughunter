import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset


@pytest.mark.asyncio
async def test_analyst_designated_requires_rationale_and_is_distinguishable(plat, actor, db):
    await put_asset(db, "w1", "w1-a1", "server", "a1", "a1", crit="low")
    t = await plat.registry.create_twin("w1", actor, "Analyst scope", None, "enterprise", {}, [])

    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-a1", "analyst_designated")

    d = await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-a1", "analyst_designated",
                                              rationale="SOC lead flagged this as a crown jewel manually")
    assert d["designation_source"] == "analyst_designated"
    assert d["rationale"].startswith("SOC lead flagged")
    assert d["signal_basis"] is None   # never computed/merged with an auto-suggested signal

    listed = await plat.critical_assets.list_critical_assets("w1", t["twin_id"])
    assert len(listed) == 1
    assert listed[0]["designation_source"] == "analyst_designated"


@pytest.mark.asyncio
async def test_business_service_criticality_designation_verifies_real_row(plat, actor, db):
    await put_asset(db, "w1", "w1-b1", "server", "b1", "b1")
    t = await plat.registry.create_twin("w1", actor, "BSC scope", None, "enterprise", {}, [])
    low_svc = await plat.business.create_service("w1", actor, t["twin_id"], "Low svc", criticality="low")
    high_svc = await plat.business.create_service("w1", actor, t["twin_id"], "High svc", criticality="critical")

    # the caller's say-so is not enough: a service whose own criticality is NOT high/critical is rejected
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-b1", "business_service_criticality", signal_id=low_svc["service_id"])

    # missing signal_id entirely is rejected
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-b1", "business_service_criticality")

    d = await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-b1", "business_service_criticality", signal_id=high_svc["service_id"])
    assert d["designation_source"] == "business_service_criticality"
    assert d["signal_basis"]["service_criticality"] == "critical"
    assert d["designation_source"] != "analyst_designated"


@pytest.mark.asyncio
async def test_dependency_importance_requires_primary_classification_and_matching_target(plat, actor, db):
    await put_asset(db, "w1", "w1-c1", "server", "c1", "c1")
    t = await plat.registry.create_twin("w1", actor, "Dep scope", None, "enterprise", {}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Svc")
    supporting_dep = await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-c1", "supporting")
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-c1", "dependency_importance", signal_id=supporting_dep["dependency_id"])

    primary_dep = await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-c1", "primary")
    d = await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-c1", "dependency_importance", signal_id=primary_dep["dependency_id"])
    assert d["designation_source"] == "dependency_importance"
    assert d["signal_basis"]["dependency_classification"] == "primary"


@pytest.mark.asyncio
async def test_data_sensitivity_designation_requires_recorded_sensitivity(plat, actor, db):
    await put_asset(db, "w1", "w1-d1", "server", "d1", "d1")
    t = await plat.registry.create_twin("w1", actor, "Sensitivity scope", None, "enterprise", {}, [])
    bare_svc = await plat.business.create_service("w1", actor, t["twin_id"], "Bare svc")
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-d1", "data_sensitivity", signal_id=bare_svc["service_id"])

    sensitive_svc = await plat.business.create_service("w1", actor, t["twin_id"], "Sensitive svc", data_sensitivity="PII")
    d = await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-d1", "data_sensitivity", signal_id=sensitive_svc["service_id"])
    assert d["signal_basis"]["data_sensitivity"] == "PII"


@pytest.mark.asyncio
async def test_identity_privilege_designation_requires_real_excessive_privilege_exposure(plat, actor, db):
    await put_asset(db, "w1", "w1-e1", "identity", "e1", "e1")
    t = await plat.registry.create_twin("w1", actor, "Identity scope", None, "enterprise", {}, [])

    other_exposure = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "vulnerable_asset", "asset", "w1-e1",
                                                          "high", "high", ["ic_findings:fake1"])
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-e1", "identity_privilege", signal_id=other_exposure["exposure_id"])

    priv_exposure = await plat.exposure.create_exposure("w1", actor, t["twin_id"], "excessive_privilege", "identity", "w1-e1",
                                                         "critical", "high", ["identity_privilege_finding:fake"])
    d = await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-e1", "identity_privilege", signal_id=priv_exposure["exposure_id"])
    assert d["signal_basis"]["exposure_id"] == priv_exposure["exposure_id"]


@pytest.mark.asyncio
async def test_list_critical_assets_includes_real_business_context_and_control_coverage(plat, actor, db):
    await put_asset(db, "w1", "w1-f1", "server", "f1", "f1", crit="critical")
    t = await plat.registry.create_twin("w1", actor, "Context scope", None, "enterprise", {}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Dependent svc", criticality="high")
    await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-f1", "primary")
    await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "w1-f1", "analyst_designated", rationale="manual pick")

    listed = await plat.critical_assets.list_critical_assets("w1", t["twin_id"])
    assert len(listed) == 1
    ctx = listed[0]["business_context"]
    assert ctx["kind"] == "asset"
    assert ctx["depended_on_by"][0]["service_name"] == "Dependent svc"
    assert listed[0]["control_coverage"]["pct"] is None   # px_controls has never been bootstrapped in this fresh db
    assert "not available" in listed[0]["control_coverage"]["note"]
    assert listed[0]["exposure_summary"]["total"] == 0


@pytest.mark.asyncio
async def test_target_kind_and_source_validated(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Validation scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "not_a_kind", "x", "analyst_designated", rationale="x")
    with pytest.raises(IntelligenceError):
        await plat.critical_assets.designate("w1", actor, t["twin_id"], "asset", "does-not-exist", "analyst_designated", rationale="x")
