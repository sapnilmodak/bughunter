import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset


@pytest.mark.asyncio
async def test_create_service_and_get_with_dependencies(plat, actor, db):
    await put_asset(db, "w1", "w1-a1", "server", "a1", "a1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Biz scope", None, "enterprise", {}, [])

    svc = await plat.business.create_service(
        "w1", actor, t["twin_id"], "Payments API", description="core payments", business_owner="finance-lead",
        technical_owner="platform-team", criticality="critical", data_sensitivity="PCI cardholder data",
        availability_requirement="24/7", rto_minutes=30, rpo_minutes=5, regulatory_requirements=["PCI-DSS", "SOX"])
    assert svc["name"] == "Payments API"
    assert svc["criticality"] == "critical"
    assert svc["regulatory_requirements"] == ["PCI-DSS", "SOX"]
    assert svc["dependencies"] == []

    dep = await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-a1", "primary", "manual")
    assert dep["target_id"] == "w1-a1"
    assert dep["dependency_classification"] == "primary"

    fetched = await plat.business.get_service("w1", svc["service_id"])
    assert len(fetched["dependencies"]) == 1
    assert fetched["dependencies"][0]["dependency_id"] == dep["dependency_id"]


@pytest.mark.asyncio
async def test_list_services_scoped_to_twin(plat, actor):
    t1 = await plat.registry.create_twin("w1", actor, "Twin A", None, "enterprise", {}, [])
    t2 = await plat.registry.create_twin("w1", actor, "Twin B", None, "enterprise", {}, [])
    await plat.business.create_service("w1", actor, t1["twin_id"], "Service in A")

    listed_a = await plat.business.list_services("w1", t1["twin_id"])
    listed_b = await plat.business.list_services("w1", t2["twin_id"])
    assert listed_a["total"] == 1
    assert listed_b["total"] == 0


@pytest.mark.asyncio
async def test_invalid_criticality_rejected(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Bad crit", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.business.create_service("w1", actor, t["twin_id"], "X", criticality="catastrophic")


@pytest.mark.asyncio
async def test_dependency_on_nonexistent_asset_rejected(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "No such asset", None, "enterprise", {}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Svc")
    with pytest.raises(IntelligenceError):
        await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "does-not-exist")


@pytest.mark.asyncio
async def test_evidence_backed_dependency_requires_evidence_ref(plat, actor, db):
    await put_asset(db, "w1", "w1-e1", "server", "e1", "e1")
    t = await plat.registry.create_twin("w1", actor, "Evidence scope", None, "enterprise", {}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Svc2")
    with pytest.raises(IntelligenceError):
        await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-e1", source="evidence_backed", evidence_ref=None)
    ok = await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-e1", source="evidence_backed", evidence_ref="ic_evidence:ev123")
    assert ok["evidence_ref"] == "ic_evidence:ev123"
    assert ok["source"] == "evidence_backed"


@pytest.mark.asyncio
async def test_inferred_dependency_marked_separately_from_evidence_backed(plat, actor, db):
    await put_asset(db, "w1", "w1-i1", "server", "i1", "i1")
    t = await plat.registry.create_twin("w1", actor, "Inferred scope", None, "enterprise", {}, [])
    svc = await plat.business.create_service("w1", actor, t["twin_id"], "Svc3")
    inferred = await plat.business.add_dependency("w1", actor, svc["service_id"], "asset", "w1-i1", source="inferred")
    assert inferred["source"] == "inferred"
    deps = await plat.business.list_dependencies("w1", svc["service_id"])
    assert {d["source"] for d in deps} == {"inferred"}


@pytest.mark.asyncio
async def test_create_service_requires_real_twin(plat, actor):
    with pytest.raises(IntelligenceError):
        await plat.business.create_service("w1", actor, "does-not-exist", "Svc")
