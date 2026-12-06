import pytest

from tests.reasoning.conftest import seed
from tests.reasoning.fixtures import ROLE_ADMIN


@pytest.mark.asyncio
async def test_identity_blast_radius_uses_identity_graph_engine(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Identity blast scope", None, "identity_environment", {}, [])

    out = await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "identity", ROLE_ADMIN)
    assert out["underlying_engine"] == "identity_graph"
    assert out["entity_kind"] == "identity"
    assert out["result"]["start"] == ROLE_ADMIN

    fetched = await plat.sim_stage.blast_radius.get("w1", out["assessment_id"])
    assert fetched["entity_kind"] == "identity"
    assert fetched["underlying_engine"] == "identity_graph"
    assert fetched["result"]["start"] == ROLE_ADMIN


@pytest.mark.asyncio
async def test_identity_blast_radius_unknown_identity_404(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Identity blast scope 2", None, "identity_environment", {}, [])
    from siorf.intelligence.errors import IntelligenceError
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "identity", "no-such-identity")
    assert e.value.status_code == 404


@pytest.mark.asyncio
async def test_asset_blast_radius_falls_back_to_identity_graph_without_malware_correlation(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Asset blast scope", None, "enterprise", {}, [])

    out = await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "asset", ids["web"])
    assert out["underlying_engine"] == "identity_graph"
    assert out["entity_kind"] == "asset"
    assert "no malware/binary-analysis correlation exists" in out["result"]["note"]


@pytest.mark.asyncio
async def test_business_service_blast_radius_is_insufficient_data_without_dependency_rows(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Biz scope", None, "business_unit", {}, [])
    out = await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "business_service", "svc-does-not-exist")
    assert out["underlying_engine"] is None
    assert out["result"]["status"] == "insufficient_data"


@pytest.mark.asyncio
async def test_network_segment_and_cloud_environment_are_not_modeled(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Net/cloud scope", None, "enterprise", {}, [])
    for kind in ("network_segment", "cloud_environment"):
        out = await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], kind, "x-1")
        assert out["underlying_engine"] is None
        assert out["confidence"] is None
        assert out["result"]["status"] == "not_modeled"


@pytest.mark.asyncio
async def test_invalid_entity_kind_is_rejected(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Bad kind scope", None, "enterprise", {}, [])
    from siorf.intelligence.errors import IntelligenceError
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.blast_radius.assess("w1", actor, t["twin_id"], "bogus", "x-1")
    assert e.value.status_code == 422
