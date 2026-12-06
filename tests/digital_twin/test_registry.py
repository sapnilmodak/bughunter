import pytest

from siorf.intelligence.errors import IntelligenceError


@pytest.mark.asyncio
async def test_create_get_list_twin(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Prod EU", "production europe scope", "business_unit",
                                        {"criticality": ["critical", "high"]}, ["ic_assets"])
    assert t["name"] == "Prod EU"
    assert t["twin_type"] == "business_unit"
    assert t["asset_scope"] == {"criticality": ["critical", "high"]}
    assert t["archived"] is False

    fetched = await plat.registry.get_twin("w1", t["twin_id"])
    assert fetched["twin_id"] == t["twin_id"]

    listed = await plat.registry.list_twins("w1")
    assert listed["total"] == 1
    assert listed["items"][0]["twin_id"] == t["twin_id"]

    # workspace isolation: w2 sees nothing
    other = await plat.registry.list_twins("w2")
    assert other["total"] == 0


@pytest.mark.asyncio
async def test_invalid_twin_type_rejected(plat, actor):
    with pytest.raises(IntelligenceError):
        await plat.registry.create_twin("w1", actor, "bad", None, "not_a_real_type", {}, [])


@pytest.mark.asyncio
async def test_invalid_asset_scope_rejected(plat, actor):
    with pytest.raises(IntelligenceError):
        await plat.registry.create_twin("w1", actor, "bad-scope", None, "enterprise", {"unknown_key": ["x"]}, [])
    with pytest.raises(IntelligenceError):
        await plat.registry.create_twin("w1", actor, "bad-scope-2", None, "enterprise", {"criticality": ["not_a_level"]}, [])


@pytest.mark.asyncio
async def test_duplicate_name_rejected(plat, actor):
    await plat.registry.create_twin("w1", actor, "Dup", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.registry.create_twin("w1", actor, "Dup", None, "enterprise", {}, [])


@pytest.mark.asyncio
async def test_update_and_archive_twin(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "Archivable", None, "enterprise", {}, [])
    updated = await plat.registry.update_twin("w1", actor, t["twin_id"], name="Renamed", asset_scope={"asset_types": ["server"]})
    assert updated["name"] == "Renamed"
    assert updated["asset_scope"] == {"asset_types": ["server"]}
    assert updated["model_version"] == 2

    archived = await plat.registry.archive_twin("w1", actor, t["twin_id"])
    assert archived["archived"] is True
    listed = await plat.registry.list_twins("w1")
    assert all(i["twin_id"] != t["twin_id"] for i in listed["items"])
    listed_all = await plat.registry.list_twins("w1", include_archived=True)
    assert any(i["twin_id"] == t["twin_id"] for i in listed_all["items"])


@pytest.mark.asyncio
async def test_get_missing_twin_404s(plat):
    with pytest.raises(IntelligenceError):
        await plat.registry.get_twin("w1", "does-not-exist")
