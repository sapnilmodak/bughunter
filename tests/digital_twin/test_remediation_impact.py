import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import seed


@pytest.mark.asyncio
async def test_evaluate_produces_real_counts_and_asset_mapping(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Remediation scope", None, "enterprise", {}, [])

    out = await plat.sim_stage.remediation.evaluate(
        "w1", actor, t["twin_id"], "Patch the RCE finding on web1", [{"op": "patch_finding", "finding_id": ids["finding"]}])

    assert out["reduced_exposure_summary"]["eliminated"] >= 1
    assert out["reduced_exposure_summary"]["paths_after"] < out["reduced_exposure_summary"]["paths_before"]
    assert ids["web"] in out["affected_asset_ids"]
    assert ids["finding"] in out["addressed_finding_ids"]
    assert out["confidence"] is None   # honestly not computed, never fabricated
    assert "not computed" in out["methodology"]["confidence"]

    fetched = await plat.sim_stage.remediation.get("w1", out["impact_id"])
    assert fetched["candidate_description"] == "Patch the RCE finding on web1"
    assert fetched["affected_asset_ids"] == out["affected_asset_ids"]
    assert fetched["reduced_exposure_summary"]["eliminated"] == out["reduced_exposure_summary"]["eliminated"]


@pytest.mark.asyncio
async def test_evaluate_requires_description_and_bounded_changes(plat, actor, db):
    await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Validation scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.remediation.evaluate("w1", actor, t["twin_id"], "   ", [{"op": "patch_finding", "finding_id": "x"}])
    assert e.value.status_code == 422
    with pytest.raises(IntelligenceError) as e2:
        await plat.sim_stage.remediation.evaluate("w1", actor, t["twin_id"], "desc", [])
    assert e2.value.status_code == 422


@pytest.mark.asyncio
async def test_compare_candidates_ranks_by_eliminated_paths(plat, actor, db):
    ids = await seed(plat.reasoning, db)
    t = await plat.registry.create_twin("w1", actor, "Rank scope", None, "enterprise", {}, [])

    strong = await plat.sim_stage.remediation.evaluate(
        "w1", actor, t["twin_id"], "Patch the real finding", [{"op": "patch_finding", "finding_id": ids["finding"]}])
    weak = await plat.sim_stage.remediation.evaluate(
        "w1", actor, t["twin_id"], "Remove a relationship that doesn't exist (no-op)",
        [{"op": "remove_relationship", "rel_type": "COMMUNICATES_WITH", "src": "no-such-src", "dst": "no-such-dst"}])

    assert strong["reduced_exposure_summary"]["eliminated"] > weak["reduced_exposure_summary"]["eliminated"]

    cmp = await plat.sim_stage.remediation.compare_candidates("w1", t["twin_id"], [weak["impact_id"], strong["impact_id"]])
    assert cmp["status"] == "ok"
    assert cmp["items"][0]["impact_id"] == strong["impact_id"]
    assert cmp["items"][0]["rank"] == 1
    assert cmp["items"][1]["impact_id"] == weak["impact_id"]
    assert cmp["items"][1]["rank"] == 2


@pytest.mark.asyncio
async def test_compare_candidates_insufficient_data_when_no_valid_ids(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Empty rank scope", None, "enterprise", {}, [])
    cmp = await plat.sim_stage.remediation.compare_candidates("w1", t["twin_id"], ["does-not-exist"])
    assert cmp["status"] == "insufficient_data"
    assert cmp["items"][0]["status"] == "insufficient_data"


@pytest.mark.asyncio
async def test_compare_candidates_requires_at_least_one_id(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "No ids scope", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError) as e:
        await plat.sim_stage.remediation.compare_candidates("w1", t["twin_id"], [])
    assert e.value.status_code == 422
