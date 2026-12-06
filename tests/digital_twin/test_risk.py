import pytest

from siorf.intelligence.errors import IntelligenceError
from tests.reasoning.conftest import put_asset, put_finding


@pytest.mark.asyncio
async def test_assess_matches_hand_computed_score_factors(plat, actor, db):
    """Hand-computed expectation for TWIN_RISK_POLICY, proven against score_factors() by hand:
    raw = {max_open_finding_severity: 'critical' (norm 1.0, w 0.40), finding_breadth: 2 (norm 0.2, w 0.15),
           asset_criticality: 'high' (norm 0.75, w 0.25), control_coverage_gap: None (missing, w 0.20)}
    den = 0.40+0.15+0.25 = 0.80; num = 0.40*1.0 + 0.15*0.2 + 0.25*0.75 = 0.4+0.03+0.1875 = 0.6175
    score = 100*0.6175/0.80 = 77.1875 -> 77.19; completeness = 0.80/1.00 = 0.8; level 'high' (60<=77.19<80)."""
    await put_asset(db, "w1", "w1-r1", "server", "r1", "r1", crit="high")
    await put_finding(db, "w1", "w1-rf1", "w1-r1", "Critical RCE", 94, sev="critical")
    await put_finding(db, "w1", "w1-rf2", "w1-r1", "Medium issue", 79, sev="medium")

    t = await plat.registry.create_twin("w1", actor, "Risk scope", None, "enterprise", {"asset_ids": ["w1-r1"]}, [])
    res = await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "w1-r1")

    assert res["score"] == 77.19
    assert res["level"] == "high"
    assert res["completeness"] == 0.8
    by_factor = {f["factor"]: f for f in res["factors"]}
    assert by_factor["max_open_finding_severity"]["normalized"] == 1.0
    assert by_factor["finding_breadth"]["normalized"] == 0.2
    assert by_factor["asset_criticality"]["normalized"] == 0.75
    assert by_factor["control_coverage_gap"]["missing"] == 1

    row = await db.fetchone("SELECT * FROM dt_risk_assessments WHERE workspace_id=? AND risk_id=?", ("w1", res["risk_id"]))
    assert row is not None
    assert row["methodology_version"] == "dt-risk-v1"
    assert row["policy_digest"] == res["policy_digest"]


@pytest.mark.asyncio
async def test_assess_rejects_unsupported_entity_kind(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Scope2", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "business_service", "bsvc-1")


@pytest.mark.asyncio
async def test_assess_asset_not_found(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Scope3", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "no-such-asset")


@pytest.mark.asyncio
async def test_trends_insufficient_data_then_real_trend(plat, actor, db):
    await put_asset(db, "w1", "w1-r3", "server", "r3", "r3", crit="low")
    t = await plat.registry.create_twin("w1", actor, "Trend scope", None, "enterprise", {"asset_ids": ["w1-r3"]}, [])

    trends0 = await plat.risk_intel.risk.trends("w1", t["twin_id"])
    assert trends0["status"] == "insufficient_data"
    assert trends0["sample_count"] == 0
    assert trends0["minimum_required"] == 2

    await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "w1-r3")
    await put_finding(db, "w1", "w1-rf3", "w1-r3", "New critical", 94, sev="critical")
    await plat.risk_intel.risk.assess("w1", actor, t["twin_id"], "asset", "w1-r3")

    trends1 = await plat.risk_intel.risk.trends("w1", t["twin_id"])
    assert trends1["status"] == "ok"
    assert trends1["sample_count"] == 2
    assert trends1["series"][-1]["score"] > trends1["series"][0]["score"]
    assert trends1["direction"] == "up"
