import pytest

from siorf.purpleops.controls import ControlService
from tests.reasoning.conftest import put_asset, put_finding


@pytest.mark.asyncio
async def test_quality_control_coverage_and_evidence_real_numbers(plat, actor, db):
    await put_asset(db, "w1", "w1-c1", "server", "c1", "c1", crit="high")
    await put_asset(db, "w1", "w1-c2", "server", "c2", "c2", crit="high")
    await put_finding(db, "w1", "w1-f1", "w1-c1", "RCE in app", 94)   # put_finding always attaches evidence

    cs = ControlService(db)
    control = await cs.create("w1", actor, {"name": "CrowdStrike", "category": "edr", "vendor": "crowdstrike", "product": "falcon"})
    await cs.set_assets("w1", actor, control["control_id"], add=["w1-c1"], remove=[])

    t = await plat.registry.create_twin("w1", actor, "Coverage scope", None, "enterprise", {"asset_ids": ["w1-c1", "w1-c2"]}, [])
    q = await plat.quality.assess("w1", actor, t["twin_id"])

    assert q["control_coverage_pct"] == 50.0           # 1 of 2 in-scope assets has an active control
    assert q["evidence_completeness"] == 100.0          # the only finding in scope has linked evidence
    assert q["asset_inventory_completeness"] is None    # UNKNOWN by design: no independent expected population
    assert q["identity_completeness"] is None
    assert q["network_topology_completeness"] is None
    assert q["source_reliability"] is None
    assert q["data_freshness_days"] is None             # no snapshot has been taken yet for this twin
    assert "no independent" in q["methodology"]["asset_inventory_completeness"]
    assert "px_control_assets" in q["methodology"]["control_coverage_pct"]


@pytest.mark.asyncio
async def test_quality_handles_no_findings_and_no_controls_table(plat, actor, db):
    """The px_controls table itself has never been created in this fresh db (no ControlService call
    happened): the control registry genuinely is not available here, so the honest answer is UNKNOWN
    (None), not a fabricated 0%."""
    await put_asset(db, "w1", "w1-d1", "server", "d1", "d1", crit="high")
    t = await plat.registry.create_twin("w1", actor, "Empty scope", None, "enterprise", {"asset_ids": ["w1-d1"]}, [])
    q = await plat.quality.assess("w1", actor, t["twin_id"])
    assert q["control_coverage_pct"] is None
    assert "not available" in q["methodology"]["control_coverage_pct"]
    assert q["evidence_completeness"] is None           # no findings at all on this asset: nothing to measure
    assert q["conflicting_observation_rate"] is None    # no sync has run yet


@pytest.mark.asyncio
async def test_quality_zero_coverage_when_controls_table_exists_but_nothing_attached(plat, actor, db):
    """Once the Phase 6 control registry has been bootstrapped (tables exist) but no control is
    attached to the in-scope asset, the real answer is 0.0%, not None and not a fabricated number."""
    await put_asset(db, "w1", "w1-d2", "server", "d2", "d2", crit="high")
    await ControlService(db).ensure_schema()            # bootstrap px_controls/px_control_assets with no rows
    t = await plat.registry.create_twin("w1", actor, "Empty coverage scope", None, "enterprise", {"asset_ids": ["w1-d2"]}, [])
    q = await plat.quality.assess("w1", actor, t["twin_id"])
    assert q["control_coverage_pct"] == 0.0
