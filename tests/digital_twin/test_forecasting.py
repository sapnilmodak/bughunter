import pytest

from siorf.intelligence.errors import IntelligenceError


async def _seed_quality(db, ws, twin_id, values, start=1700000000.0, step=86400.0):
    for i, v in enumerate(values):
        await db.execute(
            "INSERT INTO dt_quality_assessments (assessment_id,twin_id,workspace_id,asset_inventory_completeness,identity_completeness,"
            "network_topology_completeness,control_coverage_pct,evidence_completeness,data_freshness_days,source_reliability,"
            "conflicting_observation_rate,methodology_version,computed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"qa-{i}", twin_id, ws, None, None, None, v, None, None, None, None, "dt-quality-v1", start + i * step),
        )


@pytest.mark.asyncio
async def test_forecast_insufficient_data_reports_real_sample_count(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Forecast scope 1", None, "enterprise", {}, [])
    await _seed_quality(db, "w1", t["twin_id"], [50.0, 55.0])  # only 2; MIN_SAMPLES is 3

    res = await plat.risk_intel.forecasting.forecast("w1", actor, t["twin_id"], "control_coverage_pct")
    assert res["status"] == "insufficient_data"
    assert res["sample_count"] == 2

    row = await db.fetchone("SELECT * FROM dt_forecasts WHERE workspace_id=? AND forecast_id=?", ("w1", res["forecast_id"]))
    assert row is not None
    assert row["status"] == "insufficient_data"
    assert row["sample_count"] == 2


@pytest.mark.asyncio
async def test_forecast_linear_trend_and_real_backtest(plat, actor, db):
    """series [50, 55, 60] is perfectly linear: slope=5, intercept=50 -> forecast_value at index 3
    is 50+5*3=65.0. Backtest fits on [50,55] (slope=5, intercept=50) and predicts index 2 -> 60.0,
    which exactly matches the real held-out value (60.0), so abs_error must be 0.0."""
    t = await plat.registry.create_twin("w1", actor, "Forecast scope 2", None, "enterprise", {}, [])
    await _seed_quality(db, "w1", t["twin_id"], [50.0, 55.0, 60.0])

    res = await plat.risk_intel.forecasting.forecast("w1", actor, t["twin_id"], "control_coverage_pct")
    assert res["status"] == "forecast"
    assert res["sample_count"] == 3
    assert res["forecast_value"] == 65.0
    assert res["confidence_interval"]["approximate"] is True

    bt = res["backtest_summary"]
    assert bt["actual"] == 60.0
    assert bt["predicted"] == 60.0
    assert bt["abs_error"] == 0.0

    row = await db.fetchone("SELECT * FROM dt_forecasts WHERE workspace_id=? AND forecast_id=?", ("w1", res["forecast_id"]))
    assert row is not None
    assert row["forecast_value"] == 65.0


@pytest.mark.asyncio
async def test_forecast_rejects_unknown_metric(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Forecast scope 3", None, "enterprise", {}, [])
    with pytest.raises(IntelligenceError):
        await plat.risk_intel.forecasting.forecast("w1", actor, t["twin_id"], "not_a_real_metric")


@pytest.mark.asyncio
async def test_forecast_metric_with_no_real_source_is_insufficient_data(plat, actor, db):
    """vulnerability_count and identity_privilege_count are documented, allowed metric names with NO
    historical time-series source anywhere in this deployment today -- always insufficient_data,
    never a fabricated number."""
    t = await plat.registry.create_twin("w1", actor, "Forecast scope 4", None, "enterprise", {}, [])
    res = await plat.risk_intel.forecasting.forecast("w1", actor, t["twin_id"], "vulnerability_count")
    assert res["status"] == "insufficient_data"
    assert res["sample_count"] == 0


@pytest.mark.asyncio
async def test_forecast_exposure_count_insufficient_data_when_table_missing(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Forecast scope 5", None, "enterprise", {}, [])
    res = await plat.risk_intel.forecasting.forecast("w1", actor, t["twin_id"], "exposure_count")
    assert res["status"] == "insufficient_data"
    assert res["sample_count"] == 0
