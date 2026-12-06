import pytest

from siorf.digital_twin import sim_schema as ssch
from tests.reasoning.conftest import put_asset, put_finding


async def _seed_impacts(db, ws, twin_id):
    for stmt in ssch.TABLES:
        await db.execute(stmt)
    now = 1700000000.0
    await db.execute(
        "INSERT INTO dt_remediation_impacts (impact_id,workspace_id,twin_id,job_id,candidate_description,affected_asset_ids,addressed_finding_ids,reduced_exposure_summary,confidence,created_by,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("imp-1", ws, twin_id, None, "Patch RCE on web1", "[]", '["f1"]',
         '{"paths_before": 10, "paths_after": 2, "eliminated": 8, "introduced": 0, "method": "test fixture"}', 0.9, "alice", now),
    )
    await db.execute(
        "INSERT INTO dt_remediation_impacts (impact_id,workspace_id,twin_id,job_id,candidate_description,affected_asset_ids,addressed_finding_ids,reduced_exposure_summary,confidence,created_by,created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("imp-2", ws, twin_id, None, "Disable unused service", "[]", "[]",
         '{"paths_before": 10, "paths_after": 9, "eliminated": 1, "introduced": 0, "method": "test fixture"}', None, "alice", now),
    )


@pytest.mark.asyncio
async def test_rank_orders_by_net_path_reduction_and_explains_factors(plat, actor, db):
    await put_asset(db, "w1", "w1-p1", "server", "p1", "p1")
    await put_finding(db, "w1", "f1", "w1-p1", "Critical RCE", 94, sev="critical")
    t = await plat.registry.create_twin("w1", actor, "Rank scope", None, "enterprise", {}, [])
    await _seed_impacts(db, "w1", t["twin_id"])

    res = await plat.risk_intel.prioritization.rank("w1", actor, t["twin_id"])
    assert res["status"] == "ok"
    items = res["ranked_items"]
    assert items[0]["impact_id_or_description"] == "imp-1"  # 8 eliminated beats 1 eliminated, net
    assert items[0]["rank"] == 1
    assert items[1]["rank"] == 2
    assert items[0]["score"] > items[1]["score"]

    by_factor = {f["factor"]: f for f in items[0]["factors"]}
    assert by_factor["net_attack_path_reduction"]["normalized"] == 1.0  # best of the two candidates
    assert by_factor["max_addressed_finding_severity"]["raw_value"] == "critical"
    assert by_factor["confidence"]["normalized"] == 0.9

    by_factor_2 = {f["factor"]: f for f in items[1]["factors"]}
    assert by_factor_2["net_attack_path_reduction"]["normalized"] == 0.0  # worst of the two candidates
    assert by_factor_2["confidence"]["missing"] == 1  # imp-2's confidence column was NULL

    row = await db.fetchone("SELECT * FROM dt_remediation_rankings WHERE workspace_id=? AND ranking_id=?", ("w1", res["ranking_id"]))
    assert row is not None
    assert row["methodology_version"] == "dt-remediation-rank-v1"


@pytest.mark.asyncio
async def test_rank_insufficient_data_when_table_missing(plat, actor, db):
    t = await plat.registry.create_twin("w1", actor, "Empty rank scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.prioritization.rank("w1", actor, t["twin_id"])
    assert res["status"] == "insufficient_data"
    assert "dt_remediation_impacts" in res["reason"]


@pytest.mark.asyncio
async def test_rank_insufficient_data_when_no_rows_for_twin(plat, actor, db):
    for stmt in ssch.TABLES:
        await db.execute(stmt)
    t = await plat.registry.create_twin("w1", actor, "No rows scope", None, "enterprise", {}, [])
    res = await plat.risk_intel.prioritization.rank("w1", actor, t["twin_id"])
    assert res["status"] == "insufficient_data"
    assert "no rows" in res["reason"]
