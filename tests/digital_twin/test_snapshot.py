import pytest

from tests.reasoning.conftest import put_asset


@pytest.mark.asyncio
async def test_create_snapshot_persists_rs_graph_and_dt_snapshot(plat, actor, db):
    await put_asset(db, "w1", "w1-s1", "server", "s1", "s1", crit="high")
    await put_asset(db, "w1", "w1-s2", "server", "s2", "s2", crit="low")

    t = await plat.registry.create_twin("w1", actor, "Snap scope", None, "enterprise", {}, [])
    snap = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="baseline")
    assert snap["label"] == "baseline"
    assert snap["asset_count"] == 2
    assert snap["rs_graph_id"]

    row = await db.fetchone("SELECT graph_id FROM rs_graphs WHERE workspace_id=? AND graph_id=?", ("w1", snap["rs_graph_id"]))
    assert row is not None

    fetched = await plat.snapshots.get_snapshot("w1", snap["dt_snapshot_id"])
    assert fetched["dt_snapshot_id"] == snap["dt_snapshot_id"]

    listed = await plat.snapshots.list_snapshots("w1", t["twin_id"])
    assert len(listed) == 1


@pytest.mark.asyncio
async def test_compare_snapshots_detects_added_asset(plat, actor, db):
    await put_asset(db, "w1", "w1-x1", "server", "x1", "x1", crit="high")

    t = await plat.registry.create_twin("w1", actor, "Diff scope", None, "enterprise", {}, [])
    before = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="before")

    await put_asset(db, "w1", "w1-x2", "server", "x2", "x2", crit="high")
    after = await plat.snapshots.create_snapshot("w1", actor, t["twin_id"], label="after")
    assert after["rs_graph_id"] != before["rs_graph_id"]       # content changed -> new content-addressed graph

    diff = await plat.snapshots.compare_snapshots("w1", before["dt_snapshot_id"], after["dt_snapshot_id"])
    assert diff["assets_added"]["total"] == 1
    assert diff["assets_added"]["items"][0]["asset_id"] == "w1-x2"
    assert diff["assets_removed"]["total"] == 0
