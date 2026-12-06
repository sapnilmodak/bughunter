import json
import time

import pytest

from tests.reasoning.conftest import put_asset, put_rel


async def _put_observation(db, ws, asset_id, source_engine, attrs):
    t = time.time()
    sr_id = f"sr-{source_engine}-{asset_id}"
    await db.execute(
        "INSERT INTO ic_source_records (source_record_id,workspace_id,source_engine,source_table,source_id,content_hash,first_ingested_at,last_ingested_at) "
        "VALUES (?,?,?,?,?,?,?,?)", (sr_id, ws, source_engine, "fake_table", asset_id, "hash-" + sr_id, t, t))
    await db.execute(
        "INSERT INTO ic_asset_observations (observation_id,asset_id,workspace_id,source_record_id,observed_at,attributes_hash,attributes) VALUES (?,?,?,?,?,?,?)",
        ("obs-" + sr_id, asset_id, ws, sr_id, t, "ah-" + sr_id, json.dumps(attrs)))


@pytest.mark.asyncio
async def test_sync_scopes_assets_and_relationships(plat, actor, db):
    await put_asset(db, "w1", "w1-a1", "server", "a1", "a1", crit="critical")
    await put_asset(db, "w1", "w1-a2", "server", "a2", "a2", crit="critical")
    await put_asset(db, "w1", "w1-a3", "server", "a3", "a3", crit="low")
    await put_rel(db, "w1", "w1-r1", "CONNECTS_TO", "w1-a1", "w1-a2")
    await put_rel(db, "w1", "w1-r2", "CONNECTS_TO", "w1-a2", "w1-a3")

    t = await plat.registry.create_twin("w1", actor, "Critical assets", None, "enterprise", {"criticality": ["critical"]}, [])
    job = await plat.sync.run_sync("w1", actor, t["twin_id"])
    assert job["status"] == "completed"
    assert job["entities_seen"] == 2            # a1, a2 only (a3 is low criticality)
    assert job["relationships_seen"] == 2        # both rels touch a1 or a2
    assert job["conflicts_found"] == 0
    assert job["conflicts"] == []

    listed = await plat.sync.list_syncs("w1", t["twin_id"])
    assert len(listed) == 1
    assert listed[0]["sync_id"] == job["sync_id"]


@pytest.mark.asyncio
async def test_sync_detects_attribute_conflict_across_sources(plat, actor, db):
    await put_asset(db, "w1", "w1-b1", "server", "b1", "b1", crit="high")
    await _put_observation(db, "w1", "w1-b1", "scanner_a", {"os": "windows"})
    await _put_observation(db, "w1", "w1-b1", "scanner_b", {"os": "linux"})

    t = await plat.registry.create_twin("w1", actor, "Conflict scope", None, "enterprise", {"asset_ids": ["w1-b1"]}, [])
    job = await plat.sync.run_sync("w1", actor, t["twin_id"])
    assert job["entities_seen"] == 1
    assert job["conflicts_found"] == 1
    c = job["conflicts"][0]
    assert c["entity_id"] == "w1-b1"
    assert c["field"] == "os"
    assert {c["source_a"], c["source_b"]} == {"scanner_a", "scanner_b"}
    assert c["resolution"] == "unresolved"


@pytest.mark.asyncio
async def test_sync_rejects_archived_twin(plat, actor):
    t = await plat.registry.create_twin("w1", actor, "To archive", None, "enterprise", {}, [])
    await plat.registry.archive_twin("w1", actor, t["twin_id"])
    with pytest.raises(Exception):
        await plat.sync.run_sync("w1", actor, t["twin_id"])
