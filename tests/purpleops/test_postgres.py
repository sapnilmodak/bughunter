"""Phase 6 against a REAL PostgreSQL (skipped unless INTELLIGENCE_TEST_PG_URL points at a disposable database): DDL, the partial unique index on the active dataset, all-or-nothing bulk insert,
and, when ATTACK_TEST_DIR is set, the official enterprise bundle upgrade."""
import asyncio
import os
import uuid

import pytest
import pytest_asyncio

URL = os.getenv("INTELLIGENCE_TEST_PG_URL")
if not URL:
    pytest.skip("set INTELLIGENCE_TEST_PG_URL to a disposable PostgreSQL to run", allow_module_level=True)

from siorf.campaigns.governance import Actor  # noqa: E402
from siorf.purpleops.attack.service import AttackIntelligenceService  # noqa: E402
from siorf.purpleops.attack.source import DirectorySource  # noqa: E402
from siorf.purpleops.mapping import MappingService  # noqa: E402
from siorf.storage.postgres import PostgreSQLDatabase  # noqa: E402
from tests.purpleops.conftest import MemorySource  # noqa: E402

pytestmark = pytest.mark.asyncio
ADMIN, A, B = Actor("pg_admin", True), Actor("pg_a", True), Actor("pg_b", True)


@pytest_asyncio.fixture
async def pgdb():
    db = PostgreSQLDatabase(URL, min_pool_size=2, max_pool_size=8)
    await db.connect()
    s = AttackIntelligenceService(db, source=MemorySource())
    await s.ensure_schema()
    for t in ("px_attack_objects", "px_attack_relationships", "px_attack_datasets", "px_attack_sync_log"):
        await db.execute(f"DELETE FROM {t}")
    yield db
    await db.close()


async def test_versioning_atomicity_and_mappings_on_postgres(pgdb):
    src = MemorySource()
    src.add("1.0")
    attack = AttackIntelligenceService(pgdb, source=src)
    res = await asyncio.gather(*[attack.sync(ADMIN) for _ in range(3)], return_exceptions=True)
    assert sum(1 for r in res if isinstance(r, dict) and r["outcome"] == "imported") == 1, res
    assert (await pgdb.fetchone("SELECT COUNT(*) AS n FROM px_attack_datasets WHERE status='active'"))["n"] == 1
    with pytest.raises(Exception, match="(?i)unique|duplicate"):                     # the database itself forbids a second active dataset per domain
        await pgdb.execute("INSERT INTO px_attack_datasets (dataset_id,domain,version,source_url,sha256,size_bytes,status,stats,imported_by,fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                           (str(uuid.uuid4()), "enterprise-attack", "9", "x", "y", 1, "active", "{}", "t", 1.0))
    row = ("pg-log", "enterprise-attack", None, "x", "", None, "a", 1.0, 1.0)
    with pytest.raises(Exception):
        await attack.bulk_insert("INSERT INTO px_attack_sync_log (log_id,domain,requested_version,outcome,detail,dataset_id,actor,started_at,finished_at) VALUES (?,?,?,?,?,?,?,?,?)", [row, row])
    assert not await pgdb.fetchone("SELECT 1 AS x FROM px_attack_sync_log WHERE log_id='pg-log'"), "all or nothing"
    assert (await attack.techniques(q="T9001"))["total"] == 2
    assert (await attack.techniques(q="%"))["total"] == 0
    assert (await attack.technique("T9001"))["detection_strategies"][0]["analytics"]
    ws = f"pxpg-{uuid.uuid4().hex[:8]}"
    m = MappingService(pgdb, attack)
    created = await m.create(ws, A, "detection_rule", "r1", "T9002")
    await m.review(ws, B, created["mapping_id"], "verify", methodology="read", evidence=[{"note": "n"}])
    src.add("2.0", revoke=("T9002",))
    await attack.sync(ADMIN)
    assert (await m.revalidate("enterprise-attack"))["mappings_marked_stale"] >= 1
    assert (await m.get(ws, created["mapping_id"]))["status"] == "stale"


async def test_official_enterprise_import_on_postgres(pgdb):
    d = os.getenv("ATTACK_TEST_DIR")
    if not d:
        pytest.skip("ATTACK_TEST_DIR not set")
    attack = AttackIntelligenceService(pgdb, source=DirectorySource(d))
    await attack.sync(ADMIN, "enterprise-attack", "19.1")
    r = await attack.sync(ADMIN, "enterprise-attack", "20.1")
    assert r["outcome"] == "imported" and r["previous_version"] == "19.1"
    assert (await attack.technique("T1059"))["subtechniques"]
    assert (await attack.tactics())["items"]
    assert len((await attack.diff("enterprise-attack", "19.1", "20.1"))["added"]) > 0
    assert (await attack.entity("G0016"))["techniques"]
