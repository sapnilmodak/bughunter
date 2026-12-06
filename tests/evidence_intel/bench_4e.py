"""Phase 4E measurements (run explicitly, not part of the regular suite):

    pytest tests/evidence_intel/bench_4e.py -s -p no:cacheprovider
    env: EVIDENCE_TEST_S3_ENDPOINT (real Object-Lock store), INTELLIGENCE_TEST_PG_URL (PostgreSQL ledger latency), EI_BENCH_OUT (write JSON results there)

Everything printed is measured on the machine that runs it. Nothing here is an estimate."""
import json
import os
import platform
import resource
import sqlite3
import statistics
import sys
import time
import tracemalloc
import uuid
import zipfile

import pytest

from siorf.campaigns.store import S3Store
from siorf.evidence_intel import exports as ex
from siorf.evidence_intel.anchor import DirAnchor
from siorf.evidence_intel.service import EvidenceIntelService
from tests.campaigns.conftest import make_active
from tests.evidence_intel.conftest import ADMIN, add_root_user, real
from tests.evidence_intel.test_graph import put_path, step
from siorf.validation.service import ValidationService

pytestmark = pytest.mark.asyncio
RESULTS = {"environment": {"python": sys.version.split()[0], "platform": platform.platform(), "cpus": os.cpu_count(), "sqlite": sqlite3.sqlite_version,
                           "note": "single process, Docker container on a developer laptop; SQLite file DB unless stated; no network latency to the object store beyond the Docker bridge"}, "measurements": {}}


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * q))]


def rec(name, **kw):
    RESULTS["measurements"][name] = kw
    print(f"\nBENCH {name}: {json.dumps(kw, default=str)}")


@pytest.fixture(scope="module", autouse=True)
def write_out():
    yield
    out = os.getenv("EI_BENCH_OUT")
    if out:
        with open(out, "w") as f:
            json.dump(RESULTS, f, indent=2, default=str)


@pytest.fixture
def bei(svc, tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_EXPORT_DIR", str(tmp_path / "exports"))
    return EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))


async def test_ingest_verify_and_ledger_latency_local(svc, bei):
    await bei.ensure_schema()
    n = 300
    t = time.perf_counter()
    ids = []
    for i in range(n):
        a = await bei.ingest("w1", ADMIN, f"e{i}", "log", (f"evidence {i} " + uuid.uuid4().hex).encode() * 100, retain_days=30)       # ~4 KB
        ids.append(a["artifact_id"])
    dt = time.perf_counter() - t
    rec("ingest_small_local_sqlite", artifacts=n, artifact_bytes=4000, seconds=round(dt, 2), artifacts_per_s=round(n / dt, 1), per_artifact_ms=round(dt / n * 1000, 1),
        includes="blob write + read-back hash + 4 custody events + signed manifest + DB rows")
    t = time.perf_counter()
    out = await bei.verify_all("w1", ADMIN, n)
    dt = time.perf_counter() - t
    rec("verify_all_local_sqlite", artifacts=n, seconds=round(dt, 2), artifacts_per_s=round(n / dt, 1), by_status=out["by_status"], note="each verification re-hashes blobs, verifies manifest signature, writes a custody event + verification row")
    lat = []
    for i in range(500):
        s = time.perf_counter()
        await svc._custody("w1", ADMIN, "accessed", str(uuid.uuid4()), ids[i % n], 1, None, {"i": i})
        lat.append((time.perf_counter() - s) * 1000)
    chain_len = (await svc.db.fetchone("SELECT COUNT(*) AS n FROM cg_custody WHERE workspace_id='w1'"))["n"]
    rec("custody_append_latency_sqlite", appends=500, p50_ms=round(statistics.median(lat), 2), p95_ms=round(pct(lat, 0.95), 2), max_ms=round(max(lat), 2), chain_length_at_end=chain_len)
    t = time.perf_counter()
    cp = await bei.create_checkpoint("w1", ADMIN)
    rec("checkpoint_create_anchor_dir", ms=round((time.perf_counter() - t) * 1000, 1), custody_chain_len=cp["checkpoint"]["heads"]["custody"]["seq"])
    t = time.perf_counter()
    v = await bei.verify_checkpoints("w1")
    rec("checkpoint_verify", ms=round((time.perf_counter() - t) * 1000, 1), status=v["status"], custody_chain_len=cp["checkpoint"]["heads"]["custody"]["seq"] + 0)


async def test_large_artifact_ingest_memory_and_time(svc, bei, monkeypatch):
    monkeypatch.setenv("EVIDENCE_MAX_BYTES", str(64 * 1024 * 1024))
    await bei.ensure_schema()
    data = os.urandom(40 * 1024 * 1024)
    tracemalloc.start()
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t = time.perf_counter()
    a = await bei.ingest("w1", ADMIN, "big", "other", data, retain_days=30)
    dt = time.perf_counter() - t
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rec("ingest_40MB_local", seconds=round(dt, 2), MB_per_s=round(40 / dt, 1), python_heap_peak_MB=round(peak / 1048576, 1), maxrss_growth_MB=round((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - rss0) / 1024, 1),
        limitation="the API reads the upload fully (EVIDENCE_MAX_BYTES cap) and the S3 put is a single PutObject: memory is O(artifact), not O(chunk); only EXPORT is streamed blob-by-blob")
    t = time.perf_counter()
    v = await bei.verify_integrity("w1", ADMIN, a["artifact_id"])
    rec("verify_40MB_local", seconds=round(time.perf_counter() - t, 2), status=v["status"])


async def test_journal_replay_and_snapshot_latency(svc, bei, clock):
    await bei.ensure_schema()
    vs = ValidationService(svc)
    await vs.ensure_schema()
    camp = await make_active(svc, clock, "w1")
    cid = camp["campaign_id"]
    N = 2000
    t = time.perf_counter()
    for i in range(N):
        await vs._event("w1", cid, "u", "plan.created" if i % 2 == 0 else "plan.submitted", "plan", f"plan-{i // 2}", "success", {"items": 1, "risk": "low", "version": 1})
    rec("journal_events_written_vm_chain", events=N, seconds=round(time.perf_counter() - t, 2), per_event_ms=round((time.perf_counter() - t) / N * 1000, 2))
    t = time.perf_counter()
    j = await bei.journal("w1", ADMIN, cid)
    rec("journal_load_verify_merge", events=len(j["entries"]), ms=round((time.perf_counter() - t) * 1000, 1))
    t = time.perf_counter()
    st = await bei.state_at("w1", ADMIN, cid, len(j["entries"]), j, use_snapshots=False)
    rec("replay_full_reconstruction", events=len(j["entries"]), ms=round((time.perf_counter() - t) * 1000, 1), deterministic=st["deterministic"], note="includes a second fold to prove determinism")
    snap = await bei.create_snapshot("w1", ADMIN, cid, int(len(j["entries"]) * 0.9))
    t = time.perf_counter()
    st2 = await bei.state_at("w1", ADMIN, cid, len(j["entries"]), j)
    rec("replay_with_snapshot_at_90pct", ms=round((time.perf_counter() - t) * 1000, 1), snapshot_used=bool(st2["snapshot_used"]), same_digest=st2["state_digest"] == st["state_digest"])
    t = time.perf_counter()
    for _ in range(20):
        await bei.journal("w1", ADMIN, cid)
    rec("journal_reload_avg", ms=round((time.perf_counter() - t) / 20 * 1000, 1), note="every replay call re-reads and re-verifies the chains; there is no cache")


async def test_export_and_graph_correlation(svc, bei, clock):
    await bei.ensure_schema()
    await add_root_user(svc.db)
    await ValidationService(svc).ensure_schema()
    camp = await make_active(svc, clock, "w1")
    cid = camp["campaign_id"]
    n = 100
    for i in range(n):
        await bei.ingest("w1", ADMIN, f"x{i}", "log", (f"export evidence {i} " + uuid.uuid4().hex).encode() * 200, campaign_id=cid, retain_days=30)
    e = await bei.request_export("w1", ADMIN, campaign_id=cid)
    t = time.perf_counter()
    done = await bei.run_export("w1", e["export_id"])
    dt = time.perf_counter() - t
    rec("export_100_artifacts", artifacts=n, seconds=round(dt, 2), artifacts_per_s=round(n / dt, 1), zip_MB=round(done["size_bytes"] / 1048576, 2), status=done["status"], includes="per-artifact integrity verification + signed package + offline self-verification")
    t = time.perf_counter()
    r = ex.verify_package((await bei.export_download("w1", ADMIN, e["export_id"]))["path"], svc.signer.public_pem)
    rec("offline_package_verification", seconds=round(time.perf_counter() - t, 3), ok=r["ok"])
    steps = [step(i, f"s{i}", frm=("reach", f"a{i}"), to=("reach", f"a{i + 1}")) for i in range(40)]
    await put_path(svc.db, "w1", "bench", "bp", steps)
    for i in range(200):
        rid = str(uuid.uuid4())
        await svc.db.execute("INSERT INTO vm_results (result_id,workspace_id,campaign_id,asset_id,module_id,module_version,manifest_sha256,execution_environment,started_at,ended_at,status,verification_level,confidence,preconditions,cleanup_status,executed_by,correlation_id) "
                             "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (rid, "w1", cid, "a0", "m", "1", "0" * 64, "lab", 1.0, 1.0, "VALIDATED", "verified_non_destructive", "high", "{}", "not_required", "op", "c"))
        await bei.link_result("w1", ADMIN, "bench", "bp", "edge", "", rid, step_index=i % 40)
    t = time.perf_counter()
    pe = await bei.path_evidence("w1", ADMIN, "bp", "bench")
    rec("path_evidence_40_steps_200_links", ms=round((time.perf_counter() - t) * 1000, 1), steps=len(pe["steps"]))


PG = os.getenv("INTELLIGENCE_TEST_PG_URL")


@pytest.mark.skipif(not PG, reason="needs PostgreSQL")
async def test_custody_append_latency_postgres(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from siorf.campaigns.agents import AgentCA
    from siorf.campaigns.service import CampaignService
    from siorf.campaigns.store import LocalStore, Signer
    from siorf.storage.postgres import PostgreSQLDatabase
    from tests.intelligence.helpers import AuditSink
    db = PostgreSQLDatabase(PG, min_pool_size=2, max_pool_size=10)
    await db.connect()
    ws = f"bench-{uuid.uuid4().hex[:8]}"
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING", (ws, ws, "", "t", time.time()))
    cg = CampaignService(db, store=LocalStore(str(tmp_path / "b")), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(str(tmp_path / "ca")), audit=AuditSink())
    e = EvidenceIntelService(cg, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await e.ensure_schema()
    lat = []
    for i in range(300):
        s = time.perf_counter()
        await cg._custody(ws, ADMIN, "accessed", str(uuid.uuid4()), None, None, None, {"i": i})
        lat.append((time.perf_counter() - s) * 1000)
    rec("custody_append_latency_postgres15", appends=300, p50_ms=round(statistics.median(lat), 2), p95_ms=round(pct(lat, 0.95), 2), max_ms=round(max(lat), 2), note="PostgreSQL 15 in a sibling container on the Docker bridge")
    t = time.perf_counter()
    a = await e.ingest(ws, ADMIN, "pgbench", "log", b"x" * 4000, retain_days=30)
    ids = [a["artifact_id"]]
    for i in range(99):
        ids.append((await e.ingest(ws, ADMIN, f"pgbench{i}", "log", (f"pg {i} " + uuid.uuid4().hex).encode() * 100, retain_days=30))["artifact_id"])
    dt = time.perf_counter() - t
    rec("ingest_small_postgres15", artifacts=100, seconds=round(dt, 2), artifacts_per_s=round(100 / dt, 1))
    await db.close()


@real
async def test_ingest_verify_against_real_object_lock_store(svc, s3client, bucket, tmp_path, monkeypatch):
    svc._store = S3Store(s3client, bucket, "COMPLIANCE")
    e = EvidenceIntelService(svc, DirAnchor(str(tmp_path / "anchor"), independent=True))
    await e.ensure_schema()
    n = 100
    t = time.perf_counter()
    ids = []
    for i in range(n):
        ids.append((await e.ingest("w1", ADMIN, f"s3-{i}", "log", (f"s3 evidence {i} " + uuid.uuid4().hex).encode() * 100, retain_days=30))["artifact_id"])
    dt = time.perf_counter() - t
    rec("ingest_small_object_lock_s3", artifacts=n, seconds=round(dt, 2), artifacts_per_s=round(n / dt, 1), backend="rustfs (S3-compatible, Object Lock COMPLIANCE) on the Docker bridge")
    await e.create_checkpoint("w1", ADMIN)
    t = time.perf_counter()
    out = await e.verify_all("w1", ADMIN, n)
    dt = time.perf_counter() - t
    rec("verify_all_object_lock_s3", artifacts=n, seconds=round(dt, 2), artifacts_per_s=round(n / dt, 1), by_status=out["by_status"])
