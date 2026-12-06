"""Phase 6 benchmarks against a disposable PostgreSQL. Prints one JSON document of MEASURED values; nothing is estimated. Not a test.

Usage: INTELLIGENCE_TEST_PG_URL=... ATTACK_TEST_DIR=... [BENCH_EVENTS=100000] python -m tests.purpleops.benchmark"""
import asyncio
import json
import os
import platform
import resource
import shutil
import statistics
import tempfile
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siorf.campaigns.agents import AgentCA
from siorf.campaigns.governance import Actor
from siorf.campaigns.service import CampaignService
from siorf.campaigns.store import LocalStore, Signer
from siorf.purpleops.attack.service import AttackIntelligenceService
from siorf.purpleops.attack.source import DirectorySource
from siorf.purpleops.platform import PurplePlatform
from siorf.purpleops.rules.engines import SigmaEngine, SuricataEngine, YaraEngine
from siorf.purpleops.telemetry.normalize import normalize
from siorf.reasoning.service import ReasoningService
from siorf.storage.postgres import PostgreSQLDatabase
from tests.intelligence.helpers import AuditSink
from tests.purpleops.test_rules import SIGMA, SURI, YARA, pcap

N = int(os.getenv("BENCH_EVENTS", "100000"))
LEAD, APPR = Actor("b_lead", True, frozenset({"system:admin"})), Actor("b_appr", True, frozenset({"system:admin"}))
OUT: dict = {}


def stats(xs):
    xs = sorted(xs)
    return {"samples": len(xs), "p50_ms": round(1000 * statistics.median(xs), 2), "p95_ms": round(1000 * xs[min(len(xs) - 1, int(0.95 * len(xs)))], 2), "max_ms": round(1000 * xs[-1], 2)}


async def timed(fn, n):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        await fn()
        xs.append(time.perf_counter() - t)
    return stats(xs)


async def main():
    tmp = tempfile.mkdtemp()
    db = PostgreSQLDatabase(os.environ["INTELLIGENCE_TEST_PG_URL"], min_pool_size=4, max_pool_size=20)
    await db.connect()
    ws = f"bench-{uuid.uuid4().hex[:6]}"
    await db.execute("INSERT INTO workspaces (workspace_id, name, description, created_by, created_at) VALUES (?,?,?,?,?)", (ws, ws, "", "bench", time.time()))
    for u in ("b_lead", "b_appr"):
        await db.execute("INSERT INTO users (user_id, username, password_hash, role, active, metadata, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", (u, u, "x", "admin", 1, "{}", 1.0, 1.0))
        await db.execute("INSERT INTO workspace_members (workspace_id, user_id, role, joined_at) VALUES (?,?,?,?)", (ws, u, "analyst", 1.0))
    await ReasoningService(db, audit=AuditSink()).ensure_schema()
    cg = CampaignService(db, store=LocalStore(tmp + "/b"), signer=Signer(Ed25519PrivateKey.generate()), ca=AgentCA.load(tmp + "/ca"), audit=AuditSink())
    p = PurplePlatform(db, campaigns=cg, attack=AttackIntelligenceService(db, source=DirectorySource(os.environ["ATTACK_TEST_DIR"])))
    await p.ensure_schema()
    for t in ("px_attack_objects", "px_attack_relationships", "px_attack_datasets", "px_attack_sync_log"):
        await db.execute(f"DELETE FROM {t}")
    OUT["environment"] = {"python": platform.python_version(), "cpus_visible": os.cpu_count(), "memory_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1),
                          "database": (await db.fetchone("SELECT version() AS v"))["v"].split(" on ")[0], "note": "single host, Docker Desktop; database and benchmark share the machine; local-disk evidence store"}

    t = time.perf_counter()
    r = await p.attack.sync(LEAD, "enterprise-attack", "20.1")
    OUT["attack_sync"] = {"seconds": round(time.perf_counter() - t, 2), "dataset": "enterprise 20.1", "stats": r["dataset"]["stats"]}

    sample = {"@timestamp": "2026-01-01T00:00:00Z", "event": {"category": ["authentication"], "outcome": "failure", "id": "x"}, "host": {"name": "h"}, "user": {"name": "u"}, "source": {"ip": "192.0.2.1"}}
    t = time.perf_counter()
    for _ in range(50000):
        normalize("ecs", sample, time.time())
    OUT["normalization"] = {"records": 50000, "records_per_second": round(50000 / (time.perf_counter() - t)), "threads": 1}

    control = await p.controls.create(ws, LEAD, {"name": "c", "category": "siem", "vendor": "v", "product": "p"})
    sources = [await p.telemetry.create_source(ws, LEAD, f"s{i}", "generic", control_id=control["control_id"], rate_per_min=600000) for i in range(4)]
    rows = [await p.telemetry.source_row(ws, s["source_id"]) for s in sources]
    base, lat = time.time() - 86400, []

    def batch(start, size=500):
        return [{"source_event_id": str(start + i), "timestamp": base + ((start % 10_000_000) + i + (start // 10_000_000) * (N // 4)) * 0.5, "category": ("authentication", "dns", "network", "firewall")[(start + i) % 4], "outcome": "failure" if i % 7 == 0 else "success",
                 "host": f"host{(start + i) % 200}", "user_name": f"user{(start + i) % 500}", "src_ip": "192.0.2.1", "message": "synthetic benchmark record"} for i in range(size)]

    async def producer(k):
        for j in range(N // 4 // 500):
            t0 = time.perf_counter()
            await p.telemetry.ingest(rows[k], batch((k * 10_000_000) + j * 500))
            lat.append(time.perf_counter() - t0)
    t = time.perf_counter()
    await asyncio.gather(*[producer(k) for k in range(4)])
    el = time.perf_counter() - t
    stored = (await db.fetchone("SELECT COUNT(*) AS n FROM px_events WHERE workspace_id=?", (ws,)))["n"]
    assert stored == N // 4 // 500 * 500 * 4, f"only {stored} stored"
    OUT["ingestion"] = {"events_stored": stored, "concurrent_sources": 4, "batch_size": 500, "seconds": round(el, 1), "events_per_second": round(stored / el), "batch_latency": stats(lat)}

    OUT["search"] = {"event_volume": stored,
                     "latest_page": await timed(lambda: p.telemetry.search(ws, {}, 50), 20),
                     "by_host": await timed(lambda: p.telemetry.search(ws, {"host": "host7"}, 50), 20),
                     "by_category_and_time": await timed(lambda: p.telemetry.search(ws, {"category": "dns", "since": base, "until": base + 3600}, 50), 20),
                     "free_text": await timed(lambda: p.telemetry.search(ws, {"q": "user42"}, 50), 5)}

    sig = SigmaEngine()
    events = [{"outcome": "failure", "user": {"name": f"svc_{i}"}, "source": {"ip": "192.0.2.9"}, "host": {"name": "web"}} for i in range(2000)]
    t = time.perf_counter()
    for _ in range(5):
        sig.test(SIGMA, {"data": events})
    OUT["rule_evaluation"] = {"sigma_local_events_per_second": round(10000 / (time.perf_counter() - t))}
    for name, engine, case, content in (("yara_scan_1MB", YaraEngine(), {"kind": "text", "data": "x" * (1024 * 1024)}, YARA), ("suricata_one_packet_pcap", SuricataEngine(), {"data": pcap(b"anaveshak-test")}, SURI)):
        xs = []
        for _ in range(5):
            t = time.perf_counter()
            engine.test(content, case)
            xs.append(time.perf_counter() - t)
        OUT["rule_evaluation"][name] = stats(xs)

    c = await cg.create_campaign(ws, LEAD, "bench", ["o"], None, None, time.time() + 86400)
    cid = c["campaign_id"]
    await cg.add_member(ws, LEAD, cid, "b_appr", "approver")
    await cg.change_scope(ws, LEAD, cid, [{"kind": "include", "target_type": "domain", "value": "example.com"}], [], None)
    await cg.propose_roe(ws, LEAD, cid, {"allowed_actions": ["web_scan", "recon", "network_discovery", "scanner_module", "purple_team", "validation", "agent_diagnostics"], "required_approvals": 1})
    req = await cg.request_activation(ws, LEAD, cid)
    await cg.vote(ws, APPR, req["approval_id"], "approve", None)
    await cg.activate(ws, LEAD, cid)
    d = {"attack_techniques": ["T1110"], "non_destructive": True, "timeout_s": 1800, "method": {"kind": "recorded_telemetry", "instructions": "evaluate recorded data"},
         "expected": {"events": [{"id": "e", "category": "authentication", "match": {"outcome": "failure"}}], "detections": [{"id": "d", "external_rule_id": "R-none"}]}}
    s = await p.validations.create_scenario(ws, LEAD, "bench", "n", "authentication_telemetry", "o", d)
    await p.validations.decide_scenario(ws, APPR, s["scenario_id"], "approve")

    async def one(i):
        v = await p.validations.create(ws, LEAD, cid, s["scenario_id"], "example.com", [control["control_id"]], context={"host": f"host{i * 4}"})
        await p.validations.start(ws, LEAD, v["validation_id"], started_at=base + i * 1800)
        t0 = time.perf_counter()
        out = await p.validations.evaluate(ws, LEAD, v["validation_id"], close_window=True)
        return time.perf_counter() - t0, out["result"]["events_examined"]
    single = [await one(i) for i in range(5)]
    OUT["correlation"] = {"window_seconds": 1800, "candidate_cap_per_validation": 5000, "events_examined_per_validation": single[0][1], "evaluate_including_evidence_and_gaps": stats([x[0] for x in single])}
    t = time.perf_counter()
    res = await asyncio.gather(*[one(5 + i) for i in range(10)], return_exceptions=True)
    OUT["concurrent_validations"] = {"concurrency": 10, "wall_seconds": round(time.perf_counter() - t, 2), "failed": sum(isinstance(x, Exception) for x in res), "errors": sorted({str(x)[:120] for x in res if isinstance(x, Exception)})}

    OUT["coverage_matrix"] = {"techniques": (await p.coverage.matrix(ws))["total"], "latency": await timed(lambda: p.coverage.matrix(ws), 5)}
    for kind in ("executive", "technical"):
        t = time.perf_counter()
        rep = await p.reports.build(ws, LEAD, kind, f"bench {kind}")
        build = time.perf_counter() - t
        t = time.perf_counter()
        pdf = (await p.reports.export(ws, rep["report_id"], "pdf"))[0]
        OUT.setdefault("reports", {})[kind] = {"build_seconds": round(build, 2), "pdf_seconds": round(time.perf_counter() - t, 2), "pdf_kb": round(len(pdf) / 1024)}
    OUT["attack_graph_enrichment"] = "not measured: no Phase 3 attack-path analysis of representative size was generated"
    OUT["process_peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
    shutil.rmtree(tmp, ignore_errors=True)
    await db.close()
    print("BENCHMARK_JSON " + json.dumps(OUT, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
