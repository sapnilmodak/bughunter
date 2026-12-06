"""Profile Intelligence Core ingestion on synthetic data shaped like the real engine tables.

    python scripts/profile_ingestion.py [rows_per_source] [--pg URL]

Prints throughput, SQL statements per record (by verb) and the top cumulative-time functions. Synthetic data only: numbers describe
this code on this machine, not any customer environment."""
import asyncio
import cProfile
import io
import json
import os
import pstats
import sys
import tempfile
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siorf.intelligence.adapters import ADAPTERS  # noqa: E402
from siorf.intelligence.service import IntelligenceService  # noqa: E402
from siorf.storage.database import Database  # noqa: E402
from tests.intelligence.helpers import add_workspace, make_sources  # noqa: E402


class Counting:
    """Wraps the DB so we can count statements without changing behaviour."""
    def __init__(self, db):
        self._db, self.counts = db, {}

    def __getattr__(self, name):
        attr = getattr(self._db, name)
        if name in ("execute", "fetchone", "fetchall"):
            async def wrapped(sql, *a, **k):
                verb = sql.lstrip().split(None, 1)[0].upper()
                self.counts[verb] = self.counts.get(verb, 0) + 1
                return await attr(sql, *a, **k)
            return wrapped
        return attr


async def seed(db, n):
    for i in range(n):
        await db.execute("INSERT INTO asm_assets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         (str(uuid.uuid4()), f"k{i}", "example.com", "subdomain", f"h{i}.example.com", "active", "info", 5, "{}", "{}", "s1", 100.0, 200.0 + i, 200.0 + i))
    await db.execute("INSERT INTO scan_jobs VALUES ('j1','https://x','completed','{}','{}','{}','[]','{}',1,1,'w1')")
    for i in range(n):
        await db.execute("INSERT INTO findings (job_id, finding, created_at, workspace_id) VALUES (?,?,?,?)",
                         ("j1", json.dumps({"vulnerability": f"XSS {i % 40}", "endpoint": f"https://h{i % 300}.example.com/p{i}", "method": "GET", "parameter": "q", "severity": "medium", "cve": "CVE-2021-1234" if i % 5 == 0 else ""}), 150.0 + i, "w1"))


async def main():
    n = int(next((a for a in sys.argv[1:] if a.isdigit()), "1500"))
    tmp = tempfile.mkdtemp()
    raw = Database(os.path.join(tmp, "p.db"))
    await raw.connect()
    await make_sources(raw)
    await add_workspace(raw, "w1")
    await seed(raw, n)
    db = Counting(raw)
    svc = IntelligenceService(db)
    await svc.ensure_schema()
    await svc.assign_source("w1", "asm_assets", "profiler")
    out = {}
    for name in ("asm-assets", "dast-findings"):
        db.counts.clear()
        pr = cProfile.Profile()
        t0 = time.perf_counter()
        pr.enable()
        b = await svc.ingest(ADAPTERS[name], "w1", "profiler", {})
        pr.disable()
        dt = time.perf_counter() - t0
        recs = b["counts"]["records_ok"]
        s = io.StringIO()
        pstats.Stats(pr, stream=s).sort_stats("cumulative").print_stats(14)
        print(f"\n=== {name}: {recs} records in {dt:.2f}s = {recs / dt:.0f} rec/s; statements/record: " + ", ".join(f"{k} {v / recs:.1f}" for k, v in sorted(db.counts.items())))
        s2 = io.StringIO()
        pstats.Stats(pr, stream=s2).sort_stats("tottime").print_stats(8)
        print("top by SELF time:\n" + "\n".join(l for l in s2.getvalue().splitlines() if l.strip() and "function calls" not in l and "Ordered by" not in l)[:1800])
        out[name] = round(recs / dt)
    print("\nsummary rec/s:", out)


asyncio.run(main())
