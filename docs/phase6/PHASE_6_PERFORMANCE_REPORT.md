# Performance (measured 2026-11-25, `tests/purpleops/benchmark.py`)

**Environment:** one Windows host, Docker Desktop; 8 CPUs and 15.6 GB visible to the container; Python 3.11.18; PostgreSQL 15.19 on the same machine; local-disk evidence store. Single run; small sample counts. Not a capacity statement.

| Area | Workload | Result |
|---|---|---|
| ATT&CK import | Enterprise 20.1 from local files (21 822 relationships) | 2.1 s |
| Normalization | 50 000 ECS records, one thread | 80 252 records/s |
| Ingestion | 100 000 events, 4 concurrent sources, batches of 500 | 17.8 s, **5 618 events/s**; batch p50 345 ms, p95 520 ms |
| Search at 100 000 events | latest page / host / category+time | p50 14 / 36 / 2 ms; p95 22 / 50 / 4 ms |
| Free-text search at 100 000 events | LIKE over stored records (5 samples) | p50 304 ms, p95 361 ms |
| Sigma local evaluation | test events | 28 411 events/s |
| YARA | one 1 MB sample, child process | p50 33 ms |
| Suricata | one-packet capture, including engine start | p50 304 ms |
| Correlation + evidence + gaps | 1800 s window, 3611 events examined (5 samples) | p50 91 ms, p95 146 ms |
| Concurrent validations | 10 at once (create, start, evaluate) | 0.68 s, 0 failures |
| Coverage matrix | 706 techniques | p50 103 ms |
| Reports | executive / technical | build 0.22 / 0.11 s; PDF 0.16 / 0.04 s |
| Peak memory | benchmark process | 326 MB |

## Confirmed limits and bottlenecks
* A validation examines at most **5000** events; beyond that it refuses to conclude absence. Busy controls need narrow windows or source selection. This is the main scalability limit.
* Free-text search grows with volume (no full-text index). `px_events` is not partitioned.
* Evidence lookups during `correlations` read one event per correlation (up to 200 per expectation).
* The graph overlay recomputes technique context per path step.

## Not measured
Attack-graph enrichment at scale, browser rendering time, event volumes above 100 000, multi-node or multi-worker deployments, ATT&CK download time, connector sync throughput.
