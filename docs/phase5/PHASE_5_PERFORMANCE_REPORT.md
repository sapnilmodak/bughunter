# Performance report (measured, 2026-11-23)

Every number here was produced by running the code in this repository: `tests/agentfleet/bench_5.py` (full output in `benchmarks.json`), the real container E2E (`e2e_result.json`, `e2e_agent_stats.json`), and `docker stats` of the real agent container. **Nothing is extrapolated, estimated or taken from another project.** Where a quantity the specification asks for could not be measured, that is stated.

## Read this first: what these numbers are and are not
* Environment: Docker Desktop on Windows 11 (WSL2 kernel 6.18), 8 logical CPUs, Python 3.11 (benchmark) / 3.12 (agent container), **SQLite**, one process, **in-process network (no TLS, no sockets)**, other unrelated containers running on the same machine.
* They are a **regression baseline for this environment only**. They say nothing about PostgreSQL, a real network, TLS handshakes, many hosts or production hardware, and **no capacity claim ("N agents supported") is made or implied**.
* **Storage latency of this environment dominates several figures.** Measured raw `write+fsync` here: p50 21 ms, p95 514 ms, max 2.4 s (second run; the first run measured p50 6 ms, p95 ~255 ms, max ~760 ms). The agent fsyncs its state and SQLite fsyncs each commit, so any figure that includes disk writes carries those stalls. Two complete benchmark runs of the same code differ accordingly:

| Quantity | Run 1 | Run 2 (saved in `benchmarks.json`) |
|---|---|---|
| idle agent cycle (heartbeat + sync), p50 / p95 / max | 282 ms / 9.6 s / **44.7 s** | 252 ms / 421 ms / 959 ms |
| enrollment (sequential), agents per second | 5.9 | 5.4 |
| heartbeat ingestion (sequential), per second | 29.7 | 18.7 |
| 20 agents syncing concurrently, syncs per second | 33.1 | 45.2 |
| signed policy returned to 20 agents (sequential) | 0.46 s | 5.67 s |

A profile of the idle cycle (heartbeat p50 311 ms, sync p50 55 ms, sporadic multi-second spikes in both with only 24 audit rows in the database) plus the raw `fsync` probe attribute the spikes to storage stalls, **not** to a code defect. The ~200 ms floor of the heartbeat is intentional: the agent samples CPU over a fixed 200 ms window.

## Results (run 2 unless noted; units ms unless noted)

### Cryptography (500 iterations each)
| Operation | mean | p50 | p95 |
|---|---|---|---|
| control plane signs a task envelope (Ed25519) | 0.041 | 0.037 | 0.062 |
| agent verifies a task envelope (Ed25519) | 0.164 | 0.148 | 0.235 |
| agent signs a request (ECDSA P-256) | 0.037 | 0.034 | 0.062 |
| control plane verifies a request (ECDSA P-256) | 0.080 | 0.080 | 0.105 |

### Agent-side (real code)
| Operation | mean | p50 | p95 | max |
|---|---|---|---|---|
| full local authorization of a task (signature, binding, replay, policy, schema, allowlist, limits) | 0.272 | 0.248 | 0.420 | 0.945 |
| apply a signed policy incl. atomic fsynced write | 4.3 | 3.1 | 6.4 | 220 (run 1: mean 101, p95 290, max 591) |
| isolated executor: spawn a process and run `host.os_inventory` | 648 | 654 | 715 | 771 |

The executor cost is process spawn plus Python import time (~0.65 s per diagnostic); it is the price of isolation and bounded execution.

### Control plane, one agent (20-100 iterations)
create an authorized diagnostic (authorization + insert): mean 19.9 ms; task creation to result stored over two agent cycles including spawn: p50 1.27 s, p95 1.53 s; overview query 1.9 ms; fleet list 1.0 ms.

### Fleet of 20 really-enrolled agents (own keys, CA-signed certificates, signed requests), one process, SQLite
| Required benchmark | Measured (run 2; run 1 in parentheses where it differs a lot) |
|---|---|
| **Enrollment throughput** | 5.4 agents/s sequential, per agent mean 176 ms, p95 321 ms (5.9/s) |
| **Concurrent agent connections** | 20 agents syncing at once: 45.2 syncs/s, per-request latency p50 437 ms, p95 525 ms (33.1/s, 626 ms). **This is concurrent requests inside one event loop, not 20 open TLS sockets; no connection-count test was run.** |
| **Heartbeat ingestion** | 18.7 heartbeats/s sequential (29.7/s) |
| **Policy distribution** | signed policy returned to 20 agents sequentially: 5.7 s total (0.46 s); agent applies it in a median 3.1 ms |
| **Diagnostic scheduling** | 38.7 authorized tasks created per second; all 20 signed tasks delivered through concurrent syncs in 1.2 s |
| **Update distribution** | deployment creation with 20 targets: 351 ms (1157 ms in run 1); 20 offers returned concurrently in 1.3 s; a 1 MB artifact served with digest check: median 1.6 ms **in-process, excluding network transfer and TLS** |
| **Revocation propagation (control plane)** | 6.1 revocations/s; 20/20 agents refused on their next call; the refusal is immediate because the next request reads the revoked state from the same database |

### Real end-to-end timings (HTTPS/mTLS; container run `e2e_result.json`, systemd run `e2e_systemd_result.json` in parentheses)
| Event | Seconds | Note |
|---|---|---|
| policy assignment -> agent has applied it | 15.6 (systemd run: 29.9) | agent polls every 15 s once it holds a policy; before the first policy it uses the installed interval |
| two diagnostics created -> both results stored as evidence | 16.0 (15.7) | includes two spawns and a final flush cycle |
| signed update deployed -> agent verified and staged it | 30.7 (30.7) | needs an offer cycle then a status-report cycle |
| rollback instruction -> agent rolled back | 30.4 (30.4) | same two cycles |
| rotation token issued -> new certificate active | 1.5 (0.5) | the `rotate` command was run by the harness immediately |
| revoke -> first rejected agent call | 15.2 (15.2) | bounded by the agent's 15 s poll interval, not by processing |

These are dominated by the **15 s polling interval** configured for the test (the minimum the policy allows); production latencies are whatever interval the policy sets.

### Agent resource usage
| Metric | Value | Source |
|---|---|---|
| memory of the running agent container | **27.1 MiB** (an earlier run: 30.3 MiB) | `docker stats` (one snapshot while enrolled, idle between 15 s cycles) |
| CPU | 0.00 % at that instant | one snapshot, **not** an average; the CPU cost is dominated by the 200 ms sampling window and the spawn per diagnostic (~0.65 s wall each) |
| processes | 2 | `docker stats` PIDs |
| network | an earlier run without the partition step: 123 kB received / 84.8 kB sent cumulative at the end of the scenario. The final run's counter (18 / 16 kB) restarted when the network was reconnected and is not a scenario total | `docker stats` NetIO |

No long-run (hours/days) memory or CPU soak was performed, so leak behaviour over time is **not established**.

## Not measured
Throughput on PostgreSQL; many real TLS connections; hundreds or thousands of agents; network transfer time of updates; heartbeat ingestion at scale; enrollment under concurrency; failure/recovery under load; Windows (blocked); long-running soak.
