# Security and functional tests (spec section 38)

| # | Requirement | Test | Result basis |
|---|---|---|---|
| 1-3 | ATT&CK ingestion, upgrades, deprecated | `test_attack*.py` | official 19.1→20.1 |
| 4 | invalid mappings | `test_attack.py`, `test_api.py` | |
| 5 | unauthorized connector creation | `test_ops_api.py` | operator gets 403 |
| 6 | cross-tenant telemetry | `test_ops_api.py`, `test_telemetry.py` | |
| 7 | invalid connector credentials | gateway test server; real OpenSearch 401 | |
| 8 | connector rate limiting | test server 429 then success | not against a real product |
| 9 | duplicate telemetry | telemetry, gateway, PostgreSQL concurrency | |
| 10 | out-of-order telemetry | `test_telemetry.py` | |
| 11-12 | invalid Sigma, unsupported conversion/evaluation | `test_rules.py` | conversion-failure branch itself has no dedicated case |
| 13-14 | invalid YARA, timeout | `test_rules.py` | real YARA |
| 15 | invalid Suricata | `test_rules.py` | real Suricata |
| 16 | unauthorized SIEM queries | permission tests; read-only role refused a write | |
| 17-18 | approval enforcement, unauthorized deployment | `test_rules.py`, `test_ops_api.py` | |
| 19-20 | expired/suspended campaign, out of scope | `test_workflow.py` (suspended, excluded target) | expiry itself is covered by the 4A suite, not re-tested here |
| 21-22 | false-positive and delayed correlation | `test_workflow.py` | |
| 23-24 | missing telemetry, inconclusive | `test_workflow.py`, browser walkthrough | |
| 25-26 | coverage and effectiveness correctness | `test_workflow.py` | composite score above minimum sample has no dedicated test |
| 27 | missing timestamps | `test_workflow.py` | |
| 28-30 | gap de-duplication, lifecycle, retest | `test_workflow.py`, E2E | |
| 31 | schedule suspension | `test_workflow.py` | |
| 32 | evidence integrity | `test_graph_evidence.py` (4E manifest, checkpoint, versions) | local store; Object Lock not re-tested with purple evidence |
| 33-34 | AI injection, unauthorized AI actions | `test_workflow.py` | test double, no live model |
| 35 | platform regression | whole repository | `PHASE_6_E2E_TEST_RESULTS.md` |

Also: every Phase 6 route returns 401 without authentication and refuses viewers; auditors cannot write; SSRF (private, metadata, redirect, credential re-targeting); certificate verification; encrypted secrets; secret and token non-disclosure; oversize bodies; SQL wildcard and injection strings; concurrency on PostgreSQL (redelivery, rate budget, schedule claim, re-evaluation).

## Defects found by testing during this phase and fixed
1. **TLS verification was disabled** in the new safe HTTP client when no private CA was given (aiohttp 3.9 treats `ssl=True` as unverified). Introduced the same day, found by the acceptance test, fixed; regression test added.
2. One event could prove detection for two runs of the same scenario.
3. Parallel ingestion could get a false 429 when a rate window opened.
4. Purple team evidence did not receive a Phase 4E manifest at ingestion.
5. A connector HTTP error did not update health; the UI did not refresh after a refused action.
6. Concurrent evidence checkpoint writers could orphan an anchored checkpoint (Phase 4E).

## Not covered
No penetration test or independent review; no fuzzing of parsers; no load-based denial-of-service test.
