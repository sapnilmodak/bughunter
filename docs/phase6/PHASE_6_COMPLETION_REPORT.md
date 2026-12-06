# Phase 6 completion report (2026-11-25, last updated 2026-11-26)

**Status: PARTIAL.** All ten increments are implemented and tested; the items below marked PARTIAL or BLOCKED are not complete. This is not a production-readiness statement.

## Definition of done
| # | Item | Status | Limit |
|---|---|---|---|
| 1 | ATT&CK synchronization | VERIFIED | manual; official files |
| 2 | Technique mapping | VERIFIED | only finding and asset subjects are checked to exist |
| 3 | Threat profiles | VERIFIED | |
| 4 | Purple team campaigns | VERIFIED | campaign type rules are enforced |
| 5 | Control inventory | VERIFIED | |
| 6 | Connectors pass integration tests | PARTIAL | OpenSearch 2.11.1 and Elasticsearch 8.15.3 pass against real servers; six vendor adapters are unverified; see compatibility matrix |
| 7 | Telemetry ingestion | VERIFIED | |
| 8 | Normalization | PARTIAL | Zeek, Suricata, syslog and OpenTelemetry collector output checked for real; commercial vendor formats on synthetic records only |
| 9 | Rule registry | PARTIAL | existing platform-native rules not integrated |
| 10 | Sigma | VERIFIED | OpenSearch backend only |
| 11 | YARA | VERIFIED | process limits, no container sandbox |
| 12 | Suricata | VERIFIED | synthetic captures |
| 13 | SIEM queries | PARTIAL | ES\|QL and EQL pass on a real Elasticsearch; SPL and KQL have validators with unit tests, never run on a product (`PHASE_6_SIEM_QUERY_LANGUAGES.md`) |
| 14 | Rule lifecycle | VERIFIED | deployment is attested; no push to products |
| 15 | Approved validation scenarios | PARTIAL | scenario templates ship; a scenario that links an approved 4C module executes it, including in the real Docker sandbox (`PHASE_6_4D_EXECUTION_ENGINE.md`), but 4C's full precondition pipeline is not re-run and no `vm_results` row is produced |
| 16 | Versioned expected outcomes | VERIFIED | |
| 17 | Correlation | VERIFIED | agent observations are imported results, not live input |
| 18 | Prevention verification | VERIFIED | synthetic control events |
| 19 | Response measurement | VERIFIED | analyst-recorded times |
| 20 | Evidence-backed coverage | VERIFIED | |
| 21 | Effectiveness calculations | VERIFIED | |
| 22 | Gap management | VERIFIED | |
| 23 | Remediation and retest | VERIFIED | |
| 24 | Continuous validation | PARTIAL | tested as a service, with notifications; the scheduler loop was not observed live |
| 25 | AI rules require validation and approval | VERIFIED | structurally, with a test double |
| — | AI with a live model | PARTIAL | `qwen2.5-coder:7b` on CPU answered 11 of 12 tasks (1 timeout at 60 s); nothing was approved or deployed. Quality is limited: unrelated ATT&CK suggestions, an invalid Sigma draft, and the unknown-fact marker copied into a Suricata draft (now reported as a draft warning). Every draft needs human review |
| 26 | Attack graph integration | VERIFIED | API tests and the screen in a real browser |
| 27 | Evidence integrity | VERIFIED | local store in these tests |
| 28 | Backend APIs | VERIFIED | `PHASE_6_API_REFERENCE.md` |
| 29 | Migrations | VERIFIED on PostgreSQL | head 058 on 2026-11-26; later revisions belong to other work |
| 30 | Frontend on real data | PARTIAL | browser walkthrough 15 of 15 with no server errors on 2026-11-25 (before later fix work); teal theme (not crimson), no separate Guided mode |
| 31 | Tenant isolation | VERIFIED | |
| 32 | Security tests | VERIFIED | no external review |
| 33 | End-to-end acceptance | VERIFIED against OpenSearch | rerun 2026-11-25; events written by the test |
| 34 | Performance documented | VERIFIED | single host, 100k events |
| 35 | Regression | PARTIAL | see below |

## Latest regression (2026-11-25, clean containers, private PostgreSQL)
Full `tests/`: **2678 passed, 8 failed, 16 skipped** (`tests/platform_audit/test_api.py` is run separately because its file name clashes with another; 6 passed).

* Fixed and rerun: one stale Phase 5 platform test and one stale connector test.
* Passed on rerun: the campaign report history test (it was being edited during the run).
* Fixed and rerun: the integration secrets router test now sets its own `CREDENTIAL_ENCRYPTION_KEY`. The affected files then passed together (47 passed).
* Later fixed: `tests/binary_analysis/test_external_adapters.py` (the test now hides `yara-python` too). The three `tests/attack_engine` lab tests fail only inside a container without `SCAN_LOCALHOST_HOST=127.0.0.1`; with it the directory passes.
* Run separately and passed: execution engine with the real Docker sandbox (8), official ATT&CK + PostgreSQL (3), real Object-Lock S3 with evidence intelligence (94), OpenSearch (1), Elasticsearch 8.15.3 (1), live model (1).
* **No complete regression has passed on the current tree.** Later runs on 2026-11-25/26 were broken by files changing during the run, a segmentation fault in the mobile tests (fixed: `Database.close()` now waits for running work) and a Docker engine stop.

## What changed
* New: `siorf/purpleops/`, routers `purple_ops.py` and `attack_reference.py`, migrations 041-047, `/purple-ops` UI, tests under `tests/purpleops/`.
* New (2026-11-25): `siorf/purpleops/execution/` (Phase 6/4D execution engine), migration 050 (`px_executions`,
  `px_validations.execution_id`), `docker/purple-execution-sandbox/` - see `PHASE_6_4D_EXECUTION_ENGINE.md`.
* Changed: `rbac.py` (purple permissions), router registration and optional scheduler in `server.py`, `Dockerfile` (pySigma, backend, Suricata), `.env.example`, navigation.
* Security fixes made on the way (earlier platform code): campaign gate for purple-team execution and schedules, tenancy for lab-flow runs, secret masking, SSRF-safe client, Jira client, delete-endpoint row counts, evidence checkpoint race, campaign selector on the run page.
* ATT&CK dataset tested: Enterprise 20.1 (upgrade from 19.1), Mobile 20.1, ICS 20.1.

## Known limitations
* A validation reads at most `SIORF_PURPLEOPS_EVENT_CAP` events per window (default 200000; see `PHASE_6_4D_EXECUTION_ENGINE.md`).
* Secrets of the older integration module are encrypted only when a stable `CREDENTIAL_ENCRYPTION_KEY` is set. Workspace scoping for it: migration 051 (`PHASE_6_LEGACY_INTEGRATION_SECURITY_FIX.md`).
* The safe HTTP client covers integrations, webhooks and connectors only.
* Nothing was committed.
