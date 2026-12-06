# End-to-end acceptance and regression results (2026-11-25)

## Test environment (disposable containers)
PostgreSQL 15; OpenSearch 2.11.1 with security enabled and a generated test CA; RustFS (S3, for the existing evidence tests); platform image extended with pySigma, the OpenSearch backend and Suricata (`tests/purpleops/acceptance/Dockerfile.test`).

## Acceptance workflow (`tests/purpleops/test_e2e_opensearch.py`): PASS
Over the HTTP API, with real permissions, membership and campaign governance (user authentication replaced by a test header).

| Spec step | Verified |
|---|---|
| 1 official ATT&CK 20.1 | yes (local official files) |
| 2-3 control and authorized connector | private address refused until allow-listed; wrong password 401; untrusted certificate refused; read-only user cannot write |
| 4-7 rule, syntax, positive/negative, approval | yes; converted query validated by the cluster and matching the same sample as the local evaluator |
| 8-11 campaign, scenario, expected outcomes, scope approval | yes |
| 12 controlled validation | **the events were written to OpenSearch by the test**, standing in for the analyst's action and the log shipper |
| 13-14 telemetry and alerts | pulled by the connector; second sync stored nothing |
| 15-16 correlation and evidence | NOT_DETECTED with stored, verifiable evidence |
| 17-18 coverage and confirmed gap | yes |
| 19-21 remediation, retest, verification | DETECTED → gap `verified_fixed`; deployment verified from telemetry |
| 22 report | JSON stored with hash, PDF export |

No commercial SIEM was used, and no real security product raised the alert.

## Browser walkthrough (`tests/purpleops/acceptance/`): PASS, 13 steps, 0 problems
Real login, production Next.js build, real API and PostgreSQL, Chromium: all twelve screens, rule tests, connector creation, gap lifecycle to retest, an unavailable-source result, report downloads, and no horizontal page scroll at 390 px on three screens. Run with the platform rate limits raised (`RATE_LIMIT_PER_USER`), because automated clicking exceeded the default 100 requests per minute. The purple team permission refusals are covered by API tests, not in the browser.

## Whole-repository regression
2576 passed, 4 failed, 1 skipped; `test_authz_diff_engine_lab.py` deselected and `platform_audit/test_api.py` ignored.

| Failure | Cause |
|---|---|
| `test_sqli_lab`, `test_ssrf_lab` (2) | need a lab server reachable from the container |
| `test_external_adapters` (1) | uncommitted work in `external_tools.py` (not part of this phase) |
| `agentfleet ... certificate_rotation` (1) | timing-dependent Phase 5 test (policy refresh can take one extra sync); test corrected, 50/50 runs and the agent suite pass |

After that run only that test file and a new effectiveness test changed; the repository was not run as a whole again.

## Migrations
PostgreSQL 15: upgrade to 047, downgrade to 041, upgrade to 047 (33 `px_*` tables). **SQLite:** `alembic upgrade head` against the existing local development database fails at the older migration 003 (`finding_assignments.scan_id` missing); the application itself creates SQLite tables without Alembic.
