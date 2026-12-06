# Architecture

Phase 6 is a package inside ANAVESHAK (`siorf/purpleops/`), not a separate product. It adds `px_*` tables (migrations 041-047) and reuses the platform for identity, RBAC, tenancy, campaigns, evidence, assets, the attack graph, AI settings, metrics and the web console.

## Services
| Spec service | Module |
|---|---|
| ATT&CK intelligence, mapping, threat profiles | `attack/`, `mapping.py`, `threats.py` |
| Security control registry | `controls.py` |
| Connectors | `connectors/service.py`, `connectors/adapters.py` |
| Telemetry ingestion and normalization | `telemetry/service.py`, `normalize.py`, `redact.py` |
| Rule registry, validation, lifecycle | `rules/service.py`, `rules/engines.py` |
| Scenarios, expected outcomes, campaign profile | `validation/definition.py`, `validation/service.py` |
| Correlation, prevention, response, latency | `validation/evaluate.py` (pure functions) |
| Coverage and effectiveness | `coverage.py` |
| Gaps, remediation, retest | `gaps.py` |
| Continuous validation | `schedules.py` |
| Evidence | `validation/service.py` through `CampaignService.store_artifact` (4A) and the 4E manifest hook |
| Graph overlay | `graph_overlay.py` |
| Reports | `reporting.py` |
| AI assistant | `ai.py` |
| Composition | `platform.py` |

API: `siorf/api/routers/purple_ops.py` and `attack_reference.py`. The older lab-flow routes (`purple_team.py`, UI `/purple-team`) keep their purpose. New UI: `/purple-ops` (`frontend/components/features/purple-ops/`).

## Boundaries
* The platform executes no offensive action. A validation records what an authorized person did (or what was already recorded) and evaluates telemetry. Unattended runs are limited to `passive_observation`.
* Phase 4D (isolated execution engine) and 4F (unified workspace) were never built. Nothing here executes modules; `external_module` is a method label with no link to a 4C result.
* External products are read-only: no rule deployment, no policy change.
* All work is synchronous in the API process; there is no new queue. The optional scheduler loop (`PURPLE_SCHEDULER_ENABLED`) runs due schedules and telemetry retention.

## Monitoring
Prometheus metrics `anaveshak_purple_*` (`metrics.py`): ingestion results, connector requests and healthy connectors, rule compile/test results, validations and running queue, correlation duration, coverage failures, schedule outcomes, report duration, evidence failures. Each is incremented where the event happens. Scraping them was not exercised in this work.
