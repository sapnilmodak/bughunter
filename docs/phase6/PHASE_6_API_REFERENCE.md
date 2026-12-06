# API reference

Generated from the registered routes. Tenant routes take `workspace_id` and check membership. Request schemas are in the OpenAPI document (`/docs`).
Errors: 401 unauthenticated, 403 permission or governance refusal, 404 unknown or other tenant, 409 state conflict, 413 too large, 422 invalid, 429 rate limit, 503 dependency unavailable.
POSTs are rate limited per user. There are no idempotency keys; ingestion is idempotent by de-duplication.

## ATT&CK reference

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/attack-intelligence/datasets` | purple:read |
| POST | `/api/v1/attack-intelligence/sync` | purple:admin |
| GET | `/api/v1/attack-intelligence/tactics` | purple:read |
| GET | `/api/v1/attack-intelligence/techniques` | purple:read |
| GET | `/api/v1/attack-intelligence/techniques/{technique_id}` | purple:read |
| GET | `/api/v1/attack-intelligence/groups` | purple:read |
| GET | `/api/v1/attack-intelligence/campaigns` | purple:read |
| GET | `/api/v1/attack-intelligence/entities/{external_id}` | purple:read |
| GET | `/api/v1/attack-intelligence/diff` | purple:read |

## Mappings and threat profiles

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/purple-team/mappings` | purple:read |
| POST | `/api/v1/purple-team/mappings` | purple:write |
| GET | `/api/v1/purple-team/mappings/{mapping_id}` | purple:read |
| POST | `/api/v1/purple-team/mappings/{mapping_id}/review` | purple:write |
| GET | `/api/v1/purple-team/threat-profiles` | purple:read |
| POST | `/api/v1/purple-team/threat-profiles` | purple:write |
| GET | `/api/v1/purple-team/threat-profiles/{profile_id}` | purple:read |
| GET | `/api/v1/purple-team/threat-profiles/{profile_id}/assessment` | purple:read |

## Validation platform

| Method | Path | Permission |
|---|---|---|
| GET | `/api/v1/purple-team/overview` | purple:read |
| GET | `/api/v1/purple-team/campaigns` | purple:read |
| POST | `/api/v1/purple-team/campaigns` | purple:write |
| GET | `/api/v1/purple-team/campaigns/{campaign_id}` | purple:read |
| GET | `/api/v1/purple-team/controls` | purple:read |
| POST | `/api/v1/purple-team/controls` | purple:write |
| GET | `/api/v1/purple-team/controls/{control_id}` | purple:read |
| PATCH | `/api/v1/purple-team/controls/{control_id}` | purple:write |
| POST | `/api/v1/purple-team/controls/{control_id}/assets` | purple:write |
| GET | `/api/v1/purple-team/controls/{control_id}/effectiveness` | purple:read |
| GET | `/api/v1/purple-team/effectiveness` | purple:read |
| GET | `/api/v1/purple-team/telemetry/sources` | purple:read |
| POST | `/api/v1/purple-team/telemetry/sources` | purple:admin |
| POST | `/api/v1/purple-team/telemetry/sources/{source_id}/rotate-token` | purple:admin |
| POST | `/api/v1/purple-team/telemetry/sources/{source_id}/enabled` | purple:admin |
| POST | `/api/v1/purple-team/telemetry/sources/{source_id}/import` | purple:write |
| GET | `/api/v1/purple-team/telemetry/events` | purple:read |
| GET | `/api/v1/purple-team/telemetry/events/{event_id}` | purple:read |
| GET | `/api/v1/purple-team/telemetry/dead-letters` | purple:read |
| POST | `/api/v1/purple-team/telemetry/dead-letters/{dl_id}/retry` | purple:write |
| POST | `/api/v1/purple-team/telemetry/dead-letters/{dl_id}/discard` | purple:write |
| POST | `/api/v1/purple-team/telemetry/retention/purge` | purple:admin |
| GET | `/api/v1/purple-team/connectors/compatibility` | purple:read |
| GET | `/api/v1/purple-team/connectors` | purple:read |
| POST | `/api/v1/purple-team/connectors` | purple:admin |
| GET | `/api/v1/purple-team/connectors/{connector_id}` | purple:read |
| PATCH | `/api/v1/purple-team/connectors/{connector_id}` | purple:admin |
| POST | `/api/v1/purple-team/connectors/{connector_id}/test` | purple:write |
| GET | `/api/v1/purple-team/connectors/{connector_id}/health` | purple:read |
| POST | `/api/v1/purple-team/connectors/{connector_id}/query` | purple:write |
| POST | `/api/v1/purple-team/connectors/{connector_id}/validate-query` | purple:write |
| POST | `/api/v1/purple-team/connectors/{connector_id}/fields` | purple:read |
| POST | `/api/v1/purple-team/connectors/{connector_id}/sync` | purple:write |
| GET | `/api/v1/purple-team/rules` | purple:read |
| POST | `/api/v1/purple-team/rules` | purple:write |
| GET | `/api/v1/purple-team/rules/{rule_id}` | purple:read |
| PATCH | `/api/v1/purple-team/rules/{rule_id}` | purple:write |
| GET | `/api/v1/purple-team/rules/{rule_id}/versions` | purple:read |
| POST | `/api/v1/purple-team/rules/{rule_id}/versions` | purple:write |
| GET | `/api/v1/purple-team/rules/{rule_id}/compare` | purple:read |
| POST | `/api/v1/purple-team/rules/{rule_id}/rollback` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/validate` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/request-approval` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/review` | purple:write |
| GET | `/api/v1/purple-team/rules/{rule_id}/cases` | purple:read |
| POST | `/api/v1/purple-team/rules/{rule_id}/cases` | purple:write |
| DELETE | `/api/v1/purple-team/rules/{rule_id}/cases/{case_id}` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/test` | purple:write |
| GET | `/api/v1/purple-team/rules/{rule_id}/test-runs` | purple:read |
| POST | `/api/v1/purple-team/rules/{rule_id}/approve-deployment` | purple:admin |
| POST | `/api/v1/purple-team/rules/{rule_id}/deployments/{deployment_id}/attest` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/deployments/{deployment_id}/verify` | purple:write |
| POST | `/api/v1/purple-team/rules/{rule_id}/retire` | purple:write |
| GET | `/api/v1/purple-team/validation-scenarios` | purple:read |
| POST | `/api/v1/purple-team/validation-scenarios` | purple:write |
| GET | `/api/v1/purple-team/validation-scenarios/{scenario_id}` | purple:read |
| POST | `/api/v1/purple-team/validation-scenarios/{scenario_id}/decision` | purple:write |
| GET | `/api/v1/purple-team/validations` | purple:read |
| POST | `/api/v1/purple-team/validations` | purple:write |
| GET | `/api/v1/purple-team/validations/{validation_id}` | purple:read |
| POST | `/api/v1/purple-team/validations/{validation_id}/start` | purple:write |
| POST | `/api/v1/purple-team/validations/{validation_id}/finish` | purple:write |
| POST | `/api/v1/purple-team/validations/{validation_id}/marks` | purple:write |
| POST | `/api/v1/purple-team/validations/{validation_id}/evaluate` | purple:write |
| GET | `/api/v1/purple-team/validations/{validation_id}/outcomes` | purple:read |
| GET | `/api/v1/purple-team/validations/{validation_id}/correlations` | purple:read |
| POST | `/api/v1/purple-team/validations/{validation_id}/correlations/{correlation_id}/review` | purple:write |
| GET | `/api/v1/purple-team/validations/{validation_id}/evidence` | purple:read |
| GET | `/api/v1/purple-team/coverage/matrix` | purple:read |
| GET | `/api/v1/purple-team/coverage/techniques/{technique_id}` | purple:read |
| GET | `/api/v1/purple-team/coverage/trends` | purple:read |
| POST | `/api/v1/purple-team/coverage/snapshots` | purple:write |
| GET | `/api/v1/purple-team/coverage/navigator-layer` | purple:read |
| GET | `/api/v1/purple-team/gaps` | purple:read |
| POST | `/api/v1/purple-team/gaps/maintenance` | purple:admin |
| GET | `/api/v1/purple-team/gaps/{gap_id}` | purple:read |
| POST | `/api/v1/purple-team/gaps/{gap_id}/transition` | purple:write |
| POST | `/api/v1/purple-team/gaps/{gap_id}/assign` | purple:write |
| POST | `/api/v1/purple-team/gaps/{gap_id}/remediation` | purple:write |
| POST | `/api/v1/purple-team/gaps/{gap_id}/retest` | purple:write |
| POST | `/api/v1/purple-team/gaps/{gap_id}/exception` | purple:write |
| POST | `/api/v1/purple-team/gaps/{gap_id}/exception/approve` | purple:admin |
| POST | `/api/v1/purple-team/gaps/{gap_id}/reopen` | purple:write |
| GET | `/api/v1/purple-team/schedules` | purple:read |
| POST | `/api/v1/purple-team/schedules` | purple:write |
| GET | `/api/v1/purple-team/schedules/{schedule_id}` | purple:read |
| POST | `/api/v1/purple-team/schedules/{schedule_id}/approve` | purple:write |
| POST | `/api/v1/purple-team/schedules/{schedule_id}/pause` | purple:write |
| POST | `/api/v1/purple-team/schedules/{schedule_id}/resume` | purple:write |
| GET | `/api/v1/purple-team/reports` | purple:read |
| POST | `/api/v1/purple-team/reports` | purple:write |
| GET | `/api/v1/purple-team/reports/{report_id}` | purple:read |
| GET | `/api/v1/purple-team/reports/{report_id}/export` | purple:read |
| GET | `/api/v1/purple-team/graph/assets/{asset_id}` | purple:read |
| GET | `/api/v1/purple-team/graph/analyses/{analysis_id}` | purple:read |
| GET | `/api/v1/purple-team/graph/analyses/{analysis_id}/paths/{path_id}` | purple:read |
| GET | `/api/v1/purple-team/ai/status` | purple:read |
| POST | `/api/v1/purple-team/ai/{task}` | purple:write |

## Telemetry ingestion

| Method | Path | Permission |
|---|---|---|
| POST | `/api/v1/purple-ingest/{source_id}` | ingest token |

The older lab-flow routes under `/api/v1/purple-team` (`flow`, `lab`, `scenarios`, `runs`) are separate; validation scenarios therefore live at `validation-scenarios`.
