# Coverage methodology

Per technique, first match wins:
1. Completed validations exist. Take the latest **conclusive** detection/prevention result per (scenario, asset):
   none → INCONCLUSIVE; all failed → VALIDATION_FAILED; mixed or partial → PARTIALLY_VALIDATED; all succeeded but one older than 90 days → STALE_VALIDATION; one lacks a stored evidence package → INCONCLUSIVE; a detection succeeded → DETECTION_VALIDATED; otherwise PREVENTION_VALIDATED.
2. No validation: required telemetry declared by an approved scenario and none received in 30 days → NO_TELEMETRY; a syntactically validated rule → RULE_AVAILABLE_UNTESTED; telemetry present → NO_DETECTION_RULE; otherwise NOT_ASSESSED.

Rules and mappings never count as validated coverage. A sub-technique result does not roll up to its parent. The percentage's denominator is every active technique and sub-technique in the dataset version (706 for Enterprise 20.1), so it changes with dataset updates.

Filters: domain, campaign, control, one asset, tactic, technique, threat profile, status, evidence presence, date range. Filtering by an asset *group* is not exposed.
History: snapshots taken on request (not automatically). Export: ATT&CK Navigator layer 4.5 (file generated; not loaded into the MITRE Navigator application during testing).
