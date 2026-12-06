# Gaps, remediation and retest

Categories: missing_telemetry, missing_rule, invalid_rule, rule_mismatch, delayed_detection, alert_routing_failure, prevention_failure, response_failure, unsupported_control, insufficient_evidence, stale_validation.

```
candidate -> open -> triaged -> assigned -> remediation_in_progress -> ready_for_retest -> retest_running -> verified_fixed -> closed
candidate -> dismissed
```
* Inconclusive results create only **candidates**.
* Identity of a gap: category, technique, asset, control set, scenario. A repeat adds an occurrence; after fixed/closed/dismissed it reopens and is marked a regression.
* Owner must be a workspace member. Marking ready needs a note; a rule revision, change reference and evidence artifact can be attached.
* A retest reuses the original scenario version, target, controls and context. `verified_fixed` only when the failed dimension succeeds with evidence (and is on time, or delivery is recorded, for those categories). Failure returns to remediation; inconclusive stays ready.
* The only other way to close is an exception requested with justification and expiry (≤ 1 year), approved by a different administrator. Expired exceptions reopen.
* Stale-validation gaps and exception expiry are evaluated by `POST /gaps/maintenance`; the scheduler loop does not call it.
* Retest *scheduling* is manual (create retest); change approval is a recorded reference, not an approval workflow.
