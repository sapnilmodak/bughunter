# Correlation and outcomes (method `correlation/1`)

Candidates: events from the enabled sources of the selected controls between start and window end, widened by the clock uncertainty. An expectation is satisfied only when category (events, prevention) and every `match` field agree; a detection also needs the rule identifier.

| Confidence | Condition | Counts? |
|---|---|---|
| confirmed (1.0) | carries the validation id or marker | yes |
| confirmed (0.85) | same asset/host **and** same user or source address | yes |
| probable | only asset/host, or only user/address; or already counted for an earlier run of the same scenario | only after analyst confirmation |
| candidate | only expected fields and time window | never |
| excluded | different host, user, address, asset or validation id | not stored |

Analyst decisions need a reason and apply at the next evaluation.

## Outcomes
* Telemetry: OBSERVED, PARTIAL, NOT_OBSERVED, SOURCE_UNAVAILABLE, INCONCLUSIVE
* Detection: DETECTED, PARTIALLY_DETECTED, NOT_DETECTED, NOT_APPLICABLE, INCONCLUSIVE
* A negative result needs a closed window **and** a source shown to work: it delivered data after the start, or its connector completed a sync after the window. With selected controls, each needs one.
* More than 5000 candidate events in a window: absence cannot be concluded.
* Prevention: only a confirmed control decision counts (`blocked` → PREVENTED, `allowed`/`success` → NOT_PREVENTED, otherwise INCONCLUSIVE). A missing event or failed connection proves nothing.
* Response: from analyst-recorded steps with references. NOT_RESPONDED only when someone records it after the deadline.

## Latency
Formulas are returned with each value. A missing timestamp gives "unavailable", never zero. An interval more negative than the clock uncertainty is reported as unsynchronized clocks. Detection latency is measured from validation start to the detection event time; "alert created" is that same event time, because sources do not report a separate creation time.

Agent observations (Phase 5) are not a correlation input yet.
