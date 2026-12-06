# Analyst workflow

| Step | Where | Rule enforced by the server |
|---|---|---|
| 1 Synchronize ATT&CK | `POST /attack-intelligence/sync` | `purple:admin` |
| 2 Register control, source or connector | Security controls | connectors and sources need `purple:admin` |
| 3 Write or import rule; validate; add positive and negative cases; review; test | Detection engineering | author cannot review |
| 4 Create campaign, scope, rules of engagement, approval, activation | Campaign Governance (Phase 4A) | second person approves |
| 5 Attach purple team profile (type, controls, scenarios, assets) | Campaign studio | campaign lead |
| 6 Define scenario and expected outcomes; another person approves | Validation center | a version is immutable once used; new expectations are a new version |
| 7 Create and start validation | Validation center | `authorize_execution`: active campaign, role, scope, rules of engagement; refusal is recorded as `POLICY_BLOCKED` |
| 8 Perform the approved, non-destructive action; telemetry arrives | outside the platform | the validation marker can be included to confirm correlation |
| 9 Evaluate; review probable matches | Validation center | closing the window is explicit; evidence package stored |
| 10 Coverage, effectiveness and gaps update | automatic on completion | |
| 11 Triage, assign, remediate, mark ready, retest | Detection gaps | verified fixed only by a successful retest with evidence |
| 12 Report | Reports | stored body with SHA-256 |

## Campaign types
The eight types are recorded on the campaign profile and shown in reports. They do **not** change behaviour. Analysts, approvers, scope, execution window and emergency suspension are the Phase 4A campaign's own controls.

## Outcomes
Execution, telemetry, detection, prevention and response are separate dimensions (`PHASE_6_DETECTION_CORRELATION.md`). An unavailable source gives `SOURCE_UNAVAILABLE` / `INCONCLUSIVE`, never a detection failure.

## Continuous validation
Schedules (daily, weekly, monthly, or on rule/connector change) need approval by a second person, run inside an hour window (UTC), skip when the previous run is open or 20 validations are running, and re-check authorization with the approver's current permissions. `policy_change` can be selected but nothing in the platform fires it. "Notification" is only the recorded schedule run; no email or chat message is sent.
