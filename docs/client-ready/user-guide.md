# User Guide

This guide is for analysts and security engineers.

## Daily Workflow

1. Review dashboard.
2. Check active scans.
3. Triage new High/Critical findings.
4. Validate evidence.
5. Add remediation notes.
6. Export or share report.
7. Re-scan after fixes.

## Running A Scan

1. Confirm target is authorized.
2. Open `Scans -> New` or a module-specific upload page.
3. Choose conservative or standard profile for first run.
4. Start scan.
5. Monitor progress.
6. Open completed scan detail.

## Reviewing Findings

For each important finding, check:

- Severity.
- Confidence.
- Endpoint/file/package.
- Evidence.
- Reproduction notes.
- Suggested remediation.

Triage statuses:

- `open`: needs action.
- `fixed`: remediation complete or verified.
- `false_positive`: not exploitable/applicable.
- `accepted_risk`: business accepted temporarily or permanently.

## Writing Useful Comments

Good comment:

"Validated on staging 2026-07-22. Reflected payload executes in Chrome after
the search parameter is rendered. Engineering ticket SEC-123 opened."

Weak comment:

"Looks bad."

## Exporting Reports

Use reports for:

- Executive summary.
- Engineering remediation.
- Compliance evidence.
- Client handoff.

Before exporting:

- Remove false positives.
- Add status for important findings.
- Confirm scope and dates.
- Add limitations if any module was heuristic or beta.

## Re-Test Workflow

1. Engineering applies fix.
2. Analyst marks finding as pending verification in comments.
3. Re-run targeted scan.
4. Compare old vs new findings.
5. Mark fixed only after evidence confirms it.

