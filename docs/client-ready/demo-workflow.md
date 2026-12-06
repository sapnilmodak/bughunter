# End-to-End Demo Workflow

This is the recommended 25-35 minute client demo. Keep it operator-focused:
show that a security team can go from authorized scope to verified remediation
without jumping across tools.

## Demo Goal

Show a complete workflow:

Login -> add authorized target -> run recon or scan -> review findings ->
triage -> export report -> discuss remediation.

## Demo Setup

Prepare before the call:

- Admin user created through `scripts/bootstrap_db.py`.
- Workspace named after the prospect or "Acme Security Pilot".
- Authorized demo target such as DVWA, Juice Shop, WebGoat, or a client-approved staging app.
- One completed scan with meaningful findings.
- One generated report already available as a fallback.
- Browser zoom at 90-100 percent.

## Script

### 1. Login And Dashboard

Open the login page and sign in as an admin/operator.

Message to client:
"This is a private deployment. Scan data, files, and findings remain inside
your environment."

Show:

- Dashboard risk summary.
- Recent activity.
- Current scan/finding volume.
- Navigation breadth without spending time on every module.

### 2. Authorized Scope

Go to `Authorized Targets`.

Show:

- Target pattern.
- Scope notes.
- Expiry date.
- Active/inactive status.

Message:
"The scanner is built around explicit authorization. Operators cannot treat
internet scanning as a casual default workflow."

### 3. Recon Or New Scan

Go to `Recon -> New` or `Scans -> New`.

Recommended scan config:

- Target: approved demo app.
- Mode: conservative or standard.
- Modules: discovery, baseline detection, selected web checks.
- Avoid destructive PoC execution in a first demo.

Show:

- Target context.
- Scope guardrails.
- Module selection.
- Start scan.

### 4. Live Progress

Open scan detail.

Show:

- Phase progress.
- Endpoint console/logs.
- Findings appearing or completed status.

If live scan is slow, switch to a completed scan and say:
"For time, I will open a completed run from the same target profile."

### 5. Findings Review

Open findings.

Show:

- Severity filter.
- Evidence.
- Affected endpoint.
- Confidence indicators.
- Reproduction notes.
- Remediation guidance.

Client question to answer:
"How do we know this is not noise?"

Answer using evidence:
- request/response delta,
- matched condition,
- proof notes,
- scan module,
- confidence level,
- manual validation workflow.

### 6. Triage

Change status for one finding:

- Open -> Accepted Risk, or
- Open -> Fixed, or
- Add internal comment.

Message:
"The platform is not only detection; it keeps analyst decisions attached to
the finding history."

### 7. Report Export

Go to `Reports` or `Export`.

Generate or show:

- Executive summary.
- Technical details.
- Evidence.
- Remediation.
- Scope and disclaimers.

Message:
"This report can be handed to engineering or included in a client/security
assessment package."

### 8. Remediation Close

Open remediation guide for a finding.

Show:

- Fix guidance.
- Priority.
- Verification approach.

Close with:
"The paid pilot would validate this against your approved staging scope and
tune modules to your application profile."

## Demo Timing

- 3 minutes: positioning and login.
- 5 minutes: scope and scan setup.
- 5 minutes: progress and workflow.
- 10 minutes: findings, evidence, triage.
- 5 minutes: report and remediation.
- 5 minutes: pilot proposal and Q&A.

## Demo Do Not Do

- Do not claim every module is fully mature.
- Do not run aggressive exploit execution on a client call.
- Do not scan an unapproved target.
- Do not show raw secrets or private client data.
- Do not demo from a dirty local environment with personal `.env` values.

