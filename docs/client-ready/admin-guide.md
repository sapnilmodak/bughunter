# Admin Guide

## Admin Responsibilities

The admin owns:

- Users and roles.
- Authorized target scope.
- API keys.
- Integrations.
- Retention and backups.
- Release upgrades.
- Audit review.

## Roles

Recommended role use:

- `admin`: platform owner, user management, system settings.
- `operator`: security analyst running scans and updating findings.
- `auditor`: read-only evidence and audit review.
- `viewer`: limited read-only reporting access.

## First-Day Setup

1. Log in as bootstrap admin.
2. Change password if bootstrap password was temporary.
3. Create named admin and operator accounts.
4. Disable or remove any temporary bootstrap-only account.
5. Create workspace.
6. Add authorized target.
7. Run a conservative smoke scan.
8. Export a report to confirm report pipeline.

## Authorized Targets

Before any live scan:

- Confirm written authorization.
- Add exact domain/IP/wildcard.
- Add scope notes and expiry.
- Keep aggressive testing disabled unless explicitly approved.

## API Keys

Use API keys for automation only.

Rules:

- Name every key by owner/system.
- Set expiration where possible.
- Revoke unused keys.
- Do not share admin keys with CI/CD if a narrower key works.

## Integrations

Configure only integrations required for the engagement:

- Slack for alerts.
- Jira for ticket handoff.
- GitHub/GitLab CI templates for pipeline scans.
- Webhooks for SIEM/SOAR.

Test each integration with a non-sensitive finding before production use.

## Audit Review

Review activity/audit logs for:

- New users.
- Role changes.
- API key creation.
- Target scope changes.
- PoC execution attempts.
- Bulk exports.

## Retention

Recommended defaults:

- Pilot findings: 90 days.
- Production findings: 180-365 days.
- Raw uploads: shortest period accepted by client policy.
- Logs: 30-90 days unless regulated retention applies.

## Break-Glass

If a scan behaves unexpectedly:

1. Pause or cancel the scan.
2. Disable aggressive modules.
3. Review logs.
4. Notify customer owner if scope might be affected.
5. Keep incident notes in the workspace.

