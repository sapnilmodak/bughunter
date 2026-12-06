# Security And Safety Policy

Anaveshak must be used only on systems where the operator has explicit
authorization.

## Authorized Use

Allowed:

- Customer-owned applications.
- Customer-approved staging or production targets.
- Internal lab targets.
- Uploaded code/artifacts owned by the customer.
- Written third-party authorization from the asset owner.

Not allowed:

- Scanning arbitrary internet targets.
- Testing third-party systems without written permission.
- Running destructive payloads without explicit approval.
- Collecting or exporting unrelated sensitive data.

## Scope Control

Before scanning:

- Record target owner.
- Record domain/IP/wildcard.
- Record environment: dev/stage/prod.
- Record allowed test types.
- Record prohibited actions.
- Record test window and emergency contact.

## PoC And Exploit Controls

PoC execution should be:

- Admin-only.
- Disabled by default for first demos.
- Enabled only with written approval.
- Logged and reviewed after use.
- Stopped immediately if instability is observed.

## Data Handling

Sensitive data may appear in:

- Request/response evidence.
- Uploaded source archives.
- Secret-scan findings.
- Logs.
- Exported reports.

Required handling:

- Store inside customer environment.
- Limit user access by role.
- Use retention policy.
- Redact reports when sharing outside the security team.
- Delete pilot data at contract end if requested.

## Incident Response

If a scan causes unexpected behavior:

1. Stop or pause scan.
2. Capture scan ID and timestamps.
3. Notify customer owner.
4. Preserve logs.
5. Review module and target scope.
6. Document corrective action.

## Standard Disclaimer

"Testing results are limited to the agreed scope, scan configuration, target
state, and time of testing. Findings should be validated and prioritized by
the customer's security and engineering teams before production decisions."

