# Enterprise Deployment Runbook

## Database And Migrations

- Use PostgreSQL for shared environments; SQLite is acceptable only for local analyst testing.
- Set `DATABASE_TYPE=postgresql` and `DATABASE_URL`, and keep `JWT_SECRET_KEY` stable across restarts. Alembic ignores `DATABASE_URL` unless `DATABASE_TYPE=postgresql`; without it a local SQLite file is migrated instead.
- In containers, `entrypoint.sh` runs `alembic upgrade head` on every start and refuses to start the API if it fails. Natively, run it yourself before starting the server. (`siorf.storage.migrations.migration_manager` also runs when the app opens the database, but only logs a warning on failure; it does not replace Alembic.)
- `scripts/deploy_remote.sh` writes a `pg_dump` to `<app_dir>.backups/` before replacing a release and keeps the old release in `<app_dir>.previous`. Old dumps are not pruned.
- Authenticated DAST profiles live in `authenticated_dast_profiles`; raw credentials must stay in a secret manager and be referenced by `env:NAME`, `file:path`, `vault:...`, `aws-sm:...`, `gcp-sm:...`, or `azure-kv:...`.

## Queue And Idempotency

- Scanner module runs accept `Idempotency-Key`; clients should send one per button click or CI job.
- Duplicate requests with the same key return the existing `run_id`.
- `scanner_module_runs.queue_attempts`, `locked_by`, and `locked_at` provide worker reliability evidence.

## Backup

- Back up the PostgreSQL database, uploaded artifacts, configured rulepacks, and secret-manager configuration.
- Do not back up raw browser passwords from client machines; only secret references belong in the DB.
- Recommended schedule: daily full database backup, hourly WAL/archive backup for production.

## Restore

1. Restore database backup.
2. Restore artifact/rulepack storage.
3. Restore secret manager entries with the same references.
4. Start API and confirm migrations report no pending failures.
5. Run an authenticated DAST profile replay export smoke check.

## Real-World Target Compatibility Checklist

- Login profile succeeds without storing plaintext secrets.
- SPA crawl graph contains route transitions, browser API calls, and form actions.
- Logout/destructive actions are skipped.
- CSRF token fields are detected for forms.
- Session expiry/auth-loss URLs are reported.
- Role A and Role B profiles can both produce replay bundles.
- Findings include proof badges, redacted request/response evidence, and retest history.
- Replay exports redact cookies, tokens, passwords, and authorization headers.
