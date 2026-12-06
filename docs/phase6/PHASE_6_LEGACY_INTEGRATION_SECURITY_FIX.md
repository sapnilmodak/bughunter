# Legacy integrations module: encryption + tenant scoping fix

Context: `docs/phase6/PHASE_6_COMPLETION_REPORT.md` ("Known limitations") and
`docs/phase6/PHASE_6_READINESS.md` ("Pre-existing security issues found during the
audit", #2) both flagged that the **older** `siorf/integrations/` module (Jira,
Slack, GitHub, HackerOne connectors - not `siorf/purpleops/connectors/`, which
already encrypted its secrets and required a `workspace_id`) stored
integration/webhook credentials **unencrypted** and that integrations were
**instance-wide** (no workspace/tenant column at all).

This document describes exactly what changed, what an operator still has to do,
and what remains true in the meantime. It does not claim the fix is retroactive by
itself - see "What is NOT automatic" below.

## 1. Encryption at rest

This part was **already fixed before this change**, inside the same uncommitted
working tree (`siorf/integrations/sync.py`, `siorf/api/routers/integrations.py`,
`siorf/api/server.py`), by encrypting each secret VALUE in place inside the
existing `integrations.config` JSON TEXT column:

* `sync.is_secret_key(key)` recognises secret field names (password, token,
  api_key, webhook_url, signing_secret, etc. - by pattern, at any nesting depth).
* `sync.encrypt_config(cfg)` / `decrypt_config(cfg)` walk the config and
  Fernet-encrypt/decrypt each secret value with
  `siorf.utils.credential_crypto.encrypt_credential` / `decrypt_credential` (the
  same helper `siorf/purpleops/connectors/service.py._encrypt` uses), prefixing
  ciphertext with `"enc:"`. Idempotent; a value that fails to decrypt (wrong/missing
  key) is left exactly as stored rather than destroyed.
* `sync.dump_config` / `load_config` wrap those for every `integrations.config`
  read/write; `siorf/api/routers/integrations.py` already goes through these
  (not raw `json.dumps`/`json.loads`) on every endpoint.
* `encrypt_stored_integrations(db)` migrates any still-plaintext row and is run
  once, quietly, at every API startup (`siorf/api/server.py`, "Encrypt secrets of
  integrations saved before encryption at rest existed").
* Tests already existed for this: `tests/integrations/test_integration_secrets.py`
  (masking, round-trip, legacy-row migration, idempotency, "no stable key -> no
  encryption" case) and `tests/integrations/test_webhook_sync.py`.

**There is no separate ciphertext-blob column.** The `config` column holds the
same JSON document before and after; only the secret values inside it change
shape. This is why migration 051 (below) does not add an encrypted-secret column -
there was nothing left for it to add for that part.

Operators who want to run that migration explicitly (with a dry run first) instead
of relying on the automatic startup pass can use the new script:

```
scripts/migrate_integration_secrets_encrypt.py
```

Usage:

```
# Dry run (default) - reports what would change, writes nothing:
DATABASE_TYPE=sqlite DATABASE_PATH=./siorf.db CREDENTIAL_ENCRYPTION_KEY=<key> \
    python scripts/migrate_integration_secrets_encrypt.py

# Apply for real:
DATABASE_TYPE=sqlite DATABASE_PATH=./siorf.db CREDENTIAL_ENCRYPTION_KEY=<key> \
    python scripts/migrate_integration_secrets_encrypt.py --apply

# Postgres:
DATABASE_TYPE=postgresql DATABASE_URL=postgresql://... CREDENTIAL_ENCRYPTION_KEY=<key> \
    python scripts/migrate_integration_secrets_encrypt.py --apply
```

It refuses to run unless `DATABASE_TYPE` or `DATABASE_URL` is set (or `--db-path`
is passed explicitly) - this project's standing gotcha is that
`create_database()` otherwise defaults to `./siorf.db`, which, run carelessly from
the repo root, is the repository's own development database. It also refuses to
encrypt anything unless `CREDENTIAL_ENCRYPTION_KEY` is a real, stable key (not
unset, not the placeholder, not the per-process development fallback that doesn't
survive a restart) - a schema/data migration must never silently lose data because
the key was missing or misconfigured.

### Additional secret-exposure fix found along the way

`POST /api/v1/integrations/{id}/test` returned the probed external endpoint's raw
response body (`response_saved`) to the caller **without** the same secret-aware
redaction already applied to the `message` field and to what gets written into
`integration_logs`. Some webhook/test endpoints echo request headers or parameters
back in their response body, so this was a real (if narrow) path for a configured
secret to leave the server unredacted in an API response. Fixed in
`siorf/api/routers/integrations.py::test_integration` by running
`response_saved` through the same `redact_text(..., config)` as `message`.
`siorf/integrations/connector_executor.py` itself was checked and does not log any
request/response body via `logger`/`print` - the only exposure was this one
API-response field.

## 2. Tenant (workspace) scoping - the part this change actually adds

Before this change, `integrations` had **no workspace/tenant column at all**: any
authenticated user with `SETTINGS_READ`/`SETTINGS_UPDATE` could list, read, test,
update, or delete **any** workspace's configured integration, and the inbound
Jira/Slack webhooks assumed there was at most one enabled integration of each type
on the whole instance.

### Migration

`alembic/versions/051_integrations_encrypt_and_scope.py` (revision `051`, down
revision `050`):

* Adds `integrations.workspace_id` (`TEXT`, nullable, indexed).
* **Nullable, not backfilled.** Existing rows have no notion of a workspace, so
  there is no correct value to assign them automatically - guessing one would
  misattribute someone's integration to the wrong tenant, which is worse than
  leaving it unscoped. An operator who wants a specific legacy integration
  attributed to a workspace must do that explicitly:
  `UPDATE integrations SET workspace_id = '<ws>' WHERE integration_id = '<id>';`
* Mirrors migration `026`'s "add a nullable workspace_id, index it, best-effort on
  both dialects" convention, and `032`'s `batch_alter_table` downgrade pattern
  (needed for SQLite, which has no native `DROP COLUMN` outside batch mode).
* `siorf/storage/database.py`'s own schema bootstrap (used outside Alembic, e.g. a
  fresh SQLite file) was updated the same way: the `CREATE TABLE integrations`
  statement now includes `workspace_id TEXT` directly, plus a best-effort
  `ALTER TABLE ... ADD COLUMN` for a database that already has the table without
  it.

### What "no workspace = admin-only" means here

Every endpoint in `siorf/api/routers/integrations.py` that reads or writes an
`integrations` row now takes a required `workspace_id` query parameter and calls
`siorf.api.auth.rbac.enforce_workspace` (the same tenancy primitive
`siorf/api/routers/campaigns.py`, `reasoning.py`, `identity.py`, etc. already use) -
raising 422 if it's missing and 403 if the caller isn't a member of that workspace
(platform admins bypass the membership check, as `enforce_workspace` always has).

A query against a *member's own workspace* only ever matches rows with that exact
`workspace_id`. A **platform admin**, additionally, can also reach rows where
`workspace_id IS NULL` (the legacy, pre-051 rows) - under whichever workspace they
happen to query as, since those rows don't belong to any workspace yet. This is
implemented once, as `_ws_filter(current_user, ws)` in the router, and used by
every read/update/delete/test/rotate/logs endpoint.

Endpoints changed: `GET /integrations`, `POST /integrations`,
`GET/PUT/DELETE /integrations/{id}`, `POST /integrations/{id}/test`,
`POST /integrations/{id}/webhook-secret/rotate`, `GET /integrations/{id}/logs`,
`POST /jira/create-issue`, `POST /slack/send`.

### Inbound webhooks: no authenticated caller, so no "caller's workspace"

`POST /webhooks/jira` and `POST /webhooks/slack` have no authenticated caller - an
external service posts to them directly. Before this change they assumed a single
enabled integration of that type existed on the **entire instance**
(`... LIMIT 1`), which silently breaks the moment a second workspace configures its
own Jira/Slack integration (the webhook would authenticate against whichever one
happened to be `LIMIT 1`, not necessarily the one whose secret was presented).

Fixed by iterating every enabled integration of that type - narrowed to an
optional `?workspace_id=` on the webhook URL when the operator configured one - and
accepting the first whose own secret verifies against what was presented (constant-
time compare per candidate, same `verify_jira_webhook_secret` /
`verify_slack_inbound` as before). The matched row's own `workspace_id` is what
gets used for the resulting `integration_links` write. This still fails closed:
no candidate matching -> 401, exactly as when there was only one row to check
before.

### What is deliberately **not** scoped yet (honest residual gaps)

* `GET /integrations/links` (`integration_links`) and `GET /jira/issues`
  (`jira_issues`) are unchanged - still instance-wide. Neither table stores a
  credential (they hold ticket/thread references: external IDs, URLs, fingerprints,
  statuses), so the security issue this change targets (credential exposure) does
  not apply to them, but they are still cross-tenant **metadata** leakage (which
  scan/finding a given external ticket is linked to) that a future change should
  close with its own `workspace_id` column and migration. Flagging this explicitly
  rather than implying the whole module is now tenant-isolated.
* `siorf/integrations/github.py` and `hackerone.py` never read/write the
  `integrations` table's credential column themselves (GitHub issue/PR creation
  and HackerOne header injection both take their config directly from the caller;
  the only DB writes they do are `finding_metadata` links, which carry no
  credential), so there was nothing to change in either file for this fix.

## 3. What is NOT automatic - operator checklist

1. **Secrets**: run `scripts/migrate_integration_secrets_encrypt.py` (dry run
   first) if you don't want to wait for/rely on the automatic startup pass, or to
   get a written record of exactly which rows had plaintext secrets.
2. **Tenancy**: after migration 051 runs, every *existing* integration has
   `workspace_id = NULL` and is reachable **only by a platform admin** until
   someone explicitly assigns it: `UPDATE integrations SET workspace_id = ? WHERE
   integration_id = ?`. Ordinary workspace members will not see it in
   `GET /integrations` and cannot test/update/delete it until it's assigned.
3. **Webhooks**: if more than one workspace will have its own Jira/Slack
   integration, configure each one's webhook URL with the workspace-specific
   `?workspace_id=` query parameter in Jira/Slack's own webhook settings so the
   candidate search narrows immediately; it still works without it (by matching on
   the secret alone), just checks more rows per inbound request.

## 4. Tests

* `tests/integrations/test_integration_secrets.py` (pre-existing; updated here to
  pass an explicit `workspace_id` and an admin actor, since `get_integration` /
  `update_integration` / `create_integration` now require a workspace).
* `tests/integrations/test_integration_workspace_scope.py` (new): cross-workspace
  isolation for create/list/get/update/rotate/delete, `workspace_id` required
  (422), a non-member rejected outright (403), a legacy `workspace_id IS NULL` row
  reachable only by an admin, and the inbound Jira/Slack webhooks matching the
  correct workspace's integration by secret (not by being first) and failing
  closed on no match.
* `tests/integrations/test_migration_051.py` (new): migration 051's `upgrade()`/
  `downgrade()` run for real against a throwaway SQLite database - adds the
  nullable column without guessing existing rows, is idempotent, and downgrades
  cleanly (via batch mode) without losing the row itself. **This one runs
  natively** (no FastAPI/cryptography import involved) - see the main report for
  actual output.

The workspace-scope and secrets tests import `siorf.api.routers.integrations`,
which imports FastAPI (`orjson`) and, transitively, `siorf.storage.postgres`
(`asyncpg`) and `cryptography`'s Rust extension - all three are blocked by this
machine's Windows Application Control policy outside Docker (this project's
standing environment note). Run them in the `siorf-api` container:

```
docker compose exec siorf-api pytest tests/integrations -q
```

(or `docker exec siorf-api pytest tests/integrations -q` if the stack is already
up without compose in front of it).
