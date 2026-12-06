#!/usr/bin/env python3
"""
One-time (but safe to re-run) maintenance script: encrypt any still-plaintext
secret fields inside `integrations.config` with the platform's credential key.

Context
-------
siorf/integrations/sync.py already encrypts secret fields at rest going forward
(encrypt_config()/dump_config(), used by every write in siorf/api/routers/
integrations.py) and the API also runs `encrypt_stored_integrations()` once, quietly,
at every startup (see siorf/api/server.py). This script exists for an operator who
wants that migration to run EXPLICITLY, with a dry run first and a clear log of what
it touched, instead of relying on the silent startup pass - per this project's rule
that a schema/data migration must never silently lose data if the encryption key is
missing or misconfigured. If CREDENTIAL_ENCRYPTION_KEY is not a real, stable key
(unset, the placeholder, or on the auto-generated per-process development fallback),
this script changes NOTHING and says so - it never encrypts with a key that cannot
be guaranteed to still exist on the next run, which would make the "encrypted" row
permanently unreadable.

There is no separate plaintext-vs-encrypted COLUMN to migrate between: the `config`
TEXT column holds the same JSON document before and after, with each secret VALUE
replaced in place by an "enc:" + Fernet-ciphertext string (see sync.encrypt_config).
So this script reads `config`, computes what it would look like encrypted, and - only
with --apply - writes that back to the same column. Nothing is ever cleared/dropped;
an unencryptable value (no key configured) is left exactly as stored.

Usage
-----
    # Dry run (default): report what WOULD change, write nothing.
    DATABASE_TYPE=sqlite DATABASE_PATH=./siorf.db CREDENTIAL_ENCRYPTION_KEY=... \\
        python scripts/migrate_integration_secrets_encrypt.py

    # Apply for real.
    DATABASE_TYPE=sqlite DATABASE_PATH=./siorf.db CREDENTIAL_ENCRYPTION_KEY=... \\
        python scripts/migrate_integration_secrets_encrypt.py --apply

    # Postgres:
    DATABASE_TYPE=postgresql DATABASE_URL=postgresql://... CREDENTIAL_ENCRYPTION_KEY=... \\
        python scripts/migrate_integration_secrets_encrypt.py --apply

Safety
------
* Refuses to run at all unless DATABASE_TYPE or DATABASE_URL is set in the
  environment (this project's standing gotcha: create_database() otherwise
  defaults to a SQLite file named "siorf.db" relative to the current directory,
  which - run carelessly from the repo root - IS the repository's own development
  database). Pass --db-path explicitly to override this check for a one-off SQLite
  file instead.
* Refuses to encrypt anything unless CREDENTIAL_ENCRYPTION_KEY is set to a real key
  (not unset, not the "default-placeholder" value, and not silently using the
  in-memory development fallback key siorf.utils.credential_crypto generates when
  none is configured - that key does not survive a restart, so anything encrypted
  with it would become permanently unreadable).
* Default is --dry-run; --apply is required to write anything.
* Also reports (read-only, informational) how many integrations rows have
  workspace_id IS NULL (pre-migration-051 rows). This script does not assign a
  workspace to them - see the migration's own docstring for why not.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import asyncio  # noqa: E402


def _have_a_real_key() -> bool:
    key = os.getenv("CREDENTIAL_ENCRYPTION_KEY")
    return bool(key) and key != "default-placeholder"


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apply", action="store_true", help="Write the encrypted config back. Without this flag, nothing is written (dry run).")
    p.add_argument("--db-path", default=None, help="Override DATABASE_PATH for a one-off SQLite file (bypasses the DATABASE_TYPE/DATABASE_URL safety check).")
    p.add_argument("--limit", type=int, default=None, help="Only consider the first N rows (by integration_id), for a staged rollout.")
    return p.parse_args()


async def _amain(args: argparse.Namespace) -> int:
    if args.db_path:
        os.environ["DATABASE_TYPE"] = "sqlite"
        os.environ["DATABASE_PATH"] = args.db_path
    elif not (os.getenv("DATABASE_TYPE") or os.getenv("DATABASE_URL")):
        print(
            "Refusing to run: neither DATABASE_TYPE nor DATABASE_URL is set, so create_database() "
            "would default to ./siorf.db - this project's standing gotcha for accidentally hitting "
            "the repository's own development database. Set DATABASE_TYPE=sqlite (plus DATABASE_PATH "
            "for a specific file) or DATABASE_TYPE=postgresql (plus DATABASE_URL), or pass --db-path "
            "for an explicit one-off SQLite file.",
            file=sys.stderr,
        )
        return 2

    from siorf.integrations.sync import dump_config, is_secret_key
    from siorf.storage.database_factory import create_database

    can_encrypt = _have_a_real_key()
    if not can_encrypt:
        print(
            "CREDENTIAL_ENCRYPTION_KEY is not set to a real key (unset, the placeholder, or relying on "
            "the per-process development fallback). Nothing will be encrypted this run - that fallback "
            "key does not survive a restart, so encrypting with it would make these rows permanently "
            "undecryptable. Set a stable key and re-run.",
            file=sys.stderr,
        )

    db = create_database()
    await db.connect()
    try:
        rows = await db.fetchall("SELECT integration_id, name, type, config FROM integrations ORDER BY integration_id")
        rows = rows or []
        if args.limit is not None:
            rows = rows[: args.limit]

        unscoped = (await db.fetchone("SELECT COUNT(*) AS n FROM integrations WHERE workspace_id IS NULL"))["n"]
        print(f"{len(rows)} integration row(s) considered. {unscoped} row(s) have no workspace_id (admin-only; not changed by this script - see migration 051).")

        if not can_encrypt:
            return 1

        changed, skipped_no_secrets, would_still_be_plaintext = 0, 0, 0
        for row in rows:
            iid, name, itype = row["integration_id"], row["name"], row["type"]
            if not row["config"]:
                continue
            try:
                cfg = json.loads(row["config"])
            except (ValueError, TypeError):
                print(f"  [{iid}] ({itype}/{name}): config is not valid JSON, skipping")
                continue

            plaintext_secret_keys = sorted({k for k in cfg if is_secret_key(k) and isinstance(cfg.get(k), str) and cfg[k] and not cfg[k].startswith("enc:")})
            new_config = dump_config(cfg)
            if new_config == row["config"]:
                skipped_no_secrets += 1
                continue

            action = "would encrypt" if not args.apply else "encrypted"
            print(f"  [{iid}] ({itype}/{name}): {action} field(s) {plaintext_secret_keys or '(nested)'}")
            if args.apply:
                await db.execute("UPDATE integrations SET config = ? WHERE integration_id = ?", (new_config, iid))
                # Re-check: a value left plaintext here means no usable key was configured for it specifically
                # (shouldn't happen given the guard above, but never claim success silently if it does).
                if json.loads(new_config) == cfg:
                    would_still_be_plaintext += 1
            changed += 1

        verb = "Encrypted" if args.apply else "Would encrypt"
        print(f"{verb} secret field(s) in {changed} row(s); {skipped_no_secrets} row(s) already had nothing left to encrypt.")
        if would_still_be_plaintext:
            print(f"WARNING: {would_still_be_plaintext} row(s) still came back plaintext after the write - check CREDENTIAL_ENCRYPTION_KEY.", file=sys.stderr)
        if not args.apply and changed:
            print("This was a dry run. Re-run with --apply to write these changes.")
        return 0
    finally:
        await db.close()


def main() -> int:
    return asyncio.run(_amain(_parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
