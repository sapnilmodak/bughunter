#!/usr/bin/env python3
"""
Bootstrap database schema and optional seed data for deployments.

This script is safe to run multiple times. It ensures the configured database
connects, initializes built-in schema, runs migrations, and can optionally seed
an admin user plus built-in purple-team scenarios.
"""

import asyncio
import os
import time
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from siorf.storage.database_factory import create_database
from siorf.api.auth.password import hash_password
from siorf.api.services.purple_team_service import PurpleTeamService


async def main() -> None:
    db = create_database()
    await db.connect()

    admin_username = (os.getenv("SIORF_BOOTSTRAP_ADMIN_USERNAME") or "").strip()
    admin_password = (os.getenv("SIORF_BOOTSTRAP_ADMIN_PASSWORD") or "").strip()
    admin_user_id = (os.getenv("SIORF_BOOTSTRAP_ADMIN_ID") or "bootstrap-admin").strip()

    if admin_username and admin_password:
        now = time.time()
        existing_user = await db.fetchone(
            "SELECT * FROM users WHERE username = ?",
            (admin_username,),
        )
        await db.upsert_user(
            {
                "user_id": existing_user.get("user_id", admin_user_id) if existing_user else admin_user_id,
                "username": admin_username,
                "password_hash": hash_password(admin_password),
                "role": "admin",
                "active": True,
                "metadata": {"bootstrap": "scripts/bootstrap_db.py"},
                "created_at": existing_user.get("created_at", now) if existing_user else now,
                "updated_at": now,
            }
        )
        print(f"[OK] ensured admin user: {admin_username}")
    else:
        print("[INFO] admin bootstrap skipped; set SIORF_BOOTSTRAP_ADMIN_USERNAME and SIORF_BOOTSTRAP_ADMIN_PASSWORD to enable it")

    try:
        purple_team_service = PurpleTeamService(db)
        await purple_team_service.seed_builtin_scenarios()
        print("[OK] ensured built-in purple team scenarios")
    except Exception as exc:
        print(f"[WARN] purple team seed skipped: {exc}")

    print("[OK] database bootstrap complete")


if __name__ == "__main__":
    asyncio.run(main())
