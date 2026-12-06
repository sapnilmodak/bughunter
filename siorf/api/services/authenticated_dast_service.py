"""DB-backed service for authenticated DAST login profiles."""

from __future__ import annotations

import json
import os
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from siorf.api.services.record_tenancy import RecordAccess, owner_id
from siorf.api.services.scan_tenancy import ensure_tenant_column
from siorf.discovery.authenticated_dast import build_login_replay_bundle, redact_login_profile
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase


RAW_SECRET_KEYS = {"username", "password", "token", "secret", "api_key", "authorization", "cookie"}


class AuthenticatedDastProfileService:
    """Persist login profiles in DB, with a local JSON fallback for isolated tests.

    ``access`` limits what one user may see; ``None`` is for trusted internal callers.
    """

    def __init__(
        self,
        db: "Database | PostgreSQLDatabase | None" = None,
        store_path: Optional[Path] = None,
    ):
        self.db = db
        self._tenant_column_ready = False
        default_path = Path(os.getenv("SIORF_AUTH_DAST_PROFILE_STORE", "data/authenticated_dast_profiles.json"))
        self.store_path = store_path or default_path

    async def _ensure_table_exists(self) -> None:
        if not self.db:
            return
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if hasattr(self.db, "_conn") and self.db._conn is None:
                    await self.db.connect()
                elif hasattr(self.db, "_pool") and self.db._pool is None:
                    await self.db.connect()
            except Exception:
                pass
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS authenticated_dast_profiles (
                profile_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                login_url TEXT NOT NULL,
                username_selector TEXT NOT NULL,
                password_selector TEXT NOT NULL,
                submit_selector TEXT,
                success_indicator TEXT,
                username_secret_ref TEXT NOT NULL,
                password_secret_ref TEXT NOT NULL,
                target_scope TEXT,
                notes TEXT,
                created_by TEXT,
                updated_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            "CREATE INDEX IF NOT EXISTS ix_authenticated_dast_profiles_scope ON authenticated_dast_profiles(target_scope)"
        )
        if not self._tenant_column_ready:
            await ensure_tenant_column(self.db, "authenticated_dast_profiles")
            self._tenant_column_ready = True

    def _read_store(self) -> Dict[str, Any]:
        if not self.store_path.exists():
            return {"profiles": []}
        try:
            return json.loads(self.store_path.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            return {"profiles": []}

    def _write_store(self, store: Dict[str, Any]) -> None:
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=str(self.store_path.parent),
            delete=False,
            suffix=".tmp",
        ) as tmp:
            json.dump(store, tmp, indent=2, sort_keys=True)
            tmp_path = Path(tmp.name)
        tmp_path.replace(self.store_path)

    def _validate_payload(self, payload: Dict[str, Any]) -> None:
        raw_keys = RAW_SECRET_KEYS.intersection(payload.keys())
        if raw_keys:
            raise ValueError(f"Raw secret fields are not allowed in saved profiles: {', '.join(sorted(raw_keys))}")
        if not payload.get("username_secret_ref") or not payload.get("password_secret_ref"):
            raise ValueError("username_secret_ref and password_secret_ref are required for saved login profiles")

    def _row_to_profile(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return redact_login_profile(
            {
                "id": row.get("profile_id"),
                "name": row.get("name"),
                "login_url": row.get("login_url"),
                "username_selector": row.get("username_selector"),
                "password_selector": row.get("password_selector"),
                "submit_selector": row.get("submit_selector"),
                "success_indicator": row.get("success_indicator"),
                "username_secret_ref": row.get("username_secret_ref"),
                "password_secret_ref": row.get("password_secret_ref"),
                "target_scope": row.get("target_scope"),
                "notes": row.get("notes"),
                "created_at": row.get("created_at"),
                "updated_at": row.get("updated_at"),
            }
        )

    @staticmethod
    def _visible(record: Dict[str, Any], access: Optional[RecordAccess]) -> bool:
        return access is None or access.allows(record.get("tenant_workspace_id"), record.get("created_by"))

    @staticmethod
    def _from_store(profile: Dict[str, Any]) -> Dict[str, Any]:
        return redact_login_profile(
            {k: v for k, v in profile.items() if k not in ("created_by", "tenant_workspace_id")}
        )

    async def list_profiles(self, access: Optional[RecordAccess] = None) -> List[Dict[str, Any]]:
        if not self.db:
            return [
                self._from_store(profile)
                for profile in self._read_store().get("profiles", [])
                if self._visible(profile, access)
            ]
        await self._ensure_table_exists()
        clauses, params = access.sql() if access is not None else ([], [])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = await self.db.fetchall(
            f"SELECT * FROM authenticated_dast_profiles{where} ORDER BY updated_at DESC, created_at DESC",
            tuple(params),
        )
        return [self._row_to_profile(row) for row in rows]

    async def get_profile(
        self, profile_id: str, access: Optional[RecordAccess] = None
    ) -> Optional[Dict[str, Any]]:
        if not self.db:
            for profile in self._read_store().get("profiles", []):
                if profile.get("id") == profile_id and self._visible(profile, access):
                    return self._from_store(profile)
            return None
        await self._ensure_table_exists()
        row = await self.db.fetchone(
            "SELECT * FROM authenticated_dast_profiles WHERE profile_id = ?",
            (profile_id,),
        )
        return self._row_to_profile(row) if row and self._visible(row, access) else None

    async def create_profile(
        self,
        payload: Dict[str, Any],
        user_id: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        self._validate_payload(payload)
        now = time.time()
        profile_id = payload.get("id") or str(uuid.uuid4())
        profile = {
            "id": profile_id,
            "name": payload["name"],
            "login_url": payload["login_url"],
            "username_selector": payload["username_selector"],
            "password_selector": payload["password_selector"],
            "submit_selector": payload.get("submit_selector") or "button[type=submit], input[type=submit]",
            "success_indicator": payload.get("success_indicator"),
            "username_secret_ref": payload["username_secret_ref"],
            "password_secret_ref": payload["password_secret_ref"],
            "target_scope": payload.get("target_scope"),
            "notes": payload.get("notes"),
            "created_at": now,
            "updated_at": now,
        }

        if not self.db:
            store = self._read_store()
            profiles = [item for item in store.get("profiles", []) if item.get("id") != profile_id]
            profiles.append(
                {**profile, "created_by": owner_id(user_id), "tenant_workspace_id": tenant_workspace_id}
            )
            store["profiles"] = profiles
            self._write_store(store)
            return redact_login_profile(profile)

        await self._ensure_table_exists()
        await self.db.execute(
            """
            INSERT INTO authenticated_dast_profiles (
                profile_id, name, login_url, username_selector, password_selector,
                submit_selector, success_indicator, username_secret_ref, password_secret_ref,
                target_scope, notes, created_by, updated_by, created_at, updated_at, tenant_workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(profile_id) DO UPDATE SET
                name=excluded.name,
                login_url=excluded.login_url,
                username_selector=excluded.username_selector,
                password_selector=excluded.password_selector,
                submit_selector=excluded.submit_selector,
                success_indicator=excluded.success_indicator,
                username_secret_ref=excluded.username_secret_ref,
                password_secret_ref=excluded.password_secret_ref,
                target_scope=excluded.target_scope,
                notes=excluded.notes,
                updated_by=excluded.updated_by,
                updated_at=excluded.updated_at
            """,
            (
                profile_id,
                profile["name"],
                profile["login_url"],
                profile["username_selector"],
                profile["password_selector"],
                profile.get("submit_selector"),
                profile.get("success_indicator"),
                profile["username_secret_ref"],
                profile["password_secret_ref"],
                profile.get("target_scope"),
                profile.get("notes"),
                user_id,
                user_id,
                now,
                now,
                tenant_workspace_id,
            ),
        )
        return redact_login_profile(profile)

    async def delete_profile(self, profile_id: str, access: Optional[RecordAccess] = None) -> bool:
        if access is not None and not await self.get_profile(profile_id, access):
            return False
        if not self.db:
            store = self._read_store()
            profiles = store.get("profiles", [])
            next_profiles = [profile for profile in profiles if profile.get("id") != profile_id]
            if len(next_profiles) == len(profiles):
                return False
            store["profiles"] = next_profiles
            self._write_store(store)
            return True

        await self._ensure_table_exists()
        existing = await self.get_profile(profile_id)
        if not existing:
            return False
        await self.db.execute("DELETE FROM authenticated_dast_profiles WHERE profile_id = ?", (profile_id,))
        return True

    async def build_profile_replay_bundle(
        self, profile_id: str, access: Optional[RecordAccess] = None
    ) -> Optional[Dict[str, Any]]:
        profile = await self.get_profile(profile_id, access)
        if not profile:
            return None
        return build_login_replay_bundle(
            role_name=profile.get("name", "authenticated"),
            login_profile=profile,
            session_replay={
                "steps": [
                    {"action": "goto", "url": profile.get("login_url")},
                    {"action": "fill", "selector": profile.get("username_selector"), "value": "[SECRET_REF]"},
                    {"action": "fill", "selector": profile.get("password_selector"), "value": "[SECRET_REF]"},
                    {"action": "click", "selector": profile.get("submit_selector")},
                    {"action": "wait_for_auth_state", "selector": profile.get("success_indicator")},
                ],
                "stores_secret_values": False,
            },
        )


_authenticated_dast_profile_service: Optional[AuthenticatedDastProfileService] = None


async def get_authenticated_dast_profile_service() -> AuthenticatedDastProfileService:
    global _authenticated_dast_profile_service
    if _authenticated_dast_profile_service is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _authenticated_dast_profile_service = AuthenticatedDastProfileService(db=db)
    return _authenticated_dast_profile_service
