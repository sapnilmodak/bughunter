"""DB-backed SaaS scope and asset intake service."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, Dict, List, Optional

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase


REQUIRED_INTAKE_SECTIONS = (
    "domains",
    "environments",
    "tenants",
    "roles",
    "auth_methods",
    "testing_boundaries",
    "rate_limits",
    "approval_gates",
)


async def ensure_column(db: Any, table: str, column: str) -> None:
    """Add a nullable TEXT column to a table created before it existed (SQLite and PostgreSQL)."""
    probe = f"SELECT {column} FROM {table} LIMIT 1"
    try:
        await db.fetchone(probe)
        return
    except Exception:
        pass
    try:
        await db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
    except Exception:
        await db.fetchone(probe)  # another worker added it first; anything else raises here


class SaaSIntakeService:
    """Persist the first-phase SaaS security testing intake.

    ``scope`` (a ``TenantScope``) limits reads and writes to one tenant workspace; the intake
    HTTP routers always pass it. ``None`` is for trusted internal callers only.
    """

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._tenant_column_ready = False

    async def _ensure_table_exists(self) -> None:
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
            CREATE TABLE IF NOT EXISTS saas_intake_profiles (
                intake_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                status TEXT NOT NULL,
                domains TEXT NOT NULL,
                subdomains TEXT NOT NULL,
                api_endpoints TEXT NOT NULL,
                mobile_api_endpoints TEXT NOT NULL,
                cloud_assets TEXT NOT NULL,
                tech_stack TEXT NOT NULL DEFAULT '{}',
                environments TEXT NOT NULL DEFAULT '[]',
                tenants TEXT NOT NULL DEFAULT '[]',
                data_assets TEXT NOT NULL DEFAULT '[]',
                third_party_integrations TEXT NOT NULL DEFAULT '[]',
                trust_boundaries TEXT NOT NULL DEFAULT '[]',
                approval_gates TEXT NOT NULL DEFAULT '{}',
                evidence_requirements TEXT NOT NULL DEFAULT '{}',
                tenant_roles TEXT NOT NULL,
                auth_methods TEXT NOT NULL,
                testing_boundaries TEXT NOT NULL,
                rate_limits TEXT NOT NULL,
                notes TEXT,
                readiness TEXT NOT NULL,
                next_workflow TEXT NOT NULL,
                created_by TEXT,
                updated_by TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_saas_intake_profiles_status ON saas_intake_profiles(status)")
        await self.db.execute("CREATE INDEX IF NOT EXISTS ix_saas_intake_profiles_updated ON saas_intake_profiles(updated_at)")
        for column, definition in {
            "environments": "TEXT NOT NULL DEFAULT '[]'",
            "tenants": "TEXT NOT NULL DEFAULT '[]'",
            "data_assets": "TEXT NOT NULL DEFAULT '[]'",
            "third_party_integrations": "TEXT NOT NULL DEFAULT '[]'",
            "trust_boundaries": "TEXT NOT NULL DEFAULT '[]'",
            "approval_gates": "TEXT NOT NULL DEFAULT '{}'",
            "evidence_requirements": "TEXT NOT NULL DEFAULT '{}'",
            "tech_stack": "TEXT NOT NULL DEFAULT '{}'",
        }.items():
            try:
                await self.db.execute(f"ALTER TABLE saas_intake_profiles ADD COLUMN {column} {definition}")
            except Exception:
                pass
        if not self._tenant_column_ready:
            await ensure_column(self.db, "saas_intake_profiles", "tenant_workspace_id")
            await self.db.execute(
                "CREATE INDEX IF NOT EXISTS ix_saas_intake_profiles_tenant ON saas_intake_profiles(tenant_workspace_id)"
            )
            self._tenant_column_ready = True

    def _normalize_strings(self, values: Any) -> List[str]:
        if not isinstance(values, list):
            return []
        normalized: List[str] = []
        seen = set()
        for value in values:
            item = str(value or "").strip()
            if not item:
                continue
            key = item.lower()
            if key not in seen:
                normalized.append(item)
                seen.add(key)
        return normalized

    def _normalize_roles(self, roles: Any) -> List[Dict[str, Any]]:
        if not isinstance(roles, list):
            return []
        normalized: List[Dict[str, Any]] = []
        for role in roles:
            if isinstance(role, str):
                name = role.strip()
                if name:
                    normalized.append({"name": name, "account_label": "", "permissions": [], "auth_profile_id": None})
                continue
            if not isinstance(role, dict):
                continue
            name = str(role.get("name") or "").strip()
            if not name:
                continue
            permissions = self._normalize_strings(role.get("permissions") or [])
            normalized.append(
                {
                    "name": name,
                    "account_label": str(role.get("account_label") or "").strip(),
                    "permissions": permissions,
                    "auth_profile_id": role.get("auth_profile_id") or None,
                }
            )
        return normalized

    def _normalize_named_items(self, values: Any, fields: List[str]) -> List[Dict[str, Any]]:
        if not isinstance(values, list):
            return []
        normalized: List[Dict[str, Any]] = []
        for value in values:
            if isinstance(value, str):
                name = value.strip()
                if name:
                    normalized.append({"name": name, **{field: "" for field in fields if field != "name"}})
                continue
            if not isinstance(value, dict):
                continue
            name = str(value.get("name") or "").strip()
            if not name:
                continue
            item: Dict[str, Any] = {"name": name}
            for field in fields:
                if field == "name":
                    continue
                raw = value.get(field)
                item[field] = self._normalize_strings(raw) if isinstance(raw, list) else str(raw or "").strip()
            normalized.append(item)
        return normalized

    def _normalize_auth_methods(self, auth_methods: Any) -> Dict[str, Any]:
        methods = auth_methods if isinstance(auth_methods, dict) else {}
        known = ("password", "oauth2", "saml_sso", "oidc", "magic_link", "mfa")
        normalized = {key: bool(methods.get(key)) for key in known}
        normalized["providers"] = self._normalize_strings(methods.get("providers") or [])
        normalized["notes"] = str(methods.get("notes") or "").strip()
        return normalized

    def _normalize_tech_stack(self, value: Any) -> Dict[str, List[str]]:
        data = value if isinstance(value, dict) else {}
        fields = ("languages", "frameworks", "cloud_providers", "deployment_models", "api_styles", "database_engines", "messaging", "storage", "ci_cd_tools")
        aliases = {"amazon web services": "aws", "k8s": "kubernetes", "postgres": "postgresql", "next.js": "nextjs", "github actions": "github_actions"}
        result: Dict[str, List[str]] = {}
        for field in fields:
            values = self._normalize_strings(data.get(field) or [])
            result[field] = [aliases.get(item.lower(), item.lower().replace(" ", "_")) for item in values]
        return result

    def _normalize_boundaries(self, boundaries: Any) -> Dict[str, Any]:
        data = boundaries if isinstance(boundaries, dict) else {}
        return {
            "in_scope": self._normalize_strings(data.get("in_scope") or []),
            "out_of_scope": self._normalize_strings(data.get("out_of_scope") or []),
            "allowed_test_types": self._normalize_strings(data.get("allowed_test_types") or []),
            "blocked_test_types": self._normalize_strings(data.get("blocked_test_types") or []),
            "safe_words": self._normalize_strings(data.get("safe_words") or []),
            "contact": str(data.get("contact") or "").strip(),
        }

    def _normalize_rate_limits(self, rate_limits: Any) -> Dict[str, Any]:
        data = rate_limits if isinstance(rate_limits, dict) else {}
        try:
            max_rps = float(data.get("max_requests_per_second") or 0)
        except (TypeError, ValueError):
            max_rps = 0
        try:
            max_concurrency = int(data.get("max_concurrency") or 1)
        except (TypeError, ValueError):
            max_concurrency = 1
        return {
            "max_requests_per_second": max(0, max_rps),
            "max_concurrency": max(1, max_concurrency),
            "test_window": str(data.get("test_window") or "").strip(),
            "notes": str(data.get("notes") or "").strip(),
        }

    def _normalize_approval_gates(self, gates: Any) -> Dict[str, Any]:
        data = gates if isinstance(gates, dict) else {}
        return {
            "written_authorization": bool(data.get("written_authorization")),
            "production_testing_allowed": bool(data.get("production_testing_allowed")),
            "manual_poc_required": bool(data.get("manual_poc_required", True)),
            "destructive_testing_allowed": bool(data.get("destructive_testing_allowed")),
            "approval_ticket": str(data.get("approval_ticket") or "").strip(),
            "approvers": self._normalize_strings(data.get("approvers") or []),
        }

    def _normalize_evidence_requirements(self, requirements: Any) -> Dict[str, Any]:
        data = requirements if isinstance(requirements, dict) else {}
        return {
            "request_response": bool(data.get("request_response", True)),
            "screenshots": bool(data.get("screenshots", True)),
            "role_matrix": bool(data.get("role_matrix", True)),
            "audit_log_correlation": bool(data.get("audit_log_correlation")),
            "manual_reproduction_steps": bool(data.get("manual_reproduction_steps", True)),
            "required_fields": self._normalize_strings(
                data["required_fields"]
                if data.get("required_fields") is not None
                else ["endpoint", "role", "tenant", "impact", "reproduction", "remediation"]
            ),
        }

    def _build_readiness(self, profile: Dict[str, Any]) -> Dict[str, Any]:
        checks = {
            "domains": bool(profile["domains"]),
            "environments": bool(profile["environments"]),
            "tenants": bool(profile["tenants"]),
            "roles": bool(profile["tenant_roles"]),
            "auth_methods": any(
                bool(profile["auth_methods"].get(key))
                for key in ("password", "oauth2", "saml_sso", "oidc", "magic_link", "mfa")
            ),
            "testing_boundaries": bool(profile["testing_boundaries"].get("in_scope")),
            "rate_limits": profile["rate_limits"].get("max_requests_per_second", 0) > 0,
            "approval_gates": bool(profile["approval_gates"].get("written_authorization")),
            "tech_stack": any(profile.get("tech_stack", {}).values()),
        }
        missing = [section for section, ok in checks.items() if not ok]
        return {
            "ready_for_authenticated_recon": not missing,
            "completion_percent": round((len(checks) - len(missing)) * 100 / len(checks)),
            "missing_sections": missing,
            "checks": checks,
        }

    def _build_next_workflow(self, readiness: Dict[str, Any]) -> List[Dict[str, Any]]:
        blocked = not readiness.get("ready_for_authenticated_recon")
        return [
            {
                "phase": "authenticated-recon",
                "status": "ready" if not blocked else "blocked",
                "requires": list(REQUIRED_INTAKE_SECTIONS),
            },
            {
                "phase": "role-matrix-and-authorization",
                "status": "queued" if not blocked else "waiting",
                "requires": ["roles", "auth_profiles", "api_endpoints"],
            },
            {
                "phase": "oauth-sso-auth-testing",
                "status": "queued" if not blocked else "waiting",
                "requires": ["auth_methods", "identity_providers", "redirect_boundaries"],
            },
            {
                "phase": "threat-model-stride-pasta",
                "status": "queued" if not blocked else "waiting",
                "requires": ["environments", "trust_boundaries", "data_assets", "integrations"],
            },
            {
                "phase": "manual-poc-validation",
                "status": "gated" if not blocked else "waiting",
                "requires": ["approval_gates", "evidence_requirements", "rate_limits"],
            },
        ]

    def _prepare_profile(self, payload: Dict[str, Any], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        def pick(key: str, default: Any) -> Any:
            # A supplied value wins even when empty, so lists and notes can be cleared;
            # only an absent (or null) key keeps the stored value.
            if payload.get(key) is not None:
                return payload[key]
            return (existing or {}).get(key, default)

        profile = {
            "id": payload.get("id") or payload.get("intake_id") or (existing or {}).get("id") or str(uuid.uuid4()),
            "name": str(payload.get("name") or (existing or {}).get("name") or "SaaS Intake").strip(),
            "status": str(payload.get("status") or (existing or {}).get("status") or "draft").strip(),
            "domains": self._normalize_strings(pick("domains", [])),
            "subdomains": self._normalize_strings(pick("subdomains", [])),
            "api_endpoints": self._normalize_strings(pick("api_endpoints", [])),
            "mobile_api_endpoints": self._normalize_strings(pick("mobile_api_endpoints", [])),
            "cloud_assets": self._normalize_strings(pick("cloud_assets", [])),
            "tech_stack": self._normalize_tech_stack(pick("tech_stack", {})),
            "environments": self._normalize_named_items(
                pick("environments", []), ["name", "base_url", "data_sensitivity", "owner"],
            ),
            "tenants": self._normalize_named_items(
                pick("tenants", []), ["name", "tenant_id", "plan", "data_region"],
            ),
            "data_assets": self._normalize_named_items(
                pick("data_assets", []), ["name", "classification", "location", "owner"],
            ),
            "third_party_integrations": self._normalize_named_items(
                pick("third_party_integrations", []), ["name", "type", "auth_type", "callback_urls"],
            ),
            "trust_boundaries": self._normalize_named_items(
                pick("trust_boundaries", []), ["name", "source", "destination", "controls"],
            ),
            "tenant_roles": self._normalize_roles(pick("tenant_roles", [])),
            "auth_methods": self._normalize_auth_methods(pick("auth_methods", {})),
            "testing_boundaries": self._normalize_boundaries(pick("testing_boundaries", {})),
            "rate_limits": self._normalize_rate_limits(pick("rate_limits", {})),
            "approval_gates": self._normalize_approval_gates(pick("approval_gates", {})),
            "evidence_requirements": self._normalize_evidence_requirements(pick("evidence_requirements", {})),
            "notes": str(pick("notes", "") or "").strip(),
        }
        readiness = self._build_readiness(profile)
        profile["readiness"] = readiness
        profile["next_workflow"] = self._build_next_workflow(readiness)
        return profile

    async def create_profile(self, payload: Dict[str, Any], user_id: Optional[str] = None, scope: Any = None) -> Dict[str, Any]:
        await self._ensure_table_exists()
        now = time.time()
        # A new profile always gets a new id: a caller-supplied one could target another tenant's.
        profile = self._prepare_profile({k: v for k, v in payload.items() if k not in ("id", "intake_id")} if scope else payload)
        profile["tenant_workspace_id"] = scope.workspace_id if scope else None
        await self.db.execute(
            """
            INSERT INTO saas_intake_profiles (
                intake_id, name, status, domains, subdomains, api_endpoints,
                mobile_api_endpoints, cloud_assets, tech_stack, environments, tenants,
                data_assets, third_party_integrations, trust_boundaries,
                approval_gates, evidence_requirements, tenant_roles, auth_methods,
                testing_boundaries, rate_limits, notes, readiness, next_workflow,
                created_by, updated_by, created_at, updated_at, tenant_workspace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                profile["id"],
                profile["name"],
                profile["status"],
                json.dumps(profile["domains"]),
                json.dumps(profile["subdomains"]),
                json.dumps(profile["api_endpoints"]),
                json.dumps(profile["mobile_api_endpoints"]),
                json.dumps(profile["cloud_assets"]),
                json.dumps(profile["tech_stack"]),
                json.dumps(profile["environments"]),
                json.dumps(profile["tenants"]),
                json.dumps(profile["data_assets"]),
                json.dumps(profile["third_party_integrations"]),
                json.dumps(profile["trust_boundaries"]),
                json.dumps(profile["approval_gates"]),
                json.dumps(profile["evidence_requirements"]),
                json.dumps(profile["tenant_roles"]),
                json.dumps(profile["auth_methods"]),
                json.dumps(profile["testing_boundaries"]),
                json.dumps(profile["rate_limits"]),
                profile["notes"],
                json.dumps(profile["readiness"]),
                json.dumps(profile["next_workflow"]),
                user_id,
                user_id,
                now,
                now,
                profile["tenant_workspace_id"],
            ),
        )
        profile["created_at"] = now
        profile["updated_at"] = now
        return profile

    async def update_profile(self, intake_id: str, payload: Dict[str, Any], user_id: Optional[str] = None, scope: Any = None) -> Optional[Dict[str, Any]]:
        existing = await self.get_profile(intake_id, scope=scope)
        if not existing:
            return None
        now = time.time()
        profile = self._prepare_profile({**payload, "id": intake_id}, existing=existing)
        profile["tenant_workspace_id"] = existing["tenant_workspace_id"]  # updates never move a profile
        await self.db.execute(
            """
            UPDATE saas_intake_profiles SET
                name = ?, status = ?, domains = ?, subdomains = ?, api_endpoints = ?,
                mobile_api_endpoints = ?, cloud_assets = ?, tech_stack = ?, environments = ?, tenants = ?,
                data_assets = ?, third_party_integrations = ?, trust_boundaries = ?,
                approval_gates = ?, evidence_requirements = ?, tenant_roles = ?,
                auth_methods = ?, testing_boundaries = ?, rate_limits = ?, notes = ?,
                readiness = ?, next_workflow = ?, updated_by = ?, updated_at = ?
            WHERE intake_id = ?
            """,
            (
                profile["name"],
                profile["status"],
                json.dumps(profile["domains"]),
                json.dumps(profile["subdomains"]),
                json.dumps(profile["api_endpoints"]),
                json.dumps(profile["mobile_api_endpoints"]),
                json.dumps(profile["cloud_assets"]),
                json.dumps(profile["tech_stack"]),
                json.dumps(profile["environments"]),
                json.dumps(profile["tenants"]),
                json.dumps(profile["data_assets"]),
                json.dumps(profile["third_party_integrations"]),
                json.dumps(profile["trust_boundaries"]),
                json.dumps(profile["approval_gates"]),
                json.dumps(profile["evidence_requirements"]),
                json.dumps(profile["tenant_roles"]),
                json.dumps(profile["auth_methods"]),
                json.dumps(profile["testing_boundaries"]),
                json.dumps(profile["rate_limits"]),
                profile["notes"],
                json.dumps(profile["readiness"]),
                json.dumps(profile["next_workflow"]),
                user_id,
                now,
                intake_id,
            ),
        )
        profile["created_at"] = existing["created_at"]
        profile["updated_at"] = now
        return profile

    async def list_profiles(self, limit: int = 50, offset: int = 0, scope: Any = None) -> List[Dict[str, Any]]:
        await self._ensure_table_exists()
        where, params = scope.sql() if scope else ("1=1", ())
        rows = await self.db.fetchall(
            f"""
            SELECT * FROM saas_intake_profiles
            WHERE {where}
            ORDER BY updated_at DESC, created_at DESC
            LIMIT ? OFFSET ?
            """,
            (*params, limit, offset),
        )
        return [self._decode(row) for row in rows]

    async def get_profile(self, intake_id: str, scope: Any = None) -> Optional[Dict[str, Any]]:
        """The profile, or None when it does not exist or is outside ``scope``."""
        await self._ensure_table_exists()
        row = await self.db.fetchone("SELECT * FROM saas_intake_profiles WHERE intake_id = ?", (intake_id,))
        profile = self._decode(row) if row else None
        if profile and scope and not scope.allows(profile["tenant_workspace_id"]):
            return None
        return profile

    async def delete_profile(self, intake_id: str, scope: Any = None) -> bool:
        existing = await self.get_profile(intake_id, scope=scope)
        if not existing:
            return False
        await self.db.execute("DELETE FROM saas_intake_profiles WHERE intake_id = ?", (intake_id,))
        return True

    def _decode_json(self, row: Dict[str, Any], key: str, default: Any) -> Any:
        try:
            return json.loads(row.get(key) or json.dumps(default))
        except json.JSONDecodeError:
            return default

    def _decode(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": row["intake_id"],
            "tenant_workspace_id": row.get("tenant_workspace_id"),
            "name": row["name"],
            "status": row["status"],
            "domains": self._decode_json(row, "domains", []),
            "subdomains": self._decode_json(row, "subdomains", []),
            "api_endpoints": self._decode_json(row, "api_endpoints", []),
            "mobile_api_endpoints": self._decode_json(row, "mobile_api_endpoints", []),
            "cloud_assets": self._decode_json(row, "cloud_assets", []),
            "tech_stack": self._decode_json(row, "tech_stack", {}),
            "environments": self._decode_json(row, "environments", []),
            "tenants": self._decode_json(row, "tenants", []),
            "data_assets": self._decode_json(row, "data_assets", []),
            "third_party_integrations": self._decode_json(row, "third_party_integrations", []),
            "trust_boundaries": self._decode_json(row, "trust_boundaries", []),
            "tenant_roles": self._decode_json(row, "tenant_roles", []),
            "auth_methods": self._decode_json(row, "auth_methods", {}),
            "testing_boundaries": self._decode_json(row, "testing_boundaries", {}),
            "rate_limits": self._decode_json(row, "rate_limits", {}),
            "approval_gates": self._decode_json(row, "approval_gates", {}),
            "evidence_requirements": self._decode_json(row, "evidence_requirements", {}),
            "notes": row.get("notes") or "",
            "readiness": self._decode_json(row, "readiness", {}),
            "next_workflow": self._decode_json(row, "next_workflow", []),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }


_saas_intake_service: Optional[SaaSIntakeService] = None


async def get_saas_intake_service() -> SaaSIntakeService:
    global _saas_intake_service
    if _saas_intake_service is None:
        from siorf.api.dependencies import get_database

        db = await get_database()
        _saas_intake_service = SaaSIntakeService(db=db)
    return _saas_intake_service
