"""Attack Surface Management service.

Persists a normalized external asset inventory from recon results, keeps
point-in-time snapshots, computes asset diffs, and raises exposure alerts.

The inventory is kept apart per owner: per workspace (``tenant_workspace_id``), else per user
(``owner_user_id``). Rows with neither predate tenant isolation. ``access`` limits reads to what
one user may see; ``None`` is for trusted internal callers.
"""

import json
import time
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

from siorf.api.services.record_tenancy import owner_id
from siorf.api.services.saas_intake_service import ensure_column
from siorf.api.services.scan_tenancy import ensure_tenant_column
from siorf.storage.authorized_targets_repository import AuthorizedTargetsRepository
from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger


SENSITIVE_PORTS = {
    21: ("medium", 55, "FTP service exposed"),
    22: ("medium", 50, "SSH service exposed"),
    23: ("high", 75, "Telnet service exposed"),
    445: ("high", 78, "SMB service exposed"),
    1433: ("high", 72, "MSSQL service exposed"),
    3306: ("high", 70, "MySQL service exposed"),
    3389: ("high", 80, "RDP service exposed"),
    5432: ("high", 70, "PostgreSQL service exposed"),
    5900: ("high", 76, "VNC service exposed"),
    6379: ("critical", 90, "Redis service exposed"),
    9200: ("critical", 92, "Elasticsearch service exposed"),
    27017: ("critical", 92, "MongoDB service exposed"),
}

SENSITIVE_PATH_HINTS = {
    ".env": ("critical", 95, "Environment file exposed"),
    ".git": ("critical", 94, "Git metadata exposed"),
    "id_rsa": ("critical", 98, "Private key path exposed"),
    "backup": ("high", 82, "Backup path exposed"),
    "dump": ("high", 82, "Database dump path exposed"),
    "admin": ("medium", 58, "Admin surface exposed"),
    "swagger": ("medium", 60, "API documentation exposed"),
    "openapi": ("medium", 60, "OpenAPI schema exposed"),
    "graphql": ("medium", 62, "GraphQL endpoint exposed"),
    "actuator": ("high", 78, "Spring actuator surface exposed"),
}


class ASMService:
    """Service layer for ASM inventory, snapshots, and alerts."""

    def __init__(self, db: "Database | PostgreSQLDatabase"):
        self.db = db
        self._tenant_columns_ready = False
        self.logger = Logger.get_logger(__name__)
        # Optional hook, set by server startup, invoked with each newly
        # discovered asset value so the continuous scan loop can pick it
        # up immediately instead of waiting for its next interval sweep.
        # See Orchestrator.trigger_continuous_scan.
        self.on_new_assets: Optional[Any] = None

    async def _ensure_ready(self) -> None:
        if hasattr(self.db, "__await__"):
            self.db = await self.db
        if hasattr(self.db, "connect"):
            try:
                if getattr(self.db, "_conn", None) is None and getattr(self.db, "_pool", None) is None:
                    await self.db.connect()
            except Exception:
                pass
        await self._ensure_tables()

    async def _ensure_tables(self) -> None:
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_assets (
                asset_id TEXT PRIMARY KEY,
                asset_key TEXT NOT NULL UNIQUE,
                root_target TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                value TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                evidence TEXT,
                metadata TEXT,
                source_scan_id TEXT,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_snapshots (
                snapshot_id TEXT PRIMARY KEY,
                root_target TEXT NOT NULL,
                recon_scan_id TEXT,
                summary TEXT,
                diff TEXT,
                created_by TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        await self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS asm_alerts (
                alert_id TEXT PRIMARY KEY,
                asset_id TEXT,
                root_target TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        for sql in (
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_root_target ON asm_assets(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_type ON asm_assets(asset_type)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_status ON asm_assets(status)",
            "CREATE INDEX IF NOT EXISTS idx_asm_assets_severity ON asm_assets(severity)",
            "CREATE INDEX IF NOT EXISTS idx_asm_snapshots_root_target ON asm_snapshots(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_alerts_root_target ON asm_alerts(root_target)",
            "CREATE INDEX IF NOT EXISTS idx_asm_alerts_status ON asm_alerts(status)",
        ):
            try:
                await self.db.execute(sql)
            except Exception as exc:  # noqa: BLE001
                self.logger.debug("ASM index creation skipped: %s", exc)
        if not self._tenant_columns_ready:
            for table in ("asm_assets", "asm_snapshots", "asm_alerts"):
                await ensure_tenant_column(self.db, table)
                await ensure_column(self.db, table, "owner_user_id")
            self._tenant_columns_ready = True

    @staticmethod
    def _partition(tenant_workspace_id: Optional[str], owner: Optional[str]) -> Tuple[str, str, list]:
        """(asset_key prefix, WHERE clause, parameters) of the inventory an ingest belongs to."""
        if tenant_workspace_id:
            return f"ws:{tenant_workspace_id}|", "tenant_workspace_id = ?", [tenant_workspace_id]
        if owner:
            return f"user:{owner}|", "tenant_workspace_id IS NULL AND owner_user_id = ?", [owner]
        return "", "tenant_workspace_id IS NULL AND owner_user_id IS NULL", []

    @staticmethod
    def _visible(access: Any) -> Tuple[List[str], list]:
        return access.sql("owner_user_id") if access is not None else ([], [])

    async def ingest_recon_result(
        self,
        root_target: str,
        recon_scan_id: str,
        results: Dict[str, Any],
        created_by: Optional[str] = None,
        tenant_workspace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        await self._ensure_ready()
        owner = owner_id(created_by)
        prefix, partition, partition_params = self._partition(tenant_workspace_id, owner)
        root = self._normalize_root(root_target or results.get("target") or "")
        now = time.time()
        assets = self._assets_from_recon(root, recon_scan_id, results or {})
        previous_rows = await self.db.fetchall(
            "SELECT asset_id, asset_key, status, risk_score, severity FROM asm_assets "
            f"WHERE root_target = ? AND {partition}",
            tuple([root, *partition_params]),
        )
        # Diffs use the key without the owner prefix.
        previous_by_key = {row["asset_key"][len(prefix):]: row for row in previous_rows}
        current_keys = {asset["asset_key"] for asset in assets}
        # An asset already marked removed is gone: it must not be reported removed on every
        # later ingest, and if it reappears it is new again (its row and first_seen are kept).
        previous_keys = {key for key, row in previous_by_key.items() if row.get("status") != "removed"}

        new_keys = sorted(current_keys - previous_keys)
        removed_keys = sorted(previous_keys - current_keys)
        changed: List[str] = []

        for asset in assets:
            existing = previous_by_key.get(asset["asset_key"])
            asset_id = existing["asset_id"] if existing else str(uuid.uuid4())
            if existing and asset["asset_key"] in previous_keys and (
                int(existing.get("risk_score") or 0) != asset["risk_score"]
                or existing.get("severity") != asset["severity"]
                or existing.get("status") != "active"
            ):
                changed.append(asset["asset_key"])
            await self.db.execute(
                """
                INSERT INTO asm_assets (
                    asset_id, asset_key, root_target, asset_type, value, status,
                    severity, risk_score, evidence, metadata, source_scan_id,
                    first_seen, last_seen, updated_at, tenant_workspace_id, owner_user_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_key) DO UPDATE SET
                    status=excluded.status,
                    severity=excluded.severity,
                    risk_score=excluded.risk_score,
                    evidence=excluded.evidence,
                    metadata=excluded.metadata,
                    source_scan_id=excluded.source_scan_id,
                    last_seen=excluded.last_seen,
                    updated_at=excluded.updated_at
                """,
                (
                    asset_id,
                    prefix + asset["asset_key"],
                    root,
                    asset["asset_type"],
                    asset["value"],
                    "active",
                    asset["severity"],
                    asset["risk_score"],
                    json.dumps(asset.get("evidence") or {}),
                    json.dumps(asset.get("metadata") or {}),
                    recon_scan_id,
                    now,
                    now,
                    now,
                    tenant_workspace_id,
                    owner,
                ),
            )
            if asset["risk_score"] >= 70 or asset["asset_key"] in new_keys:
                await self._create_alert_for_asset(
                    asset_id, root, asset, is_new=asset["asset_key"] in new_keys,
                    tenant_workspace_id=tenant_workspace_id, owner=owner,
                )

        if removed_keys:
            placeholders = ",".join("?" * len(removed_keys))
            await self.db.execute(
                f"UPDATE asm_assets SET status = ?, updated_at = ? WHERE root_target = ? AND asset_key IN ({placeholders})",
                tuple(["removed", now, root] + [prefix + key for key in removed_keys]),
            )

        if new_keys and self.on_new_assets:
            new_values = [asset["value"] for asset in assets if asset["asset_key"] in new_keys]
            try:
                result = self.on_new_assets(new_values)
                if hasattr(result, "__await__"):
                    await result
            except Exception as e:
                self.logger.debug(f"on_new_assets hook failed (non-fatal): {e}")

        summary = self._summary(assets)
        diff = {
            "new": new_keys,
            "removed": removed_keys,
            "changed": sorted(changed),
            "new_count": len(new_keys),
            "removed_count": len(removed_keys),
            "changed_count": len(changed),
        }
        snapshot_id = str(uuid.uuid4())
        await self.db.execute(
            """
            INSERT INTO asm_snapshots (
                snapshot_id, root_target, recon_scan_id, summary, diff, created_by, created_at,
                tenant_workspace_id, owner_user_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (snapshot_id, root, recon_scan_id, json.dumps(summary), json.dumps(diff), created_by, now,
             tenant_workspace_id, owner),
        )

        return {
            "snapshot_id": snapshot_id,
            "root_target": root,
            "recon_scan_id": recon_scan_id,
            "summary": summary,
            "diff": diff,
        }

    async def list_assets(
        self,
        root_target: Optional[str] = None,
        asset_type: Optional[str] = None,
        status: Optional[str] = "active",
        severity: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        access: Any = None,
    ) -> Dict[str, Any]:
        await self._ensure_ready()
        where, params = self._visible(access)
        if root_target:
            where.append("root_target = ?")
            params.append(self._normalize_root(root_target))
        if asset_type:
            where.append("asset_type = ?")
            params.append(asset_type)
        if status:
            where.append("status = ?")
            params.append(status)
        if severity:
            where.append("severity = ?")
            params.append(severity)
        if q:
            where.append("(LOWER(value) LIKE ? OR LOWER(root_target) LIKE ?)")
            like = f"%{q.lower()}%"
            params.extend([like, like])
        where_sql = " WHERE " + " AND ".join(where) if where else ""
        total_row = await self.db.fetchone(f"SELECT COUNT(*) AS total FROM asm_assets{where_sql}", tuple(params))
        rows = await self.db.fetchall(
            f"""
            SELECT * FROM asm_assets{where_sql}
            ORDER BY risk_score DESC, last_seen DESC
            LIMIT ? OFFSET ?
            """,
            tuple(params + [limit, offset]),
        )
        return {
            "items": [self._decode_asset(row) for row in rows],
            "total": int((total_row or {}).get("total") or 0),
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(rows) < int((total_row or {}).get("total") or 0),
        }

    async def overview(self, root_target: Optional[str] = None, access: Any = None) -> Dict[str, Any]:
        await self._ensure_ready()
        owned, values = self._visible(access)
        where = ["status = ?", *owned]
        params: List[Any] = ["active", *values]
        alert_where = ["status = ?", *owned]
        alert_params: List[Any] = ["open", *values]
        if root_target:
            root = self._normalize_root(root_target)
            where.append("root_target = ?")
            params.append(root)
            alert_where.append("root_target = ?")
            alert_params.append(root)
        rows = await self.db.fetchall(
            f"SELECT asset_type, severity, risk_score FROM asm_assets WHERE {' AND '.join(where)}", tuple(params)
        )
        alerts_row = await self.db.fetchone(
            f"SELECT COUNT(*) AS total FROM asm_alerts WHERE {' AND '.join(alert_where)}", tuple(alert_params)
        )
        by_type: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        max_risk = 0
        total_risk = 0
        for row in rows:
            by_type[row["asset_type"]] = by_type.get(row["asset_type"], 0) + 1
            by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
            score = int(row.get("risk_score") or 0)
            max_risk = max(max_risk, score)
            total_risk += score
        return {
            "total_assets": len(rows),
            "open_alerts": int((alerts_row or {}).get("total") or 0),
            "max_risk": max_risk,
            "average_risk": round(total_risk / len(rows), 1) if rows else 0,
            "by_type": by_type,
            "by_severity": by_severity,
        }

    async def list_snapshots(
        self, root_target: Optional[str] = None, limit: int = 30, access: Any = None
    ) -> List[Dict[str, Any]]:
        await self._ensure_ready()
        where, params = self._visible(access)
        if root_target:
            where.append("root_target = ?")
            params.append(self._normalize_root(root_target))
        where_sql = " WHERE " + " AND ".join(where) if where else ""
        rows = await self.db.fetchall(
            f"SELECT * FROM asm_snapshots{where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params + [limit]),
        )
        return [self._decode_snapshot(row) for row in rows]

    async def list_alerts(
        self,
        root_target: Optional[str] = None,
        status: Optional[str] = "open",
        limit: int = 50,
        access: Any = None,
    ) -> List[Dict[str, Any]]:
        await self._ensure_ready()
        where, params = self._visible(access)
        if root_target:
            where.append("root_target = ?")
            params.append(self._normalize_root(root_target))
        if status:
            where.append("status = ?")
            params.append(status)
        where_sql = " WHERE " + " AND ".join(where) if where else ""
        rows = await self.db.fetchall(
            f"SELECT * FROM asm_alerts{where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params + [limit]),
        )
        return [dict(row) for row in rows]

    async def close_alert(self, alert_id: str, access: Any = None) -> bool:
        await self._ensure_ready()
        row = await self.db.fetchone(
            "SELECT alert_id, tenant_workspace_id, owner_user_id FROM asm_alerts WHERE alert_id = ?", (alert_id,)
        )
        if not row or (access is not None and not access.allows(row["tenant_workspace_id"], row["owner_user_id"])):
            return False
        await self.db.execute(
            "UPDATE asm_alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
            ("closed", time.time(), alert_id),
        )
        return True

    # ------------------------------------------------------------------ rows recorded without an owner
    _LEGACY = "tenant_workspace_id IS NULL AND (owner_user_id IS NULL OR owner_user_id IN ('', 'unknown'))"

    async def legacy_roots(self) -> List[Dict[str, Any]]:
        """Root targets that still have rows with neither a workspace nor an owner. Platform
        administrators only: the caller checks that."""
        await self._ensure_ready()
        found: Dict[str, Dict[str, Any]] = {}
        for table, name in (("asm_assets", "assets"), ("asm_snapshots", "snapshots"), ("asm_alerts", "alerts")):
            for row in await self.db.fetchall(
                f"SELECT root_target, COUNT(*) AS c FROM {table} WHERE {self._LEGACY} GROUP BY root_target"
            ):
                entry = found.setdefault(
                    row["root_target"],
                    {"root_target": row["root_target"], "assets": 0, "snapshots": 0, "alerts": 0},
                )
                entry[name] = int(row["c"])
        return [found[root] for root in sorted(found)]

    async def assign_legacy(self, workspace_id: str, root_targets: List[str], actor: str) -> Dict[str, Any]:
        """Give the ownerless rows of ``root_targets`` to a workspace (platform administrators only;
        the caller checks that). An asset the workspace already has keeps the workspace's row; the
        old one stays unassigned. Each root is audited before its rows are changed."""
        await self._ensure_ready()
        roots = list(dict.fromkeys(root_targets))
        known = {entry["root_target"] for entry in await self.legacy_roots()}
        missing = [root for root in roots if root not in known]
        if missing:
            raise LookupError(f"No unassigned ASM data for: {', '.join(missing[:20])}")
        prefix = self._partition(workspace_id, None)[0]
        results: List[Dict[str, Any]] = []
        for root in roots:
            # Written first: an assignment that cannot be recorded is not made.
            await self.db.add_audit(actor, "asm.legacy.assign", {"workspace_id": workspace_id, "root_target": root})
            moved = {"root_target": root, "assets": 0, "snapshots": 0, "alerts": 0, "assets_left": 0}
            for row in await self.db.fetchall(
                f"SELECT asset_id, asset_key FROM asm_assets WHERE root_target = ? AND {self._LEGACY}", (root,)
            ):
                key = prefix + row["asset_key"]
                if await self.db.fetchone("SELECT asset_id FROM asm_assets WHERE asset_key = ?", (key,)):
                    moved["assets_left"] += 1
                    continue
                result = await self.db.execute(
                    f"UPDATE asm_assets SET asset_key = ?, tenant_workspace_id = ? "
                    f"WHERE asset_id = ? AND {self._LEGACY}",
                    (key, workspace_id, row["asset_id"]),
                )
                moved["assets"] += result.rowcount
            for table, name, extra in (
                ("asm_snapshots", "snapshots", ""),
                # The alerts of an asset that stayed behind stay with it.
                ("asm_alerts", "alerts", " AND (asset_id IS NULL OR asset_id NOT IN "
                                         f"(SELECT asset_id FROM asm_assets WHERE {self._LEGACY}))"),
            ):
                result = await self.db.execute(
                    f"UPDATE {table} SET tenant_workspace_id = ? WHERE root_target = ? AND {self._LEGACY}{extra}",
                    (workspace_id, root),
                )
                moved[name] = result.rowcount
            results.append(moved)
        return {"workspace_id": workspace_id, "assigned": results}

    def _assets_from_recon(self, root: str, scan_id: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        assets: Dict[str, Dict[str, Any]] = {}

        def add(asset_type: str, value: str, evidence: Optional[Dict[str, Any]] = None, metadata: Optional[Dict[str, Any]] = None) -> None:
            normalized = str(value or "").strip().lower()
            if not normalized:
                return
            severity, risk_score, reason = self._score(asset_type, normalized, evidence or {})
            key = f"{root}|{asset_type}|{normalized}"
            assets[key] = {
                "asset_key": key,
                "root_target": root,
                "asset_type": asset_type,
                "value": normalized,
                "severity": severity,
                "risk_score": risk_score,
                "evidence": {**(evidence or {}), "risk_reason": reason},
                "metadata": metadata or {},
                "source_scan_id": scan_id,
            }

        add(
            "domain",
            root,
            {"source": "recon_root"},
            {
                "asn_ranges": results.get("asn_ranges") or [],
                "whois_info": results.get("whois_info"),
                "dns_history": results.get("dns_history"),
            },
        )
        for ip in results.get("root_ips") or []:
            add("ip", ip, {"source": "root_resolution"})
        for sub in results.get("subdomains") or []:
            name = sub.get("name")
            add("subdomain", name, {"source": sub.get("discovered_via"), "depth": sub.get("depth")}, sub)
            for ip in sub.get("ips") or []:
                add("ip", ip, {"source": "subdomain_resolution", "host": name})
        for port in results.get("ports") or []:
            host = port.get("host") or port.get("ip")
            value = f"{host}:{port.get('port')}"
            add("service", value, {"port": port.get("port"), "service_guess": port.get("service_guess"), "ip": port.get("ip")}, port)
        for endpoint in results.get("endpoints") or []:
            add("endpoint", endpoint.get("url"), {"status_code": endpoint.get("status_code"), "source": endpoint.get("source")}, endpoint)
        for directory in results.get("directories") or []:
            add("directory", directory.get("url"), {"status_code": directory.get("status_code"), "source": directory.get("source")}, directory)
        return list(assets.values())

    def _score(self, asset_type: str, value: str, evidence: Dict[str, Any]) -> Tuple[str, int, str]:
        if asset_type == "service":
            try:
                port = int(evidence.get("port") or value.rsplit(":", 1)[-1])
            except (TypeError, ValueError):
                port = 0
            if port in SENSITIVE_PORTS:
                return SENSITIVE_PORTS[port]
            if port in {80, 443, 8080, 8443, 8000, 8008, 9000}:
                return "low", 35, "Web service exposed"
            return "low", 25, "Network service exposed"
        if asset_type in {"endpoint", "directory"}:
            for hint, scored in SENSITIVE_PATH_HINTS.items():
                if hint in value:
                    return scored
            status_code = int(evidence.get("status_code") or 0)
            if status_code == 403:
                return "low", 38, "Protected path detected"
            return "low", 30, "Public web surface detected"
        if asset_type == "subdomain":
            if any(hint in value for hint in ("admin", "dev", "staging", "test", "vpn", "jenkins", "grafana", "kibana")):
                return "medium", 55, "Sensitive subdomain naming pattern"
            return "info", 10, "Discovered subdomain"
        if asset_type == "ip":
            return "info", 8, "Resolved public IP"
        return "info", 5, "Inventory asset"

    async def _create_alert_for_asset(
        self, asset_id: str, root: str, asset: Dict[str, Any], is_new: bool,
        tenant_workspace_id: Optional[str] = None, owner: Optional[str] = None,
    ) -> None:
        title = "New exposure discovered" if is_new else "High-risk exposure detected"
        detail = f"{asset['asset_type']} {asset['value']} scored {asset['risk_score']} ({asset['severity']})."
        now = time.time()
        await self.db.execute(
            """
            INSERT INTO asm_alerts (
                alert_id, asset_id, root_target, alert_type, severity, title, detail,
                status, created_at, updated_at, tenant_workspace_id, owner_user_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                asset_id,
                root,
                "new_asset" if is_new else "high_risk",
                asset["severity"],
                title,
                detail,
                "open",
                now,
                now,
                tenant_workspace_id,
                owner,
            ),
        )

    def _summary(self, assets: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
        by_type: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        max_risk = 0
        total = 0
        for asset in assets:
            total += 1
            by_type[asset["asset_type"]] = by_type.get(asset["asset_type"], 0) + 1
            by_severity[asset["severity"]] = by_severity.get(asset["severity"], 0) + 1
            max_risk = max(max_risk, int(asset["risk_score"]))
        return {"total_assets": total, "by_type": by_type, "by_severity": by_severity, "max_risk": max_risk}

    def _decode_asset(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            **dict(row),
            "evidence": json.loads(row.get("evidence") or "{}"),
            "metadata": json.loads(row.get("metadata") or "{}"),
        }

    def _decode_snapshot(self, row: Dict[str, Any]) -> Dict[str, Any]:
        return {
            **dict(row),
            "summary": json.loads(row.get("summary") or "{}"),
            "diff": json.loads(row.get("diff") or "{}"),
        }

    def _normalize_root(self, value: str) -> str:
        return AuthorizedTargetsRepository._extract_domain(value).lstrip("*.")


_asm_service: Optional[ASMService] = None


async def get_asm_service() -> ASMService:
    global _asm_service
    from siorf.api.dependencies import get_database

    if _asm_service is None:
        db = await get_database()
        _asm_service = ASMService(db)
    return _asm_service
