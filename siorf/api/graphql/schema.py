"""
GraphQL Schema - GraphQL type definitions

Defines GraphQL schema for queries, mutations, and subscriptions.

Every resolver enforces the same permission and ownership rules as the REST route it
mirrors: the router only authenticates, it does not authorize.
"""

from typing import Any, Dict, Optional, List
import asyncio
import strawberry
from fastapi import HTTPException
from strawberry.types import Info

from siorf.api.auth.rbac import Permission, check_permission, enforce_workspace


def _require(info: Info, permission: Permission) -> Dict[str, Any]:
    """The authenticated caller, if they hold ``permission``."""
    user = (info.context or {}).get("user")
    # A missing user must never reach the services: requesting_user=None means "unrestricted".
    if not user:
        raise Exception("Not authenticated")
    if not check_permission(user.get("permissions", []), permission):
        raise Exception(f"Permission denied: {permission.value} required")
    return user


def _workspace_header(info: Info) -> Optional[str]:
    request = (info.context or {}).get("request")
    value = request.headers.get("x-workspace-id") if request is not None else None
    return (value or "").strip() or None


def _service():
    from siorf.api.dependencies import get_scan_service

    scan_service = get_scan_service()
    if not scan_service:
        raise Exception("Scan service not available")
    return scan_service


async def _database():
    from siorf.api.dependencies import get_database

    return await get_database()


@strawberry.type
class Scan:
    """GraphQL Scan type"""
    job_id: str
    target: str
    state: str
    created_at: float
    updated_at: float
    progress: strawberry.scalars.JSON
    stats: strawberry.scalars.JSON


def _to_scan(job) -> Scan:
    return Scan(
        job_id=job.job_id,
        target=job.target,
        state=job.state.value,
        created_at=job.created_at,
        updated_at=job.updated_at,
        progress=job.progress or {},
        stats=job.stats or {}
    )


@strawberry.type
class Finding:
    """GraphQL Finding type"""
    finding_id: Optional[str]
    vulnerability: str
    endpoint: str
    parameter: Optional[str]
    payload: Optional[str]
    confidence: float
    severity: str
    method: str
    timestamp: Optional[float]


@strawberry.type
class User:
    """GraphQL User type"""
    user_id: str
    username: str
    email: Optional[str]
    role: str


@strawberry.type
class Query:
    """GraphQL Query type"""

    @strawberry.field
    async def scan(self, info: Info, scan_id: str) -> Optional[Scan]:
        """Get a scan by ID."""
        user = _require(info, Permission.SCANS_READ)
        job = await _service().get_scan(scan_id, requesting_user=user)
        return _to_scan(job) if job else None

    @strawberry.field
    async def scans(self, info: Info, limit: int = 50, offset: int = 0) -> List[Scan]:
        """List scans."""
        user = _require(info, Permission.SCANS_READ)
        scan_service = _service()
        workspace_id = _workspace_header(info)
        if workspace_id:
            try:
                workspace_id = await enforce_workspace(user, workspace_id, db=await _database())
            except HTTPException as exc:
                raise Exception(str(exc.detail)) from exc

        jobs, _ = await scan_service.list_scans(
            limit=max(1, min(limit, 1000)),
            offset=max(0, offset),
            requesting_user=user,
            workspace_id=workspace_id,
        )
        return [_to_scan(job) for job in jobs]

    @strawberry.field
    async def findings(
        self,
        info: Info,
        scan_id: Optional[str] = None,
        severity: Optional[str] = None
    ) -> List[Finding]:
        """List findings."""
        user = _require(info, Permission.FINDINGS_READ)
        scan_service = _service()

        if scan_id:
            scan_ids = [scan_id]
        else:
            scans, _ = await scan_service.list_scans(limit=100, offset=0, requesting_user=user)
            scan_ids = [scan.job_id for scan in scans]

        all_findings = []
        for sid in scan_ids:
            findings = await scan_service.get_findings(
                scan_id=sid,
                severity=severity,
                limit=1000,
                offset=0,
                requesting_user=user,
            )
            for i, f in enumerate(findings):
                all_findings.append({"finding_id": f"{sid}_{i}", **f})

        return [
            Finding(
                finding_id=f.get("finding_id"),
                vulnerability=f.get("vulnerability", f.get("type", "unknown")),
                endpoint=f.get("endpoint", ""),
                parameter=f.get("parameter"),
                payload=f.get("payload"),
                confidence=f.get("confidence", 0.0),
                severity=f.get("severity", "medium"),
                method=f.get("method", "GET"),
                timestamp=f.get("timestamp")
            )
            for f in all_findings
        ]


@strawberry.type
class Mutation:
    """GraphQL Mutation type"""

    @strawberry.mutation
    async def create_scan(
        self,
        info: Info,
        target: str,
        config: Optional[strawberry.scalars.JSON] = None
    ) -> Scan:
        """Create a new scan. Same checks as POST /api/v1/scans."""
        user = _require(info, Permission.SCANS_CREATE)
        scan_service = _service()

        from siorf.api.services.scan_launch import authorize_scan_launch, stamp_workspace
        from siorf.controller.scan_profiles import SCAN_PROFILES

        if config is not None and not isinstance(config, dict):
            raise Exception("config must be an object")
        profile = (config or {}).get("profile", "active-safe")
        if not isinstance(profile, str) or profile not in SCAN_PROFILES:
            raise Exception(f"Unknown scan profile '{profile}'")

        db = await _database()
        try:
            job_config, scoped_ws = await authorize_scan_launch(
                db, user, target,
                {**(config or {}), "profile": profile, "scan_profile": SCAN_PROFILES[profile]},
                _workspace_header(info),
            )
        except HTTPException as exc:
            raise Exception(str(exc.detail)) from exc

        from siorf.billing.entitlements import entitled

        try:
            async with entitled(db, user, (scoped_ws,), "web_scan"):
                job, reused = await scan_service.create_scan(
                    target=target,
                    config=job_config,
                    requesting_user=user,
                )
        except HTTPException as exc:
            raise Exception(str(exc.detail)) from exc
        if not reused:
            await stamp_workspace(db, scoped_ws, job.job_id)

        return _to_scan(job)


@strawberry.type
class Subscription:
    """GraphQL Subscription type"""

    @strawberry.subscription
    async def scan_updates(self, info: Info, scan_id: str) -> Scan:
        """Subscribe to scan updates."""
        user = _require(info, Permission.SCANS_READ)
        scan_service = _service()

        last_updated_at: Optional[float] = None

        while True:
            job = await scan_service.get_scan(scan_id, requesting_user=user)
            if not job:
                raise Exception(f"Scan {scan_id} not found")

            if last_updated_at != job.updated_at:
                last_updated_at = job.updated_at
                yield _to_scan(job)

            if job.state.value in {"completed", "failed", "cancelled"}:
                break

            await asyncio.sleep(2)


schema = strawberry.Schema(query=Query, mutation=Mutation, subscription=Subscription)
