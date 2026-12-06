"""Tenant (workspace) isolation shared by the stored code-scan modules: SAST, SCA, secrets,
container, CSPM and code audit.

Every record carries ``tenant_workspace_id``. Rows without one (created before tenant isolation)
are visible to platform administrators only; they get a workspace through the assign-to-workspace
flow (``tenant_assignment_service``).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from fastapi import Depends, Header, Query

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import TenantScope, require_tenant_scope
from siorf.api.dependencies import get_database
from siorf.api.services.saas_intake_service import ensure_column


async def scan_scope(
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Tenant workspace; membership is enforced"),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Any = Depends(get_database),
) -> TenantScope:
    """Route dependency: 422 without a workspace, 403 for a non-member."""
    return await require_tenant_scope(current_user, x_workspace_id, workspace_id, db)


async def ensure_tenant_column(db: Any, table: str) -> None:
    """Add the tenant column and its index (SQLite and PostgreSQL). ``table`` is a literal from code."""
    await ensure_column(db, table, "tenant_workspace_id")
    await db.execute(f"CREATE INDEX IF NOT EXISTS ix_{table}_tenant ON {table}(tenant_workspace_id)")


def tenant_filter(
    scope: Optional[TenantScope] = None, member_user_id: Optional[str] = None
) -> Tuple[List[str], list]:
    """WHERE clauses and parameters for a listing.

    ``scope`` limits it to one workspace; ``member_user_id`` to every workspace that user belongs
    to. The two can only narrow the result. Neither is for trusted internal callers.
    """
    clauses: List[str] = []
    params: list = []
    if scope is not None:
        clause, values = scope.sql()
        clauses.append(clause)
        params.extend(values)
    if member_user_id is not None:
        clauses.append("tenant_workspace_id IN (SELECT workspace_id FROM workspace_members WHERE user_id = ?)")
        params.append(member_user_id)
    return clauses, params
