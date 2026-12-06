"""Tenant isolation for records that may belong to a workspace or only to their creator: recon,
network discovery, authz diff, scanner-module runs, login profiles and the ASM inventory.

A record with a ``tenant_workspace_id`` belongs to that workspace's members. A record without one
belongs to the user who created it. A record with neither (created before tenant isolation) is
visible to platform administrators only. Naming a workspace (``X-Workspace-Id`` header or
``workspace_id`` query) is optional; it is membership-checked, narrows what is read and is stamped
on what is created.

Services take ``access=None`` for trusted internal callers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from fastapi import Depends, Header, Query

from siorf.api.auth.dependencies import get_current_user_dependency
from siorf.api.auth.rbac import enforce_workspace
from siorf.api.dependencies import get_database


def owner_id(value: Any) -> Optional[str]:
    """A creator id that can own a record; ``None`` for the "no identity" placeholders."""
    text = str(value or "").strip()
    return None if text in ("", "unknown") else text


@dataclass(frozen=True)
class RecordAccess:
    user_id: str
    is_admin: bool = False
    member_of: FrozenSet[str] = frozenset()
    workspace_id: Optional[str] = None  # the workspace the request named, already checked

    def allows(self, row_workspace_id: Optional[str], row_owner_id: Optional[str]) -> bool:
        owned = owner_id(self.user_id) is not None and row_owner_id == self.user_id
        if row_workspace_id:
            if self.workspace_id:
                return row_workspace_id == self.workspace_id
            return self.is_admin or row_workspace_id in self.member_of
        return self.is_admin or owned

    def sql(self, owner_column: str = "created_by") -> Tuple[List[str], list]:
        """WHERE clauses and parameters for a listing; ``owner_column`` must be a literal from code."""
        if self.workspace_id:
            if self.is_admin:
                return ["(tenant_workspace_id = ? OR tenant_workspace_id IS NULL)"], [self.workspace_id]
            return (
                [f"(tenant_workspace_id = ? OR (tenant_workspace_id IS NULL AND {owner_column} = ?))"],
                [self.workspace_id, owner_id(self.user_id)],
            )
        if self.is_admin:
            return [], []
        return (
            ["(tenant_workspace_id IN (SELECT workspace_id FROM workspace_members WHERE user_id = ?) "
             f"OR (tenant_workspace_id IS NULL AND {owner_column} = ?))"],
            [self.user_id, owner_id(self.user_id)],
        )


async def named_workspace(user: Dict[str, Any], header: Any, query: Any, db: Any = None) -> Optional[str]:
    """The workspace the request names (403 for a non-member), or ``None``."""
    # Non-strings are the untouched Header()/Query() defaults of a direct call.
    named = [v.strip() for v in (header, query) if isinstance(v, str) and v.strip()]
    if not named:
        return None
    if db is None or not hasattr(db, "fetchone"):
        db = await get_database()
    return await enforce_workspace(user, named[0], db)


async def resolve_record_access(
    user: Dict[str, Any], header: Any = None, query: Any = None, db: Any = None
) -> RecordAccess:
    workspace_id = await named_workspace(user, header, query, db)
    user_id = str(user.get("user_id") or "")
    is_admin = str(user.get("role", "")).lower() == "admin"
    members: FrozenSet[str] = frozenset()
    if user_id and not is_admin:
        if db is None or not hasattr(db, "fetchall"):
            db = await get_database()
        rows = await db.fetchall("SELECT workspace_id FROM workspace_members WHERE user_id = ?", (user_id,))
        members = frozenset(row["workspace_id"] for row in rows)
    return RecordAccess(user_id, is_admin, members, workspace_id)


async def record_access(
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, max_length=128, description="Optional workspace; membership is enforced"),
    current_user: Dict[str, Any] = Depends(get_current_user_dependency),
    db: Any = Depends(get_database),
) -> RecordAccess:
    """Route dependency."""
    return await resolve_record_access(current_user, x_workspace_id, workspace_id, db)
