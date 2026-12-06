"""
Workspaces Router - Collaboration and workspace management

Provides endpoints for workspace management, team collaboration, and shared items.
"""

from typing import Optional, List, Dict, Any
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import time
import uuid
import json
from types import SimpleNamespace

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1/workspaces", tags=["workspaces"])
logger = Logger.get_logger(__name__)


class WorkspaceCreate(BaseModel):
    """Workspace creation model"""
    name: str = Field(..., description="Workspace name")
    description: Optional[str] = None
    purpose: Optional[str] = Field(None, description="What this workspace is for - one of WORKSPACE_PURPOSES, or omitted")


class WorkspaceInvite(BaseModel):
    """Workspace invite model"""
    user_id: str = Field(..., description="User ID to invite")
    role: str = Field("member", description="Role: owner, admin, member, viewer")


WORKSPACE_ROLES = {"owner", "admin", "member", "viewer"}
WORKSPACE_MANAGE_ROLES = {"owner", "admin"}

# Grouped for the UI; the value (left) is what's stored, the label (right) is display text.
# Validation only checks the value is a known key - the grouping/labels are a frontend concern.
WORKSPACE_PURPOSES: Dict[str, Dict[str, str]] = {
    "engagement": {
        "bug_bounty": "Bug Bounty Program",
        "client_pentest": "Client Pentest Engagement",
        "internal_review": "Internal Security Review",
        "red_team": "Red/Purple Team Exercise",
        "other": "Other / General",
    },
    "intelligence": {
        "platform_intelligence": "Platform Intelligence",
        "intelligence_core": "Intelligence Core",
        "identity_intelligence": "Identity Intelligence",
        "attack_path_reasoning": "Attack Path Reasoning",
        "evidence_intelligence": "Evidence Intelligence",
        "malware_blast_radius": "Malware Blast Radius",
        "c2_operations": "C2 Operations",
        "agent_fleet": "Agent Fleet",
    },
    "code_audit": {
        "code_audit": "Code Audit",
        "sast": "SAST",
        "secrets": "Secrets Scanning",
        "sca": "SCA (Dependencies)",
        "container_iac": "Container / IaC",
        "cspm": "CSPM",
        "mobile": "Mobile",
        "binary_analysis": "Binary Analysis",
    },
}
_ALL_PURPOSE_VALUES = {k for group in WORKSPACE_PURPOSES.values() for k in group}


def _is_platform_admin(current_user: Dict[str, Any]) -> bool:
    return str(current_user.get("role", "")).lower() == "admin"


async def _get_workspace_membership(db, workspace_id: str, user_id: str) -> Optional[Dict[str, Any]]:
    return await db.fetchone(
        """
        SELECT * FROM workspace_members
        WHERE workspace_id = ? AND user_id = ?
        """,
        (workspace_id, user_id),
    )


async def _require_workspace_member(db, workspace_id: str, current_user: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Allow platform admins or members to access workspace-scoped data."""
    if _is_platform_admin(current_user):
        return None

    user_id = current_user.get("user_id", "")
    membership = await _get_workspace_membership(db, workspace_id, user_id)
    if not membership:
        raise HTTPException(status_code=404, detail=f"Workspace {workspace_id} not found")
    return membership


async def _require_workspace_manager(db, workspace_id: str, current_user: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Allow platform admins or workspace owner/admins to mutate membership/sharing."""
    if _is_platform_admin(current_user):
        return None

    membership = await _require_workspace_member(db, workspace_id, current_user)
    role = str((membership or {}).get("role", "")).lower()
    if role not in WORKSPACE_MANAGE_ROLES:
        raise HTTPException(status_code=403, detail="Workspace owner or admin role required")
    return membership


SHAREABLE_ITEM_TYPES = {"scan", "finding", "binary_analysis"}


async def _can_access_item(db, item_type: str, reference: str, current_user: Dict[str, Any]) -> bool:
    """Whether the caller could open this item through its own routes."""
    from siorf.api.services.scan_service import ScanService

    if item_type == "binary_analysis":
        row = await db.fetchone("SELECT * FROM binary_analyses WHERE analysis_id = ?", (reference,))
        if not row:
            return False
        # Rows without a recorded uploader are open to everyone there as well.
        owner = row.get("uploaded_by")
        return not owner or _is_platform_admin(current_user) or owner == current_user.get("user_id")

    scan_id, index = reference, None
    if item_type == "finding":  # "<scan_id>_<index>"
        scan_id, _, suffix = reference.rpartition("_")
        if not scan_id or not suffix.isdigit():
            return False
        index = int(suffix)
    job = await db.get_job(scan_id)
    if not job or not ScanService._can_view(SimpleNamespace(config=job.get("config")), current_user):
        return False
    if index is None:
        return True
    return index < max(len(job.get("findings") or []), len(await db.list_findings(scan_id)))


# ============================================================================
# Workspace Management
# ============================================================================

@router.get("")
async def list_workspaces(
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """List workspaces for current user."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        
        rows = await db.fetchall(
            """
            SELECT w.* FROM workspaces w
            INNER JOIN workspace_members wm ON w.workspace_id = wm.workspace_id
            WHERE wm.user_id = ?
            ORDER BY w.created_at DESC
            """,
            (user_id,)
        )
        
        workspaces = []
        for row in rows:
            workspaces.append({
                "workspace_id": row["workspace_id"],
                "name": row["name"],
                "description": row.get("description"),
                "purpose": row.get("purpose"),
                "created_at": row["created_at"]
            })
        
        return {
            "workspaces": workspaces,
            "count": len(workspaces)
        }
    except Exception as e:
        logger.error(f"Failed to list workspaces: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list workspaces. Please check logs.")


@router.post("")
async def create_workspace(
    workspace: WorkspaceCreate,
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
) -> Dict[str, Any]:
    """Create a new workspace."""
    try:
        purpose = (workspace.purpose or "").strip() or None
        if purpose is not None and purpose not in _ALL_PURPOSE_VALUES:
            raise HTTPException(status_code=422, detail=f"Unknown workspace purpose: {purpose}")

        db = shared_database()
        user_id = current_user.get("user_id", "default")
        workspace_id = str(uuid.uuid4())

        await db.execute(
            """
            INSERT INTO workspaces (
                workspace_id, name, description, purpose, created_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (workspace_id, workspace.name, workspace.description, purpose, user_id, time.time())
        )

        # Add creator as owner
        await db.execute(
            """
            INSERT INTO workspace_members (
                workspace_id, user_id, role, joined_at
            ) VALUES (?, ?, ?, ?)
            """,
            (workspace_id, user_id, "owner", time.time())
        )

        return {
            "status": "success",
            "workspace_id": workspace_id,
            "workspace": {
                "workspace_id": workspace_id,
                "name": workspace.name,
                "description": workspace.description,
                "purpose": purpose
            }
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create workspace: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/{workspace_id}")
async def delete_workspace(
    workspace_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
) -> Dict[str, Any]:
    """
    Delete a workspace. Only the workspace owner or a platform admin may do
    this (stricter than the owner-or-admin-member check used elsewhere here,
    since this is destructive and irreversible for the workspace itself).

    This never deletes scan/finding/asset data: those rows live in the
    scanner tables and Intelligence Core's own tables, not in the workspace
    row. If this workspace owns any Intelligence Core source tables (see
    /intelligence/sources), that ownership is released first so another
    workspace can ingest the same data afterwards.
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "")

        existing = await db.fetchone(
            "SELECT workspace_id, name FROM workspaces WHERE workspace_id = ?",
            (workspace_id,),
        )
        if not existing:
            raise HTTPException(status_code=404, detail=f"Workspace {workspace_id} not found")

        if not _is_platform_admin(current_user):
            membership = await _get_workspace_membership(db, workspace_id, user_id)
            if not membership or str(membership.get("role", "")).lower() != "owner":
                raise HTTPException(
                    status_code=403,
                    detail="Only the workspace owner or a platform admin can delete this workspace",
                )

        # Best-effort: release any Intelligence Core source-table ownership held by this
        # workspace so the underlying scan data isn't left locked to a deleted workspace.
        # Never touches the scan/finding/asset rows themselves.
        try:
            from siorf.intelligence.service import IntelligenceService
            intel_svc = IntelligenceService(db)
            for assignment in await intel_svc.list_assignments(workspace_id):
                await intel_svc.release_source(workspace_id, assignment["source_table"], user_id or "system")
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"Could not release intelligence sources for workspace {workspace_id}: {exc}")

        await db.execute("DELETE FROM workspace_members WHERE workspace_id = ?", (workspace_id,))
        await db.execute("DELETE FROM shared_items WHERE workspace_id = ?", (workspace_id,))
        await db.execute("DELETE FROM workspaces WHERE workspace_id = ?", (workspace_id,))

        await db.add_audit(user_id or "system", "workspaces.delete", {"workspace_id": workspace_id, "name": existing.get("name")})

        return {
            "status": "success",
            "workspace_id": workspace_id,
            "message": f"Workspace '{existing.get('name')}' deleted",
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete workspace {workspace_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{workspace_id}/members")
async def get_workspace_members(
    workspace_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Get workspace members."""
    try:
        db = shared_database()
        await _require_workspace_member(db, workspace_id, current_user)
        
        rows = await db.fetchall(
            """
            SELECT wm.*, u.username FROM workspace_members wm
            LEFT JOIN users u ON wm.user_id = u.user_id
            WHERE wm.workspace_id = ?
            ORDER BY wm.joined_at DESC
            """,
            (workspace_id,)
        )
        
        members = []
        for row in rows:
            members.append({
                "user_id": row["user_id"],
                "username": row.get("username", "unknown"),
                "role": row["role"],
                "joined_at": row["joined_at"]
            })
        
        return {
            "workspace_id": workspace_id,
            "members": members,
            "count": len(members)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get workspace members: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{workspace_id}/invite")
async def invite_to_workspace(
    workspace_id: str,
    invite: WorkspaceInvite,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Invite user to workspace."""
    try:
        db = shared_database()

        role = invite.role.strip().lower()
        if role not in WORKSPACE_ROLES:
            raise HTTPException(status_code=400, detail=f"Invalid workspace role: {invite.role}")

        membership = await _require_workspace_manager(db, workspace_id, current_user)

        # Deleting a workspace is owner-only, so a workspace 'admin' must not be able
        # to grant the owner role, or change an existing owner's role.
        if membership is not None and str(membership.get("role", "")).lower() != "owner":
            target = await _get_workspace_membership(db, workspace_id, invite.user_id)
            if role == "owner" or str((target or {}).get("role", "")).lower() == "owner":
                raise HTTPException(
                    status_code=403,
                    detail="Only a workspace owner or a platform admin can grant or change the owner role",
                )
        
        # Check if user exists
        user = await db.fetchone(
            "SELECT * FROM users WHERE user_id = ?",
            (invite.user_id,)
        )
        
        if not user:
            raise HTTPException(status_code=404, detail=f"User {invite.user_id} not found")
        
        from siorf.billing.entitlements import add_member

        await add_member(db, current_user, workspace_id, invite.user_id, role)
        
        return {
            "status": "success",
            "workspace_id": workspace_id,
            "user_id": invite.user_id,
            "message": "User invited to workspace"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to invite user: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/shared-items")
async def get_shared_items(
    workspace_id: Optional[str] = Query(None, description="Optional workspace filter"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_READ))
) -> Dict[str, Any]:
    """Items shared with the caller or with everyone, and the ones the caller shared."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        if workspace_id:
            await _require_workspace_member(db, workspace_id, current_user)
        
        # Parenthesised so the workspace filter below applies to both branches.
        query = """
            SELECT * FROM shared_items
            WHERE (shared_with_user_id = ? OR shared_with_user_id = 'public' OR shared_by_user_id = ?)
        """
        params = [user_id, user_id]

        # 'public' means everyone who can see that workspace, not every tenant.
        if not _is_platform_admin(current_user):
            query += (
                " AND (workspace_id IS NULL OR workspace_id IN "
                "(SELECT workspace_id FROM workspace_members WHERE user_id = ?))"
            )
            params.append(user_id)
        
        if workspace_id:
            query += " AND workspace_id = ?"
            params.append(workspace_id)
        
        query += " ORDER BY shared_at DESC"
        
        rows = await db.fetchall(query, tuple(params))
        managed = set()
        if rows and not _is_platform_admin(current_user):
            memberships = await db.fetchall(
                "SELECT workspace_id, role FROM workspace_members WHERE user_id = ?", (user_id,))
            managed = {m["workspace_id"] for m in memberships
                       if str(m.get("role", "")).lower() in WORKSPACE_MANAGE_ROLES}

        items = []
        for row in rows:
            items.append({
                "item_id": row["item_id"],
                "item_type": row["item_type"],
                "item_reference": row["item_reference"],
                "shared_by": row["shared_by_user_id"],
                "shared_with": row["shared_with_user_id"],
                "workspace_id": row["workspace_id"],
                "shared_at": row["shared_at"],
                "can_revoke": (_is_platform_admin(current_user) or row["shared_by_user_id"] == user_id
                               or row["workspace_id"] in managed)
            })
        
        return {
            "workspace_id": workspace_id,
            "items": items,
            "count": len(items)
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get shared items: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get shared items. Please check logs.")


@router.post("/shared-items")
async def share_item(
    item_type: str = Body(..., description="Item type: scan, finding, binary_analysis"),
    item_reference: str = Body(..., description="Item reference (ID)"),
    shared_with_user_id: Optional[str] = Body(None, description="User ID to share with (null for public)"),
    workspace_id: Optional[str] = Body(None, description="Workspace ID"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Share an item."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "default")
        item_id = str(uuid.uuid4())

        if item_type not in SHAREABLE_ITEM_TYPES:
            raise HTTPException(status_code=400, detail=f"item_type must be one of {sorted(SHAREABLE_ITEM_TYPES)}")
        if workspace_id:
            await _require_workspace_manager(db, workspace_id, current_user)
        elif not shared_with_user_id and not _is_platform_admin(current_user):
            # No workspace and no recipient would publish to every user of the platform.
            raise HTTPException(status_code=400, detail="Name a workspace or a user to share with")
        if not await _can_access_item(db, item_type, item_reference, current_user):
            raise HTTPException(status_code=404, detail=f"{item_type} {item_reference} not found")

        await db.execute(
            """
            INSERT INTO shared_items (
                item_id, item_type, item_reference, shared_by_user_id,
                shared_with_user_id, workspace_id, shared_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                item_id,
                item_type,
                item_reference,
                user_id,
                shared_with_user_id or "public",
                workspace_id,
                time.time()
            )
        )
        
        return {
            "status": "success",
            "item_id": item_id,
            "message": "Item shared"
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to share item: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/shared-items/{item_id}")
async def unshare_item(
    item_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
) -> Dict[str, Any]:
    """Withdraw a share: its author, the workspace owner/admin, or a platform admin."""
    try:
        db = shared_database()
        user_id = current_user.get("user_id", "")
        row = await db.fetchone("SELECT * FROM shared_items WHERE item_id = ?", (item_id,))
        allowed = bool(row) and (_is_platform_admin(current_user) or row["shared_by_user_id"] == user_id)
        if row and not allowed and row.get("workspace_id"):
            membership = await _get_workspace_membership(db, row["workspace_id"], user_id)
            allowed = str((membership or {}).get("role", "")).lower() in WORKSPACE_MANAGE_ROLES
        if not allowed:
            raise HTTPException(status_code=404, detail="Shared item not found")
        await db.execute("DELETE FROM shared_items WHERE item_id = ?", (item_id,))
        return {"status": "success", "item_id": item_id, "message": "Share withdrawn"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to unshare item: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to unshare item. Please check logs.")
