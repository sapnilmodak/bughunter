"""
Templates Router - Scan template management endpoints

Allows users to create and manage reusable scan templates.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body, Header
from pydantic import BaseModel, Field
import time
import json

from siorf.api.models import ErrorResponse
from siorf.api.services.scan_service import ScanService
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission, enforce_workspace, check_workspace_scan_quota
from siorf.api.dependencies import get_database
from siorf.campaigns.gate import enforce_campaign_gate
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger
from siorf.billing.entitlements import require_entitlement

router = APIRouter(prefix="/api/v1", tags=["templates"])
logger = Logger.get_logger(__name__)

# Global scan service (will be injected)
scan_service: Optional[ScanService] = None


def set_scan_service(service: ScanService):
    """Set scan service instance."""
    global scan_service
    scan_service = service


class TemplateCreate(BaseModel):
    """Template creation model"""
    name: str = Field(..., description="Template name")
    description: Optional[str] = Field(None, description="Template description")
    config: Dict = Field(..., description="Scan configuration (with variables like {target})")


class TemplateUpdate(BaseModel):
    """Template update model"""
    name: Optional[str] = Field(None, description="Template name")
    description: Optional[str] = Field(None, description="Template description")
    config: Optional[Dict] = Field(None, description="Scan configuration")


class TemplateResponse(BaseModel):
    """Template response model"""
    template_id: str
    user_id: str
    name: str
    description: Optional[str]
    config: Dict
    created_at: float
    updated_at: float


def resolve_template_variables(config: Dict, variables: Dict) -> Dict:
    """
    Resolve template variables in config.
    
    Args:
        config: Template configuration
        variables: Variable values (e.g., {"target": "https://example.com"})
        
    Returns:
        Resolved configuration
    """
    import json
    
    config_str = json.dumps(config)
    for key, value in variables.items():
        config_str = config_str.replace(f"{{{key}}}", str(value))
    
    return json.loads(config_str)


@router.get("/templates", response_model=List[TemplateResponse])
async def list_templates(
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    List templates for current user.
    
    Returns:
        List of templates
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        templates = await db.fetchall(
            "SELECT * FROM templates WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        
        result = []
        for template in templates:
            result.append(TemplateResponse(
                template_id=template.get("template_id"),
                user_id=template.get("user_id"),
                name=template.get("name"),
                description=template.get("description"),
                config=json.loads(template.get("config", "{}")),
                created_at=template.get("created_at", 0),
                updated_at=template.get("updated_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list templates: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list templates. Please check logs.")


@router.post("/templates", response_model=TemplateResponse, status_code=201)
async def create_template(
    template_data: TemplateCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE))
):
    """
    Create a new template.
    
    Args:
        template_data: Template creation data
        
    Returns:
        Created template
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        template_id = f"template_{int(time.time())}_{user_id}"
        
        await db.execute(
            """
            INSERT INTO templates (
                template_id, user_id, name, description, config, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                template_id,
                user_id,
                template_data.name,
                template_data.description,
                json.dumps(template_data.config),
                time.time(),
                time.time()
            )
        )
        
        return TemplateResponse(
            template_id=template_id,
            user_id=user_id,
            name=template_data.name,
            description=template_data.description,
            config=template_data.config,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except Exception as e:
        logger.error(f"Failed to create template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create template. Please check logs.")


@router.put("/templates/{template_id}", response_model=TemplateResponse)
async def update_template(
    template_id: str,
    template_data: TemplateUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SCANS_UPDATE))
):
    """
    Update a template.
    
    Args:
        template_id: Template ID
        template_data: Template update data
        
    Returns:
        Updated template
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Verify ownership
        template = await db.fetchone(
            "SELECT * FROM templates WHERE template_id = ? AND user_id = ?",
            (template_id, user_id)
        )
        
        if not template:
            raise HTTPException(status_code=404, detail="Template not found")
        
        # Update fields
        updates = []
        params = []
        
        if template_data.name is not None:
            updates.append("name = ?")
            params.append(template_data.name)
        
        if template_data.description is not None:
            updates.append("description = ?")
            params.append(template_data.description)
        
        if template_data.config is not None:
            updates.append("config = ?")
            params.append(json.dumps(template_data.config))
        
        if updates:
            updates.append("updated_at = ?")
            params.append(time.time())
            params.append(template_id)
            params.append(user_id)
            
            query = f"UPDATE templates SET {', '.join(updates)} WHERE template_id = ? AND user_id = ?"
            await db.execute(query, tuple(params))
        
        # Return updated template
        updated = await db.fetchone(
            "SELECT * FROM templates WHERE template_id = ? AND user_id = ?",
            (template_id, user_id)
        )
        
        return TemplateResponse(
            template_id=updated.get("template_id"),
            user_id=updated.get("user_id"),
            name=updated.get("name"),
            description=updated.get("description"),
            config=json.loads(updated.get("config", "{}")),
            created_at=updated.get("created_at", 0),
            updated_at=updated.get("updated_at", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update template. Please check logs.")


@router.delete("/templates/{template_id}", status_code=200)
async def delete_template(
    template_id: str,
    current_user: Dict = Depends(require_permission(Permission.SCANS_DELETE))
):
    """
    Delete a template.
    
    Args:
        template_id: Template ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        result = await db.execute(
            "DELETE FROM templates WHERE template_id = ? AND user_id = ?",
            (template_id, user_id)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Template not found")
        
        return {"message": f"Template {template_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete template. Please check logs.")


@router.post("/scans/from-template/{template_id}", status_code=201, dependencies=[Depends(require_entitlement("web_scan"))])
async def create_scan_from_template(
    template_id: str,
    variables: Dict = Body(..., description="Template variables (e.g., {'target': 'https://example.com'})"),
    current_user: Dict = Depends(require_permission(Permission.SCANS_CREATE)),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
    workspace_id: Optional[str] = Query(None, description="Workspace scope for tenant isolation"),
    scoped_db=Depends(get_database),
):
    """
    Create a scan from a template.

    Subject to the same workspace membership, scan quota and campaign gate as POST /scans.

    Args:
        template_id: Template ID
        variables: Template variables to resolve
        
    Returns:
        Created scan
    """
    if not scan_service:
        raise HTTPException(status_code=503, detail="Scan service not available")
    
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Get template
        template = await db.fetchone(
            "SELECT * FROM templates WHERE template_id = ?",
            (template_id,)
        )
        
        if not template:
            raise HTTPException(status_code=404, detail="Template not found")
        
        # Check if template is shared or owned by user
        if template.get("user_id") != user_id:
            # Check if template is shared (for future implementation)
            # For now, only allow own templates
            raise HTTPException(status_code=403, detail="Not authorized to use this template")
        
        # Resolve template variables
        template_config = json.loads(template.get("config", "{}"))
        resolved_config = resolve_template_variables(template_config, variables)
        
        # Extract scan parameters
        target = resolved_config.pop("target", variables.get("target"))
        scope = resolved_config.pop("scope", None)
        depth = resolved_config.pop("depth", "unlimited")
        
        if not target:
            raise HTTPException(status_code=400, detail="Target is required (provide in variables)")
        
        # Server-owned fields are never taken from the template.
        resolved_config.pop("_workspace_id", None)
        resolved_config.pop("_owner_user_id", None)
        if variables.get("campaign_id"):
            resolved_config["campaign_id"] = variables["campaign_id"]

        scoped_ws = await enforce_workspace(
            current_user, (x_workspace_id or workspace_id or "").strip() or None, db=scoped_db
        )
        if scoped_ws:
            await check_workspace_scan_quota(scoped_db, scoped_ws)
            resolved_config["_workspace_id"] = scoped_ws
        await enforce_campaign_gate(
            scoped_db, current_user, scoped_ws, resolved_config.get("campaign_id"), target, "scan"
        )

        # Create scan
        scan, reused = await scan_service.create_scan(
            target=target,
            config=resolved_config,
            scope=scope,
            depth=depth,
            requesting_user=current_user,
        )

        if scoped_ws and not reused:
            try:
                await scoped_db.execute(
                    "UPDATE scan_jobs SET workspace_id = ? WHERE job_id = ?",
                    (scoped_ws, scan.job_id),
                )
            except Exception as stamp_err:
                logger.warning("Failed to stamp workspace_id on scan %s: %s", scan.job_id, stamp_err)

        return {
            "job_id": scan.job_id,
            "target": scan.target,
            "state": scan.state.value,
            "created_at": scan.created_at
        }
        
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        logger.error(f"Failed to create scan from template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create scan from template. Please check logs.")


@router.get("/templates/{template_id}", response_model=TemplateResponse)
async def get_template(
    template_id: str,
    current_user: Dict = Depends(get_current_user_dependency),
):
    """Get one template owned by the current user (same scope as the list route)."""
    try:
        db = shared_database()
        row = await db.fetchone(
            "SELECT * FROM templates WHERE template_id = ? AND user_id = ?",
            (template_id, current_user.get("user_id")),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Template not found")
        return TemplateResponse(
            template_id=row.get("template_id"),
            user_id=row.get("user_id"),
            name=row.get("name"),
            description=row.get("description"),
            config=json.loads(row.get("config") or "{}"),
            created_at=row.get("created_at", 0),
            updated_at=row.get("updated_at", 0),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get template: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get template. Please check logs.")
