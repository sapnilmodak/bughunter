"""
Rules Router - Custom detection rules management

Allows users to create and manage custom detection rules with regex patterns.
"""

from typing import Optional, List, Dict
from fastapi import APIRouter, HTTPException, Query, Depends, Body
from pydantic import BaseModel, Field
import time
import re

from siorf.api.models import ErrorResponse
from siorf.api.auth.dependencies import require_permission, get_current_user_dependency
from siorf.api.auth.rbac import Permission
from siorf.storage.shared_db import shared_database
from siorf.utils.logger import Logger

router = APIRouter(prefix="/api/v1", tags=["rules"])
logger = Logger.get_logger(__name__)


class RuleCreate(BaseModel):
    """Rule creation model"""
    name: str = Field(..., description="Rule name")
    pattern: str = Field(..., description="Regex pattern")
    priority: int = Field(default=0, description="Rule priority (higher = more important)")
    active: bool = Field(default=True, description="Whether rule is active")


class RuleUpdate(BaseModel):
    """Rule update model"""
    name: Optional[str] = Field(None, description="Rule name")
    pattern: Optional[str] = Field(None, description="Regex pattern")
    priority: Optional[int] = Field(None, description="Rule priority")
    active: Optional[bool] = Field(None, description="Whether rule is active")


class RuleResponse(BaseModel):
    """Rule response model"""
    rule_id: str
    user_id: str
    name: str
    pattern: str
    priority: int
    active: bool
    created_at: float
    updated_at: float


@router.get("/rules", response_model=List[RuleResponse])
async def list_rules(
    active_only: bool = Query(False, description="Only return active rules"),
    current_user: Dict = Depends(get_current_user_dependency)
):
    """
    List rules for current user.
    
    Args:
        active_only: Only return active rules
        
    Returns:
        List of rules
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        query = "SELECT * FROM custom_rules WHERE user_id = ?"
        params = [user_id]
        
        if active_only:
            query += " AND active = ?"
            params.append(True)
        
        query += " ORDER BY priority DESC, created_at DESC"
        
        rules = await db.fetchall(query, tuple(params))
        
        result = []
        for rule in rules:
            result.append(RuleResponse(
                rule_id=rule.get("rule_id"),
                user_id=rule.get("user_id"),
                name=rule.get("name"),
                pattern=rule.get("pattern"),
                priority=rule.get("priority", 0),
                active=bool(rule.get("active", True)),
                created_at=rule.get("created_at", 0),
                updated_at=rule.get("updated_at", 0)
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Failed to list rules: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to list rules. Please check logs.")


@router.post("/rules", response_model=RuleResponse, status_code=201)
async def create_rule(
    rule_data: RuleCreate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Create a custom detection rule.
    
    Args:
        rule_data: Rule creation data
        
    Returns:
        Created rule
    """
    try:
        # Validate regex pattern
        try:
            re.compile(rule_data.pattern)
        except re.error as e:
            raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {e}")
        
        db = shared_database()
        user_id = current_user.get("user_id")
        rule_id = f"rule_{int(time.time())}_{user_id}"
        
        await db.execute(
            """
            INSERT INTO custom_rules (
                rule_id, user_id, name, pattern, priority, active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule_id,
                user_id,
                rule_data.name,
                rule_data.pattern,
                rule_data.priority,
                rule_data.active,
                time.time(),
                time.time()
            )
        )
        
        return RuleResponse(
            rule_id=rule_id,
            user_id=user_id,
            name=rule_data.name,
            pattern=rule_data.pattern,
            priority=rule_data.priority,
            active=rule_data.active,
            created_at=time.time(),
            updated_at=time.time()
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to create rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to create rule. Please check logs.")


@router.put("/rules/{rule_id}", response_model=RuleResponse)
async def update_rule(
    rule_id: str,
    rule_data: RuleUpdate = Body(...),
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Update a rule.
    
    Args:
        rule_id: Rule ID
        rule_data: Rule update data
        
    Returns:
        Updated rule
    """
    try:
        # Validate regex pattern if provided
        if rule_data.pattern:
            try:
                re.compile(rule_data.pattern)
            except re.error as e:
                raise HTTPException(status_code=400, detail=f"Invalid regex pattern: {e}")
        
        db = shared_database()
        user_id = current_user.get("user_id")
        
        # Verify ownership
        rule = await db.fetchone(
            "SELECT * FROM custom_rules WHERE rule_id = ? AND user_id = ?",
            (rule_id, user_id)
        )
        
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        
        # Update fields
        updates = []
        params = []
        
        if rule_data.name is not None:
            updates.append("name = ?")
            params.append(rule_data.name)
        
        if rule_data.pattern is not None:
            updates.append("pattern = ?")
            params.append(rule_data.pattern)
        
        if rule_data.priority is not None:
            updates.append("priority = ?")
            params.append(rule_data.priority)
        
        if rule_data.active is not None:
            updates.append("active = ?")
            params.append(rule_data.active)
        
        if updates:
            updates.append("updated_at = ?")
            params.append(time.time())
            params.append(rule_id)
            params.append(user_id)
            
            query = f"UPDATE custom_rules SET {', '.join(updates)} WHERE rule_id = ? AND user_id = ?"
            await db.execute(query, tuple(params))
        
        # Return updated rule
        updated = await db.fetchone(
            "SELECT * FROM custom_rules WHERE rule_id = ? AND user_id = ?",
            (rule_id, user_id)
        )
        
        return RuleResponse(
            rule_id=updated.get("rule_id"),
            user_id=updated.get("user_id"),
            name=updated.get("name"),
            pattern=updated.get("pattern"),
            priority=updated.get("priority", 0),
            active=bool(updated.get("active", True)),
            created_at=updated.get("created_at", 0),
            updated_at=updated.get("updated_at", 0)
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to update rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to update rule. Please check logs.")


@router.delete("/rules/{rule_id}", status_code=200)
async def delete_rule(
    rule_id: str,
    current_user: Dict = Depends(require_permission(Permission.SETTINGS_UPDATE))
):
    """
    Delete a rule.
    
    Args:
        rule_id: Rule ID
        
    Returns:
        Success message
    """
    try:
        db = shared_database()
        user_id = current_user.get("user_id")
        
        result = await db.execute(
            "DELETE FROM custom_rules WHERE rule_id = ? AND user_id = ?",
            (rule_id, user_id)
        )
        
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Rule not found")
        
        return {"message": f"Rule {rule_id} deleted"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to delete rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to delete rule. Please check logs.")


@router.get("/rules/{rule_id}", response_model=RuleResponse)
async def get_rule(
    rule_id: str,
    current_user: Dict = Depends(get_current_user_dependency),
):
    """Get one rule owned by the current user (same scope as the list route)."""
    try:
        db = shared_database()
        row = await db.fetchone(
            "SELECT * FROM custom_rules WHERE rule_id = ? AND user_id = ?",
            (rule_id, current_user.get("user_id")),
        )
        if not row:
            raise HTTPException(status_code=404, detail="Rule not found")
        return RuleResponse(
            rule_id=row.get("rule_id"),
            user_id=row.get("user_id"),
            name=row.get("name"),
            pattern=row.get("pattern"),
            priority=row.get("priority", 0),
            active=bool(row.get("active", True)),
            created_at=row.get("created_at", 0),
            updated_at=row.get("updated_at", 0),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get rule: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to get rule. Please check logs.")
