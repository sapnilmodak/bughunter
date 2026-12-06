"""
Audit Service - Business logic for audit log management.

Handles audit log operations with proper filtering and pagination.
"""

from typing import Optional, List, Dict, Union
from fastapi import HTTPException, Depends

from siorf.storage.database import Database
from siorf.storage.postgres import PostgreSQLDatabase
from siorf.utils.logger import Logger
from siorf.api.dependencies import get_database
from siorf.api.models import AuditListResponse, AuditEntry


class AuditService:
    """
    Service layer for audit log management.
    
    Handles business logic, filtering, and database operations.
    """
    
    def __init__(self, db: Union[Database, PostgreSQLDatabase]):
        """
        Initialize audit service.
        
        Args:
            db: Database instance
        """
        self.db = db
        self.logger = Logger.get_logger(__name__)
    
    async def list_audits(
        self,
        limit: int = 100,
        offset: int = 0,
        actor: Optional[str] = None,
        action: Optional[str] = None
    ) -> AuditListResponse:
        """
        List audit events with filtering and pagination.
        
        Args:
            limit: Maximum number of results
            offset: Offset for pagination
            actor: Optional actor filter
            action: Optional action filter
            
        Returns:
            Audit list response with total count
        """
        try:
            items = await self.db.list_audits(
                limit=limit,
                offset=offset,
                actor=actor,
                action=action
            )
            
            # Get total count with same filters
            where_parts = []
            count_params = []
            param_num = 0
            
            if actor:
                param_num += 1
                if isinstance(self.db, PostgreSQLDatabase):
                    where_parts.append(f"actor = ${param_num}")
                else:
                    where_parts.append("actor = ?")
                count_params.append(actor)
            
            if action:
                param_num += 1
                if isinstance(self.db, PostgreSQLDatabase):
                    where_parts.append(f"action = ${param_num}")
                else:
                    where_parts.append("action = ?")
                count_params.append(action)
            
            where_clause = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
            count_query = f"SELECT COUNT(*) AS total FROM audits {where_clause}"
            
            count_row = await self.db.fetchone(count_query, tuple(count_params) if count_params else ())
            total = count_row.get("total", 0) if count_row else 0
            
            return AuditListResponse(
                items=[AuditEntry(**item) for item in items],
                total=total
            )
        except Exception as e:
            self.logger.error(f"Failed to list audits: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to list audits")
    
    async def get_audit(self, audit_id: int) -> Optional[AuditEntry]:
        """One audit entry by id, or None. Same (global) scope as list_audits."""
        try:
            row = await self.db.fetchone("SELECT * FROM audits WHERE id = ?", (audit_id,))
            return AuditEntry(**self.db._decode_audit(row)) if row else None
        except Exception as e:
            self.logger.error(f"Failed to get audit {audit_id}: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to get audit")

    async def add_audit(
        self,
        actor: str,
        action: str,
        detail: Dict
    ) -> None:
        """
        Add an audit event.

        Args:
            actor: Actor performing the action
            action: Action performed
            detail: Additional details
        """
        try:
            await self.db.add_audit(actor, action, detail)
        except Exception as e:
            self.logger.error(f"Failed to add audit: {e}", exc_info=True)
            # Don't raise - audit failures shouldn't break the main operation

    async def verify_chain_integrity(self):
        """
        Recomputes and checks the hash chain over every audit entry (see
        siorf/utils/audit_chain.py). Read-only integrity check - does not
        modify any row.
        """
        from siorf.utils.audit_chain import verify_chain

        try:
            entries = await self.db.get_all_audits_for_verification()
            return verify_chain(entries)
        except Exception as e:
            self.logger.error(f"Failed to verify audit chain: {e}", exc_info=True)
            raise HTTPException(status_code=500, detail="Failed to verify audit chain integrity")


def get_audit_service(
    db: Union[Database, PostgreSQLDatabase] = Depends(get_database)
) -> AuditService:
    """
    FastAPI dependency to get audit service instance.
    
    Args:
        db: Database instance (injected)
        
    Returns:
        AuditService instance
    """
    return AuditService(db)

